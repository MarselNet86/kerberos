"""3x-ui panel client (tech.md §7.6) over a pluggable HTTP session.

Checked against 3x-ui sources from v2.4 to v3.11. 3x-ui keeps a cookie
session: `GET <base>csrf-token` (v3.0+) gives a token for the
`X-CSRF-Token` header of every POST, `POST <base>login` opens the session.
The live session is a urllib opener with a cookie jar in memory: the cookie
never reaches disk or a log. Answers come in an envelope {success, msg,
obj}; a false `success` is an error even with HTTP 200. The panel runs on
this server, so requests go to 127.0.0.1; when the panel has a domain it
checks the Host header, and when it serves TLS for that domain the
certificate is not checked on the loopback.
"""

from __future__ import annotations

import http.cookiejar
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any, Optional
from urllib.parse import urlencode, urlsplit

from kerberos import __version__
from kerberos.clock import Clock
from kerberos.panel import xui_model
from kerberos.panel.client import RETRY_DELAYS, TIMEOUT, NoResponse, Transport, Unreachable
from kerberos.panel.errors import PanelError

CSRF = "csrf-token"
LOGIN = "login"
INBOUNDS = "panel/api/inbounds/list"
INBOUND = "panel/api/inbounds/get/{id}"
UPDATE = "panel/api/inbounds/update/{id}"
ONLINES = "panel/api/inbounds/onlines"
# v3.4 moved the settings under the API (so an API token drives them too); v3.2-v3.3 have
# them at panel/setting/.
SETTING_PREFIXES = ("panel/api/setting/", "panel/setting/")
# From v3.2 the settings read hides the secrets behind these flags and a blank value
# means "unchanged" on write (§7.6 «Настройки», K31); before, they came in clear.
REDACTION_MARK = "hasTwoFactorToken"
# K33: the panel restarts its web server and subscription 3 s after it answers
# (PanelService.RestartPanel); KERBEROS waits that out before its next request.
RESTART = "restartPanel"
RESTART_WAIT = 5
# K35: the Xray template moved under the API in v3.3; v2.4-v3.2 keep it at panel/xray/.
XRAY_PREFIXES = ("panel/api/xray/", "panel/xray/")
RESTART_XRAY = "panel/api/server/restartXrayService"
# K37: the reserve of a multi-node panel (v3.7+: subscription balancers; shared clients v3.1+,
# their bulk attach v3.2+; nodes v3.0+), checked against the sources of v3.7 to v3.12.
NODES = "panel/api/nodes/list"
ADD_NODE = "panel/api/nodes/add"
# K39: an inbound made on a node through this panel, and a Reality key pair it makes.
ADD_INBOUND = "panel/api/inbounds/add"
# K50: the inbound a failed «Свой домен» of a new reserve leaves goes (v3.12: the panel drops
# it from its balancers and clients and pushes the removal to its node).
DEL_INBOUND = "panel/api/inbounds/del/{id}"
NEW_X25519 = "panel/api/server/getNewX25519Cert"
CLIENTS = "panel/api/clients/list"
BULK_ATTACH = "panel/api/clients/bulkAttach"
BULK_DETACH = "panel/api/clients/bulkDetach"
BALANCERS = "panel/api/sub-balancers"
SESSION_COOKIE = "3x-ui"  # web.go: sessions.Sessions("3x-ui", cookie store)


class SettingsTooOld(Exception):
    """The panel would hand KERBEROS its secrets in clear: its settings are not written."""


class XuiSession:
    """urllib with a cookie jar: the live transport of XuiClient."""

    def __init__(self) -> None:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPSHandler(context=context),
        )

    def __call__(
        self, method: str, url: str, headers: dict, body: Optional[bytes], timeout: float
    ) -> tuple[int, bytes]:
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read() or b""
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, ConnectionRefusedError):
                raise Unreachable(str(exc.reason)) from exc
            raise NoResponse(str(exc.reason)) from exc
        except (socket.timeout, TimeoutError, ConnectionError, OSError) as exc:
            raise NoResponse(str(exc)) from exc

    # -- the saved session (K51) -----------------------------------------------
    def export(self, host: str) -> Optional[dict]:
        """The session cookie the panel at `host` gave: {name, value, maxAge}; maxAge in
        seconds from now, None when the panel set no expiry."""
        for cookie in self.jar:
            if cookie.name == SESSION_COOKIE and cookie.domain.lstrip(".") == host:
                left = None if cookie.expires is None else max(0, cookie.expires - int(time.time()))
                return {"name": cookie.name, "value": cookie.value, "maxAge": left}
        return None

    def resume(self, host: str, saved: dict) -> None:
        """The saved cookie goes back into the jar, for `host` only and every path: the
        panel checks its signature and age, not the path (a moved panel keeps it)."""
        self.jar.set_cookie(http.cookiejar.Cookie(
            0, saved["name"], saved["value"], None, False, host, False, False, "/", True,
            False, None, True, None, None, {"HttpOnly": ""},
        ))  # fmt: skip

    def drop(self, host: str) -> None:
        """The panel did not let the saved cookie in: it leaves the jar."""
        for cookie in list(self.jar):
            if cookie.name == SESSION_COOKIE and cookie.domain.lstrip(".") == host:
                self.jar.clear(cookie.domain, cookie.path, cookie.name)


class XuiClient:
    def __init__(
        self, base_url: str, transport: Transport, clock: Clock, domain: Optional[str] = None
    ) -> None:
        self.base = base_url if base_url.endswith("/") else base_url + "/"
        self.transport = transport
        self.clock = clock
        self.domain = domain  # 3x-ui answers 403 when Host is not its webDomain
        self.csrf: Optional[str] = None
        self.calls: list[tuple[str, str]] = []
        self.setting_prefix: Optional[str] = None  # where this panel keeps its settings
        self.xray_prefix: Optional[str] = None  # and its Xray template (K35)
        # K48: what the journal says KERBEROS made here (its balancers, the names it gave);
        # the screen that opens the panel knows the journal and sets it.
        self.marks: Any = lambda: {}
        self.session_until: Optional[str] = None  # K51: signed in with the saved cookie

    # -- transport -----------------------------------------------------
    def request(self, method: str, path: str, body: Optional[dict] = None,
                form: Optional[dict] = None) -> Any:  # fmt: skip
        headers = {
            "accept": "application/json",
            "user-agent": f"kerberos/{__version__}",
            # With this header 3x-ui answers 401 instead of hiding the API behind 404.
            "x-requested-with": "XMLHttpRequest",
        }
        if self.domain:
            headers["host"] = self.domain
        if method == "POST" and self.csrf:
            headers["x-csrf-token"] = self.csrf
        data = None
        if body is not None:
            headers["content-type"] = "application/json"
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif form is not None:
            # K35: the Xray template is read with PostForm, as the panel's own page sends it.
            headers["content-type"] = "application/x-www-form-urlencoded"
            # A list goes as repeated keys: the balancers read inboundIds with PostFormArray.
            data = urlencode(form, doseq=True).encode("ascii")
        operation = f"{method} /{path}"
        self.calls.append((method, "/" + path))
        attempt = 0
        while True:
            try:
                status, raw = self.transport(method, self.base + path, headers, data, TIMEOUT)
            except NoResponse as exc:
                if method == "POST":
                    raise PanelError("no_response", operation=operation, detail=str(exc)) from exc
                if attempt < len(RETRY_DELAYS):
                    self.clock.sleep(RETRY_DELAYS[attempt])
                    attempt += 1
                    continue
                raise PanelError("timeout", operation=operation, detail=str(exc)) from exc
            except Unreachable as exc:
                if attempt < len(RETRY_DELAYS):
                    self.clock.sleep(RETRY_DELAYS[attempt])
                    attempt += 1
                    continue
                raise PanelError("unreachable", operation=operation, detail=str(exc)) from exc
            if status >= 500 and attempt < len(RETRY_DELAYS) and method == "GET":
                self.clock.sleep(RETRY_DELAYS[attempt])
                attempt += 1
                continue
            break
        if status >= 500:
            raise PanelError("server_error", status, operation)
        if status == 401:
            raise PanelError("unauthorized", status, operation)
        if status == 403:
            raise PanelError("forbidden", status, operation)
        if status >= 400:
            raise PanelError("bad_request", status, operation)
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, ValueError) as exc:
            raise PanelError("bad_response", status, operation, "not JSON") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("success"), bool):
            raise PanelError("bad_response", status, operation, "no envelope")
        if not payload["success"]:
            code = "unauthorized" if path == LOGIN else "bad_request"
            raise PanelError(code, status, operation, str(payload.get("msg") or "")[:200])
        return payload.get("obj")

    def fetch_csrf(self) -> None:
        """v3.0+: a token for the POSTs of this session; older panels have none (404)."""
        try:
            token = self.request("GET", CSRF)
        except PanelError as exc:
            if exc.code in ("unauthorized", "bad_request") and exc.status in (401, 404):
                self.csrf = None
                return
            raise
        self.csrf = token if isinstance(token, str) and token else None

    # -- API -----------------------------------------------------------
    def login(self, username: str, password: str, code: str = "") -> None:
        self.fetch_csrf()
        self.request("POST", LOGIN, {"username": username, "password": password,
                                     "twoFactorCode": code})  # fmt: skip
        self.fetch_csrf()  # the session after login has its own token

    def inbounds(self) -> list[dict]:
        """Inbounds of this server: from v3.0 a panel may also run some on other nodes."""
        raw = self.request("GET", INBOUNDS)
        if not isinstance(raw, list):
            raise PanelError("bad_response", operation=f"GET /{INBOUNDS}", detail="not a list")
        return [xui_model.inbound(item) for item in raw if not item_node(item)]

    def inbound(self, ident: int) -> dict:
        return xui_model.inbound(self.request("GET", INBOUND.format(id=ident)))

    def node_inbounds(self) -> list[dict]:
        """K37: inbounds the panel runs on its other nodes (`nodeId`), the reserve's."""
        raw = self.request("GET", INBOUNDS)
        if not isinstance(raw, list):
            raise PanelError("bad_response", operation=f"GET /{INBOUNDS}", detail="not a list")
        return [xui_model.inbound(item) for item in raw if item_node(item)]

    def nodes(self) -> list[dict]:
        """K37: the other servers of this panel: {id, name, address, status}."""
        raw = self.request("GET", NODES)
        if not isinstance(raw, list):
            raise PanelError("bad_response", operation=f"GET /{NODES}", detail="not a list")
        return [xui_model.node(item) for item in raw]

    def add_node(self, fields: dict) -> dict:
        """K37: another 3x-ui becomes a node of this panel (v3.0+, JSON as the panel's page
        sends it). The panel probes it first and refuses one it cannot reach with the token;
        the token is the node's own (scope node-sync, v3.7+) and passes in this call only."""
        return xui_model.node(self.request("POST", ADD_NODE, fields))

    def add_inbound(self, fields: dict) -> dict:
        """K39: a new inbound; with `nodeId` the panel pushes it to that node. settings,
        streamSettings and sniffing go as JSON strings, as `update` sends them; the panel
        gives the tag itself."""
        body = dict(fields)
        for key in ("settings", "streamSettings", "sniffing"):
            if not isinstance(body.get(key), str):
                body[key] = json.dumps(body.get(key) or {}, ensure_ascii=False)
        return xui_model.inbound(self.request("POST", ADD_INBOUND, body))

    def del_inbound(self, ident: int) -> None:
        """K50: an inbound KERBEROS made goes away; with a node the panel removes it there."""
        self.request("POST", DEL_INBOUND.format(id=int(ident)))

    def new_x25519(self) -> dict:
        """K39: a fresh Reality key pair from the panel: {privateKey, publicKey}."""
        raw = self.request("GET", NEW_X25519)
        if not isinstance(raw, dict) or not all(
            isinstance(raw.get(key), str) and raw[key] for key in ("privateKey", "publicKey")
        ):
            raise PanelError("bad_response", operation=f"GET /{NEW_X25519}", detail="no keys")
        return {"privateKey": raw["privateKey"], "publicKey": raw["publicKey"]}

    def clients(self) -> list[dict]:
        """K37: the shared clients (v3.1+): {email, subId, inboundIds}. Their emails are the
        users' own: KERBEROS keeps them out of run.json, the log and the report."""
        raw = self.request("GET", CLIENTS)
        if not isinstance(raw, list):
            raise PanelError("bad_response", operation=f"GET /{CLIENTS}", detail="not a list")
        return [xui_model.client(item) for item in raw]

    def bulk_attach(self, emails: list[str], inbound_ids: list[int]) -> None:
        self.request("POST", BULK_ATTACH, {"emails": emails, "inboundIds": inbound_ids})

    def bulk_detach(self, emails: list[str], inbound_ids: list[int]) -> None:
        self.request("POST", BULK_DETACH, {"emails": emails, "inboundIds": inbound_ids})

    def balancers(self) -> Optional[list[dict]]:
        """K37: the subscription balancers; None: the panel has none (before v3.7)."""
        try:
            raw = self.request("GET", BALANCERS)
        except PanelError as exc:
            if exc.status == 404:
                return None
            raise
        if not isinstance(raw, list):
            raise PanelError("bad_response", operation=f"GET /{BALANCERS}", detail="not a list")
        return [xui_model.balancer(item) for item in raw]

    def create_balancer(self, fields: dict) -> dict:
        """A form, as the panel's page sends it: `inboundIds` repeated, `memberWeights` one
        field holding a JSON object (v3.8+; v3.7 leaves it out)."""
        form = {key: value for key, value in fields.items() if key != "memberWeights"}
        if fields.get("memberWeights"):
            form["memberWeights"] = json.dumps(fields["memberWeights"])
        return xui_model.balancer(self.request("POST", BALANCERS, form=form))

    def update_balancer(self, ident: int, fields: dict) -> dict:
        """K48: `POST sub-balancers/{id}` replaces every field (SubBalancerService.Update),
        weights included: the balancer goes back as just read, with `fields` over it."""
        row = next((b for b in self.balancers() or [] if b["id"] == ident), None)
        if row is None:
            raise PanelError("bad_response", operation=f"POST /{BALANCERS}/{ident}",
                             detail="no such balancer")  # fmt: skip
        weights = {str(key): value for key, value in (row["memberWeights"] or {}).items()}
        current = {"remark": row["remark"], "strategy": row["strategy"],
                   "inboundIds": row["inboundIds"], "sortOrder": row["sortOrder"],
                   "enabled": "true" if row["enabled"] else "false",
                   "memberWeights": weights}  # fmt: skip
        current.update(fields)
        form = {key: value for key, value in current.items() if key != "memberWeights"}
        if current.get("memberWeights"):
            form["memberWeights"] = json.dumps(current["memberWeights"])
        return xui_model.balancer(self.request("POST", f"{BALANCERS}/{ident}", form=form))

    def delete_balancer(self, ident: int) -> None:
        self.request("POST", f"{BALANCERS}/{ident}/del")

    def update_inbound(self, ident: int, stream: dict) -> dict:
        """New streamSettings for one inbound, read fresh first; every other field as it is.

        Panels before v3.9 replace the clients with what is sent, so the inbound
        goes back exactly as it was just read.
        """
        current = self.inbound(ident)
        body = {key: value for key, value in current["raw"].items() if key != "clientStats"}
        body["settings"] = json.dumps(current["settings"], ensure_ascii=False)
        body["sniffing"] = json.dumps(current["sniffing"], ensure_ascii=False)
        body["streamSettings"] = json.dumps(stream, ensure_ascii=False)
        self.request("POST", UPDATE.format(id=ident), body)
        return self.inbound(ident)

    def update_inbound_fields(self, ident: int, fields: dict) -> dict:
        """Top-level fields of one inbound (shareAddr, K31), the rest as just read."""
        current = self.inbound(ident)
        body = {key: value for key, value in current["raw"].items() if key != "clientStats"}
        body["settings"] = json.dumps(current["settings"], ensure_ascii=False)
        body["sniffing"] = json.dumps(current["sniffing"], ensure_ascii=False)
        body["streamSettings"] = json.dumps(current["streamSettings"], ensure_ascii=False)
        body.update(fields)
        self.request("POST", UPDATE.format(id=ident), body)
        return self.inbound(ident)

    def settings(self) -> dict:
        """All settings of the panel, with its secrets hidden (v3.2+); older panels refused."""
        raw = None
        for prefix in [self.setting_prefix] if self.setting_prefix else SETTING_PREFIXES:
            try:
                raw = self.request("POST", prefix + "all")
            except PanelError as exc:
                if exc.status == 404 and not self.setting_prefix:
                    continue
                raise
            self.setting_prefix = prefix
            break
        else:
            raise SettingsTooOld()
        if not isinstance(raw, dict):
            raise PanelError("bad_response", operation="POST /setting/all", detail="not an object")
        if REDACTION_MARK not in raw:
            raise SettingsTooOld()
        return raw

    def update_settings(self, changes: dict) -> dict:
        """Read all, change these keys, write all back: the panel saves every field it is
        sent and would zero the rest. Returns the old values of the changed keys."""
        current = self.settings()
        old = {key: current.get(key) for key in changes}
        body = {key: value for key, value in current.items()
                if not (key.startswith("has") and isinstance(value, bool))}  # fmt: skip
        body.update(changes)
        self.request("POST", f"{self.setting_prefix}update", body)
        return old

    def restart_panel(self) -> None:
        """K33: the subscription server reads its settings when it starts, so a write counts
        after the restart the panel's own «Перезапустить панель» makes (SIGHUP to itself: the
        web server and the subscription start again, Xray keeps running). Returns once the
        panel answers again."""
        if self.setting_prefix is None:
            self.settings()  # where this panel keeps its settings, and so its restart
        self.request("POST", f"{self.setting_prefix}{RESTART}")
        self.clock.sleep(RESTART_WAIT)
        self.request("GET", INBOUNDS)  # a GET waits out a refused connection (RETRY_DELAYS)

    def subscription_settings(self, version: str) -> Optional[dict]:
        """K33: the settings of the subscription KERBEROS may change, read through the API:
        unlike the table, the read has every key of this release, defaults included, so a
        key there means the feature is there. None: a panel known to be older than v3.2
        (its read carries the secrets: not asked at all), or one that refused."""
        from kerberos.fixes import xui_names
        from kerberos.fixes.xui_reserve import UA_KEYS
        from kerberos.fixes.xui_subscription import KEYS, PROXY_URI, may_read

        if not may_read(version):
            return None
        try:
            view = self.settings()
        except (SettingsTooOld, PanelError):
            return None
        keys = (*KEYS, PROXY_URI, *xui_names.KEYS, *UA_KEYS)
        return {key: view[key] for key in keys if key in view}

    def xray_template(self) -> dict:
        """K35: the Xray template of this server and the outbound test URL (v3.0+, None
        before). The template may hold keys of outbounds: it never goes to a log."""
        from kerberos.fixes.xui_xray import unwrap

        raw = None
        for prefix in [self.xray_prefix] if self.xray_prefix else XRAY_PREFIXES:
            try:
                raw = self.request("POST", prefix)
            except PanelError as exc:
                if exc.status == 404 and not self.xray_prefix and prefix != XRAY_PREFIXES[-1]:
                    continue
                raise
            self.xray_prefix = prefix
            break
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                raw = None
        template = unwrap(raw.get("xraySetting")) if isinstance(raw, dict) else None
        if not isinstance(template, dict):
            raise PanelError("bad_response", operation="POST /xray/", detail="no template")
        url = raw.get("outboundTestUrl")
        return {"template": template, "testUrl": url if isinstance(url, str) else None}

    def update_xray_template(self, template: dict, test_url: Optional[str]) -> None:
        """The whole template as a form field; the test URL as read, or v3.0+ would put its
        own default in its place."""
        if self.xray_prefix is None:
            self.xray_template()
        form = {"xraySetting": json.dumps(template, ensure_ascii=False, indent=2)}
        if test_url is not None:
            form["outboundTestUrl"] = test_url
        self.request("POST", f"{self.xray_prefix}update", form=form)

    def restart_xray(self) -> None:
        """v3.0-v3.3 save the template without applying it: Xray restarts on request."""
        self.request("POST", RESTART_XRAY)

    def online(self) -> int:
        try:
            raw = self.request("POST", ONLINES)
        except PanelError:
            return 0
        return len(raw) if isinstance(raw, list) else 0

    def snapshot(self, location: Any, address: str, name: str) -> Any:
        from kerberos.fixes.xui_routing import with_settings

        # K34: a version `x-ui -v` did not tell is v3 when the session has a CSRF token.
        info = {**(location.info or {}), "csrf": self.csrf is not None}
        read = None
        if info.get("routing") is not None:
            # K33: what the API reads is current (the table at S2 may be stale after a fix)
            # and tells which settings this release has.
            read = self.subscription_settings(location.version)
            info["routing"] = with_settings(info["routing"], read)
        info["xray"] = self.xray_summary(xui_model.is_v3(location.version, info["csrf"]))
        inbounds = self.inbounds()
        info["reserve"] = self.reserve_summary(inbounds, (info.get("routing") or {}), read)
        from kerberos.fixes.xui_port import main_summary

        info["port443"] = main_summary(inbounds)  # K46: Reality of this server on 443
        return xui_model.snapshot(location.version, inbounds, address, name,
                                  info, location.panel_domain, self.online())  # fmt: skip

    def reserve_summary(self, inbounds: list[dict], routing: dict,
                        view: Optional[dict] = None) -> Optional[dict]:  # fmt: skip
        """K37: what the reserve check and plan need, read only. A panel without nodes or
        balancers (before v3.0, v3.7) answers 404: none of them."""
        from kerberos.fixes.xui_reserve import summary

        def read(method: Any) -> Any:
            try:
                return method()
            except PanelError as exc:
                if exc.status == 404:
                    return None
                raise

        nodes = read(self.nodes) or []
        node_inbounds = self.node_inbounds() if nodes else []
        balancers = read(self.balancers)
        return summary(inbounds, node_inbounds, nodes, balancers, bool(routing.get("writable")),
                       view, self.marks())  # fmt: skip

    def xray_summary(self, writable: bool) -> Optional[dict]:
        """K35: what the checks need of the Xray template; None: the panel did not give it.
        KERBEROS writes it on v3 only."""
        from kerberos.fixes.xui_xray import summary

        try:
            template = self.xray_template()["template"]
        except PanelError:
            return None
        return summary(template, writable)


def origin(url: str) -> str:
    """scheme://host:port of the panel: its base path is a secret (§7.6) and never shown."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def item_node(raw: Any) -> bool:
    """True when the inbound runs on another node of a v3 multi-node panel."""
    return isinstance(raw, dict) and bool(raw.get("nodeId"))
