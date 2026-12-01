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
import urllib.error
import urllib.request
from typing import Any, Optional
from urllib.parse import urlsplit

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

    # -- transport -----------------------------------------------------
    def request(self, method: str, path: str, body: Optional[dict] = None) -> Any:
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
        from kerberos.fixes.xui_subscription import KEYS, may_read

        if not may_read(version):
            return None
        try:
            view = self.settings()
        except (SettingsTooOld, PanelError):
            return None
        return {key: view[key] for key in KEYS if key in view}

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
        if info.get("routing") is not None:
            # K33: what the API reads is current (the table at S2 may be stale after a fix)
            # and tells which settings this release has.
            read = self.subscription_settings(location.version)
            info["routing"] = with_settings(info["routing"], read)
        return xui_model.snapshot(location.version, self.inbounds(), address, name,
                                  info, location.panel_domain, self.online())  # fmt: skip


def origin(url: str) -> str:
    """scheme://host:port of the panel: its base path is a secret (§7.6) and never shown."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def item_node(raw: Any) -> bool:
    """True when the inbound runs on another node of a v3 multi-node panel."""
    return isinstance(raw, dict) and bool(raw.get("nodeId"))
