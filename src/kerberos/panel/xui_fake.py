"""An in-memory 3x-ui panel (tech.md §7.6) for tests and --demo.

It holds KERBEROS to the contract of the real panel: a v3 panel wants the
CSRF token on every POST and a session for the API, a panel with a domain
wants that Host, fields of an update arrive as the inbound was read. A
request that breaks the contract fails the test loudly.
"""

from __future__ import annotations

import copy
import json
import re
import secrets
from typing import Any, Callable, Optional, Union
from urllib.parse import parse_qs, urlsplit

from kerberos.panel.client import NoResponse, Unreachable
from kerberos.panel.fake import ContractError

UPDATE_FIELDS = {
    "id", "up", "down", "total", "remark", "enable", "expiryTime", "listen", "port",
    "protocol", "settings", "streamSettings", "sniffing", "tag", "allTime", "subSortIndex",
    "excludeFromSub", "trafficReset", "trafficResetDay", "nodeId", "shareAddrStrategy",
    "shareAddr", "disableFlow", "userId", "lastTrafficResetTime",
}  # fmt: skip
# Secrets of the settings: hidden in the read from v3.2, a blank one is kept on write.
SECRETS = {"tgBotToken": "hasTgBotToken", "twoFactorToken": "hasTwoFactorToken",
           "ldapPassword": "hasLdapPassword", "smtpPassword": "hasSmtpPassword"}  # fmt: skip
NOT_IN_ALL = {"xrayTemplateConfig"}  # keys the settings read leaves out
# K34: what Xray refuses on the server or in every client of the link (3x-ui's own lists).
UTLS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random",
        "randomized", "randomizednoalpn", "unsafe"}  # fmt: skip
PADDING_PLACEMENTS = {"", "queryInHeader", "header", "cookie", "query"}
PADDING_METHODS = {"", "repeat-x", "tokenish"}
RANGE = re.compile(r"^(\d+)(?:-(\d+))?$")
OBFS_FIELDS = ("xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod")
# The table keeps only what differs from the defaults; the read fills in the rest, so a key
# is there from the release that brought it (K33). Values in the panel's own JSON types.
DEFAULTS = (
    (
        (3, 0),
        {
            "subEnableRouting": False,
            "subRoutingRules": "",
            "subJsonEnable": False,
            "subJsonRules": "",
        },
    ),
    ((3, 5), {"subIncyEnableRouting": False, "subIncyRoutingRules": ""}),
    (
        (3, 8),
        {
            "subHappAutoDetect": False,
            "subHappPingType": "",
            "subJsonRoutingRules": "",
            "subJsonDns": "",
        },
    ),
)
# K35: the Xray template of a fresh 3x-ui v3.12 (internal/web/service/config.json).
DEFAULT_TEMPLATE = {
    "api": {"services": ["HandlerService", "LoggerService", "StatsService", "RoutingService"],
            "tag": "api"},
    "inbounds": [{"listen": "127.0.0.1", "port": 62789, "protocol": "tunnel",
                  "settings": {"rewriteAddress": "127.0.0.1"}, "tag": "api"}],
    "log": {"access": "none", "dnsLog": False, "error": "", "loglevel": "warning",
            "maskAddress": ""},
    "metrics": {"listen": "127.0.0.1:11111", "tag": "metrics_out"},
    "outbounds": [
        {"protocol": "freedom", "tag": "direct",
         "settings": {"finalRules": [{"action": "block", "ip": ["geoip:private"]},
                                     {"action": "allow"}]}},
        {"protocol": "blackhole", "settings": {}, "tag": "blocked"},
    ],
    "policy": {"levels": {"0": {"statsUserDownlink": True, "statsUserUplink": True}},
               "system": {"statsInboundDownlink": True, "statsInboundUplink": True,
                          "statsOutboundDownlink": False, "statsOutboundUplink": False}},
    "routing": {"domainStrategy": "AsIs", "rules": [
        {"inboundTag": ["api"], "outboundTag": "api", "type": "field"},
        {"ip": ["geoip:private"], "outboundTag": "blocked", "type": "field"},
        {"outboundTag": "blocked", "protocol": ["bittorrent"], "type": "field"},
    ]},
    "stats": {},
}  # fmt: skip
TEST_URL = "https://www.google.com/generate_204"  # what v3.0+ puts when none is sent
# The JSON subscription's own client template (internal/sub/default.json): its one rule.
JSON_DEFAULT_RULES = [{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}]
# Typed fields of AllSetting: a string there fails the panel's JSON binding.
BOOLS = {"subEnable", "subJsonEnable", "twoFactorEnable", "subEnableRouting",
         "subIncyEnableRouting", "subHappAutoDetect"}  # fmt: skip
INTS = {"webPort", "subPort"}


class FakeXui:
    def __init__(self, *, base: str = "/", version: int = 3, domain: Optional[str] = None,
                 credentials: tuple = ("admin", "admin-password"), two_factor: str = "",
                 accept_any_login: bool = False, release: tuple = (3, 12),
                 settings: Optional[dict] = None) -> None:  # fmt: skip
        self.base = base
        self.release = release  # (major, minor): where the settings live, whether hidden
        # The settings table: the demo shares it with the SQLite KERBEROS reads (§7.6).
        self.settings: dict = settings if settings is not None else {}
        # Does a certificate file exist on this server? None: any non-empty path does.
        self.exists: Optional[Callable[[str], bool]] = None
        self.port: Optional[int] = None  # once set, only this port answers (a moved panel)
        self.version = version  # 2: no CSRF, JSON strings; 3: CSRF, objects in answers
        self.domain = domain
        self.credentials = credentials
        self.two_factor = two_factor
        self.accept_any_login = accept_any_login
        self.inbounds: list[dict] = []
        self.online_emails: list[str] = []
        self.logged_in = False
        self.csrf: Optional[str] = None
        self.failures: dict = {}
        self.log: list[tuple[str, str, Any]] = []
        # What the subscription server serves: it reads the settings when it starts, so a
        # write counts only after a restart of the panel (K33). None: as the table is now.
        self.served: Optional[dict] = None
        self.restarts = 0
        self.xray_restarts = 0  # K35: Xray restarted by a template write or on request
        self.test_url: Optional[str] = None  # the outbound test URL as stored (v3.0+)

    # -- test helpers ------------------------------------------------------
    def fail(self, method: str, path: str, kind: Union[int, str], times: int = 1) -> None:
        self.failures[(method, path)] = [kind, times]

    @property
    def mutations(self) -> list[tuple[str, str, Any]]:
        # POSTs that change nothing
        reads = ("login", "panel/api/inbounds/onlines", "panel/api/setting/all",
                 "panel/setting/all", "panel/api/xray/", "panel/xray/")  # fmt: skip
        return [entry for entry in self.log if entry[0] == "POST" and entry[1] not in reads]

    def inbound(self, ident: int) -> dict:
        return next(i for i in self.inbounds if i["id"] == ident)

    def stream(self, ident: int) -> dict:
        value = self.inbound(ident)["streamSettings"]
        return json.loads(value) if isinstance(value, str) else value

    def link(self, ident: int) -> dict:
        """What a client link of this inbound carries of the fingerprint and the XHTTP
        padding, as 3x-ui builds it (K34): `fp` from the Reality block when not empty, from
        the TLS block always; the padding in `extra` from v3.0 (`buildXhttpExtra`)."""
        stream = self.stream(ident)
        result: dict = {"fp": None, "extra": {}}
        security = stream.get("security")
        block = {"reality": "realitySettings", "tls": "tlsSettings"}.get(str(security))
        settings = (stream.get(block) or {}).get("settings") if block else None
        if isinstance(settings, dict) and "fingerprint" in settings:
            fp = settings["fingerprint"]
            result["fp"] = fp if security == "tls" or fp else None
        xhttp = stream.get("xhttpSettings") if stream.get("network") == "xhttp" else None
        if not isinstance(xhttp, dict) or self.release < (3, 0):
            return result
        if "extra" in xhttp:  # v3.12 reads only what `extra` holds, and host, path, mode
            inner = xhttp["extra"] if isinstance(xhttp["extra"], dict) else {}
            xhttp = {**inner, **{k: xhttp[k] for k in ("host", "path", "mode") if k in xhttp}}
        extra = result["extra"]
        if isinstance(xhttp.get("xPaddingBytes"), str) and xhttp["xPaddingBytes"]:
            extra["xPaddingBytes"] = xhttp["xPaddingBytes"]
        if xhttp.get("xPaddingObfsMode") is True:
            extra["xPaddingObfsMode"] = True
            for field in OBFS_FIELDS:
                if isinstance(xhttp.get(field), str) and xhttp[field]:
                    extra[field] = xhttp[field]
        return result

    # -- the HTTP side -------------------------------------------------------
    def __call__(self, method: str, url: str, headers: dict, body: Optional[bytes],
                 timeout: float) -> tuple[int, bytes]:  # fmt: skip
        parts = urlsplit(url)
        if self.port is not None and parts.port != self.port:
            raise Unreachable("connection refused")
        if not parts.path.startswith(self.base):
            return 404, b"404 page not found"
        path = parts.path[len(self.base) :]
        lower = {k.lower(): v for k, v in headers.items()}
        if self.domain and lower.get("host") != self.domain:
            return 403, b""
        form = "x-www-form-urlencoded" in str(lower.get("content-type") or "")
        if form:
            # K35: the Xray template arrives as a form, as the panel's page sends it.
            pairs = parse_qs(body.decode("ascii") if body else "", keep_blank_values=True)
            data: Any = {key: values[-1] for key, values in pairs.items()}
        else:
            data = json.loads(body.decode("utf-8")) if body else None
        self.log.append((method, path, data))
        failure = self.failures.get((method, path))
        if failure:
            kind, left = failure
            failure[1] = left - 1
            if failure[1] <= 0:
                del self.failures[(method, path)]
            if kind == "no_response":
                raise NoResponse("connection closed")
            return int(kind), b"{}"
        if method == "POST" and self.version >= 3:
            if not self.csrf or lower.get("x-csrf-token") != self.csrf:
                return 403, b""
        if method == "GET" and path == "csrf-token":
            if self.version < 3:
                return 404, b"404 page not found"
            self.csrf = secrets.token_hex(8)
            return self._ok(self.csrf)
        if method == "POST" and path == "login":
            return self._login(data)
        if not self.logged_in:
            return (401 if lower.get("x-requested-with") else 404), b""
        if method == "GET" and path == "panel/api/inbounds/list":
            return self._ok([self._answer(i) for i in self.inbounds])
        if method == "GET" and path.startswith("panel/api/inbounds/get/"):
            found = [i for i in self.inbounds if str(i["id"]) == path.rsplit("/", 1)[1]]
            if not found:
                return self._fail("Inbound not found")
            return self._ok(self._answer(found[0]))
        if method == "POST" and path.startswith("panel/api/inbounds/update/"):
            return self._update(int(path.rsplit("/", 1)[1]), data)
        if method == "POST" and path == "panel/api/inbounds/onlines":
            return self._ok(list(self.online_emails))
        if method == "POST" and path == self.setting_prefix + "all":
            return self._ok(self._settings_view())
        if method == "POST" and path == self.setting_prefix + "update":
            return self._update_settings(data)
        if method == "POST" and path == self.xray_prefix:
            return self._xray_view()
        if method == "POST" and path == self.xray_prefix + "update":
            return self._update_xray(data, form)
        if method == "POST" and path == "panel/api/server/restartXrayService":
            if self.version < 3:
                return 404, b"404 page not found"
            self.xray_restarts += 1
            return self._ok(None)
        if method == "POST" and path == self.setting_prefix + "restartPanel":
            # The real panel answers, then restarts its web server and subscription.
            self.start_sub()
            self.restarts += 1
            return self._ok(None)
        return 404, b"404 page not found"

    # -- the Xray template (§7.6 «Шаблон Xray», K35) ----------------------------
    @property
    def xray_prefix(self) -> str:
        return "panel/api/xray/" if self.release >= (3, 3) else "panel/xray/"

    @property
    def template(self) -> dict:
        """The template as the table holds it; a fresh panel has the default."""
        raw = self.settings.get("xrayTemplateConfig")
        return json.loads(raw) if raw else copy.deepcopy(DEFAULT_TEMPLATE)

    @template.setter
    def template(self, value: dict) -> None:
        self.settings["xrayTemplateConfig"] = json.dumps(value, indent=2)

    def _xray_view(self) -> tuple[int, bytes]:
        """obj is a string of JSON, as `jsonObj(c, string(result))` sends it."""
        tags = [i["tag"] for i in self.inbounds]
        view: dict = {"xraySetting": self.template, "inboundTags": tags}
        if self.release >= (3, 0):
            view["outboundTestUrl"] = self.test_url or TEST_URL
        return self._ok(json.dumps(view))

    def _update_xray(self, data: Any, form: bool) -> tuple[int, bytes]:
        if not form:
            # PostForm reads nothing of a JSON body: the panel would save an empty template.
            raise ContractError("the Xray template must be sent as a form")
        try:
            template = json.loads(str(data.get("xraySetting") or ""))
        except ValueError:
            return self._fail("xray template config invalid")
        if not isinstance(template, dict):
            return self._fail("xray template config invalid")
        tags = {o.get("tag") for o in template.get("outbounds") or [] if isinstance(o, dict)}
        tags |= {"api"}
        for rule in (template.get("routing") or {}).get("rules") or []:
            if isinstance(rule, dict) and rule.get("outboundTag") not in (None, *tags):
                # Xray refuses a rule to an outbound that is not there: it would not start.
                raise ContractError(f"rule to a missing outbound {rule.get('outboundTag')!r}")
        self.template = template
        if self.release >= (3, 0):
            self.test_url = str(data.get("outboundTestUrl") or "") or TEST_URL
        if self.release >= (3, 4):
            self.xray_restarts += 1  # the write applies the template to the running Xray
        return self._ok(None)

    def sub_json_rules(self) -> list:
        """The rules of a JSON subscription answer, as 3x-ui puts them (K35): subJsonRules
        before its own, only when no JSON routing profile is set."""
        served = self.served if self.served is not None else self._typed()
        rules = str(served.get("subJsonRules") or "")
        profile = str(served.get("subJsonRoutingRules") or "")
        extra: list = []
        if not profile and rules:
            try:
                parsed = json.loads(rules)
            except ValueError:
                parsed = None
            extra = parsed if isinstance(parsed, list) else []
        return extra + copy.deepcopy(JSON_DEFAULT_RULES)

    # -- settings (§7.6 «Настройки», K31) --------------------------------------
    @property
    def setting_prefix(self) -> str:
        return "panel/api/setting/" if self.release >= (3, 4) else "panel/setting/"

    @property
    def hides_secrets(self) -> bool:
        return self.release >= (3, 2)

    def _typed(self) -> dict:
        """Every setting of this release, as the panel's read types it."""
        view: dict = {}
        for since, values in DEFAULTS:
            if self.release >= since:
                view.update(values)
        for key, value in self.settings.items():
            if key in NOT_IN_ALL:
                continue
            if key in BOOLS:
                value = str(value).lower() == "true"
            elif key in INTS and str(value).isdigit():
                value = int(value)
            view[key] = value
        return view

    def _settings_view(self) -> dict:
        view = self._typed()
        if self.hides_secrets:
            for key, flag in SECRETS.items():
                view[flag] = bool(str(view.get(key) or "").strip())
                if key in view:
                    view[key] = ""
            view["hasApiToken"] = False
        return view

    def start_sub(self) -> None:
        """The subscription server (re)starts and reads the settings (K33)."""
        self.served = self._typed()

    def sub_headers(self, user_agent: str) -> dict:
        """Headers of a subscription answer about routing and ping, as 3x-ui sends them:
        ApplyCommonHeaders and ApplyHappHeaders of internal/sub (v3.0, v3.8, v3.12)."""
        served = self.served if self.served is not None else self._typed()
        happ = re.search(r"(?i)\bhapp\b", user_agent) is not None
        enabled = served.get("subEnableRouting") is True
        rules = str(served.get("subRoutingRules") or "")
        headers: dict = {}
        if self.release < (3, 8):
            if self.release >= (3, 0):
                headers["Routing-Enable"] = "true" if enabled else "false"
        else:
            # The off values ride the Happ opt-in (AutoDetect): they reach every Happ client.
            managed = served.get("subHappAutoDetect") is True and happ
            if enabled:
                headers["Routing-Enable"] = "true"
            elif managed:
                headers["Routing-Enable"] = "0"
            ping = str(served.get("subHappPingType") or "").strip()
            if managed and ping:
                headers["Ping-Type"] = "proxy" if ping.lower() == "http" else ping
        if rules.strip():
            headers["Routing"] = rules
        return headers

    def _update_settings(self, data: Any) -> tuple[int, bytes]:
        if not isinstance(data, dict):
            raise ContractError("settings update body must be an object")
        missing = set(self._typed()) - set(data)
        if missing:
            # The panel saves every field: what is not sent would be zeroed.
            raise ContractError(f"settings update without {sorted(missing)}")
        flags = {k for k in data if k.startswith("has") and isinstance(data[k], bool)}
        if flags:
            raise ContractError(f"settings update with read-only flags {sorted(flags)}")
        typed = {k for k in data if (k in BOOLS and not isinstance(data[k], bool)) or (
            k in INTS and (isinstance(data[k], bool) or not isinstance(data[k], int)))}  # fmt: skip
        if typed:
            # Gin binds the body into AllSetting: "true" for a bool fails the whole write.
            raise ContractError(f"settings update with mistyped {sorted(typed)}")
        cert, key = str(data.get("webCertFile") or ""), str(data.get("webKeyFile") or "")
        if bool(cert) != bool(key):
            return self._fail("both the certificate and its key are needed")
        if cert and self.exists is not None and not (self.exists(cert) and self.exists(key)):
            return self._fail("open certificate: no such file or directory")
        for name, value in data.items():
            if name in SECRETS and self.hides_secrets and not str(value or "").strip():
                continue  # blank means unchanged
            self.settings[name] = value if isinstance(value, str) else (
                json.dumps(value) if isinstance(value, bool) else str(value))  # fmt: skip
        return self._ok(None)

    def _login(self, data: Any) -> tuple[int, bytes]:
        if not isinstance(data, dict) or set(data) - {"username", "password", "twoFactorCode"}:
            raise ContractError(f"bad login body {data!r}")
        good = (data.get("username"), data.get("password")) == tuple(self.credentials)
        if self.accept_any_login and data.get("username") and data.get("password"):
            good = True
        if good and self.two_factor and data.get("twoFactorCode") != self.two_factor:
            good = False
        if not good:
            return self._fail("Wrong username or password")
        self.logged_in = True
        self.csrf = None  # a new session gets a new token
        return self._ok(None)

    def _update(self, ident: int, data: Any) -> tuple[int, bytes]:
        if not isinstance(data, dict):
            raise ContractError("update body must be an object")
        extra = set(data) - UPDATE_FIELDS
        if extra:
            raise ContractError(f"unknown inbound fields {sorted(extra)}")
        current = next((i for i in self.inbounds if i["id"] == ident), None)
        if current is None:
            return self._fail("Inbound not found")
        if data.get("id") != ident or data.get("port") != current["port"]:
            raise ContractError("an update must send the inbound it read")
        for key in ("settings", "streamSettings", "sniffing"):
            value = data.get(key)
            if not isinstance(value, str):
                raise ContractError(f"{key} must be sent as a JSON string")
            parsed = json.loads(value)
            if not isinstance(parsed, dict):
                raise ContractError(f"{key} must be an object")
        if json.loads(data["settings"]) != _object(current["settings"]):
            raise ContractError("clients changed: KERBEROS must send them back as read")
        check_stream(json.loads(data["streamSettings"]))
        stored = copy.deepcopy(data)
        if self.version >= 3:
            for key in ("settings", "streamSettings", "sniffing"):
                stored[key] = json.loads(stored[key])
        current.update(stored)
        return self._ok(self._answer(current))

    def _answer(self, item: dict) -> dict:
        answer = copy.deepcopy(item)
        for key in ("settings", "streamSettings", "sniffing"):
            value = answer.get(key)
            if self.version >= 3:
                answer[key] = _object(value)
            elif not isinstance(value, str):
                answer[key] = json.dumps(value)
        return answer

    @staticmethod
    def _ok(obj: Any) -> tuple[int, bytes]:
        return 200, json.dumps({"success": True, "msg": "", "obj": obj}).encode()

    @staticmethod
    def _fail(msg: str) -> tuple[int, bytes]:
        return 200, json.dumps({"success": False, "msg": msg, "obj": None}).encode()


def check_stream(stream: dict) -> None:
    """Values Xray refuses: an unknown uTLS name fails every client that imports the link,
    a padding field of the wrong type or value fails the inbound (K34)."""
    for block in ("realitySettings", "tlsSettings"):
        settings = (stream.get(block) or {}).get("settings") if isinstance(
            stream.get(block), dict) else None  # fmt: skip
        fp = settings.get("fingerprint") if isinstance(settings, dict) else None
        if fp not in (None, "") and str(fp).lower() not in UTLS:
            raise ContractError(f"{block}: {fp!r} is not a uTLS fingerprint")
    xhttp = stream.get("xhttpSettings")
    if not isinstance(xhttp, dict):
        return
    padding = xhttp.get("xPaddingBytes")
    if isinstance(padding, str) and padding:
        match = RANGE.match(padding)
        if not match or int(match.group(2) or match.group(1)) < int(match.group(1)):
            raise ContractError(f"xPaddingBytes {padding!r} is no range")
    elif padding not in (None, "") and (isinstance(padding, bool) or not isinstance(padding, int)):
        raise ContractError(f"xPaddingBytes {padding!r} is no range")
    if "xPaddingObfsMode" in xhttp and not isinstance(xhttp["xPaddingObfsMode"], bool):
        raise ContractError("xPaddingObfsMode must be a boolean")
    if xhttp.get("xPaddingPlacement", "") not in PADDING_PLACEMENTS:
        raise ContractError(f"xPaddingPlacement {xhttp['xPaddingPlacement']!r}")
    if xhttp.get("xPaddingMethod", "") not in PADDING_METHODS:
        raise ContractError(f"xPaddingMethod {xhttp['xPaddingMethod']!r}")


def _object(value: Any) -> dict:
    return json.loads(value) if isinstance(value, str) else copy.deepcopy(value or {})


def raw_inbound(ident: int, port: int, protocol: str, stream: dict, *, remark: str = "",
                enable: bool = True, clients: Optional[list] = None) -> dict:  # fmt: skip
    return {
        "id": ident,
        "up": 0,
        "down": 0,
        "total": 0,
        "remark": remark or f"inbound-{ident}",
        "enable": enable,
        "expiryTime": 0,
        "listen": "",
        "port": port,
        "protocol": protocol,
        "settings": {"clients": clients or [], "decryption": "none"},
        "streamSettings": stream,
        "tag": f"inbound-{port}",
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        "nodeId": None,
        # v3.4+: where the clients' links point (K31)
        "shareAddrStrategy": "node",
        "shareAddr": "",
    }
