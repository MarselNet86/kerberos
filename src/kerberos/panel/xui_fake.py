"""An in-memory 3x-ui panel (tech.md §7.6) for tests and --demo.

It holds KERBEROS to the contract of the real panel: a v3 panel wants the
CSRF token on every POST and a session for the API, a panel with a domain
wants that Host, fields of an update arrive as the inbound was read. A
request that breaks the contract fails the test loudly.
"""

from __future__ import annotations

import base64
import binascii
import copy
import ipaddress
import json
import random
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
    # K47: the template of config names (v3.4), with the client's email from v3.5
    ((3, 4), {"remarkTemplate": "{{INBOUND}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}D"}),
    (
        (3, 5),
        {
            "subIncyEnableRouting": False,
            "subIncyRoutingRules": "",
            "remarkTemplate": "{{INBOUND}}-{{EMAIL}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}D",
        },
    ),
    # K37: JSON on the plain subscription URL for a matching User-Agent (v3.6), and the
    # probe of the subscription balancers (v3.7)
    ((3, 6), {"subJsonAutoDetect": False, "subJsonUserAgentRegex": ""}),
    ((3, 7), {"subJsonObservatory": ""}),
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
# K49: the JSON subscription's own client template (internal/sub/default.json, v3.12).
# Every document starts from it; its outbounds come after the proxy outbound(s) of each.
JSON_TEMPLATE = {
    "remarks": "",
    "dns": {"tag": "dns_out", "queryStrategy": "UseIP",
            "servers": [{"address": "8.8.8.8", "skipFallback": False}]},
    "inbounds": [
        {"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
         "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
         "sniffing": {"destOverride": ["http", "tls", "quic", "fakedns"], "enabled": True},
         "tag": "mixed"},
        {"listen": "127.0.0.1", "port": 10809, "protocol": "http",
         "settings": {"userLevel": 8}, "tag": "http"},
    ],
    "log": {"loglevel": "warning"},
    "outbounds": [
        {"tag": "direct", "protocol": "freedom", "settings": {"redirect": ""}},
        {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}},
    ],
    "policy": {"levels": {"8": {"connIdle": 300, "downlinkOnly": 1, "handshake": 4,
                                "uplinkOnly": 1}},
               "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
    "routing": {"domainStrategy": "AsIs",
                "rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}]},
    "stats": {},
}  # fmt: skip
JSON_DEFAULT_RULES = JSON_TEMPLATE["routing"]["rules"]  # its one rule (copy before use)
ROUTING_MAX = 8 << 10  # remoteRoutingHappMaxValue: the longest Routing header value
DEEPLINKS = ("happ://routing/onadd/", "happ://routing/add/", "incy://routing/onadd/")
# Typed fields of AllSetting: a string there fails the panel's JSON binding.
BOOLS = {"subEnable", "subJsonEnable", "subJsonAutoDetect", "twoFactorEnable", "subEnableRouting",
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
        # K51: the cookies this panel lets in (its secret signs them) and the one the jar of
        # KERBEROS holds; a new process starts with an empty jar (`cookie = None`).
        self.sessions: set = set()
        self.cookie: Optional[str] = None
        self.session_max_age = 360  # minutes, the panel's sessionMaxAge (web.go)
        self.resumed: list = []  # hosts a saved cookie was put back for
        self.csrf: Optional[str] = None
        self.failures: dict = {}
        self.log: list[tuple[str, str, Any]] = []
        # What the subscription server serves: it reads the settings when it starts, so a
        # write counts only after a restart of the panel (K33). None: as the table is now.
        self.served: Optional[dict] = None
        self.restarts = 0
        self.xray_restarts = 0  # K35: Xray restarted by a template write or on request
        self.test_url: Optional[str] = None  # the outbound test URL as stored (v3.0+)
        # K37: the other servers of this panel and its subscription balancers
        self.nodes: list[dict] = []
        self.balancers: list[dict] = []
        self.balancer_updates: list[int] = []  # K48: ids of balancers updated
        # Other 3x-ui servers this panel can reach, by "scheme://address:port/basePath/":
        # their API tokens and inbounds, adopted when one is added as a node.
        self.remotes: dict = {}
        self.adopt_after = 0  # reads of the inbounds before a new node's inbounds show up
        self.node_remotes: dict = {}  # node id -> its entry of `remotes` (K39)
        self.node_fields: dict = {}  # node id -> how it was added: scheme, port, TLS mode
        self.key_pairs = 0  # Reality key pairs made (K39)
        # K45: what each node runs of its inbounds. A node refuses a pushed REALITY target on
        # loopback or a private address unless it runs that one already (inbound_push_guard).
        self.node_applied: dict = {}
        self.refused: list = []
        self.port_moves: list = []  # K46: (inbound, old port, new port)
        # K55: Xray of this server listens where its inbound moved; the demo ties it to the
        # listening facts of the server's agent. Called with (old port, new port).
        self.on_port_move: Optional[Callable[[int, int], None]] = None
        self.deleted: list = []  # K50: ids sent to inbounds/del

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

    # -- the session cookie (K51) -----------------------------------------------
    @property
    def logged_in(self) -> bool:
        return self.cookie is not None and self.cookie in self.sessions

    def export(self, host: str) -> Optional[dict]:
        if self.cookie is None:
            return None
        return {"name": "3x-ui", "value": self.cookie, "maxAge": self.session_max_age * 60}

    def resume(self, host: str, saved: dict) -> None:
        if saved.get("name") != "3x-ui":
            raise ContractError(f"a cookie of another name: {saved.get('name')!r}")
        self.resumed.append(host)
        self.cookie = saved["value"]

    def drop(self, host: str) -> None:
        self.cookie = None

    def end_sessions(self) -> None:
        """The password changed (LoginEpoch) or the panel's secret: no old cookie works."""
        self.sessions.clear()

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
        pairs: dict = {}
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
            self._adopt()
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
        reserve = self._reserve(method, path, data, pairs, form)
        if reserve is not None:
            return reserve
        if method == "POST" and path == self.setting_prefix + "restartPanel":
            # The real panel answers, then restarts its web server and subscription.
            self.start_sub()
            self.restarts += 1
            return self._ok(None)
        return 404, b"404 page not found"

    # -- the reserve of a multi-node panel (K37) ---------------------------------
    def client_inbounds(self) -> dict:
        """email → {subId, inboundIds}: the shared clients as the inbounds carry them."""
        found: dict = {}
        for item in self.inbounds:
            settings = item["settings"]
            settings = json.loads(settings) if isinstance(settings, str) else settings
            for entry in settings.get("clients") or []:
                record = found.setdefault(
                    entry["email"], {"subId": entry.get("subId", ""), "inboundIds": [],
                                     "entry": entry})  # fmt: skip
                record["inboundIds"].append(item["id"])
        return found

    def _clients_of(self, item: dict) -> list:
        settings = item["settings"]
        if isinstance(settings, str):
            settings = json.loads(settings)
            item["settings"] = settings
        return settings.setdefault("clients", [])

    def _reserve(self, method: str, path: str, data: Any, pairs: dict,
                 form: bool) -> Optional[tuple[int, bytes]]:  # fmt: skip
        if method == "GET" and path == "panel/api/nodes/list" and self.release >= (3, 0):
            return self._ok(copy.deepcopy(self.nodes))
        if method == "POST" and path == "panel/api/nodes/add" and self.release >= (3, 0):
            if form or not isinstance(data, dict):
                raise ContractError("a node is added with JSON, as the panel's page sends it")
            return self._add_node(data)
        if method == "POST" and path == "panel/api/inbounds/add":
            if form or not isinstance(data, dict):
                raise ContractError("KERBEROS adds an inbound with JSON")
            return self._add_inbound(data)
        if method == "POST" and path.startswith("panel/api/inbounds/del/"):
            return self._del_inbound(path.rsplit("/", 1)[1])
        if method == "GET" and path == "panel/api/server/getNewX25519Cert":
            self.key_pairs += 1
            return self._ok({"privateKey": f"demo-private-{self.key_pairs:04d}",
                             "publicKey": f"demo-public-{self.key_pairs:04d}"})  # fmt: skip
        if method == "GET" and path == "panel/api/clients/list" and self.release >= (3, 1):
            return self._ok([{"email": email, "subId": record["subId"],
                              "inboundIds": record["inboundIds"], "enable": True}
                             for email, record in self.client_inbounds().items()])  # fmt: skip
        if method == "POST" and path in ("panel/api/clients/bulkAttach",
                                         "panel/api/clients/bulkDetach"):  # fmt: skip
            if self.release < (3, 2):
                return None
            if form or not isinstance(data, dict):
                raise ContractError("bulk attach and detach take JSON (ShouldBindJSON)")
            return self._bulk(path.endswith("Attach"), data)
        if not path.startswith("panel/api/sub-balancers") or self.release < (3, 7):
            return None
        if method == "GET" and path == "panel/api/sub-balancers":
            return self._ok(copy.deepcopy(self.balancers))
        if method == "POST" and path == "panel/api/sub-balancers":
            return self._create_balancer(pairs if form else {})
        if method == "POST" and path.endswith("/del"):
            ident = path.split("/")[-2]
            kept = [b for b in self.balancers if str(b["id"]) != ident]
            if len(kept) == len(self.balancers):
                return self._fail("sub balancer not found")
            self.balancers = kept
            return self._ok("")
        if method == "POST" and path.count("/") == 3:
            if not form:
                raise ContractError("a balancer is updated with a form, as it is made")
            return self._update_balancer(path.split("/")[-1], pairs)
        return None

    def _add_node(self, data: dict) -> tuple[int, bytes]:
        """As NodeService.CreateFromRequest: name, address and port required, the token too
        (no mTLS here), the name unique; the panel probes the node with the token first."""
        name, address = str(data.get("name") or "").strip(), str(data.get("address") or "")
        port, token = data.get("port"), str(data.get("apiToken") or "").strip()
        if not name:
            return self._fail("node name is required")
        if not address or not isinstance(port, int) or not 0 < port < 65536:
            return self._fail("node address and port are required")
        if not token:
            return self._fail("apiToken is required unless mtls is enabled")
        if any(n["name"] == name for n in self.nodes):
            return self._fail("UNIQUE constraint failed: nodes.name")
        scheme = data.get("scheme") if data.get("scheme") in ("http", "https") else "https"
        base = str(data.get("basePath") or "/")
        base = ("/" + base.strip("/") + "/") if base.strip("/") else "/"
        remote = self.remotes.get(f"{scheme}://{address}:{port}{base}")
        if remote is None:
            return self._fail("node probe failed: connection refused")
        if remote.get("starting", 0) > 0:  # a panel just installed is still starting
            remote["starting"] -= 1
            return self._fail("node probe failed: connection refused")
        # K39: a panel with its own self-signed certificate passes only with its pin
        # (tls_client.go: verify mode would refuse the unknown issuer).
        pin = remote.get("pin")
        mode = data.get("tlsVerifyMode") or "verify"
        if mode not in ("verify", "skip", "pin", "mtls"):
            return self._fail("invalid tlsVerifyMode")
        if pin and mode == "verify":
            return self._fail("node probe failed: x509: certificate signed by unknown authority")
        if mode == "pin" and str(data.get("pinnedCertSha256") or "").lower() != (pin or ""):
            return self._fail("node probe failed: certificate pin mismatch")
        if token not in remote["tokens"]:
            return self._fail("node probe failed: unauthorized")
        node = {"id": max([n["id"] for n in self.nodes] + [0]) + 1, "name": name,
                "address": address, "status": "online", "enable": True}  # fmt: skip
        self.nodes.append(node)
        self.node_remotes[node["id"]] = remote
        self.node_fields[node["id"]] = {k: data.get(k) for k in
                                        ("scheme", "port", "basePath", "tlsVerifyMode",
                                         "pinnedCertSha256")}  # fmt: skip
        self._pending = [(node, copy.deepcopy(remote["inbounds"]), self.adopt_after)]
        return self._ok(copy.deepcopy(node))

    def _add_inbound(self, data: dict) -> tuple[int, bytes]:
        """As InboundController.addInbound: settings, streamSettings and sniffing are strings
        of the model; the tag is the panel's own; with nodeId the inbound goes to that node,
        whose runtime refuses a port it holds already."""
        for key in ("settings", "streamSettings", "sniffing"):
            if not isinstance(data.get(key), str):
                raise ContractError(f"{key} of a new inbound must be a JSON string")
        if "id" in data or data.get("tag"):
            raise ContractError("the panel gives a new inbound its id and tag")
        node_id = data.get("nodeId") or None
        if node_id is not None and not any(n["id"] == node_id for n in self.nodes):
            return self._fail("record not found")
        port = data.get("port")
        if not isinstance(port, int) or not 0 < port < 65536:
            return self._fail("invalid port")
        if any(i["port"] == port and i.get("nodeId") == node_id for i in self.inbounds):
            return self._fail(f"Port already exists: {port}")
        remote = self.node_remotes.get(node_id) if node_id is not None else None
        if remote is not None and port in remote.get("busy", ()):
            return self._fail(f"node push failed: listen tcp :{port}: address already in use")
        item = {key: data.get(key) for key in ("remark", "enable", "listen", "port", "protocol",
                                                "expiryTime", "total")}  # fmt: skip
        item.update(up=0, down=0, nodeId=node_id, shareAddrStrategy="node", shareAddr="")
        for key in ("settings", "streamSettings", "sniffing"):
            item[key] = json.loads(data[key])
        item["id"] = max([i["id"] for i in self.inbounds] + [0]) + 1
        tag = f"inbound-{port}"
        if any(i["tag"] == tag for i in self.inbounds):
            tag = f"n{node_id}-{tag}" if node_id is not None else f"{tag}-{item['id']}"
        item["tag"] = tag
        self.inbounds.append(item)
        if remote is not None:
            remote.setdefault("inbounds", []).append(copy.deepcopy(item))
        return self._ok(self._answer(item))

    def _del_inbound(self, raw: str) -> tuple[int, bytes]:
        """As InboundService.DelInbound of v3.12 (K50): the row goes with its clients, every
        balancer drops it, a node's inbound goes from the node too; an id the panel does not
        hold is no error, the answer is the id either way."""
        if not raw.isdigit():
            return self._fail(f'strconv.Atoi: parsing "{raw}": invalid syntax')
        ident = int(raw)
        item = next((i for i in self.inbounds if i["id"] == ident), None)
        self.deleted.append(ident)
        if item is None:
            return self._ok(ident)
        self.inbounds = [i for i in self.inbounds if i["id"] != ident]
        for balancer in self.balancers:
            balancer["inboundIds"] = [i for i in balancer["inboundIds"] if i != ident]
        remote = self.node_remotes.get(item.get("nodeId")) if item.get("nodeId") else None
        if remote is not None:
            # An adopted inbound carries `n<id>-` here and its own tag on the node.
            tag = str(item["tag"]).removeprefix(f"n{item['nodeId']}-")
            remote["inbounds"] = [i for i in remote.get("inbounds") or []
                                  if i.get("tag") not in (tag, item["tag"])]  # fmt: skip
        self.node_applied.pop(ident, None)
        return self._ok(ident)

    def _adopt(self) -> None:
        """The traffic sync adopts the inbounds of a new node: nodeId set, the tag with
        `n<id>-` when it is taken already, no clients of the master on them yet."""
        pending = getattr(self, "_pending", [])
        if not pending:
            return
        node, inbounds, wait = pending[0]
        if wait > 0:
            self._pending = [(node, inbounds, wait - 1)]
            return
        self._pending = []
        for raw in inbounds:
            item = copy.deepcopy(raw)
            item["id"] = max(i["id"] for i in self.inbounds) + 1 if self.inbounds else 1
            item["nodeId"] = node["id"]
            if any(i["tag"] == item["tag"] for i in self.inbounds):
                item["tag"] = f"n{node['id']}-{item['tag']}"
            self.inbounds.append(item)

    def _bulk(self, attach: bool, data: dict) -> tuple[int, bytes]:
        emails, ids = data.get("emails") or [], data.get("inboundIds") or []
        records = self.client_inbounds()
        done = skipped = 0
        for ident in ids:
            target = next((i for i in self.inbounds if i["id"] == ident), None)
            if target is None:
                return self._fail("Inbound not found")
            clients = self._clients_of(target)
            for email in emails:
                there = any(c["email"] == email for c in clients)
                if attach and not there and email in records:
                    clients.append(copy.deepcopy(records[email]["entry"]))
                    done += 1
                elif not attach and there:
                    clients[:] = [c for c in clients if c["email"] != email]
                    done += 1
                else:
                    skipped += 1
        key = "attached" if attach else "detached"
        return self._ok({key: done, "skipped": skipped, "errors": []})

    def _create_balancer(self, pairs: dict) -> tuple[int, bytes]:
        built = self._balancer_row(pairs, True)
        if isinstance(built, str):
            return self._fail(built)
        row = {"id": max([b["id"] for b in self.balancers] + [0]) + 1, **built}
        self.balancers.append(row)
        return self._ok(copy.deepcopy(row))

    def _balancer_row(self, pairs: dict, enabled: bool) -> Any:
        """As the panel binds the form: inboundIds with PostFormArray (a JSON body loses
        them), memberWeights one field with a JSON object (v3.8+), for leastLoad only.
        The fields of a balancer, or why the panel refuses them."""
        ids = [int(v) for v in pairs.get("inboundIds", [])]
        if not ids:
            return "balancer must select at least one inbound"
        strategy = (pairs.get("strategy") or ["random"])[-1] or "random"
        if strategy not in ("leastLoad", "leastPing", "random", "roundRobin"):
            return "invalid balancer strategy"
        weights: dict = {}
        if self.release >= (3, 8) and pairs.get("memberWeights"):
            weights = json.loads(pairs["memberWeights"][-1])
            if weights and strategy != "leastLoad":
                return "balancer weights only apply to the leastLoad strategy"
            if any(float(v) <= 0 for v in weights.values()):
                return "balancer member weights must be a positive float32 value"
            weights = {k: v for k, v in weights.items() if int(k) in ids}
        if pairs.get("enabled"):
            enabled = pairs["enabled"][-1].lower() == "true"
        row = {"remark": (pairs.get("remark") or [""])[-1], "strategy": strategy,
               "inboundIds": ids, "memberWeights": weights or None,
               "sortOrder": max(1, int((pairs.get("sortOrder") or ["1"])[-1])),
               "enabled": enabled}  # fmt: skip
        if not row["remark"].strip():
            return "balancer remark is required"
        return row

    def _update_balancer(self, ident: str, pairs: dict) -> tuple[int, bytes]:
        """As SubBalancerService.Update (K48): every field is replaced by the form, the
        weights too (left out: gone); `enabled` stays when the form leaves it out."""
        row = next((b for b in self.balancers if str(b["id"]) == ident), None)
        if row is None:
            return self._fail("sub balancer not found")
        built = self._balancer_row(pairs, row["enabled"])
        if isinstance(built, str):
            return self._fail(built)
        row.update(built)
        self.balancer_updates.append(row["id"])
        return self._ok(copy.deepcopy(row))

    def json_sub(self, sub_id: str, user_agent: str) -> Optional[list]:
        """The plain subscription URL as a JSON answer, as 3x-ui gives it (K37): only with
        the JSON subscription on, the auto-detection on and a User-Agent its regex matches;
        None: links. One document per inbound of the subscriber, then one per balancer that
        has a member among them (json_service.go buildBalancerConfig). Every document is
        the baked template (K49, `_baked`) with its remarks and its outbounds: the proxy
        first, the template's `direct` and `block` after it."""
        served = self.served if self.served is not None else self._typed()
        regex = str(served.get("subJsonUserAgentRegex") or "").strip()
        if not (served.get("subJsonEnable") is True and served.get("subJsonAutoDetect") is True
                and regex and re.search(regex, user_agent)):  # fmt: skip
            return None
        mine = [i for i in self.inbounds if i.get("enable", True)
                and any(c.get("subId") == sub_id for c in self._clients_of(i))]  # fmt: skip
        template = str(served.get("remarkTemplate") or "")
        baked = self._baked(served)
        docs = []
        for item in mine:
            doc = copy.deepcopy(baked)
            doc["remarks"] = config_name(template, item["remark"], self._email_of(item, sub_id))
            doc["outbounds"] = [self._proxy(item), *copy.deepcopy(JSON_TEMPLATE["outbounds"])]
            docs.append(doc)
        for row in self.balancers:
            members = [i for i in mine if i["id"] in row["inboundIds"]]
            if row["enabled"] and members:
                docs.append(self._balancer_doc(row, members, baked, served))
        return docs

    def _baked(self, served: dict) -> dict:
        """The template of every document, as NewSubJsonService and bakedTemplate make it:
        subJsonRules (a JSON array; anything else is ignored) before the template's own rule,
        only when no JSON routing profile is set; a profile (v3.8+) replaces the dns and the
        routing (applyJsonRouting); a valid subJsonDns (v3.8+) then replaces the dns."""
        baked = copy.deepcopy(JSON_TEMPLATE)
        rules = str(served.get("subJsonRules") or "")
        profile = str(served.get("subJsonRoutingRules") or "") if self.release >= (3, 8) else ""
        if not profile and rules:
            try:
                parsed = json.loads(rules)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                baked["routing"]["rules"] = parsed + baked["routing"]["rules"]
        spec = routing_spec(profile)
        if spec is not None:
            apply_json_routing(baked, spec)
        if self.release >= (3, 8):
            try:
                dns = json_dns(str(served.get("subJsonDns") or ""))
            except ValueError:
                dns = None  # the panel logs it and keeps the template's DNS
            if dns is not None:
                baked["dns"] = dns
        return baked

    def _balancer_doc(self, row: dict, members: list, baked: dict, served: dict) -> dict:
        """buildBalancerConfig: the members retagged under `bal-<id>-`, the template's
        outbounds after them; every rule to `proxy` goes to the balancer instead, the
        template's last rule too; the costs only when a member has its own weight."""
        prefix = f"bal-{row['id']}-"
        weights = row.get("memberWeights") or {}
        outbounds: list = []
        costs: list = []
        weighted = False
        for item in members:
            proxy = self._proxy(item)
            base = prefix + (item["protocol"] or "other")
            tag = base
            n = 2
            while any(o["tag"] == tag for o in outbounds):
                tag, n = f"{base}-{n}", n + 1
            proxy["tag"] = tag
            outbounds.append(proxy)
            weight = weights.get(str(item["id"]))
            own = isinstance(weight, (int, float)) and weight > 0
            weighted = weighted or own
            costs.append({"regexp": True, "match": f"^{tag}$", "value": weight if own else 1.0})
        strategy: dict = {"type": row["strategy"]}
        if row["strategy"] == "leastLoad" and weighted:
            strategy["settings"] = {"costs": costs}
        balancer = {"tag": "balancer", "selector": [prefix], "strategy": strategy}
        doc = copy.deepcopy(baked)
        rules = []
        for rule in doc["routing"].get("rules") or []:
            if isinstance(rule, dict) and rule.get("outboundTag") == "proxy":
                rule = {k: v for k, v in rule.items() if k != "outboundTag"}
                rule["balancerTag"] = "balancer"
            rules.append(rule)
        doc["routing"]["rules"] = rules
        doc["routing"]["balancers"] = [balancer]
        doc["outbounds"] = outbounds + copy.deepcopy(JSON_TEMPLATE["outbounds"])
        doc["remarks"] = row["remark"]
        if row["strategy"] in ("leastLoad", "leastPing"):
            balancer["fallbackTag"] = outbounds[0]["tag"]
            doc["burstObservatory"] = {
                "subjectSelector": [prefix],
                "pingConfig": observatory(str(served.get("subJsonObservatory") or "")),
            }
        return doc

    def _email_of(self, item: dict, sub_id: str) -> str:
        return next((c.get("email", "") for c in self._clients_of(item)
                     if c.get("subId") == sub_id), "")  # fmt: skip

    def _proxy(self, item: dict) -> dict:
        node = next((n for n in self.nodes if n["id"] == item.get("nodeId")), None)
        proxy = {"tag": "proxy", "protocol": item["protocol"],
                 "settings": {"address": node["address"] if node else "server",
                              "port": item["port"]}}  # fmt: skip
        stream = item["streamSettings"]
        stream = json.loads(stream) if isinstance(stream, str) else stream
        if stream.get("security") == "reality":
            # json_service.go: a random name of serverNames for every document (K50 found
            # an old foreign name handed out this way to part of the clients).
            names = (stream.get("realitySettings") or {}).get("serverNames") or []
            pick = self.__dict__.setdefault("_pick", random.Random(0))
            proxy["streamSettings"] = {
                "network": stream.get("network"), "security": "reality",
                "realitySettings": {"serverName": pick.choice(names) if names else ""},
            }  # fmt: skip
        return proxy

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
        """The rules of a JSON subscription answer, as 3x-ui puts them (K35): the routing of
        the baked template, so subJsonRules before its own only without a JSON routing
        profile (the documents of the inbounds; a balancer's turns `proxy` to itself)."""
        served = self.served if self.served is not None else self._typed()
        return self._baked(served)["routing"]["rules"]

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
        routing = self._routing_header(served)
        if routing:
            headers["Routing"] = routing
        return headers

    def _routing_header(self, served: dict) -> str:
        """The Routing header (ApplyCommonHeaders, v3.12): the Happ profile of the settings as
        it is set, whatever its length (resolveRoutingSource hands an inline value back
        untouched); a remote URL only from the cache of the cron job, which the fake never
        warms; without a Happ profile, the JSON routing profile as a deeplink, capped at 8 KB
        (remoteRoutingHappMaxValue; seen in v3.12, earlier releases not checked)."""
        rules = str(served.get("subRoutingRules") or "")
        if not rules.strip():
            if self.release < (3, 12):
                return ""
            return json_routing_header(str(served.get("subJsonRoutingRules") or ""))
        return "" if remote_routing(rules) else rules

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
        if "subJsonDns" in data and self.release >= (3, 8):
            if not isinstance(data["subJsonDns"], str):
                raise ContractError("subJsonDns is a string of JSON in AllSetting")
            try:
                json_dns(data["subJsonDns"])
            except ValueError as error:
                # validateSubJsonDnsSetting (K49): the whole write is refused, nothing saved
                return self._fail(f"Modify settings (JSON subscription DNS is invalid: {error})")
            data = {**data, "subJsonDns": data["subJsonDns"].strip()}  # stored trimmed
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
        self.cookie = secrets.token_hex(8)  # SetLoginUser: a fresh session cookie
        self.sessions.add(self.cookie)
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
        if data.get("id") != ident:
            raise ContractError("an update must send the inbound it read")
        port = data.get("port")
        if port != current["port"]:
            # K46: a new port, checked as v3.12 checkPortConflict does: any other inbound of
            # the same node holds it, switched on or off; a node cannot bind a busy one.
            if not isinstance(port, int) or not 0 < port < 65536:
                return self._fail("invalid port")
            node_id = current.get("nodeId") or None
            if any(i["port"] == port and (i.get("nodeId") or None) == node_id
                   and i["id"] != ident for i in self.inbounds):  # fmt: skip
                return self._fail(f"Port already exists: {port}")
            remote = self.node_remotes.get(node_id) if node_id is not None else None
            if remote is not None and port in remote.get("busy", ()):
                return self._fail(f"node push failed: listen tcp :{port}: address already in use")
            self.port_moves.append((ident, current["port"], port))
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
        if current.get("nodeId"):
            self._push(ident, json.loads(data["streamSettings"]))
        stored = copy.deepcopy(data)
        if self.version >= 3:
            for key in ("settings", "streamSettings", "sniffing"):
                stored[key] = json.loads(stored[key])
        old_port = current["port"]
        current.update(stored)
        if port != old_port and not current.get("nodeId") and self.on_port_move is not None:
            self.on_port_move(old_port, port)
        return self._ok(self._answer(current))

    def node_stream(self, ident: int) -> dict:
        """The stream settings the node runs for one of its inbounds (K45)."""
        return self.node_applied.get(ident) or self.stream(ident)

    def _push(self, ident: int, stream: dict) -> None:
        """The master pushes an inbound to its node: the node takes it, or refuses a
        REALITY target that reaches the node itself and keeps what it runs (v3.12)."""
        target = str((stream.get("realitySettings") or {}).get("target") or "")
        running = self.node_stream(ident)
        before = str((running.get("realitySettings") or {}).get("target") or "")
        if target != before and reaches_host(target):
            self.refused.append((ident, target))
            return
        self.node_applied[ident] = copy.deepcopy(stream)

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


def reaches_host(target: str) -> bool:
    """3x-ui's isPublicRelayTarget, negated: loopback, private, a name without a dot."""
    host, _, port = target.strip().rpartition(":")
    if not port or target.startswith(("/", "@")):
        return True
    host = host.strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        name = host.lower().rstrip(".")
        return "." not in name or name == "localhost" or name.endswith(".localhost")
    # Go's IsPrivate is RFC 1918 and fc00::/7 only: documentation ranges are public there
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    rfc1918 = any(
        ip in ipaddress.ip_network(n)
        for n in private
        if ip.version == ipaddress.ip_network(n).version
    )
    return ip.is_loopback or rfc1918 or ip.is_unspecified or ip.is_link_local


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


# The probe of the balancers when the setting leaves a field out (json_service.go, v3.12).
PROBE_DEFAULTS = {
    "destination": "https://www.google.com/generate_204",
    "connectivity": "",
    "interval": "1m",
    "sampling": 2,
    "timeout": "5s",
    "httpMethod": "HEAD",
}
USAGE = re.compile(r"\{\{(TRAFFIC_[A-Z_]+|DAYS_LEFT|EXPIRE_[A-Z_]+|STATUS|UP|DOWN)\}\}")


def config_name(template: str, remark: str, email: str) -> str:
    """The name Happ shows for an inbound's config (remark_vars.go, v3.12): the template
    without the usage segments, `-` between two tokens dropped when either is empty; no
    template: remark and email joined by `-`."""
    if not template:
        return "-".join(p for p in (remark, email) if p)
    segments = [seg for seg in template.split("|") if not USAGE.search(seg)]
    out = []
    for seg in segments:
        seg = seg.replace("{{INBOUND}}-{{EMAIL}}", "-".join(p for p in (remark, email) if p))
        out.append(seg.replace("{{INBOUND}}", remark).replace("{{EMAIL}}", email))
    return "|".join(out).strip() or remark


def observatory(text: str) -> dict:
    """pingConfig of a balancer's burstObservatory: SetObservatoryConfig over the defaults;
    an invalid setting keeps them all."""
    ping = dict(PROBE_DEFAULTS)
    try:
        parsed = json.loads(text) if text.strip() else {}
    except ValueError:
        return ping
    if not isinstance(parsed, dict):
        return ping
    for key in ("destination", "connectivity", "interval", "timeout"):
        if isinstance(parsed.get(key), str) and parsed[key]:
            ping[key] = parsed[key]
    if isinstance(parsed.get("sampling"), int) and parsed["sampling"] > 0:
        ping["sampling"] = parsed["sampling"]
    if parsed.get("httpMethod") in ("HEAD", "GET"):
        ping["httpMethod"] = parsed["httpMethod"]
    return ping


# -- the JSON subscription's DNS and routing profile (K49) ----------------------------------
DNS_TYPES = {"tag": str, "queryStrategy": str, "disableCache": bool, "disableFallback": bool,
             "disableFallbackIfMatch": bool, "enableParallelQuery": bool, "serveStale": bool,
             "useSystemHosts": bool}  # fmt: skip
SERVER_TYPES = {"tag": str, "queryStrategy": str, "skipFallback": bool, "port": int,
                "domains": list, "expectedIPs": list, "expectIPs": list,
                "unexpectedIPs": list}  # fmt: skip


def json_dns(raw: str) -> Optional[dict]:
    """dnsconf.Parse of subJsonDns (v3.8+): blank — no override; a JSON array — those
    servers; an object — the dns block itself; at least one server, each a non-blank string
    or an object with an address; a clientIp is an IP. ValueError: why the panel refuses
    it. Of xray's own schema (conf.DNSConfig) only the usual fields' types are checked."""
    text = raw.strip()
    if not text:
        return None
    try:
        decoded = json.loads(text)
    except ValueError as error:
        raise ValueError(f"invalid DNS JSON: {error}") from None
    if isinstance(decoded, list):
        block = {"servers": decoded}
    elif isinstance(decoded, dict):
        block = decoded
    else:
        raise ValueError("DNS config must be a JSON object or an array of servers")
    _dns_schema(block)
    servers = block.get("servers") or []
    if not servers:
        # xray falls back to the system resolver: lookups would leave the tunnel
        raise ValueError('"servers" must list at least one DNS server')
    for index, entry in enumerate(servers, 1):
        label = f"DNS server #{index}"
        if isinstance(entry, str):
            if not entry.strip():
                raise ValueError(f"{label} is empty")
        elif isinstance(entry, dict):
            address = entry.get("address")
            if not (isinstance(address, dict) or (isinstance(address, str) and address.strip())):
                raise ValueError(f'{label} needs a non-empty "address"')
        else:
            raise ValueError(f"{label} must be a string or an object")
    clients = [("dns", block.get("clientIp"))] + [
        (f"DNS server #{i}", s.get("clientIp")) for i, s in enumerate(servers, 1)
        if isinstance(s, dict)]  # fmt: skip
    for label, value in clients:
        if value is not None and not _is_ip(value):
            raise ValueError(f"{label} clientIp must be an IP address")
    return block


def _dns_schema(block: dict) -> None:
    """What json.Unmarshal into conf.DNSConfig refuses, for the fields KERBEROS meets."""
    _dns_fields(block, DNS_TYPES)
    servers = block.get("servers")
    if servers is not None and not isinstance(servers, list):
        raise ValueError("invalid DNS config: servers must be an array")
    for entry in servers or []:
        if isinstance(entry, dict):
            _dns_fields(entry, SERVER_TYPES)
    hosts = block.get("hosts")
    if hosts is not None and not (isinstance(hosts, dict) and all(
            isinstance(v, str) or (isinstance(v, list) and all(isinstance(x, str) for x in v))
            for v in hosts.values())):  # fmt: skip
        raise ValueError("invalid DNS config: hosts must map names to addresses")


def _dns_fields(where: dict, types: dict) -> None:
    for key, kind in types.items():
        value = where.get(key)
        wrong = value is not None and (not isinstance(value, kind) or (
            kind is int and isinstance(value, bool)))  # fmt: skip
        if wrong or (kind is list and value is not None
                     and not all(isinstance(v, str) for v in value)):  # fmt: skip
            raise ValueError(f"invalid DNS config: {key} of a wrong type")


def _is_ip(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def remote_routing(raw: str) -> bool:
    """ParseRemoteRoutingURL: one line starting with https:// is a remote source."""
    text = raw.strip()
    return bool(text) and "\r" not in text and "\n" not in text and text.lower().startswith(
        "https://")  # fmt: skip


def decode_b64(value: str) -> Optional[bytes]:
    """decodeRoutingBase64: standard or URL alphabet, with or without padding."""
    text = value.strip()
    for alphabet, padded in ((b"+/", True), (b"+/", False), (b"-_", True), (b"-_", False)):
        candidate = text
        if padded and len(text) % 4:
            continue
        if not padded:
            if "=" in text:
                continue
            candidate += "=" * (-len(text) % 4)
        try:
            return base64.b64decode(candidate, altchars=alphabet, validate=True)
        except (binascii.Error, ValueError):
            continue
    return None


def _routing_object(payload: Union[str, bytes]) -> Optional[dict]:
    try:
        parsed = json.loads(payload)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _go_json(value: Any) -> str:
    """json.Marshal: compact, keys sorted, UTF-8, `<`, `>`, `&` escaped."""
    text = json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    for char, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                          (" ", "\\u2028"), (" ", "\\u2029")):  # fmt: skip
        text = text.replace(char, escaped)
    return text


def happ_routing(raw: str) -> Optional[str]:
    """normalizeHappRouting: a JSON object compacted into `happ://routing/onadd/<base64>`;
    a Happ deeplink with an object inside, or `happ://routing/off`, as it is; None: none."""
    text = raw.strip()
    if text.startswith("{"):
        parsed = _routing_object(text)
        if parsed is None:
            return None
        return "happ://routing/onadd/" + base64.b64encode(_go_json(parsed).encode()).decode()
    if text == "happ://routing/off":
        return text
    if "\r" in text or "\n" in text:
        return None
    for prefix in ("happ://routing/onadd/", "happ://routing/add/"):
        if text.startswith(prefix):
            payload = decode_b64(text[len(prefix) :])
            return text if payload is not None and _routing_object(payload) is not None else None
    return None


def json_routing_header(raw: str) -> str:
    """jsonRoutingHeaderSource: the JSON routing profile as a Routing header value, blank
    when it is unusable or longer than 8 KB; a remote one is cold in the fake."""
    text = raw.strip()
    if not text:
        return ""
    if text.startswith("incy://"):
        prefix = "incy://routing/onadd/"
        payload = decode_b64(text[len(prefix) :]) if text.startswith(prefix) else None
        if payload is None or _routing_object(payload) is None or len(text.encode()) > ROUTING_MAX:
            return ""
        return text
    if remote_routing(text):
        return ""
    content = happ_routing(text)
    return content if content and len(content.encode()) <= ROUTING_MAX else ""


SPEC_STRINGS = ("DomainStrategy", "RemoteDNSDomain", "RemoteDNSIP", "DomesticDNSDomain",
                "DomesticDNSIP")  # fmt: skip
SPEC_LISTS = ("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp")


def routing_spec(raw: str) -> Optional[dict]:
    """parseJsonRoutingSpec of subJsonRoutingRules: an inline object or a happ/incy
    deeplink; None: nothing to apply (blank, unusable, or a remote URL: the fake fetches
    none, so it is cold, as the real panel finds it before its cron job warms it)."""
    text = raw.strip()
    if not text or remote_routing(text):
        return None
    prefix = next((p for p in DEEPLINKS if text.startswith(p)), None)
    if prefix is not None:
        payload: Union[str, bytes, None] = decode_b64(text[len(prefix) :])
    else:
        payload = text if text.startswith("{") else None
    found = _routing_object(payload) if payload is not None else None
    if found is None:
        return None
    spec: dict = {}
    for key in SPEC_STRINGS:
        value = found.get(key)
        if value is not None and not isinstance(value, str):
            return None
        spec[key] = value or ""
    for key in SPEC_LISTS:
        value = found.get(key)
        if value is not None and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)):  # fmt: skip
            return None
        spec[key] = value or []
    hosts, order = found.get("DnsHosts"), found.get("RouteOrder")
    if hosts is not None and not (isinstance(hosts, dict)
                                  and all(isinstance(v, str) for v in hosts.values())):  # fmt: skip
        return None
    if order is not None and not isinstance(order, str):
        return None
    spec["DnsHosts"] = hosts or {}
    spec["RouteOrder"] = []
    for segment in (order or "").split("-"):
        if segment in ("block", "proxy", "direct") and segment not in spec["RouteOrder"]:
            spec["RouteOrder"].append(segment)
    return spec if any(spec.values()) else None


def apply_json_routing(config: dict, spec: dict) -> None:
    """applyJsonRouting: the profile's dns and routing replace the template's."""
    domestic = spec["DomesticDNSDomain"] or (
        f"https://{spec['DomesticDNSIP'] or '77.88.8.8'}/dns-query")  # fmt: skip
    remote = spec["RemoteDNSDomain"] or f"https://{spec['RemoteDNSIP'] or '8.8.8.8'}/dns-query"
    servers: list = []
    if spec["DirectSites"]:
        servers.append({"address": domestic, "domains": spec["DirectSites"]})
    servers.append({"address": remote, "skipFallback": False})
    dns: dict = {"tag": "dns_out", "queryStrategy": "UseIP", "servers": servers}
    if spec["DnsHosts"]:
        dns["hosts"] = spec["DnsHosts"]
    rules: list = []
    for group in spec["RouteOrder"] or ["block", "direct", "proxy"]:
        for key, field in (("domain", "Sites"), ("ip", "Ip")):
            values = spec[group.capitalize() + field]
            if values:
                rules.append({"type": "field", key: values, "outboundTag": group})
    rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "proxy"})
    config["dns"] = dns
    config["routing"] = {"domainStrategy": spec["DomainStrategy"] or "IPIfNonMatch",
                         "rules": rules}  # fmt: skip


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
