"""A 3x-ui server as a panel snapshot (tech.md §7.6). Pure functions.

3x-ui runs on the server it protects: one node, this server. Its inbounds
become one profile; every inbound also stands for the host clients connect
to, because 3x-ui builds client links from the inbound itself. The checks
then read 3x-ui the same way as Remnawave; the ones about hosts, templates,
squads and reserves are Remnawave-only.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Optional

from kerberos.fixes.hosts import wants_firefox
from kerberos.fixes.xhttp import PADDING_KEYS
from kerberos.panel.errors import PanelError
from kerberos.panel.model import Host, Inbound, Node, PanelSnapshot, Profile

LOCAL = "local"  # the uuid of the one node: this server
PROFILE = "3x-ui"
UDP = {"hysteria", "hysteria2", "wireguard"}
# Inbounds clients get a link to (K31); dokodemo-door, socks, http and the like have none.
LINKED = {"vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic"}
WILDCARD = ("", "0.0.0.0", "::", "[::]")


def _bad(what: str) -> PanelError:
    return PanelError("bad_response", detail=what)


def _json(value: Any, what: str) -> dict:
    """3x-ui keeps settings, streamSettings and sniffing as JSON strings."""
    if value in (None, ""):
        return {}
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        raise _bad(f"{what} is not JSON")
    try:
        parsed = json.loads(value)
    except ValueError as exc:
        raise _bad(f"{what} is not JSON") from exc
    if not isinstance(parsed, dict):
        raise _bad(f"{what} is not an object")
    return parsed


def inbound(raw: Any) -> dict:
    """One inbound of /panel/api/inbounds/list, checked and with its JSON parsed."""
    if not isinstance(raw, dict):
        raise _bad("inbound is not an object")
    ident, port = raw.get("id"), raw.get("port")
    if isinstance(ident, bool) or not isinstance(ident, int):
        raise _bad("inbound id")
    # An inbound on a Unix socket (`/dev/shm/x.sock,0666`, `@name`) keeps port 0: it holds
    # no TCP or UDP port at all (issue #27). Any other inbound needs a real one.
    lowest = 0 if on_socket(str(raw.get("listen") or "")) else 1
    if isinstance(port, bool) or not isinstance(port, int) or not lowest <= port < 65536:
        raise _bad("inbound port")
    protocol = raw.get("protocol")
    if not isinstance(protocol, str) or not protocol:
        raise _bad("inbound protocol")
    return {
        "id": ident,
        "remark": str(raw.get("remark") or ""),
        "enable": raw.get("enable", True) is not False,
        "listen": str(raw.get("listen") or ""),
        "port": port,
        "protocol": protocol,
        "tag": str(raw.get("tag") or f"inbound-{port}"),
        "settings": _json(raw.get("settings"), "settings"),
        "streamSettings": _json(raw.get("streamSettings"), "streamSettings"),
        "sniffing": _json(raw.get("sniffing"), "sniffing"),
        # v3.4+: where client links point (§7.6 «Ссылки на домене»); None: an older panel.
        "shareAddrStrategy": (
            str(raw["shareAddrStrategy"] or "node") if "shareAddrStrategy" in raw else None
        ),  # fmt: skip
        "shareAddr": str(raw.get("shareAddr") or "").strip(),
        "raw": raw,
    }


def _int(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _ids(value: Any, what: str) -> list[int]:
    if value is None:
        return []
    if not isinstance(value, list) or any(_int(v) is None for v in value):
        raise _bad(f"{what} is not a list of ids")
    return list(value)


def node(raw: Any) -> dict:
    """K37: one node of /panel/api/nodes/list (v3.0+): another 3x-ui this panel runs."""
    if not isinstance(raw, dict) or _int(raw.get("id")) is None:
        raise _bad("node id")
    return {
        "id": raw["id"],
        "name": str(raw.get("name") or ""),
        "address": str(raw.get("address") or ""),
        "status": str(raw.get("status") or ""),
        "enable": raw.get("enable", True) is not False,
    }


def client(raw: Any) -> dict:
    """K37: one shared client of /panel/api/clients/list (v3.1+) and the inbounds it is on."""
    if not isinstance(raw, dict) or not isinstance(raw.get("email"), str):
        raise _bad("client email")
    return {
        "email": raw["email"],
        "subId": str(raw.get("subId") or ""),
        "inboundIds": _ids(raw.get("inboundIds"), "client inboundIds"),
        "enable": raw.get("enable", True) is not False,
    }


def balancer(raw: Any) -> dict:
    """K37: one subscription balancer of /panel/api/sub-balancers (v3.7+)."""
    if not isinstance(raw, dict) or _int(raw.get("id")) is None:
        raise _bad("balancer id")
    weights = raw.get("memberWeights") or {}
    if not isinstance(weights, dict):
        raise _bad("balancer memberWeights")
    try:
        parsed = {int(k): float(v) for k, v in weights.items()}
    except (TypeError, ValueError) as exc:
        raise _bad("balancer memberWeights") from exc
    return {
        "id": raw["id"],
        "remark": str(raw.get("remark") or ""),
        "strategy": str(raw.get("strategy") or "random"),
        "inboundIds": _ids(raw.get("inboundIds"), "balancer inboundIds"),
        "memberWeights": parsed,
        "sortOrder": _int(raw.get("sortOrder")) or 0,
        "enabled": raw.get("enabled", True) is not False,
    }


def on_socket(listen: str) -> bool:
    """The inbound listens on a Unix socket, a path or an abstract `@name`: no port."""
    return listen.strip()[:1] in ("@", "/")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def advertised(item: dict) -> bool:
    """A running inbound of this server whose own address clients get in their links:
    not behind a CDN (externalProxy wins over everything) and not on a local socket."""
    if not item["enable"] or item["protocol"] not in LINKED:
        return False
    if item["streamSettings"].get("externalProxy"):
        return False
    listen = item["listen"]
    if on_socket(listen):
        return False
    if listen in WILDCARD or not is_ip(listen):
        return True
    return not ipaddress.ip_address(listen.strip("[]")).is_loopback


def link_address(item: dict, sub_domain: str, web_domain: str) -> str:
    """The host 3x-ui puts into the links of this inbound, as its share-link builder does
    (v3.4+): the inbound's own address, a routable listen, the domain of the subscription
    or the panel. "": the host the client fetched the subscription from (an IP, as a rule)."""
    if item["shareAddrStrategy"] == "custom" and item["shareAddr"]:
        return item["shareAddr"]
    if item["listen"] not in WILDCARD:
        return item["listen"]
    if item["shareAddrStrategy"] is None:
        return sub_domain  # before v3.4 a link carries the host of the subscription request
    return sub_domain or web_domain


def links_on_ip(inbounds: list[dict], sub_domain: str, web_domain: str) -> dict:
    """K31, xui.ip_only: the advertised inbounds whose links carry an IP; `fixable` when
    each of them has the shareAddr fields KERBEROS writes."""
    on_ip = []
    for item in inbounds:
        if advertised(item):
            address = link_address(item, sub_domain, web_domain)
            if not address or is_ip(address):
                on_ip.append(item)
    return {
        "ip": [i["id"] for i in on_ip],
        "tags": [i["tag"] for i in on_ip],
        "fixable": bool(on_ip) and all(i["shareAddrStrategy"] is not None for i in on_ip),
    }


def client_sni(stream: dict) -> str:
    """The server name a client link of this inbound carries."""
    reality = stream.get("realitySettings")
    if isinstance(reality, dict):
        settings = reality.get("settings") if isinstance(reality.get("settings"), dict) else {}
        names = [n for n in reality.get("serverNames") or [] if isinstance(n, str) and n]
        return str(settings.get("serverName") or (names[0] if names else ""))
    tls = stream.get("tlsSettings")
    return str(tls.get("serverName") or "") if isinstance(tls, dict) else ""


def carries_udp(item: dict) -> bool:
    """Xray listens on UDP for this inbound too (Hysteria2, mKCP, Shadowsocks tcp,udp...)."""
    stream, settings = item["streamSettings"], item["settings"]
    if item["protocol"] in UDP or stream.get("network") in ("kcp", "quic"):
        return True
    if item["protocol"] in ("shadowsocks", "dokodemo-door", "tunnel"):
        return "udp" in str(settings.get("network") or "")
    if item["protocol"] == "socks":
        return bool(settings.get("udp"))
    tls = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
    return stream.get("network") == "xhttp" and "h3" in (tls.get("alpn") or [])


def client_fingerprint(stream: dict) -> str:
    for key in ("realitySettings", "tlsSettings"):
        block = stream.get(key)
        if isinstance(block, dict) and isinstance(block.get("settings"), dict):
            return str(block["settings"].get("fingerprint") or "")
    return ""


# -- K34: what a link carries of the fingerprint and the XHTTP padding (§7.6) ------------
SECURITY_BLOCKS = {"reality": "realitySettings", "tls": "tlsSettings"}
QUIC = {"hysteria", "hysteria2", "tuic"}  # TLS over QUIC: no uTLS fingerprint to show
PADDING_FIELDS = PADDING_KEYS  # bytes, then obfuscation and the four it brings along
# The range the 3x-ui form puts into every XHTTP inbound, and the one Xray takes without
# any: the same on every server, so it is no padding of the inbound's own.
DEFAULT_RANGES = {"", "0", "100-1000"}
VERSION = re.compile(r"^v?(\d+)\.")


def security_block(stream: dict) -> Optional[str]:
    """realitySettings or tlsSettings: where the link takes its fingerprint from."""
    block = SECURITY_BLOCKS.get(str(stream.get("security") or ""))
    return block if block and isinstance(stream.get(block), dict) else None


def internal_only(listen: str) -> bool:
    """A loopback or socket listen: the link of such an inbound shows the security of the
    inbound it stands behind (3x-ui `projectThroughFallbackMaster`)."""
    if on_socket(listen):
        return True
    return is_ip(listen) and ipaddress.ip_address(listen.strip("[]")).is_loopback


def shows_fingerprint(protocol: str, listen: str, stream: dict) -> bool:
    """The link of this inbound carries a uTLS fingerprint of its own: Reality or TLS over
    TCP, on an address clients reach."""
    if protocol not in LINKED or protocol in QUIC or internal_only(listen or ""):
        return False
    return security_block(stream) is not None


def link_fingerprint(stream: dict) -> str:
    """The uTLS fingerprint the link of this inbound carries: that of its Reality or TLS
    block, the one `security` names; "" when there is none."""
    block = security_block(stream)
    return client_fingerprint({block: stream[block]}) if block else ""


def needs_fingerprint(protocol: str, listen: str, stream: dict) -> bool:
    """xui.fingerprint: the link of this inbound carries no uTLS fingerprint of a browser,
    or Chrome's (K52)."""
    if not shows_fingerprint(protocol, listen, stream):
        return False
    if not wants_firefox(link_fingerprint(stream)):
        return False  # a browser's fingerprint other than Chrome's (K52)
    block = security_block(stream)
    proxies = stream.get("externalProxy")
    if (
        block == "tlsSettings"
        and isinstance(proxies, list)
        and proxies
        and all(isinstance(p, dict) and p.get("fingerprint") for p in proxies)
    ):
        return False  # behind a CDN every entry hands out a fingerprint of its own
    return True


def padding_state(stream: dict) -> str:
    """xui.padding of an XHTTP inbound: "own" padding, "none", or "manual" when KERBEROS
    must not write it (set in part, or an `extra` that wins over the fields); "" when the
    inbound is no XHTTP."""
    if stream.get("network") != "xhttp":
        return ""
    settings = stream.get("xhttpSettings")
    settings = settings if isinstance(settings, dict) else {}
    if "extra" in settings:
        return "manual"
    padding = settings.get("xPaddingBytes")
    if (str(padding).strip() if padding is not None else "") not in DEFAULT_RANGES:
        return "own"
    if settings.get("xPaddingObfsMode") is True:
        return "own"
    if any(settings.get(key) not in (None, "", False) for key in PADDING_FIELDS[1:]):
        return "manual"
    return "none"


def is_v3(version: str, csrf: Optional[bool] = None) -> bool:
    """3x-ui v3.0 or later. A version `x-ui -v` did not tell: only v3 hands out a CSRF token."""
    match = VERSION.match(version or "")
    if match:
        return int(match.group(1)) >= 3
    return bool(csrf)


def padding_in_links(version: str, csrf: Optional[bool] = None) -> bool:
    """3x-ui puts the XHTTP padding into client links from v3.0 (`buildXhttpExtra`); v2
    never did."""
    return is_v3(version, csrf)


def snapshot(
    version: str,
    inbounds: list[dict],
    address: str,
    name: str,
    info: dict,
    panel_domain: Optional[str] = None,
    online: int = 0,
) -> PanelSnapshot:
    """`inbounds` as `inbound()` returns them; `address`: the public IPv4 of this server."""
    models, configs, hosts, ports = [], [], [], []
    for item in inbounds:
        uuid = f"xui-{item['id']}"
        stream = item["streamSettings"]
        configs.append({
            "tag": item["tag"],
            "listen": item["listen"] or None,
            "port": item["port"],
            "protocol": item["protocol"],
            "settings": item["settings"],
            "streamSettings": stream,
            "sniffing": item["sniffing"],
        })  # fmt: skip
        models.append(Inbound(uuid=uuid, tag=item["tag"], type=item["protocol"],
                              network=stream.get("network"), security=stream.get("security"),
                              port=item["port"], profile_uuid=PROFILE))  # fmt: skip
        hosts.append(Host(uuid=uuid, remark=item["remark"], address=address, port=item["port"],
                          sni=client_sni(stream), fingerprint=client_fingerprint(stream),
                          is_disabled=not item["enable"], is_hidden=False, tags=[],
                          xhttp_extra=None, profile_uuid=PROFILE, inbound_uuid=uuid,
                          template_uuid=None, override_sni=False, view_position=None))  # fmt: skip
        if item["enable"] and not on_socket(item["listen"]):
            # §7.6: a running inbound is public on purpose, whatever address it listens on;
            # one on a Unix socket holds no port (issue #27).
            ports.append((item["port"], "tcp"))
            if carries_udp(item):
                ports.append((item["port"], "udp"))
    for key in ("port", "subPort"):
        if info.get(key):
            ports.append((int(info[key]), "tcp"))
    profile = Profile(uuid=PROFILE, name="3x-ui", config={"inbounds": configs}, inbounds=models,
                      node_uuids=[LOCAL])  # fmt: skip
    node = Node(uuid=LOCAL, name=name, address=address, port=0, is_connected=True,
                is_disabled=False, country="", users_online=online,
                profile_uuid=PROFILE)  # fmt: skip
    panel_info = dict(info)
    panel_info["links"] = links_on_ip(inbounds, str(info.get("subDomain") or ""),
                                      (panel_domain or "").lower())  # fmt: skip
    return PanelSnapshot(
        version=version,
        nodes=[node],
        hosts=hosts,
        profiles=[profile],
        host_shape="tags",
        panel_domain=panel_domain,
        kind="3x-ui",
        open_ports={LOCAL: sorted(set(ports))},
        panel_info=panel_info,
    )
