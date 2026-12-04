"""The reserve of a 3x-ui server (tech.md §7.6 «Резерв», K37).

When the main server is blocked, the client goes over to the reserve by itself. 3x-ui v3.7+
gives the JSON subscription a balancer of the inbounds it selects
(internal/sub/json_service.go buildBalancerConfig): their proxy outbounds, a probe of each
(burstObservatory, for leastLoad and leastPing) and the first member as the fallback. The
reserve is another node of the same multi-node panel: one shared client record (one subId)
is attached to the main inbound and to the reserve's, so both reach the same subscription.

KERBEROS attaches the clients of the main inbounds to the reserve inbound, makes the JSON
subscription what Happ and Incy get on the plain URL (the auto-detection with a regex that
matches both, K54, with the probe of this panel, K26, and the full rules and DNS of KERBEROS,
K49), and adds the balancer «🔄 Авто» (K48; «KERBEROS авто» before): leastLoad with the
reserve weighing more, so the main goes first and the reserve takes over when the probe of
the main fails (a lower weight is picked more often: 3x-ui's own help, `weightsHelp`).
Before v3.8 the panel keeps no weights.

The emails of the clients are the users' own: they live in a snapshot file (0600), never in
run.json.

A reserve that is not a node yet is added as one (K37, part 3): the address of its panel and
an API token of it (scope node-sync, v3.7+), typed in the window, go to `nodes/add`; the
panel probes the node and adopts its inbounds a few seconds later. The token passes in that
call only. A rollback leaves the node in the panel: 3x-ui deletes a node only once it has no
inbounds left there, and taking them out of the panel would take them off the reserve too.

In 3x-ui a node is 3x-ui on the other server (K39): KERBEROS logs in to that server as S4
does, its agent installs the pinned release when there is none (`xui.install`), and mints the
node-sync token with the panel's own command (`xui-token`, v3.9+). The node is added with
the sha256 of its panel's certificate pinned; with no inbound of the main's kind there,
KERBEROS makes one on the node through this panel. A foreign site it never gets (K50): the
inbound points at once at the site «Свой домен» of the reserve sets up right after it.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Sequence
from typing import Any, Callable, Optional

from kerberos.copy import t
from kerberos.fixes.hosts import FIREFOX, wants_firefox
from kerberos.fixes.panel_changes import diff_text, load_snapshot
from kerberos.fixes.xui_names import reserve_name
from kerberos.fixes.xui_routing import merged_rules, parse_json_rules, wanted_dns
from kerberos.fixes.xui_subscription import norm, same, truthy
from kerberos.panel.xui_model import on_socket

FIX = "xui.reserve"
REMARK = t("names.auto")  # K48; K47 called it «KERBEROS авто»
STRATEGY = "leastLoad"
RESERVE_WEIGHT = 100.0  # the main weighs 1 (no entry): picked first while its probe passes
# K54: the JSON subscription, and «🔄 Авто» with it, goes to the User-Agents this regex
# matches (internal/sub/controller.go): Happ (`Happ/…`, internal/sub/happ.go) and Incy
# (`INCY/<version>/<platform>`, internal/sub/incy.go), both of which take full Xray configs.
UA_REGEX = r"(?i)\b(?:happ|incy)\b"
UA_SUFFIX = r"|(?i:\b(?:happ|incy)\b)"  # joined to a regex of the person's own
HAPP_REGEX = r"(?i)\bhapp\b"  # KERBEROS's own of K37–K53: replaced without a question
HAPP_SUFFIX = r"|(?i:\bhapp\b)"  # what K37–K53 joined to the person's regex
HAPP_AGENT = "Happ/3.0.0"
INCY_AGENT = "INCY/1.0/ios"
UA_KEYS = ("subJsonAutoDetect", "subJsonUserAgentRegex")  # read for xui.sub_json_incy
NODE_NAME = "kerberos-reserve"
ADOPT_TRIES, ADOPT_WAIT = 12, 5  # the panel adopts a new node's inbounds at its next sync
# K39: the release KERBEROS installs on a new reserve server (tech.md §7.6 «Новый сервер»).
RELEASE = "3.12.0"
RELEASE_SHA256 = {
    "amd64": "1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2",
    "arm64": "0c86dbb958849a92f0c80203267b74055cb1783066fba5570784ab30b82d10c3",
}
TOKEN_SINCE = (3, 9)  # x-ui setting -getApiToken -tokenScope node-sync
ADD_TRIES, ADD_WAIT = 6, 5  # a panel just installed may still be starting
NEW_ADOPT_TRIES = 3  # an existing 3x-ui's inbounds, before KERBEROS makes one
RESERVE_REMARK = t("names.reserve")  # K48 names it by its country after the balancer
SETTING_KEYS = ("subJsonEnable", "subJsonAutoDetect", "subJsonUserAgentRegex",
                "subJsonObservatory", "subJsonRules", "subJsonRoutingRules",
                "subJsonDns")  # fmt: skip


def kind(item: dict) -> tuple:
    stream = item.get("streamSettings") or {}
    return (item.get("protocol"), stream.get("network") or "tcp", stream.get("security") or "")


def has_clients(item: dict) -> bool:
    return bool((item.get("settings") or {}).get("clients"))


def mains(inbounds: list[dict]) -> list[dict]:
    """The inbounds of this server the reserve stands in for: running VLESS Reality ones with
    clients (the ones «Свой домен» moves to the domain)."""
    return [i for i in inbounds if i["enable"] and kind(i)[0] == "vless"
            and kind(i)[2] == "reality" and has_clients(i)
            and not on_socket(str(i.get("listen") or ""))]  # fmt: skip


def candidates(main: list[dict], node_inbounds: list[dict], nodes: list[dict]) -> list[dict]:
    """Inbounds of the other nodes that can stand in for the main: running, of the same
    protocol, transport and security, so the clients' flow fits them as it is."""
    if not main:
        return []
    names = {n["id"]: n for n in nodes}
    found = []
    for item in node_inbounds:
        node = names.get((item.get("raw") or {}).get("nodeId"))
        if (not item["enable"] or kind(item) != kind(main[0]) or node is None
                or on_socket(str(item.get("listen") or ""))):  # fmt: skip
            continue
        found.append({"id": item["id"], "tag": item["tag"], "port": item["port"],
                      "node": node["name"], "nodeId": node["id"],
                      "address": node["address"]})  # fmt: skip
    return found


def has_reserve(balancers: Optional[list[dict]], main_ids: list[int],
                node_ids: list[int]) -> bool:  # fmt: skip
    """An enabled balancer already joins a main inbound and an inbound of another node."""
    for row in balancers or []:
        ids = set(row["inboundIds"])
        if row["enabled"] and ids & set(main_ids) and ids & set(node_ids):
            return True
    return False


def summary(inbounds: list[dict], node_inbounds: list[dict], nodes: list[dict],
            balancers: Optional[list[dict]], writable: bool, view: Optional[dict] = None,
            mark: Optional[dict] = None) -> Optional[dict]:  # fmt: skip
    """What the check and the plan need; None: no main inbound to stand in for. `view`: the
    settings the API read (K47: the template of names and the probe), None: not read;
    `mark`: what the journal says KERBEROS made here (K48)."""
    from kerberos.fixes import xui_names

    main = mains(inbounds)
    if not main:
        return None
    names = xui_names.summary(
        inbounds, node_inbounds, nodes, balancers, view if writable else None, mark
    )
    return {
        "names": names,
        # K54: the regex of the JSON subscription under the balancer of KERBEROS
        "incy": incy_gap(view) if names and names["writable"] else None,
        "supported": balancers is not None,  # v3.7+
        "writable": writable and balancers is not None,
        "mains": [i["id"] for i in main],
        "nodes": [n["name"] for n in nodes],
        "candidates": candidates(main, node_inbounds, nodes),
        "done": has_reserve(
            balancers, [i["id"] for i in main], [i["id"] for i in node_inbounds]
        ),  # fmt: skip
        "sites": reserve_sites(main, node_inbounds, nodes, balancers),
    }


def reserve_sites(main: list[dict], node_inbounds: list[dict], nodes: list[dict],
                  balancers: Optional[list[dict]]) -> list[dict]:  # fmt: skip
    """K44: the Reality of every reserve that stands in for the main (an inbound of another
    node in an enabled balancer with a main inbound): where it points and its names."""
    main_ids = {i["id"] for i in main}
    joined: set = set()
    for row in balancers or []:
        if row["enabled"] and set(row["inboundIds"]) & main_ids:
            joined |= set(row["inboundIds"]) - main_ids
    from kerberos.fixes.xui_port import holds_443

    names = {n["id"]: n for n in nodes}
    found = []
    for item in node_inbounds:
        node_id = (item.get("raw") or {}).get("nodeId")
        node = names.get(node_id)
        stream = item.get("streamSettings") or {}
        if item["id"] not in joined or node is None or stream.get("security") != "reality":
            continue
        # K46: whether another inbound of that node holds 443, and whether KERBEROS made it
        same = [i for i in node_inbounds if (i.get("raw") or {}).get("nodeId") == node_id]
        reality = stream.get("realitySettings") or {}
        target = str(reality.get("target") or reality.get("dest") or "")
        client = reality.get("settings") if isinstance(reality.get("settings"), dict) else {}
        found.append({"id": item["id"], "tag": item["tag"], "port": item["port"],
                      "address": node["address"], "target": target,
                      "names": [n for n in reality.get("serverNames") or [] if n],
                      "own": own_stub(target, node["address"]),
                      "made": reserve_name(item.get("remark") or ""),
                      "busy443": holds_443(same, but=item["id"]),
                      # K52: the uTLS fingerprint of its links, for xui.fingerprint
                      "fingerprint": str(client.get("fingerprint") or "")})  # fmt: skip
    return found


def own_stub(target: str, address: str) -> bool:
    """The stub site of KERBEROS: on loopback, or (K45) on the reserve's own IPv4, port 8445:
    a node of 3x-ui does not take a pushed target on loopback."""
    from kerberos.fixes.xui_self_steal import STUB

    if target == STUB:
        return True
    host, _, port = target.rpartition(":")
    if port != STUB.rpartition(":")[2] or not host:
        return False
    try:
        import ipaddress

        return ipaddress.ip_address(host).version == 4
    except ValueError:
        return host == address


# -- the settings of the JSON subscription -----------------------------------------
def matches_agent(regex: str, agent: str) -> bool:
    try:
        return re.search(regex, agent) is not None
    except re.error:
        return False


def matches_clients(regex: str) -> bool:
    """K54: both apps that take full Xray configs get the JSON subscription."""
    return matches_agent(regex, HAPP_AGENT) and matches_agent(regex, INCY_AGENT)


def wanted_regex(regex: str) -> Optional[str]:
    """What `subJsonUserAgentRegex` gets (K54); None: it stays. Empty or KERBEROS's own
    Happ-only value: the regex of KERBEROS. The person's own that misses Happ or Incy: theirs
    with the KERBEROS part joined, once; the Happ-only part K37–K53 joined is replaced."""
    regex = (regex or "").strip()
    if not regex or regex == HAPP_REGEX:
        return UA_REGEX
    if matches_clients(regex):
        return None
    tail = ")" + HAPP_SUFFIX
    if regex.startswith("(?:") and regex.endswith(tail) and len(regex) > len(tail) + 3:
        regex = regex[3 : -len(tail)]
    return f"(?:{regex}){UA_SUFFIX}"


def incy_gap(view: Optional[dict]) -> Optional[dict]:
    """K54: what xui.sub_json_incy needs of the settings the API read; None: nothing to say
    (not read, or the JSON subscription is not served on the plain URL at all)."""
    if not view or "subJsonUserAgentRegex" not in view:
        return None
    if not (truthy(view.get("subJsonEnable")) and truthy(view.get("subJsonAutoDetect"))):
        return None
    regex = str(view.get("subJsonUserAgentRegex") or "").strip()
    return {"ok": wanted_regex(regex) is None, "kerberos": regex in ("", HAPP_REGEX)}


def wanted_settings(view: dict, probe: dict, domains: Sequence[str] = ()) -> dict:
    """What the settings get; what the person set of their own stays: a regex is joined,
    their probe, their template of names, their JSON routing profile and their DNS are kept.
    The probe and the template of names are K47's (xui_names); the rules and the DNS are the
    full ones of K49, with the own domains `domains` of this server and its reserve."""
    from kerberos.fixes import xui_names

    changes: dict = {}
    if not truthy(view.get("subJsonEnable")):
        changes["subJsonEnable"] = True
    if not truthy(view.get("subJsonAutoDetect")):
        changes["subJsonAutoDetect"] = True
    regex = wanted_regex(str(view.get("subJsonUserAgentRegex") or ""))
    if regex is not None:
        changes["subJsonUserAgentRegex"] = regex
    changes.update(xui_names.settings_changes(view, probe))
    if str(view.get("subJsonRoutingRules") or "").strip():
        return changes  # the person's JSON routing profile: 3x-ui takes neither rules nor DNS
    if "subJsonRules" in view:
        rules = parse_json_rules(str(view.get("subJsonRules") or ""))
        if rules is not None:
            new = merged_rules(rules, domains)
            if new != rules:
                changes["subJsonRules"] = json.dumps(new, ensure_ascii=False)
    if "subJsonDns" in view:  # v3.8+
        dns = wanted_dns(str(view.get("subJsonDns") or ""), domains)
        if dns is not None and dns != str(view.get("subJsonDns") or "").strip():
            changes["subJsonDns"] = dns
    return changes


# -- the change ----------------------------------------------------------------------
def emails_to_attach(clients: list[dict], main_ids: list[int], reserve: int) -> list[str]:
    return [c["email"] for c in clients if set(c["inboundIds"]) & set(main_ids)
            and reserve not in c["inboundIds"]]  # fmt: skip


def balancer_fields(main_ids: list[int], reserve: int) -> dict:
    return {"remark": REMARK, "strategy": STRATEGY, "inboundIds": [*main_ids, reserve],
            "memberWeights": {str(reserve): RESERVE_WEIGHT}, "sortOrder": 1,
            "enabled": "true"}  # fmt: skip


def node_name(taken: list[str]) -> str:
    name, n = NODE_NAME, 2
    while name in taken:
        name, n = f"{NODE_NAME}-{n}", n + 1
    return name


def parse_panel_url(text: str) -> Optional[dict]:
    """The address of a 3x-ui panel as its owner opens it in a browser: scheme, host, port
    (else the scheme's own) and base path. None: not one."""
    from urllib.parse import urlsplit

    parts = urlsplit(text.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    base = "/" + parts.path.strip("/") + "/" if parts.path.strip("/") else "/"
    return {"scheme": parts.scheme, "address": parts.hostname, "port": port, "basePath": base}


def join_node(client: Any, change: dict, save: Callable[[], None], token: str,
              pin: str = "", tries: int = 1) -> dict:  # fmt: skip
    """The reserve server becomes a node of this panel: its view. With `pin` the panel
    trusts the sha256 of the node's own certificate (tls_client.go, v3.7+); a refusal is
    tried again `tries` times, for a panel that is still starting."""
    from kerberos.panel.errors import PanelError

    params, details = change["params"], change["details"]
    new = params["newNode"]
    details["nodeAdded"] = {k: new[k] for k in ("name", "scheme", "address", "port")}
    save()
    fields = {"name": new["name"], "scheme": new["scheme"], "address": new["address"],
              "port": new["port"], "basePath": new["basePath"], "apiToken": token,
              "enable": True, "tlsVerifyMode": "pin" if pin else "verify",
              "inboundSyncMode": "all", "inboundTags": [], "outboundTag": ""}  # fmt: skip
    if pin:
        fields["pinnedCertSha256"] = pin
    for attempt in range(tries):
        try:
            view = client.add_node(fields)
            break
        except PanelError as exc:
            if exc.code != "bad_request" or attempt == tries - 1:
                raise
            client.clock.sleep(ADD_WAIT)
    details["node"] = view["id"]
    save()
    return view


def adopt(client: Any, change: dict, save: Callable[[], None], view: dict,
          tries: int = ADOPT_TRIES) -> bool:  # fmt: skip
    """The node's inbound of the main's kind, once the panel adopted it, is the reserve."""
    params = change["params"]
    here = [i for i in client.inbounds() if i["id"] in params["mains"]]
    for attempt in range(tries):
        found = candidates(here, client.node_inbounds(), [view])
        if found:
            params.update(reserve=found[0]["id"], reserveTag=found[0]["tag"])
            save()
            return True
        if attempt < tries - 1:
            client.clock.sleep(ADOPT_WAIT)
    return False


def add_node(client: Any, change: dict, save: Callable[[], None], token: str) -> Optional[str]:
    """The reserve server becomes a node of this panel; then its inbound of the main's kind
    is the reserve. None: it is; else why not (the node stays, see the module note)."""
    view = join_node(client, change, save, token)
    return None if adopt(client, change, save, view) else "no_reserve_inbound"


# -- a new reserve server (K39) ------------------------------------------------------
def version_tuple(text: str) -> tuple:
    found = re.match(r"v?(\d+)\.(\d+)(?:\.(\d+))?", str(text or "").strip())
    return tuple(int(x or 0) for x in found.groups()) if found else ()


def server_problem(info: dict) -> Optional[tuple]:
    """Why KERBEROS cannot make this server the reserve as it is: (text key, values) of the
    form, or None. 3x-ui there must be v3.9+ (the token by command) with TLS (the token
    would go in clear); with none, the processor must be one the pinned release is for."""
    address = info.get("address", "")
    if info.get("present"):
        version = str(info.get("version") or "?")
        if not version_tuple(version) or version_tuple(version) < TOKEN_SINCE:
            return "xui_reserve.server.old", {"address": address, "version": version}
        if not info.get("tls") or not info.get("pin"):
            return "xui_reserve.server.no_tls", {"address": address}
        return None
    if info.get("arch") not in RELEASE_SHA256:
        return "xui_reserve.server.arch", {"arch": str(info.get("arch") or "?")}
    return None


def is_this_server(address: str, resolved: list[str], own: list[str]) -> bool:
    """The reserve the person named is this very server: a loopback or unspecified address,
    one of its own, or a name that resolves to one of those. KERBEROS would log in to
    itself, swap the `from=` of its own key (§8.2) and make the panel a node of itself."""
    import ipaddress

    def mine(value: str) -> bool:
        try:
            ip = ipaddress.ip_address(value.split("%", 1)[0])
        except ValueError:
            return False
        if ip.is_loopback or ip.is_unspecified:
            return True
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return any(ip == ipaddress.ip_address(o.split("%", 1)[0]) for o in own if valid_ip(o))

    return mine(address) or any(mine(ip) for ip in resolved)


def valid_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    return True


def own_site(ipv4: str) -> str:
    """The Reality target of the reserve's own stub site: its public IPv4 and the port of
    the stub (K45: a node of 3x-ui takes no pushed target on loopback)."""
    from kerberos.fixes.xui_self_steal import STUB

    return f"{ipv4}:{STUB.rpartition(':')[2]}"


def free_port(wanted: int, busy: list[int]) -> Optional[int]:
    """443 when it is free on the reserve, else the main's port, else none (K46: a site of
    «Свой домен» behind Reality answers a browser on 443 only)."""
    for port in (443, wanted):
        if port not in busy:
            return port
    return None


def new_inbound(main: dict, node_id: int, port: int, keys: dict, domain: str, target: str,
                short_ids: list[str]) -> dict:  # fmt: skip
    """The inbound of the main's kind for a reserve that has none: protocol, settings
    without clients (part 2 attaches them), the main's transport and sniffing; Reality
    with its own key pair and short ids, on the reserve's own domain and site from the
    start (K50): `target` is that site, only the domain is in its names."""
    settings = {k: v for k, v in (main.get("settings") or {}).items() if k != "clients"}
    settings["clients"] = []
    stream = json.loads(json.dumps(main.get("streamSettings") or {}))
    reality = stream.get("realitySettings")
    if isinstance(reality, dict):
        reality.update(privateKey=keys["privateKey"], shortIds=list(short_ids),
                       serverNames=[domain])  # fmt: skip
        # target from v2.8, dest before it: the word of the main stays (§7.6)
        reality["dest" if "dest" in reality and "target" not in reality else "target"] = target
        inner = reality.get("settings")
        if isinstance(inner, dict):
            inner["publicKey"] = keys["publicKey"]
            inner["serverName"] = ""
            if wants_firefox(inner.get("fingerprint")):
                inner["fingerprint"] = FIREFOX  # K52: not the main's Chrome
    return {"remark": RESERVE_REMARK, "enable": True, "listen": "", "port": port,
            "protocol": main.get("protocol"), "expiryTime": 0, "total": 0,
            "settings": settings, "streamSettings": stream,
            "sniffing": main.get("sniffing") or {}, "nodeId": node_id}  # fmt: skip


def create_inbound(client: Any, change: dict, save: Callable[[], None], view: dict,
                   busy: list[int], domain: str, ipv4: str) -> Optional[str]:  # fmt: skip
    """No inbound of the main's kind on the new node: KERBEROS makes one there through this
    panel, on the reserve's own `domain` and its site on `ipv4` (K50). None: made and it is
    the reserve; else why not (the node stays)."""
    params, details = change["params"], change["details"]
    main = next((i for i in client.inbounds() if i["id"] in params["mains"]), None)
    if main is None:
        return "changed_in_panel"
    port = free_port(main["port"], busy)
    if port is None:
        return "port_busy"
    keys = client.new_x25519()
    short_ids = [secrets.token_hex(8), secrets.token_hex(8)]
    made = client.add_inbound(new_inbound(main, view["id"], port, keys, domain, own_site(ipv4),
                                          short_ids))  # fmt: skip
    details["inboundCreated"] = made["id"]
    params.update(reserve=made["id"], reserveTag=made["tag"])
    save()
    return None


def write(client: Any, change: dict, save: Callable[[], None],
          keep: Callable[[str, Any], str], probe: dict, token: Optional[str] = None,
          codes: Optional[Callable[[list[str]], dict]] = None,
          named: Optional[dict] = None,
          domains: Sequence[str] = ()) -> Optional[str]:  # fmt: skip
    """Clients, settings, balancer, each journalled before it is written: a write cut short
    is undone from what the journal holds. None: written; else why nothing (more) was.
    `codes`: the countries of servers by their addresses (whois, K48); `named`: the names
    KERBEROS gave before; `domains`: the own domains of this server and its reserve (K49)."""
    from kerberos.panel.xui import SettingsTooOld

    params = change["params"]
    if params.get("reserve") is None:
        if not params.get("newNode") or not token:
            return "need_reserve"
        refusal = add_node(client, change, save, token)
        if refusal:
            return refusal
    reserve, main_ids = params["reserve"], params["mains"]
    try:
        view = client.settings()
    except SettingsTooOld:
        return "xui_settings_old"
    here = {i["id"]: i for i in client.inbounds()}
    there = {i["id"]: i for i in client.node_inbounds()}
    target = there.get(reserve)
    if (
        target is None
        or not target["enable"]
        or any(
            i not in here or not here[i]["enable"] or kind(here[i]) != kind(target)
            for i in main_ids
        )
    ):
        return "changed_in_panel"
    details = change["details"]
    emails = emails_to_attach(client.clients(), main_ids, reserve)
    details["attached"] = len(emails)
    details["attachedPath"] = keep("attached", emails)
    save()
    if emails:
        client.bulk_attach(emails, [reserve])
    changes = wanted_settings(view, probe, domains)
    old = {key: view.get(key) for key in changes}
    details["old"], details["written"] = old, changes
    details["before"] = keep("settings", old)
    save()
    if changes:
        client.update_settings(changes)
        client.restart_panel()
    fields = balancer_fields(main_ids, reserve)
    details["balancerFields"] = {k: v for k, v in fields.items() if k != "enabled"}
    save()
    row = client.create_balancer(fields)
    details["balancer"] = row["id"]
    save()
    # K48: the main and the reserve by their countries in the subscription, next to «Авто»
    from kerberos.fixes import xui_names

    details["names"] = {}
    xui_names.write_names(client, details["names"], save, row, codes or (lambda _a: {}),
                          named or {})  # fmt: skip
    return None


def matches(client: Any, change: dict) -> bool:
    """The recheck: the balancer joins the main and the reserve, the settings are as
    written, the clients KERBEROS attached are on the reserve inbound."""
    details = change["details"]
    params = change["params"]
    rows = {b["id"]: b for b in client.balancers() or []}
    row = rows.get(details.get("balancer"))
    if row is None or not row["enabled"]:
        return False
    if not {*params["mains"], params["reserve"]} <= set(row["inboundIds"]):
        return False
    written = details.get("written") or {}
    if written and not same(written, client.settings()):
        return False
    emails = set(load_snapshot(details.get("attachedPath")) or [])
    on = {c["email"] for c in client.clients() if params["reserve"] in c["inboundIds"]}
    from kerberos.fixes.xui_names import names_match

    return emails <= on and names_match(client, details.get("names") or {})


def undo(client: Any, change: dict,
         ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """Only what KERBEROS made goes back: its balancer, the clients it attached, the old
    values of the settings it wrote. A balancer or settings edited since: diff, question."""
    from kerberos.fixes.xui_names import restore_names
    from kerberos.panel.xui import SettingsTooOld

    details, params = change["details"], change["params"]
    refusal = restore_names(client, details.get("names") or {}, ask)
    if refusal:
        return refusal
    ident = details.get("balancer")
    if ident is not None:
        row = next((b for b in client.balancers() or [] if b["id"] == ident), None)
        if row is not None:
            fields = details.get("balancerFields") or {}
            now = {"remark": row["remark"], "strategy": row["strategy"],
                   "inboundIds": row["inboundIds"]}  # fmt: skip
            then = {k: fields.get(k) for k in now}
            if now != then and (ask is None or not ask(diff_text(then, now))):
                return "changed_in_panel"
            client.delete_balancer(ident)
    emails = load_snapshot(details.get("attachedPath")) or []
    if emails:
        on = {c["email"] for c in client.clients() if params["reserve"] in c["inboundIds"]}
        back = [e for e in emails if e in on]
        if back:
            client.bulk_detach(back, [params["reserve"]])
    old, written = details.get("old") or {}, details.get("written") or {}
    if old:
        try:
            view = client.settings()
        except SettingsTooOld:
            return "xui_settings_old"
        now_values = {key: view.get(key) for key in old}
        if not same(old, now_values):
            if not same(written, now_values) and (
                ask is None or not ask(diff_text(written, now_values))
            ):
                return "changed_in_panel"
            client.update_settings(old)
            client.restart_panel()
    return None


__all__ = [
    "FIX",
    "REMARK",
    "candidates",
    "matches",
    "norm",
    "server_problem",
    "summary",
    "undo",
    "write",
]
