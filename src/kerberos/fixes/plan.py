"""Plan of «Исправление» (tech.md §6 S7, §10.1): pure function of the findings.

One plan item is one fix on one target. Items are ordered as §10.1 wants
(per node, in a fixed order; panel fixes after the nodes). By default all
automatic fixes of high and medium risk are marked, except `ssh.port`.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Optional

from kerberos.checks import CheckInput, reality_port, spec
from kerberos.fixes.model import Finding
from kerberos.fixes.own_profile import needs_own, other_inbounds, profile_name, squad_params
from kerberos.state import reserve_address

# §10.1, with access.admin_keys first: the person's own key reaches the node
# before ssh.key_only turns password login off.
NODE_ORDER = (
    "access.admin_keys",
    "mptcp.guard",
    "fail2ban.sshd",
    "node_api.panel_only",
    "ports.drop",
    "hostkeys.regenerate",
    "ssh.key_only",
    "ssh.port",
    # After a new port: the rule covers the ports SSH holds once the port moved (K28).
    "ssh.panel_only",
    "node.letsencrypt_mount",
    "self_steal",
    "cdn.edge_only",
    "watch.install",
)
PANEL_ORDER = (
    # K50: foreign names out of Reality first; nothing else of the panel depends on them.
    "reality.own_names",
    "reserve",
    "sub.template",
    "sub.ping_type",
    "host.fingerprint",
    "xhttp.padding",
    "xhttp.uplink_get",
    "xui.fingerprint",
    "xui.padding",
    "xui.links_domain",
    # K35: the Xray template of 3x-ui restarts Xray: once, before the settings.
    "xui.xray_template",
    # K33: the subscription settings of 3x-ui, the routing before the ping type that needs it.
    "xui.sub_routing",
    "xui.ping_type",
    "xui.sub_json",
    # K37: the reserve turns the JSON subscription on for Happ: after the rules of it.
    "xui.reserve",
    # K47: the names and the probe of a balancer made in an earlier run
    "xui.sub_names",
    # K46: after «Свой домен» of a reserve (xui.reserve + 0.5), which checks on the old port.
    "xui.reality_port",
    "panel.portal",
    "xui.panel_hide",
)
# Fixes of a node that live in the panel: no agent access is needed for them.
PANEL_NODE_FIXES = {"xhttp.padding", "xui.reality_port", "reality.own_names"}
# Fixes that wait for input in S7: a domain with matching DNS, a confirmed list of nets,
# the login of the portal (§10.10).
NEEDS_INPUT = {"self_steal", "cdn.edge_only", "panel.portal", "xui.reserve"}
# Changes of how the person gets in: never marked by default nor by `a` (§6 S7). The 3x-ui
# panel moves by default since K31: the owner wants port 2053 and an IP gone at once.
PERSON_MARKS = {"ssh.port", "ssh.panel_only", "panel.portal"}

# Fixes this version of KERBEROS can apply; the rest stay findings in the report.
IMPLEMENTED = {
    "access.admin_keys",
    "mptcp.guard",
    "fail2ban.sshd",
    "node_api.panel_only",
    "ports.drop",
    "hostkeys.regenerate",
    "ssh.key_only",
    "ssh.port",
    "ssh.panel_only",
    "self_steal",
    "sub.template",
    "sub.ping_type",
    "host.fingerprint",
    "xhttp.padding",
    "xhttp.uplink_get",
    "cdn.edge_only",
    "watch.install",
    "panel.portal",
    "xui.panel_hide",
    "xui.links_domain",
    "xui.fingerprint",
    "xui.padding",
    "xui.sub_routing",
    "xui.ping_type",
    "xui.sub_json",
    "xui.xray_template",
    "xui.reserve",
    "xui.reality_port",
    "xui.sub_names",
    "reality.own_names",
}
# Low risk, yet marked by default: the 3x-ui panel on an IP (K31), the owner's config of the
# server (K35) and the names and probe of the reserve (K47), which the owner wants at once.
OWNER_MARKS = {"xui.panel_hide", "xui.xray_template", "xui.sub_names"}
# K36: KERBEROS's own client routing of before K36 is brought up to date: nothing of the
# person's is replaced, so the row is marked whatever its risk.
OWN_CONFIG_CHECKS = {"sub.ipcheck", "xui.sub_ipcheck"}
# K34: fixes of 3x-ui inbounds; the plan item names them by tag, as the finding does.
XUI_INBOUND_FIXES = {"xui.fingerprint", "xui.padding"}
# K52: a fingerprint of Chrome's becomes firefox, marked whatever the risk (owner, 04.12);
# a host or inbound with none keeps the default of its low risk.
FINGERPRINT_FIXES = {"host.fingerprint", "xui.fingerprint"}
ACCESS_FIXES = {"ssh.key_only", "ssh.port", "hostkeys.regenerate", "ssh.panel_only"}
RISK_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class PlanItem:
    fix_id: str
    target: str
    node_uuid: Optional[str]
    params: dict = field(default_factory=dict)
    risk: str = "medium"
    checks: list[str] = field(default_factory=list)
    selected: bool = False
    blocked: Optional[str] = None  # reason: an error code of §9.2 or a text key

    @property
    def key(self) -> tuple:
        return (self.target, self.fix_id)


def reserve_steal_params(address: str) -> dict:
    """K44: the row of «Свой домен» of a reserve server; the domain comes from the person."""
    return {"address": address, "domain": None, "dns": "none", "siteSeed": 0,
            "inbound": None, "port": None}  # fmt: skip


def order_key(item: PlanItem, node_index: dict) -> tuple:
    if item.fix_id == "self_steal" and reserve_address(item.node_uuid or ""):
        # K44: right after xui.reserve, which may make the reserve's inbound in this run.
        return (1, 0, PANEL_ORDER.index("xui.reserve") + 0.5, item.target)
    if item.node_uuid is not None:
        return (0, node_index.get(item.node_uuid, 999), NODE_ORDER.index(item.fix_id), "")
    return (1, 0, PANEL_ORDER.index(item.fix_id) if item.fix_id in PANEL_ORDER else 99,
            item.target)  # fmt: skip


SSH_PORTS = (20000, 32767)  # below the ephemeral range (§10.3)


def choose_port(facts: dict, rng: random.Random) -> int:
    """A free port for SSH: random in 20000-32767, not listened on by anything."""
    busy = {s.get("port") for s in facts.get("listening", [])}
    while True:
        port = rng.randint(*SSH_PORTS)
        if port not in busy:
            return port


def node_params(
    fix_id: str, finding: Finding, facts: dict, panel_ip: str, rng: random.Random
) -> dict:
    if fix_id == "ssh.port":
        return {"port": choose_port(facts, rng)}
    if fix_id == "self_steal":
        return {"domain": None, "dns": "none", "siteSeed": 0}
    if fix_id == "fail2ban.sshd":
        return {"sshPorts": list(facts["ssh"]["ports"]), "panelIp": panel_ip}
    if fix_id == "node_api.panel_only":
        return {"port": facts["nodeApi"]["port"], "panelIp": panel_ip}
    if fix_id == "ssh.panel_only":
        return {"panelIp": panel_ip}
    if fix_id == "ports.drop":
        return {"ports": list(finding["evidence"].get("ports", []))}
    return {}


def build_plan(
    findings: list[Finding],
    data: CheckInput,
    admin: Optional[dict],
    panel_ips: dict,
    rng: Optional[random.Random] = None,
) -> list[PlanItem]:
    """`admin`: the choice of §8.5 ({mode, keys}); `panel_ips`: node uuid -> panel address."""
    rng = rng or random.SystemRandom()
    items: dict = {}
    for finding in findings:
        fix_id = finding["fixId"]
        if finding["ok"] or fix_id not in IMPLEMENTED or spec(finding["checkId"]).kind != "fix":
            continue
        kind, _, ref = finding["target"].partition(":")
        if kind != "node" or fix_id in PANEL_NODE_FIXES:
            panel_item(items, finding, data)
            continue
        if reserve_address(ref):
            # K41: a reserve server of 3x-ui; its record in nodes.json is the way in.
            params = {"address": reserve_address(ref)}
            if fix_id == "self_steal":
                # K44: «Свой домен» of the reserve, for its inbound in the balancer.
                params.update(reserve_steal_params(reserve_address(ref)),
                              inbound=finding["evidence"].get("id"),
                              port=finding["evidence"].get("port"))  # fmt: skip
            reserve = items.setdefault((finding["target"], fix_id), PlanItem(
                fix_id, finding["target"], ref, params, finding["risk"]))  # fmt: skip
            reserve.checks.append(finding["checkId"])
            continue
        node = data.node_data(ref)
        if node is None or node.facts is None or node.access != "ok":
            continue
        key = (finding["target"], fix_id)
        item = items.get(key)
        if item is None:
            params = node_params(fix_id, finding, node.facts, panel_ips.get(ref, ""), rng)
            item = PlanItem(fix_id, finding["target"], ref, params, finding["risk"])
            items[key] = item
        elif RISK_RANK[finding["risk"]] < RISK_RANK[item.risk]:
            item.risk = finding["risk"]
        if finding["checkId"] not in item.checks:
            item.checks.append(finding["checkId"])
        if fix_id == "ports.drop":
            for port in finding["evidence"].get("ports", []):
                if port not in item.params["ports"]:
                    item.params["ports"].append(port)
    used_layouts = site_layouts_in_use(data)
    profile_names = {p.name for p in data.snapshot.profiles}
    hide = items.get(("panel", "xui.panel_hide"))
    if hide is not None:
        info = data.snapshot.panel_info or {}
        facts = (data.nodes[0].facts or {}) if data.nodes else {}
        taken = {i.params.get("port") for i in items.values() if i.fix_id == "ssh.port"}
        port = None
        # Port and path move only when the panel is exposed; on an IP alone only the
        # domain changes (K31). XUI_PORT pins the port: only the path moves then.
        exposed = "xui.panel_exposed" in hide.checks
        while exposed and not info.get("envPort") and port in (None, *taken):
            port = choose_port(facts, rng)
        known = xui_domain(data)
        # Without a new port, a path to add or a domain the panel has nothing to move to:
        # the row waits for «Свой домен» instead of offering an empty move (K31 lab).
        hide.params = {"port": port, "domain": known, "knownDomain": known,
                       "movesPath": not info.get("secretPath")}  # fmt: skip
        if idle_panel(hide):
            hide.blocked = "need_domain"
    links = items.get(("panel", "xui.links_domain"))
    if links is not None:
        steal = next((i for i in items.values() if i.fix_id == "self_steal"), None)
        if steal is not None and steal.blocked is None:
            # Self-steal puts the links on its domain itself, right after Reality (§7.6).
            del items[links.key]
            steal.checks.append("xui.ip_only")
        else:
            links.params = {"domain": xui_domain(data)}
            if not links.params["domain"]:
                links.blocked = "need_domain"
    for item in list(items.values()):
        node = data.node_data(item.node_uuid or "")
        facts = node.facts if node else {}
        if item.fix_id == "self_steal":
            # A reserve server (K44) has no facts here: its agent says it at the step.
            reserve = reserve_address(item.node_uuid or "")
            item.blocked = None if reserve else self_steal_blocker(data, node)
            item.params["siteSeed"] = free_site_seed(used_layouts, rng)
            if data.snapshot.kind != "3x-ui" and node is not None:
                item.params.update(own_params(data, node, profile_names))
        if item.fix_id == "cdn.edge_only":
            item.params = {"paths": edge_paths(data, node), "nets": None}
            if (facts.get("nginx") or {}).get("realip"):
                item.blocked = "realip_enabled"
        if (
            item.fix_id == "node_api.panel_only"
            and (facts.get("remnanode") or {}).get("network") == "bridge"
        ):
            item.blocked = "bridge_network"
        if item.fix_id == "node_api.panel_only" and item.blocked is None:
            # §10.3: the rule lets in only the address KERBEROS comes from. When the panel
            # reaches the node from another one (IPv6 against IPv4, another interface), the
            # rule would cut the panel off. No such fact (an older agent): not known, not blocked.
            if (facts.get("nodeApi") or {}).get("panelPeer") is False:
                item.blocked = "panel_peer"
        if item.fix_id == "ssh.panel_only" and item.params.get("panelIp") in (
            list(facts.get("ipv4") or []) + list(facts.get("ipv6") or [])
        ):
            item.blocked = "panel_local"  # K28: the panel server is this node itself
        if (
            item.fix_id in ("ssh.key_only", "ssh.panel_only")
            and item.blocked is None
            and not (facts.get("ssh") or {}).get("adminKeys")
        ):
            mode = (admin or {}).get("mode", "skip")
            if mode in ("mine", "create"):
                keys = list((admin or {}).get("keys", []))
                extra = PlanItem("access.admin_keys", item.target, item.node_uuid,
                                 {"keys": keys, "create": mode == "create"}, item.risk,
                                 ["ssh.password"])  # fmt: skip
                known = items.get(extra.key)
                if known is None or RISK_RANK[item.risk] < RISK_RANK[known.risk]:
                    items[extra.key] = extra
            else:
                item.blocked = "no_admin_key"
    for item in items.values():
        # Self-steal needs a domain typed in S7, the CDN filter a confirmed list of
        # nets: they get marked once that is done.
        item.selected = (
            item.blocked is None
            and (
                item.risk in ("high", "medium")
                or item.fix_id in OWNER_MARKS
                or bool(OWN_CONFIG_CHECKS & set(item.checks))
                or (item.fix_id in FINGERPRINT_FIXES and bool(item.params.get("chrome")))
            )
            and item.fix_id not in ("watch.install", *PERSON_MARKS, *NEEDS_INPUT)
        )
    from kerberos.fixes import xui_subscription

    xui_subscription.plan(items, data)  # K33: the person's own profile, the ping type
    reserve_plan(items, data)  # K37: the reserve of 3x-ui waits for its choice
    port_plan(items, findings, data)  # K46: Reality on 443
    own_names_plan(items, findings)  # K50: foreign names next to the own domain
    node_index = {n.node.uuid: i for i, n in enumerate(data.nodes)}
    return sorted(items.values(), key=lambda i: order_key(i, node_index))


def reserve_plan(items: dict, data: CheckInput) -> None:
    """K37: the row of the 3x-ui reserve knows its main inbounds and the inbounds of the
    other nodes that can stand in; it waits until one is chosen (r, or the start screen)."""
    item = items.get(("panel", "xui.reserve"))
    if item is None:
        return
    info = (data.snapshot.panel_info or {}).get("reserve") or {}
    item.params = {"mains": list(info.get("mains") or []),
                   "candidates": list(info.get("candidates") or []), "reserve": None,
                   "nodes": list(info.get("nodes") or [])}  # fmt: skip
    item.selected = False


def port_plan(items: dict, findings: list[Finding], data: CheckInput) -> None:
    """K46: a row a server. An inbound KERBEROS made for a reserve moves by default: only
    the balancer of KERBEROS uses it. The person's own moves when they mark it: links of
    their clients change port. With ufw on this server the port would stay shut to the
    clients, and from here nobody can tell."""
    for item in items.values():
        if item.fix_id != "xui.reality_port":
            continue
        found = [f for f in findings if f["checkId"] == "xui.reality_port"
                 and f["target"] == item.target and not f["ok"]]  # fmt: skip
        ref = item.target.partition(":")[2]
        node = data.nodes[0] if data.nodes else None
        address = reserve_address(ref) or (node.node.address if node else "")
        made = bool(found) and all(f["evidence"].get("made") for f in found)
        item.params.update(address=address, oldPorts=[f["evidence"]["port"] for f in found],
                           made=made)  # fmt: skip
        facts = (node.facts or {}) if node is not None and not reserve_address(ref) else {}
        if (facts.get("firewall") or {}).get("ufw") == "active":
            item.blocked = "ufw_active"
        item.selected = item.blocked is None and item.params["made"]


def own_names_plan(items: dict, findings: list[Finding]) -> None:
    """K50: the foreign names of a server, and the inbound of a reserve, as the check saw
    them; the address names the server on the screens."""
    for item in items.values():
        if item.fix_id != "reality.own_names":
            continue
        found = [f for f in findings if f["target"] == item.target and not f["ok"]
                 and f["fixId"] == "reality.own_names"]  # fmt: skip
        foreign: list = []
        for finding in found:
            foreign += [n for n in finding["evidence"].get("foreign") or [] if n not in foreign]
        ref = item.target.partition(":")[2]
        ids = [f["evidence"]["id"] for f in found if f["evidence"].get("id") is not None]
        item.params.update(foreign=foreign, address=reserve_address(ref) or "",
                           inbound=ids[0] if ids else None)  # fmt: skip


def panel_item(items: dict, finding: Finding, data: CheckInput) -> None:
    """Fixes in the panel: subscription settings, one host, one template's hosts."""
    key = (finding["target"], finding["fixId"])
    item = items.get(key)
    if item is None:
        item = PlanItem(finding["fixId"], finding["target"], None, {}, finding["risk"])
        kind, _, ref = finding["target"].partition(":")
        if kind == "node":
            item.params = {"node": ref, "inbounds": []}
        if kind == "host":
            item.params = {"host": ref, "remark": finding["evidence"].get("host", "")}
            if finding["evidence"].get("chrome"):
                item.params["chrome"] = True
        if kind == "template":
            hosts, paired = template_hosts(data, ref)
            item.params = {"template": ref, "name": finding["evidence"].get("template", ""),
                           "hosts": hosts, "paired": paired}  # fmt: skip
        if finding["fixId"] in XUI_INBOUND_FIXES:
            item.params = {"inbounds": list(finding["evidence"].get("inbounds") or [])}
            if finding["evidence"].get("chrome"):
                item.params["chrome"] = True
        items[key] = item
    elif RISK_RANK[finding["risk"]] < RISK_RANK[item.risk]:
        item.risk = finding["risk"]
    if finding["checkId"] not in item.checks:
        item.checks.append(finding["checkId"])
    inbound = finding["evidence"].get("inbound")
    if "inbounds" in item.params and inbound and inbound not in item.params["inbounds"]:
        item.params["inbounds"].append(inbound)


def edge_paths(data: CheckInput, node) -> list[str]:
    """Paths of the tunnel behind the CDN on this origin (§10.6)."""
    from kerberos.checks.rules import cdn_xhttp_hosts, xhttp_path

    if node is None:
        return []
    return list(dict.fromkeys(xhttp_path(inbound, host)
                              for inbound, host in cdn_xhttp_hosts(data, node)))  # fmt: skip


def template_hosts(data: CheckInput, template_uuid: str) -> tuple[list, list]:
    """Enabled hosts of the chosen nodes on a template; those whose node has a reserve."""
    from kerberos.checks.rules import host_template, reserves_of

    hosts, paired = [], []
    for node in data.nodes:
        has_reserve = bool(reserves_of(data, node))
        for host in data.snapshot.node_hosts(node.node):
            if (host.is_disabled or host.uuid in hosts
                    or host_template(data.snapshot, host) != template_uuid):  # fmt: skip
                continue
            hosts.append(host.uuid)
            if has_reserve:
                paired.append(host.uuid)
    return hosts, paired


def reserve_item(main: PlanItem, spare: PlanItem) -> PlanItem:
    """S7: the pair of a main and its reserve, applied after both got their domains."""
    return PlanItem("reserve", main.target, main.node_uuid, {"reserve": spare.node_uuid},
                    "medium", ["reserve.missing"], selected=True)  # fmt: skip


def site_layouts_in_use(data: CheckInput) -> set:
    return {s.get("template") for n in data.nodes for s in n.sites.values() if s}


def free_site_seed(used: set, rng: random.Random) -> int:
    """A random stub site whose markup no other node shows (site.same_template).

    The site is built from the seed alone, so its structure is known before
    the domain is typed in S7.
    """
    from kerberos.agent import SITE_SEEDS, site_html, template_hash

    seed = rng.randrange(SITE_SEEDS)
    for _ in range(64):
        layout = template_hash(site_html(seed, "example.com"))
        if layout not in used:
            used.add(layout)
            return seed
        seed = rng.randrange(SITE_SEEDS)
    return seed


def self_steal_blocker(data: CheckInput, node) -> Optional[str]:
    """§10.4 conditions; the reason text keys are plan.blocked.<reason>."""
    if node is None or not node.node.is_connected:
        return "node_offline"
    # A shared profile, or none, no longer stops it: the node gets its own (K24), unless it
    # runs inbounds there that the template does not replace.
    if data.snapshot.kind != "3x-ui" and other_inbounds(data.snapshot, node.node):
        return "shared_other"
    listening = (node.facts or {}).get("listening", [])
    if any(s["port"] == 80 and s["proto"] == "tcp" and s.get("process") != "nginx"
           for s in listening):  # fmt: skip
        return "port80_busy"
    # The domain's certificate renews through nginx, which this hook stops (§10.4, K17).
    if ((node.facts or {}).get("certbot") or {}).get("stopsNginx"):
        return "certbot_hook"
    # A renewal on :80 that KERBEROS cannot move to nginx would stop renewing (§10.4, K16).
    if any(r.get("blocked") for r in (node.facts or {}).get("acme") or []):
        return "acme_standalone"
    # The port Reality answers on: 443, or a 3x-ui inbound's own (K38).
    port = reality_port(data.snapshot, node.node)
    held = [s for s in listening if s["port"] == port and s["proto"] == "tcp"]
    xray = any(is_xray(s.get("process")) for s in held) or xui_port(data, node, port)
    if held and not xray:
        return "port443"
    return None


def xui_domain(data: CheckInput) -> Optional[str]:
    """K31: a domain the 3x-ui server has already: the panel's, or the name its Reality
    shows first, when it resolves to the server's IPv4 (§7.6)."""
    from kerberos.checks import is_ip

    node = data.nodes[0] if data.nodes else None
    ip = node.ipv4 if node else None
    if not ip or data.snapshot.kind != "3x-ui":
        return None
    names = [data.snapshot.panel_domain or ""]
    # K38: the domain of the panel's certificate, when webDomain is empty (the installer).
    names.append(str((data.snapshot.panel_info or {}).get("certDomain") or ""))
    names += [h.sni for h in data.snapshot.hosts if not h.is_disabled and h.sni]
    for name in names:
        name = name.lower().rstrip(".")
        if name and not is_ip(name) and data.resolves_to(name, [ip]):
            return name
    return None


def own_params(data: CheckInput, node, names: set) -> dict:
    """K24: the node's own profile when it has none or shares one, the shared one's name,
    the tags that block it, and where its new inbounds go (§10.4)."""
    snapshot = data.snapshot
    params: dict = squad_params(snapshot, node.node)
    others = other_inbounds(snapshot, node.node)
    if others:
        params["otherInbounds"] = others
    if needs_own(snapshot, node.node):
        name = profile_name(node.node.name, names)
        names.add(name)
        shared = snapshot.node_profile(node.node)
        params["ownProfile"] = name
        params["sharedProfile"] = shared.name if shared else None
    return params


def is_xray(process) -> bool:
    """Xray as `ss` names it: xray, rw-core in remnanode, xray-linux-amd6 of 3x-ui (15 chars)."""
    name = str(process or "")
    return name == "rw-core" or name.startswith("xray")


def xui_port(data: CheckInput, node, port: int) -> bool:
    """3x-ui (§7.6): a port of a running inbound is Xray's, whatever its binary is called."""
    if data.snapshot.kind != "3x-ui":
        return False
    return any(not h.is_disabled and h.port == port for h in data.snapshot.node_hosts(node.node))


def follow_admin_key(items: list[PlanItem]) -> None:
    """The admin key goes with ssh.key_only and ssh.panel_only (K28): it is marked when
    one of them is, and only then."""
    by_target = {}
    for item in items:
        by_target.setdefault(item.target, {})[item.fix_id] = item
    for fixes in by_target.values():
        admin = fixes.get("access.admin_keys")
        needing = [fixes[f] for f in ("ssh.key_only", "ssh.panel_only") if f in fixes]
        if admin and needing:
            admin.selected = any(item.selected for item in needing)


def follow_xui_domain(items: list[PlanItem]) -> None:
    """K31, S7: the 3x-ui panel moves to the domain «Свой домен» gives the server, once its
    DNS matches; otherwise to the domain the server had already (or to none)."""
    hide = next((i for i in items if i.fix_id == "xui.panel_hide"), None)
    if hide is None:
        return
    steal = next((i for i in items if i.fix_id == "self_steal"), None)
    if steal is not None and steal.selected and steal.params.get("dns") == "ok":
        hide.params["domain"] = steal.params.get("domain")
    else:
        hide.params["domain"] = hide.params.get("knownDomain")
    if idle_panel(hide):
        hide.blocked, hide.selected = "need_domain", False
    elif hide.blocked == "need_domain":
        hide.blocked, hide.selected = None, True


def reserve_domain_row(items: list[PlanItem], item: PlanItem) -> Optional[PlanItem]:
    """K50: the row of «Свой домен» of the new reserve server `xui.reserve` sets up."""
    node = (item.params.get("newServer") or {}).get("node")
    return next((i for i in items if i.fix_id == "self_steal" and node
                 and i.node_uuid == node), None)  # fmt: skip


def reserve_ready(row: Optional[PlanItem]) -> bool:
    """The reserve's own domain can go: marked, not blocked, its DNS matching."""
    return (row is not None and row.selected and row.blocked is None
            and bool(row.params.get("domain")) and row.params.get("dns") == "ok")  # fmt: skip


def follow_xui_reserve(items: list[PlanItem]) -> None:
    """K50: a new reserve server goes only with its own domain. `xui.reserve` follows the
    row of «Свой домен» of that server: it waits, unmarked, until the domain's DNS matches,
    and is marked once it does; its `newServer` names the domain for the screens."""
    for item in items:
        server = item.params.get("newServer") if item.fix_id == "xui.reserve" else None
        if not server:
            continue
        row = reserve_domain_row(items, item)
        before = server.get("domain")
        server["domain"] = row.params["domain"] if row is not None and reserve_ready(row) else None
        if server["domain"] is None:
            item.selected = False
        elif before is None and item.blocked is None:
            item.selected = True


def idle_panel(hide: PlanItem) -> bool:
    """The panel row with nothing to do: no new port, its secret path in place, no domain."""
    params = hide.params
    return not (params.get("port") or params.get("movesPath", True) or params.get("domain"))
