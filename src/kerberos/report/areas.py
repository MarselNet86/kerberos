"""Areas: the same groups of measures on S6, the plan, consent and S9 (tech.md §6, K23).

The model keeps its topics of §10.2; areas only group what the screens show, in the
words of a person who is not an administrator. The plan (S7) splits two areas
further: the new SSH port and the way into the panel are the person's own choice and
get rows of their own, unmarked by default.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Optional

from kerberos.copy import TEXT, t

AREAS = ("domain", "access", "scanners", "cdn", "server", "subscription", "watch")

FIX_AREA = {
    # Own domain: every step of self-steal, the 3x-ui variant and the reserve pair.
    "self_steal": "domain",
    "self_steal.site": "domain",
    "node.letsencrypt_mount": "domain",
    "self_steal.own_profile": "domain",
    "self_steal.profile": "domain",
    "self_steal.node": "domain",
    "self_steal.squads": "domain",
    "self_steal.hosts": "domain",
    "xui.reality": "domain",
    "reserve": "domain",
    "xui.reserve": "domain",  # K37: the reserve of 3x-ui, a balancer of the subscription
    "xui.sub_names": "domain",  # K47: its names and probe
    "xui.sub_json_ua": "domain",  # K54: its configs for Incy too
    "reality.own_names": "domain",  # K50: foreign names out of Reality
    "access.admin_keys": "access",
    "ssh.key_only": "access",
    "fail2ban.sshd": "access",
    "hostkeys.regenerate": "access",
    "ssh.port": "access",
    "ssh.panel_only": "access",
    "mptcp.guard": "scanners",
    "node_api.panel_only": "scanners",
    "ports.drop": "scanners",
    "panel.portal": "scanners",
    "xui.panel_hide": "scanners",
    "xui.reality_port": "scanners",  # K46: Reality on 443
    "cdn.edge_only": "cdn",
    "xhttp.padding": "cdn",
    "xhttp.uplink_get": "cdn",
    "xui.padding": "cdn",
    "sub.template": "subscription",
    "sub.templates": "subscription",
    "sub.ping_type": "subscription",
    "host.fingerprint": "subscription",
    "xui.links_domain": "subscription",
    "xui.fingerprint": "subscription",
    "xui.sub_routing": "subscription",
    "xui.ping_type": "subscription",
    "xui.sub_json": "subscription",
    "xui.xray_template": "server",  # K35: the Xray template of 3x-ui
    "watch.install": "watch",
}

# Rows of the block «KERBEROS сделает сам» in S7, in this order. Own domain is not
# among them: it has a block of its own, a row a node, where the domain is typed.
PLAN_GROUPS = ("access", "ssh_port", "ssh_panel", "scanners", "panel_login", "cdn",
               "server", "reserve", "subscription", "watch")  # fmt: skip
OWN_GROUP = {"ssh.port": "ssh_port", "ssh.panel_only": "ssh_panel", "panel.portal": "panel_login",
             "xui.panel_hide": "panel_login", "xui.reserve": "reserve",
             "xui.sub_names": "reserve", "xui.sub_json_ua": "reserve"}  # fmt: skip


def area_of(fix_id: Optional[str]) -> str:
    return FIX_AREA.get(fix_id or "", "other")


def plan_group(fix_id: str) -> str:
    return OWN_GROUP.get(fix_id) or area_of(fix_id)


def area_order(area: str) -> int:
    return AREAS.index(area) if area in AREAS else len(AREAS)


def area_title(area: str) -> str:
    return t(f"area.{area}") if f"area.{area}" in TEXT else t("area.other")


def variant(fix_id: str, params: Optional[dict]) -> str:
    """K31: the 3x-ui panel says when it moves to the server's domain too."""
    params = params or {}
    if fix_id == "xui.panel_hide" and params.get("domain"):
        return ".domain" if params.get("port") else ".domain_only"
    return ""


def label_key(fix_id: str, params: Optional[dict] = None) -> str:
    return f"fix.{fix_id}.label{variant(fix_id, params)}"


def fix_short(fix_id: str, params: Optional[dict] = None) -> str:
    """A measure in a few words, for a line that lists several (fix.<id>.short)."""
    key = f"fix.{fix_id}.short{variant(fix_id, params)}"
    return TEXT[key] if key in TEXT else fix_id


# Flags of a finding's evidence that pick words of their own (`<key>.<flag>`): foreign
# names next to the own domain (K50), Chrome's fingerprint (K52).
EVIDENCE_VARIANTS = ("foreign", "chrome")


def check_short(check_id: str, title: str = "", evidence: Optional[dict] = None) -> str:
    """What is wrong in a few words (check.<id>.short); the title as the fallback."""
    key = f"check.{check_id}.short"
    for flag in EVIDENCE_VARIANTS:
        if (evidence or {}).get(flag) and f"{key}.{flag}" in TEXT:
            return TEXT[f"{key}.{flag}"]
    if key in TEXT:
        return TEXT[key]
    return title[:1].lower() + title[1:] if title else check_id


def joined(parts: Iterable[str], most: int = 0) -> str:
    """Distinct parts in their first order, comma separated; with `most`, the first
    `most` of them and how many more."""
    distinct = list(dict.fromkeys(p for p in parts if p))
    if most and len(distinct) > most:
        return ", ".join(distinct[:most]) + " " + t("where.more", n=len(distinct) - most)
    return ", ".join(distinct)


def where(names: Iterable[str], others: Iterable[str] = (), most: int = 3) -> str:
    """Who a line is about: up to `most` node names, else their number; then the rest
    (the panel, hosts, templates) by name."""
    nodes = list(dict.fromkeys(n for n in names if n))
    rest = list(dict.fromkeys(o for o in others if o))
    parts = [", ".join(nodes) if len(nodes) <= most else t("where.nodes", n=len(nodes))]
    parts = [p for p in parts if p] + rest[:most]
    more = f" {t('where.more', n=len(rest) - most)}" if len(rest) > most else ""
    return ", ".join(parts) + more
