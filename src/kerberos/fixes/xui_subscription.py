"""The subscription of 3x-ui, written by KERBEROS (tech.md §7.6 «Подписка», K33).

Changes of the panel's own settings, through its API (§7.6 «Настройки», v3.2+):
- xui.sub_routing: Happ's routing on with the KERBEROS profile, Russian sites directly; from
  v3.5 Incy's too, when the person has no Incy profile of their own;
- xui.ping_type (v3.8+): the Happ headers on (`subHappAutoDetect`) with Ping-Type
  proxy-head: Happ measures the delay with a HEAD through the tunnel, not by pinging the IP;
- xui.sub_json (K35): the same profile as Xray rules in `subJsonRules` of the JSON
  subscription, after the person's own rules;
- xui.sub_json_ua (K54): under the balancer of KERBEROS, the regex of the User-Agents that
  get the JSON subscription matches Incy too (`INCY/<version>/<platform>`), not Happ alone:
  Incy then gets the full configs and «🔄 Авто», not bare links.

K49: both carry the full client config of the templates of §10.9 (fixes/xui_routing.py): the
Happ and Incy profile «KERBEROS ROUTING» with the full lists, `subJsonRules` with the 16 full
rules and, from v3.8, `subJsonDns` with the DNS of the template. The own domains are those of
this server and its reserve (PanelFixes.xui_domains).

With the Happ headers on and the routing off, 3x-ui sends every Happ client
«Routing-Enable: 0» (internal/sub/controller.go, ApplyCommonHeaders), and Happ switches off
the routing a person turned on in the app. So the ping type goes only with the routing on, and
the routing goes back off only while the headers are as they were.

The subscription server reads these settings when it starts (internal/sub/sub.go): a write
counts after the panel restarts, which it does itself (restartPanel). The keys hold no
secrets: what was there goes into the change, and a 0600 snapshot keeps it too.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any, Callable, Optional

from kerberos.fixes.panel_changes import diff_text
from kerberos.fixes.xui_routing import (
    is_kerberos,
    merged_rules,
    parse_json_rules,
    parse_routing,
    truthy,
    wanted_dns,
    written_link,
)

ROUTING = "xui.sub_routing"
PING = "xui.ping_type"
SUB_JSON = "xui.sub_json"  # K35: the rules of the JSON subscription
UA = "xui.sub_json_ua"  # K54: the JSON subscription for Incy too, under a reserve
FIXES = (ROUTING, PING, SUB_JSON, UA)
KEYS = ("subEnableRouting", "subRoutingRules", "subIncyEnableRouting", "subIncyRoutingRules",
        "subHappAutoDetect", "subHappPingType", "subJsonEnable", "subJsonRules",
        "subJsonRoutingRules", "subJsonDns")  # fmt: skip
# K49: the reverse proxy URI of the subscription (v3.4+), read, never written: set, the Happ
# profile goes short (xui_routing.short_reason).
PROXY_URI = "subURI"
# HEAD through the tunnel, as Remnawave's sub.ping_type writes; the panel offers proxy,
# proxy-head, tcp and icmp (frontend HappSettingsContent.tsx), and sends http as proxy.
PING_TYPE = "proxy-head"
ROUTING_OFF = "xui_routing_off"  # the ping type would switch Happ's routing off
SETTINGS_SINCE = (3, 2)  # the read hides the secrets from here (§7.6 «Настройки»)
VERSION = re.compile(r"^(\d+)\.(\d+)")


def may_read(version: str) -> bool:
    """The settings are read through the API only where the read hides the secrets; an
    unknown version is asked, and the read itself tells (SettingsTooOld)."""
    match = VERSION.match(version or "")
    return not match or (int(match.group(1)), int(match.group(2))) >= SETTINGS_SINCE


def own_profile(routing: dict) -> bool:
    """The person keeps a routing profile of their own there: replacing it is their call.
    KERBEROS's own of before K36 is not theirs: it is brought up to date (K36)."""
    text = str(routing.get("rules") or "").strip()
    return bool(text) and not is_kerberos(parse_routing(text))


def wanted(fix_id: str, view: dict,
           domains: Sequence[str] = ()) -> tuple[dict, Optional[str]]:  # fmt: skip
    """What the change writes, read against the settings as they are now; or why it does not
    (nothing is written then). `domains`: the own domains of this server and its reserve."""
    if fix_id == ROUTING:
        if "subEnableRouting" not in view:
            return {}, "xui_settings_old"
        link = written_link(domains, proxied(view))
        changes: dict = {"subEnableRouting": True, "subRoutingRules": link}
        # Incy takes a routing link of any scheme (#6062 of 3x-ui); one of its own stays,
        # and one KERBEROS wrote (any version) gets the new link, switched on or off as it is.
        incy = str(view.get("subIncyRoutingRules") or "").strip()
        if "subIncyRoutingRules" in view and not incy:
            changes.update(subIncyEnableRouting=True, subIncyRoutingRules=link)
        elif incy and incy != link and is_kerberos(parse_routing(incy)):
            changes["subIncyRoutingRules"] = link
        return changes, None
    if fix_id == SUB_JSON:
        if "subJsonRules" not in view:
            return {}, "xui_settings_old"
        rules = parse_json_rules(str(view.get("subJsonRules") or ""))
        own_profile = str(view.get("subJsonRoutingRules") or "").strip()
        if not truthy(view.get("subJsonEnable")) or own_profile or rules is None:
            return {}, "changed_in_panel"  # switched off, or the person's own routing now
        # The person's rules first: their choice wins; the full rules of KERBEROS after
        # them, once, in place of any KERBEROS wrote before (K49).
        new = merged_rules(rules, domains)
        changes = {"subJsonRules": json.dumps(new, ensure_ascii=False)}
        if "subJsonDns" in view:  # v3.8+: the DNS of the template, unless the person's own
            dns = wanted_dns(str(view.get("subJsonDns") or ""), domains)
            if dns is not None:
                changes["subJsonDns"] = dns
        return changes, None
    if fix_id == UA:
        from kerberos.fixes.xui_reserve import wanted_regex

        if "subJsonUserAgentRegex" not in view:
            return {}, "xui_settings_old"
        if not (truthy(view.get("subJsonEnable")) and truthy(view.get("subJsonAutoDetect"))):
            return {}, "changed_in_panel"  # the JSON subscription is off on the plain URL now
        regex = wanted_regex(str(view.get("subJsonUserAgentRegex") or ""))
        if regex is None:
            return {}, "changed_in_panel"  # matched Incy since the plan: nothing to write
        return {"subJsonUserAgentRegex": regex}, None
    if "subHappPingType" not in view:
        return {}, "xui_settings_old"
    if not truthy(view.get("subEnableRouting")):
        return {}, ROUTING_OFF
    return {"subHappAutoDetect": True, "subHappPingType": PING_TYPE}, None


def proxied(view: dict) -> bool:
    """The subscription is served behind a reverse proxy (`subURI` set)."""
    return bool(str(view.get(PROXY_URI) or "").strip())


def norm(value: Any) -> str:
    """Settings compare as the panel stores them: "true", "proxy-head", ""."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def same(a: dict, b: dict) -> bool:
    return {k: norm(v) for k, v in a.items()} == {k: norm(b.get(k)) for k in a}


def write(client: Any, change: dict, save: Callable[[], None],
          snapshot: Callable[[dict], None],
          domains: Sequence[str] = ()) -> Optional[str]:  # fmt: skip
    """Read, journal the old values, write, restart. None: written; else the code of why
    nothing was. The old values go first: a write cut short is undone from them."""
    from kerberos.panel.xui import SettingsTooOld

    try:
        view = client.settings()
    except SettingsTooOld:
        return "xui_settings_old"
    changes, refusal = wanted(change["fixId"], view, domains)
    if refusal:
        return refusal
    old = {key: view.get(key) for key in changes}
    change["details"] = {"old": old, "written": changes,
                         "autoDetect": truthy(view.get("subHappAutoDetect"))}  # fmt: skip
    snapshot(old)
    save()
    client.update_settings(changes)
    client.restart_panel()
    return None


def matches(client: Any, change: dict) -> bool:
    """The recheck: the panel holds what KERBEROS wrote; the ping type with the routing on."""
    view = client.settings()
    written = change["details"].get("written") or {}
    if not written or not same(written, view):
        return False
    return change["fixId"] != PING or truthy(view.get("subEnableRouting"))


def undo(client: Any, change: dict,
         ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """The old values back and the panel restarted; values edited since are shown first."""
    from kerberos.panel.xui import SettingsTooOld

    details = change["details"]
    old, written = details.get("old") or {}, details.get("written") or {}
    if not old:
        return None  # nothing was written
    try:
        view = client.settings()
    except SettingsTooOld:
        return "xui_settings_old"
    now = {key: view.get(key) for key in old}
    if same(old, now):
        return None  # never written, or back already
    if not same(written, now) and (ask is None or not ask(diff_text(written, now))):
        return "changed_in_panel"
    headers_since = truthy(view.get("subHappAutoDetect")) and not details.get("autoDetect")
    if change["fixId"] == ROUTING and not truthy(old.get("subEnableRouting")) and headers_since:
        # The Happ headers came on after the routing: without the routing they would
        # switch it off on the phones. The ping type goes back first.
        return "xui_ping_on"
    client.update_settings(old)
    client.restart_panel()
    return None


# -- the plan (§6 S7) ---------------------------------------------------------------
def plan(items: dict, data: Any) -> None:
    """build_plan, once the defaults are marked: the person's own profile is theirs to
    replace (unmarked), the ping type waits for the routing, and the row says why the Happ
    profile goes short (K49)."""
    from kerberos.fixes.xui_routing import reserve_domains, short_reason

    info = data.snapshot.panel_info or {}
    routing_info = info.get("routing") or {}
    routing = items.get(("panel", ROUTING))
    if routing is not None:
        domains = [d for node in data.nodes for d in data.own_domains(node)]
        domains += [i.params["domain"] for i in items.values()
                    if i.fix_id == "self_steal" and i.params.get("domain")]  # fmt: skip
        domains += reserve_domains(info)
        short = short_reason(list(dict.fromkeys(domains)), bool(routing_info.get("proxied")))
        routing.params = {"own": own_profile(routing_info), "short": short}
        if routing.params["own"]:
            routing.selected = False
    ping = items.get(("panel", PING))
    if ping is not None:
        ping.params = {"needsRouting": not routing_info.get("enabled")}
    follow(list(items.values()))


def follow(items: list) -> None:
    """S7 and the start screen: with the routing off, the ping type runs only along with
    xui.sub_routing; unmarking that blocks it, marking it again brings it back marked."""
    ping = next((i for i in items if i.fix_id == PING), None)
    if ping is None or not ping.params.get("needsRouting"):
        return
    routing = next((i for i in items if i.fix_id == ROUTING), None)
    if routing is not None and routing.selected and routing.blocked is None:
        if ping.blocked == ROUTING_OFF:
            ping.blocked, ping.selected = None, True
    elif ping.blocked is None:
        ping.blocked, ping.selected = ROUTING_OFF, False
