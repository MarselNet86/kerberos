"""The Xray template of a 3x-ui server (tech.md §7.6 «Шаблон Xray», K35).

3x-ui builds the server's Xray config from a template and its inbounds. KERBEROS puts in
what its profile (templates/profile.json, §10.9) has beyond the inbounds and the template
lacks: the counting outbounds `ru` and `ipcheck` with their rules, the outbound counters
3x-ui needs to show their traffic, the profile's DNS where the template has none, and the
block of private addresses and torrents where it is gone. What the person has stays: their
outbounds, rules and DNS; an outbound `ru` of theirs that is not `freedom` gets no rules.

The template may hold keys of outbounds (WARP, WireGuard): as read it goes to a 0600
snapshot, and the change keeps only what KERBEROS added. Rollback takes away only that,
and never an outbound a rule of the person still points at: Xray would not start.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any, Callable, Optional

from kerberos import templates
from kerberos.fixes.panel_changes import diff_text, save_snapshot

FIX = "xui.xray_template"
BLOCK_CHECK = "xui.xray_block"
STATS_CHECK = "xui.xray_stats"
COUNTING = ("ru", "ipcheck")  # outbounds of the owner's fleet that only count (v42)
COUNTERS = ("statsOutboundUplink", "statsOutboundDownlink")
PRIVATE = "geoip:private"
TORRENT = "bittorrent"
API = "api"
BLOCKER = "blocked"  # the tag of 3x-ui's own blackhole
RESTARTS_SINCE = (3, 4)  # the write restarts Xray itself from here
VERSION = re.compile(r"^(\d+)\.(\d+)")
CHANGED = "изменён"  # an outbound edited since: its content is not shown (keys)


# -- reading a template ---------------------------------------------------------------
def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def outbounds_of(template: dict) -> list:
    value = template.get("outbounds")
    return value if isinstance(value, list) else []


def rules_of(template: dict) -> list:
    routing = template.get("routing")
    rules = routing.get("rules") if isinstance(routing, dict) else None
    return rules if isinstance(rules, list) else []


def rule_on(rule: Any) -> bool:
    """3x-ui's rule editor keeps an `enabled` switch; a rule switched off does nothing."""
    return isinstance(rule, dict) and rule.get("enabled", True) is not False


def outbound(template: dict, tag: str) -> Optional[dict]:
    return next((o for o in outbounds_of(template) if isinstance(o, dict) and o.get("tag") == tag),
                None)  # fmt: skip


def blackholes(template: dict) -> list[str]:
    found = [o for o in outbounds_of(template) if isinstance(o, dict) and o.get("tag")]
    return [str(o["tag"]) for o in found if o.get("protocol") == "blackhole"]


def routed(template: dict, tag: str) -> bool:
    return any(rule_on(r) and r.get("outboundTag") == tag for r in rules_of(template))


def blocks(template: dict) -> dict:
    """Are private addresses and torrents sent to a blackhole by a rule that is on."""
    holes = set(blackholes(template))
    result = {"private": False, "torrent": False}
    for rule in rules_of(template):
        if not rule_on(rule) or rule.get("outboundTag") not in holes:
            continue
        result["private"] = result["private"] or PRIVATE in _strings(rule.get("ip"))
        result["torrent"] = result["torrent"] or TORRENT in _strings(rule.get("protocol"))
    return result


def counting(template: dict) -> dict:
    """`ru` and `ipcheck` count what goes through them; an outbound of that tag the person
    made something else of is theirs and counts as there."""
    result = {}
    for tag in COUNTING:
        item = outbound(template, tag)
        theirs = item is not None and item.get("protocol") != "freedom"
        result[tag] = item is not None and (theirs or routed(template, tag))
    policy = template.get("policy")
    system = policy.get("system") if isinstance(policy, dict) else None
    result["counters"] = isinstance(system, dict) and all(system.get(k) is True for k in COUNTERS)
    return result


def summary(template: dict, writable: bool) -> dict:
    """What `panel_info` keeps of the template: flags only, nothing of its outbounds."""
    return {"blocks": blocks(template), "counting": counting(template), "writable": writable}


def unwrap(value: Any) -> Any:
    """The template under the `{"xraySetting": …}` wrappers old releases stored, as the
    panel itself takes them off (UnwrapXrayTemplateConfig)."""
    for _ in range(8):
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                return None
        if not isinstance(value, dict) or "xraySetting" not in value:
            return value
        if any(k in value for k in ("inbounds", "outbounds", "routing", "api", "dns", "log",
                                    "policy", "stats")):  # fmt: skip
            return value
        value = value["xraySetting"]
    return value


def restarts_itself(version: str) -> bool:
    """From v3.4 the write applies the template to the running Xray; an unknown release is
    restarted by KERBEROS (twice at worst: seconds of reconnecting)."""
    match = VERSION.match(version or "")
    return bool(match) and (int(match.group(1)), int(match.group(2))) >= RESTARTS_SINCE


# -- what KERBEROS adds ---------------------------------------------------------------
def profile_rule(profile: dict, test: Callable[[dict], bool]) -> list[dict]:
    return [copy.deepcopy(r) for r in rules_of(profile) if test(r)]


def merged(template: dict, profile: Optional[dict] = None) -> tuple[dict, dict]:
    """The template with the parts of the KERBEROS profile it lacks, and what was added.
    Pure; a template that already has them all comes back unchanged with nothing added."""
    profile = profile if profile is not None else templates.load(templates.PROFILE)
    new = copy.deepcopy(template)
    if not isinstance(new.get("outbounds"), list):
        new["outbounds"] = []
    if not isinstance(new.get("routing"), dict):
        new["routing"] = {}
    if not isinstance(new["routing"].get("rules"), list):
        new["routing"]["rules"] = []
    outbounds, rules = new["outbounds"], new["routing"]["rules"]
    added: dict = {"outbounds": [], "rules": [], "dns": None, "stats": None}
    direct = outbound(new, "direct")
    unrouted = set()
    for tag in COUNTING:
        item = outbound(new, tag)
        if item is None:
            item = {"tag": tag, "protocol": "freedom"}
            # 3x-ui's direct drops private addresses (finalRules, v3.12): ru goes the same way.
            if direct and direct.get("protocol") == "freedom" and direct.get("settings"):
                item["settings"] = copy.deepcopy(direct["settings"])
            outbounds.append(item)
            added["outbounds"].append(copy.deepcopy(item))
        if item.get("protocol") == "freedom" and not routed(new, tag):
            unrouted.add(tag)
    # In the profile's order: ipcheck before ru, or 2ip.ru and myip.ru would count as ru.
    for rule in profile_rule(profile, lambda r: r.get("outboundTag") in unrouted):
        rules.append(rule)
        added["rules"].append(copy.deepcopy(rule))
    have = blocks(new)
    missing = [k for k in ("private", "torrent") if not have[k]]
    if missing:
        holes = blackholes(new)
        if holes:
            hole = holes[0]
        else:
            taken = {o.get("tag") for o in outbounds if isinstance(o, dict)}
            hole = BLOCKER if BLOCKER not in taken else "kerberos-block"
            blocker = {"tag": hole, "protocol": "blackhole", "settings": {}}
            outbounds.append(blocker)
            added["outbounds"].append(copy.deepcopy(blocker))
        tests = {"private": lambda r: PRIVATE in _strings(r.get("ip")),
                 "torrent": lambda r: TORRENT in _strings(r.get("protocol"))}  # fmt: skip
        fresh = []
        for kind in missing:
            for rule in profile_rule(profile, tests[kind]):
                rule["outboundTag"] = hole
                fresh.append(rule)
        at = max((i + 1 for i, r in enumerate(rules)
                  if isinstance(r, dict) and r.get("outboundTag") == API), default=0)  # fmt: skip
        rules[at:at] = fresh
        added["rules"] += copy.deepcopy(fresh)
    if not isinstance(new.get("policy"), dict):
        new["policy"] = {}
    if not isinstance(new["policy"].get("system"), dict):
        new["policy"]["system"] = {}
    system = new["policy"]["system"]
    if any(system.get(k) is not True for k in COUNTERS):
        added["stats"] = {k: system.get(k) for k in COUNTERS}
        system.update({k: True for k in COUNTERS})
    if "dns" not in new and isinstance(profile.get("dns"), dict):
        new["dns"] = copy.deepcopy(profile["dns"])
        added["dns"] = copy.deepcopy(profile["dns"])
    return new, added


def nothing(added: dict) -> bool:
    return not (added.get("outbounds") or added.get("rules") or added.get("dns")
                or added.get("stats") is not None)  # fmt: skip


def reverted(current: dict, added: dict, force: bool = False) -> tuple[dict, dict, dict]:
    """The template without what KERBEROS added; `mine` and `now`: the added parts edited
    since, to show. With `force` (the person said yes) those go too. Pure."""
    new = copy.deepcopy(current)
    rules = rules_of(new)
    mine: dict = {}
    now: dict = {}
    for index, rule in enumerate(added.get("rules") or []):
        if rule in rules:
            rules.remove(rule)
        else:
            mine[f"rule {index + 1} → {rule.get('outboundTag')}"] = rule
            now[f"rule {index + 1} → {rule.get('outboundTag')}"] = None
    outbounds = outbounds_of(new)
    for item in added.get("outbounds") or []:
        tag = item.get("tag")
        there = outbound(new, tag)
        if there is None:
            continue  # taken away since
        if there != item:
            mine[f"outbound {tag}"], now[f"outbound {tag}"] = "KERBEROS", CHANGED
            if not force:
                continue
        if any(isinstance(r, dict) and r.get("outboundTag") == tag for r in rules):
            continue  # a rule of the person points here: without it Xray would not start
        outbounds.remove(there)
    stats = added.get("stats")
    if stats is not None:
        policy = new.get("policy")
        system = policy.get("system") if isinstance(policy, dict) else None
        if isinstance(system, dict):
            edited = any(system.get(k) is not True for k in COUNTERS)
            if edited:
                mine["counters"] = {k: True for k in COUNTERS}
                now["counters"] = {k: system.get(k) for k in COUNTERS}
            if not edited or force:
                for key, value in stats.items():
                    if value is None:
                        system.pop(key, None)
                    else:
                        system[key] = value
    if added.get("dns") is not None and "dns" in new:
        if new["dns"] != added["dns"]:
            mine["dns"], now["dns"] = added["dns"], new["dns"]
        if new["dns"] == added["dns"] or force:
            del new["dns"]
    return new, mine, now


# -- the change -----------------------------------------------------------------------
def write(client: Any, change: dict, store: Any, run_id: str, save: Callable[[], None],
          restart: bool) -> None:  # fmt: skip
    """Read, add, write; the template as read goes to its snapshot first, so a write cut
    short can be undone. `restart`: the panel does not restart Xray on a write itself."""
    read = client.xray_template()
    new, added = merged(read["template"])
    change["details"] = {"added": added, "restart": restart}
    if nothing(added):
        save()  # done meanwhile: nothing to write
        return
    change["before"] = save_snapshot(store, run_id, f"xui-xray-{change['changeId'][:8]}",
                                     read["template"])  # fmt: skip
    save()
    client.update_xray_template(new, read["testUrl"])
    if restart:
        client.restart_xray()


def matches(client: Any) -> bool:
    """The recheck: private addresses and torrents blocked, ru and ipcheck counted."""
    template = client.xray_template()["template"]
    have, count = blocks(template), counting(template)
    return all(have.values()) and all(count.values())


def undo(client: Any, change: dict,
         ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """Only what KERBEROS added, and only as it wrote it; what was edited since is shown
    and goes with a yes."""
    details = change["details"]
    added = details.get("added") or {}
    if nothing(added):
        return None  # nothing was written
    read = client.xray_template()
    forced, _, _ = reverted(read["template"], added, force=True)
    if forced == read["template"]:
        return None  # never written, or back already
    new, mine, now = reverted(read["template"], added)
    if mine:
        if ask is None or not ask(diff_text(mine, now)):
            return "changed_in_panel"
        new = forced
    client.update_xray_template(new, read["testUrl"])
    if details.get("restart"):
        client.restart_xray()
    return None
