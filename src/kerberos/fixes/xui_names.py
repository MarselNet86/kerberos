"""Names of the 3x-ui reserve in the subscription and its probe (tech.md §7.6 «Имена в
подписке», K47).

Happ lists the JSON subscription of 3x-ui as the panel builds it (internal/sub/json_service.go):
a config per inbound, named by the remark template, and one per balancer, named by its
remark. The template of 3x-ui v3.5+ is `{{INBOUND}}-{{EMAIL}}|…`, so the main showed as
«conf-1-<email>» next to «KERBEROS резерв» and «KERBEROS авто». The owner wants «KERBEROS
основной», «KERBEROS резерв», «KERBEROS авто»: the main inbounds under the balancer of
KERBEROS get that name, and the default template drops the email (as v3.4's default had it).

The probe of the balancer is the one of the owner's Remnawave template SE-auto (sampling 1,
a timeout of 10 s, HEAD) with the interval and the address of this panel (K26). The strategy
stays leastLoad: with `random` 3x-ui writes neither a probe nor a fallback into the config
(buildBalancerConfig), and the client would never switch.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Optional

from kerberos.fixes import subscription
from kerberos.fixes.panel_changes import diff_text
from kerberos.fixes.xui_subscription import same

FIX = "xui.sub_names"
NAME = "KERBEROS основной"
PREFIX = "KERBEROS"  # a name of KERBEROS already, or one the person gave in its spirit: kept
BALANCER = "KERBEROS авто"
TEMPLATE_DEFAULT = "{{INBOUND}}-{{EMAIL}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}D"  # v3.5+
TEMPLATE = "{{INBOUND}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}D"  # the default of v3.4
PROBE = {"sampling": 1, "timeout": "10s", "httpMethod": "HEAD"}  # the owner's SE-auto
KEYS = ("remarkTemplate", "subJsonObservatory")


def own_balancer(balancers: Optional[list], here: set, there: set) -> Optional[dict]:
    """The balancer KERBEROS made: «KERBEROS авто», on, joining a main inbound of this server
    and an inbound of another node."""
    for row in balancers or []:
        ids = set(row["inboundIds"])
        if row["enabled"] and row["remark"] == BALANCER and ids & here and ids & there:
            return row
    return None


def probe_value(text: Any, fresh: dict) -> Optional[str]:
    """What `subJsonObservatory` gets; None: it stays. An empty one gets a probe of this
    panel; one KERBEROS wrote before K47 ({destination, interval} of the K26 sets) keeps
    them and gets the fields of SE-auto; any other is the person's own."""
    text = str(text or "").strip()
    if not text:
        return json.dumps({**fresh, **PROBE})
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    if not isinstance(parsed, dict) or set(parsed) != {"destination", "interval"}:
        return None
    if subscription.probe_of({"burstObservatory": {"pingConfig": parsed}}) is None:
        return None
    return json.dumps({**parsed, **PROBE})


def settings_changes(view: dict, fresh: dict) -> dict:
    """The template without the email when it is 3x-ui's own default; the probe."""
    changes: dict = {}
    if "remarkTemplate" in view and str(view.get("remarkTemplate") or "") == TEMPLATE_DEFAULT:
        changes["remarkTemplate"] = TEMPLATE
    if "subJsonObservatory" in view:
        value = probe_value(view.get("subJsonObservatory"), fresh)
        if value is not None:
            changes["subJsonObservatory"] = value
    return changes


def renames(here: list[dict], balancer: dict) -> dict:
    """{id: new remark} of the main inbounds under the balancer, in its order: «KERBEROS
    основной», then «… 2»; a name that starts with KERBEROS stays."""
    ids = balancer["inboundIds"]
    mains = sorted((i for i in here if i["id"] in ids), key=lambda i: ids.index(i["id"]))
    taken = {i["remark"] for i in mains}
    found: dict = {}
    for item in mains:
        if item["remark"].startswith(PREFIX):
            continue
        n, name = 1, NAME
        while name in taken:
            n += 1
            name = f"{NAME} {n}"
        taken.add(name)
        found[item["id"]] = name
    return found


def summary(here: list[dict], there: list[dict], balancers: Optional[list],
            view: Optional[dict]) -> Optional[dict]:  # fmt: skip
    """What the check needs; None: no balancer of KERBEROS. `off`: what makes the finding
    (the template, the probe); the name of the main alone does not: the person may have
    named it back."""
    row = own_balancer(balancers, {i["id"] for i in here}, {i["id"] for i in there})
    if row is None:
        return None
    changes = settings_changes(view or {}, {"destination": "", "interval": ""})
    off = [part for key, part in (("remarkTemplate", "template"),
                                  ("subJsonObservatory", "probe")) if key in changes]  # fmt: skip
    return {"balancer": row["id"], "off": off, "renames": len(renames(here, row)),
            "writable": view is not None}  # fmt: skip


# -- writing and its way back ---------------------------------------------------------
def put_names(client: Any, record: dict, save: Callable[[], None], names: dict,
              items: list[dict]) -> None:  # fmt: skip
    """New remarks; the old ones go into `record` first: a write cut short is undone."""
    by_id = {i["id"]: i for i in items}
    record["inbounds"] = {str(i): by_id[i]["remark"] for i in names}
    record["written"] = {str(i): name for i, name in names.items()}
    save()
    for ident, name in names.items():
        client.update_inbound_fields(ident, {"remark": name})


def names_match(client: Any, record: dict) -> bool:
    written = record.get("written") or {}
    if not written:
        return True
    items = {i["id"]: i for i in client.inbounds()}
    return all(int(i) in items and items[int(i)]["remark"] == name for i, name in written.items())


def restore_names(client: Any, record: dict,
                  ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """The old remarks back; one renamed again since is asked about."""
    old, written = record.get("inbounds") or {}, record.get("written") or {}
    if not old:
        return None
    items = {i["id"]: i for i in client.inbounds()}
    todo, mine, now = {}, {}, {}
    for ident, remark in old.items():
        item = items.get(int(ident))
        if item is None or item["remark"] == remark:
            continue  # deleted since, or back already
        if item["remark"] != written.get(ident):
            mine[ident], now[ident] = written.get(ident), item["remark"]
        todo[ident] = remark
    if now and (ask is None or not ask(diff_text(mine, now))):
        return "changed_in_panel"
    for ident, remark in todo.items():
        client.update_inbound_fields(int(ident), {"remark": remark})
    return None


def write(client: Any, change: dict, save: Callable[[], None], fresh: dict) -> Optional[str]:
    """The names and the settings, each journalled before it is written. None: written;
    else why nothing was."""
    from kerberos.panel.xui import SettingsTooOld

    try:
        view = client.settings()
    except SettingsTooOld:
        return "xui_settings_old"
    here, there = client.inbounds(), client.node_inbounds()
    row = own_balancer(client.balancers(), {i["id"] for i in here}, {i["id"] for i in there})
    if row is None:
        return "changed_in_panel"
    details = change["details"]
    change["params"]["balancer"] = row["id"]
    settings = settings_changes(view, fresh)
    details["old"] = {key: view.get(key) for key in settings}
    details["settings"] = settings
    put_names(client, details, save, renames(here, row), here)
    if settings:
        client.update_settings(settings)
        client.restart_panel()
    return None


def matches(client: Any, change: dict) -> bool:
    details = change["details"]
    written = details.get("settings") or {}
    return names_match(client, details) and (not written or same(written, client.settings()))


def undo(client: Any, change: dict,
         ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """The old names, template and probe; edited since: diff and question."""
    from kerberos.panel.xui import SettingsTooOld

    details = change["details"]
    refusal = restore_names(client, details, ask)
    if refusal:
        return refusal
    old, written = details.get("old") or {}, details.get("settings") or {}
    if not old:
        return None
    try:
        view = client.settings()
    except SettingsTooOld:
        return "xui_settings_old"
    now = {key: view.get(key) for key in old}
    if same(old, now):
        return None
    if not same(written, now) and (ask is None or not ask(diff_text(written, now))):
        return "changed_in_panel"
    client.update_settings(old)
    client.restart_panel()
    return None
