"""Names of the 3x-ui reserve in the subscription and its probe (tech.md §7.6 «Имена в
подписке», K47, K48).

Happ lists the JSON subscription of 3x-ui as the panel builds it (internal/sub/json_service.go):
a config per inbound, named by the remark template, and one per balancer, named by its
remark. The template of 3x-ui v3.5+ is `{{INBOUND}}-{{EMAIL}}|…`, so the main showed as
«conf-1-<email>». K47 named them «KERBEROS основной», «KERBEROS резерв», «KERBEROS авто»;
the owner then wanted the country of each server instead (K48): «🇳🇱 Нидерланды (Основной)»,
«🇵🇱 Польша (Резерв)», «🔄 Авто». 3x-ui keeps no country of a server, so it comes from whois
(Team Cymru), with the person's consent only; without it the names go bare: «Основной»,
«Резерв». The default template of names drops the email (as v3.4's default had it).

A name the person gave stays: one KERBEROS wrote and the person changed since (the journal
tells), a main named in the spirit of KERBEROS before K47 ever touched it, an inbound of the
person's own on the reserve. A country KERBEROS cannot learn this time never strips the one
it wrote before.

The probe of the balancer is the one of the owner's Remnawave template SE-auto (sampling 1,
a timeout of 10 s, HEAD) with the interval and the address of this panel (K26). The strategy
stays leastLoad: with `random` 3x-ui writes neither a probe nor a fallback into the config
(buildBalancerConfig), and the client would never switch.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Callable, Optional

from kerberos.copy import country_name, t
from kerberos.fixes import subscription
from kerberos.fixes.own_profile import flag
from kerberos.fixes.panel_changes import diff_text
from kerberos.fixes.xui_subscription import same

FIX = "xui.sub_names"
OLD_BALANCER = "KERBEROS авто"  # K47
TEMPLATE_DEFAULT = "{{INBOUND}}-{{EMAIL}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}D"  # v3.5+
TEMPLATE = "{{INBOUND}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}D"  # the default of v3.4
PROBE = {"sampling": 1, "timeout": "10s", "httpMethod": "HEAD"}  # the owner's SE-auto
KEYS = ("remarkTemplate", "subJsonObservatory")
OLD_NAME = re.compile(r"^KERBEROS (основной|резерв)(?: \d+)?$")  # K39–K47
ROLE_WORDS = {"main": "names.main", "reserve": "names.reserve"}


def balancer_name() -> str:
    return t("names.auto")


def word(role: str, number: int) -> str:
    return t(ROLE_WORDS[role]) + (f" {number}" if number > 1 else "")


def role_name(role: str, number: int, country: str) -> str:
    """«🇳🇱 Нидерланды (Основной)», «Основной 2» without a country."""
    sign = flag(country)
    if not sign:
        return word(role, number)
    return f"{sign} {country_name(country)} ({word(role, number)})"


def _forms() -> tuple:
    roles = "|".join(re.escape(t(key)) for key in ROLE_WORDS.values())
    bare = re.compile(rf"^({roles})(?: \d+)?$")
    country = re.compile(rf"^[^()]+ \(({roles})(?: \d+)?\)$")
    return bare, country


def kerberos_name(remark: str) -> bool:
    """A name KERBEROS gives: K47's «KERBEROS основной», «Резерв 2», «🇳🇱 Нидерланды
    (Основной)»."""
    bare, country = _forms()
    return bool(OLD_NAME.match(remark) or bare.match(remark) or country.match(remark))


def reserve_name(remark: str) -> bool:
    """The reserve inbound KERBEROS made (K39) carries a reserve name of KERBEROS (K46)."""
    if remark.startswith("KERBEROS "):
        return remark.startswith("KERBEROS резерв")
    bare, country = _forms()
    found = bare.match(remark) or country.match(remark)
    return bool(found) and found.group(1) == t("names.reserve")


def own_balancer(balancers: Optional[list], here: set, there: set,
                 own: Any = ()) -> Optional[dict]:  # fmt: skip
    """The balancer KERBEROS made: one the journal names (`own`), or one under a name of
    KERBEROS; on, joining a main inbound of this server and an inbound of another node."""
    names = {OLD_BALANCER, balancer_name()}
    for row in balancers or []:
        ids = set(row["inboundIds"])
        if not (row["enabled"] and ids & here and ids & there):
            continue
        if row["id"] in set(own) or row["remark"] in names:
            return row
    return None


def marks(runs: list[dict]) -> dict:
    """What the journal says KERBEROS wrote in 3x-ui: its balancers (`xui.reserve`) and the
    names it gave ({inbound id: name}, the last one written). A change that went back left
    nothing."""
    balancers: list = []
    named: dict = {}
    for run in reversed(runs):  # oldest first: a later name wins
        for change in run.get("changes") or []:
            if change.get("state") in ("planned", "failed", "rolled_back"):
                continue
            details = change.get("details") or {}
            if change.get("fixId") == "xui.reserve":
                if details.get("balancer") is not None:
                    balancers.append(details["balancer"])
                named.update((details.get("names") or {}).get("written") or {})
            elif change.get("fixId") == FIX:
                named.update(details.get("written") or {})
    return {"balancers": balancers, "named": {str(k): v for k, v in named.items()}}


def members(here: list[dict], there: list[dict], nodes: list[dict], row: dict) -> list[dict]:
    """The inbounds of the balancer in its order: the mains of this server («address» ""),
    then the reserves with the address of their node."""
    on_here = {i["id"]: i for i in here}
    on_there = {i["id"]: i for i in there}
    addresses = {n["id"]: n.get("address") or "" for n in nodes}
    counts = {"main": 0, "reserve": 0}
    found = []
    for ident in row["inboundIds"]:
        if ident in on_here:
            role, item, address = "main", on_here[ident], ""
        elif ident in on_there:
            item = on_there[ident]
            role = "reserve"
            address = addresses.get((item.get("raw") or {}).get("nodeId"), "")
        else:
            continue
        counts[role] += 1
        found.append({"id": ident, "remark": item["remark"], "role": role,
                      "number": counts[role], "address": address})  # fmt: skip
    return found


def renames(found: list[dict], countries: dict, named: dict) -> dict:
    """{id: new name}. `countries`: {address: code}, "" for this server; `named`: the names
    KERBEROS wrote ({str id: name}). Renamed: a name of KERBEROS that is not the wanted one,
    and a main KERBEROS never named whose name is not in its spirit («KERBEROS …»)."""
    bare, country_form = _forms()
    result: dict = {}
    for member in found:
        current = member["remark"]
        code = countries.get(member["address"], "")
        wanted = role_name(member["role"], member["number"], code)
        if current == wanted:
            continue
        written = named.get(str(member["id"]))
        if written is not None and current != written and not OLD_NAME.match(current):
            continue  # the person renamed it after KERBEROS: theirs
        if not flag(code) and country_form.match(current):
            continue  # whois said nothing this time: the country written before stays
        if kerberos_name(current):
            result[member["id"]] = wanted
        elif member["role"] == "main" and written is None and not current.startswith("KERBEROS"):
            result[member["id"]] = wanted
    return result


def countries(asn: Optional[dict], dns: dict, main_ip: Optional[str],
              addresses: list[str]) -> dict:  # fmt: skip
    """{address: code} from what whois told ({ip: AsInfo}); "" is this server."""
    if not asn:
        return {}
    found = {}
    for address, ip in [("", main_ip), *((a, first_ipv4(a, dns)) for a in addresses)]:
        info = asn.get(ip or "")
        if info is not None and info.country:
            found[address] = info.country.upper()
    return found


def first_ipv4(address: str, dns: dict) -> Optional[str]:
    try:
        if ipaddress.ip_address(address).version == 4:
            return address
        return None
    except ValueError:
        pass
    for ip in dns.get((address or "").lower().rstrip("."), []):
        try:
            if ipaddress.ip_address(ip).version == 4:
                return ip
        except ValueError:
            continue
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


def summary(here: list[dict], there: list[dict], nodes: list[dict], balancers: Optional[list],
            view: Optional[dict], mark: Optional[dict] = None) -> Optional[dict]:  # fmt: skip
    """What the check needs; None: no balancer of KERBEROS. `off`: the template and the
    probe; the names wait for the countries the check knows (whois)."""
    mark = mark or {}
    row = own_balancer(balancers, {i["id"] for i in here}, {i["id"] for i in there},
                       mark.get("balancers") or ())  # fmt: skip
    if row is None:
        return None
    changes = settings_changes(view or {}, {"destination": "", "interval": ""})
    off = [part for key, part in (("remarkTemplate", "template"),
                                  ("subJsonObservatory", "probe")) if key in changes]  # fmt: skip
    found = members(here, there, nodes, row)
    named = {str(m["id"]): v for m in found
             if (v := (mark.get("named") or {}).get(str(m["id"]))) is not None}  # fmt: skip
    return {"balancer": row["id"], "off": off, "members": found, "named": named,
            "oldBalancer": row["remark"] == OLD_BALANCER,
            "writable": view is not None}  # fmt: skip


def names_off(names: dict, codes: dict) -> tuple[list, int]:
    """The parts of the finding and how many names change, with the countries known."""
    renamed = renames(names["members"], codes, names["named"])
    count = len(renamed) + (1 if names["oldBalancer"] else 0)
    return list(names["off"]) + (["names"] if count else []), count


# -- writing and its way back ---------------------------------------------------------
def put_names(client: Any, record: dict, save: Callable[[], None], names: dict,
              items: list[dict], balancer: Optional[dict] = None) -> None:  # fmt: skip
    """New remarks; the old ones go into `record` first: a write cut short is undone. The
    balancer of K47 («KERBEROS авто») becomes «🔄 Авто»."""
    by_id = {i["id"]: i for i in items}
    record["inbounds"] = {str(i): by_id[i]["remark"] for i in names}
    record["written"] = {str(i): name for i, name in names.items()}
    if balancer is not None and balancer["remark"] == OLD_BALANCER:
        record["balancerName"] = {"id": balancer["id"], "old": OLD_BALANCER,
                              "written": balancer_name()}  # fmt: skip
    save()
    for ident, name in names.items():
        client.update_inbound_fields(ident, {"remark": name})
    if "balancerName" in record:
        client.update_balancer(balancer["id"], {"remark": balancer_name()})


def names_match(client: Any, record: dict) -> bool:
    written = record.get("written") or {}
    items = {i["id"]: i for i in client.inbounds() + client.node_inbounds()} if written else {}
    if not all(int(i) in items and items[int(i)]["remark"] == name
               for i, name in written.items()):  # fmt: skip
        return False
    renamed = record.get("balancerName")
    if not renamed:
        return True
    row = next((b for b in client.balancers() or [] if b["id"] == renamed["id"]), None)
    return row is not None and row["remark"] == renamed["written"]


def restore_names(client: Any, record: dict,
                  ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """The old remarks back; one renamed again since is asked about."""
    old, written = record.get("inbounds") or {}, record.get("written") or {}
    renamed = record.get("balancerName")
    if not old and not renamed:
        return None
    items = {i["id"]: i for i in client.inbounds() + client.node_inbounds()} if old else {}
    todo, mine, now = {}, {}, {}
    for ident, remark in old.items():
        item = items.get(int(ident))
        if item is None or item["remark"] == remark:
            continue  # deleted since, or back already
        if item["remark"] != written.get(ident):
            mine[ident], now[ident] = written.get(ident), item["remark"]
        todo[ident] = remark
    row = None
    if renamed:
        row = next((b for b in client.balancers() or [] if b["id"] == renamed["id"]), None)
        if row is not None and row["remark"] not in (renamed["old"], renamed["written"]):
            mine["balancer"], now["balancer"] = renamed["written"], row["remark"]
    if now and (ask is None or not ask(diff_text(mine, now))):
        return "changed_in_panel"
    for ident, remark in todo.items():
        client.update_inbound_fields(int(ident), {"remark": remark})
    if row is not None and row["remark"] != renamed["old"]:
        client.update_balancer(row["id"], {"remark": renamed["old"]})
    return None


def write_names(client: Any, record: dict, save: Callable[[], None], row: dict,
                codes: Callable[[list[str]], dict], named: dict) -> None:  # fmt: skip
    """The names under the balancer `row`, with the countries whois tells (`codes`)."""
    here, there = client.inbounds(), client.node_inbounds()
    found = members(here, there, client.nodes(), row)
    known = codes(sorted({m["address"] for m in found if m["address"]}))
    put_names(client, record, save, renames(found, known, named), here + there, row)


def write(client: Any, change: dict, save: Callable[[], None], fresh: dict,
          codes: Callable[[list[str]], dict], mark: dict) -> Optional[str]:  # fmt: skip
    """The names and the settings, each journalled before it is written. None: written;
    else why nothing was."""
    from kerberos.panel.xui import SettingsTooOld

    try:
        view = client.settings()
    except SettingsTooOld:
        return "xui_settings_old"
    here, there = client.inbounds(), client.node_inbounds()
    row = own_balancer(client.balancers(), {i["id"] for i in here}, {i["id"] for i in there},
                       mark.get("balancers") or ())  # fmt: skip
    if row is None:
        return "changed_in_panel"
    details = change["details"]
    change["params"]["balancer"] = row["id"]
    settings = settings_changes(view, fresh)
    details["old"] = {key: view.get(key) for key in settings}
    details["settings"] = settings
    write_names(client, details, save, row, codes, mark.get("named") or {})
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
