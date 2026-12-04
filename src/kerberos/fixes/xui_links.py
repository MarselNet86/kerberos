"""Client links of a 3x-ui server on its own domain (tech.md §7.6 «Ссылки на домене», K31).

3x-ui builds a client's link from the inbound: with `shareAddrStrategy: custom` the link
carries the inbound's `shareAddr`. KERBEROS sets those two fields on the running inbounds
whose links carry an IP; the subscription keeps its own address, since a domain of the
subscription (`subDomain`) makes 3x-ui refuse the requests clients already make by IP.
The fields are no secret: what was there goes into the change itself.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from kerberos.fixes.panel_changes import diff_text
from kerberos.panel.xui_model import advertised, link_address, links_on_ip

CUSTOM = "custom"


def domains_of(snapshot: Any) -> tuple[str, str]:
    """The domains of the subscription and of the panel, as the links read them."""
    info = snapshot.panel_info or {}
    return str(info.get("subDomain") or ""), (snapshot.panel_domain or "").lower()


def on_ip(client: Any, snapshot: Any) -> list[dict]:
    """The inbounds whose links carry an IP now, read fresh."""
    inbounds = client.inbounds()
    wanted = set(links_on_ip(inbounds, *domains_of(snapshot))["ip"])
    return [i for i in inbounds if i["id"] in wanted]


def to_move(client: Any, snapshot: Any, domain: str) -> list[dict]:
    """The inbounds «Свой домен» puts on `domain`, read fresh: links on an IP (K31), and
    (K53) links on the panel's own domain or on a name with a telling word, which leave it
    with Reality."""
    from kerberos.domain_rule import clean, panel_names, refused

    inbounds = client.inbounds()
    sub, web = domains_of(snapshot)
    wanted = set(links_on_ip(inbounds, sub, web)["ip"])
    panels = panel_names(snapshot)
    for item in inbounds:
        address = clean(link_address(item, sub, web)) if advertised(item) else ""
        if address and address != domain and refused(address, panels):
            wanted.add(item["id"])
    return [i for i in inbounds if i["id"] in wanted]


def write(client: Any, change: dict, targets: list[dict], domain: str,
          save: Callable[[], None]) -> None:  # fmt: skip
    """The old fields go into the journal first: a write cut short is undone from there."""
    change["details"] = {
        "domain": domain,
        "inbounds": {str(i["id"]): [i["shareAddrStrategy"], i["shareAddr"]] for i in targets},
    }
    save()
    for item in targets:
        client.update_inbound_fields(item["id"], {"shareAddrStrategy": CUSTOM,
                                                  "shareAddr": domain})  # fmt: skip


def matches(client: Any, change: dict) -> bool:
    """Every inbound written now hands out the domain."""
    details = change["details"]
    current = {str(i["id"]): i for i in client.inbounds()}
    for ident in details.get("inbounds") or {}:
        item = current.get(ident)
        if item is None or (item["shareAddrStrategy"], item["shareAddr"]) != (
            CUSTOM, details["domain"]):  # fmt: skip
            return False
    return True


def undo(client: Any, change: dict,
         ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """The old strategy and address back; an inbound edited since is asked about."""
    details = change["details"]
    before = details.get("inbounds") or {}
    if not before:
        return None  # nothing was written
    written = [CUSTOM, details.get("domain", "")]
    current = {str(i["id"]): i for i in client.inbounds()}
    todo, mine, now = {}, {}, {}
    for ident, old in before.items():
        item = current.get(ident)
        if item is None:
            continue  # deleted since: nothing to put back
        value = [item["shareAddrStrategy"], item["shareAddr"]]
        if value == list(old):
            continue  # never written, or back already
        if value != written:
            mine[item["remark"] or ident], now[item["remark"] or ident] = written, value
        todo[ident] = old
    if now and (ask is None or not ask(diff_text(mine, now))):
        return "changed_in_panel"
    for ident, (strategy, address) in todo.items():
        client.update_inbound_fields(int(ident), {"shareAddrStrategy": strategy or "node",
                                                  "shareAddr": address or ""})  # fmt: skip
    return None
