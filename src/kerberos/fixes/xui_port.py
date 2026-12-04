"""Reality of 3x-ui on port 443 (tech.md §7.6 «Reality на 443», K46).

«Свой домен» puts a site behind Reality, but a browser asks the domain on 443: with Reality
on a high port that site answers there only, 443 says nothing, and the redirect of :80
leads nowhere; TLS to a high port also stands out more than to 443. KERBEROS moves the
Reality inbound of this server, or of a reserve server, to 443 when nothing holds it there.

3x-ui refuses an inbound on a port another inbound of the same node holds (disabled ones
too, v3.12 `checkPortConflict`); whatever else listens on the server KERBEROS asks the
agent right before the write. The old port is no secret: it goes into the change itself.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from kerberos.fixes.panel_changes import diff_text
from kerberos.panel.xui_model import on_socket

PORT = 443
UDP_ONLY = {"hysteria", "hysteria2", "wireguard", "tuic", "amneziawg"}
LOOPBACK = ("127.0.0.1", "::1", "localhost")


def carries_tcp(item: dict) -> bool:
    """Xray listens on TCP for this inbound (Hysteria, WireGuard, mKCP, QUIC: UDP only)."""
    stream = item.get("streamSettings") or {}
    return item.get("protocol") not in UDP_ONLY and stream.get("network") not in ("kcp", "quic")


def holds_443(inbounds: list[dict], but: Optional[int] = None) -> bool:
    """Some inbound of these, switched on or off, holds TCP 443: the panel would refuse."""
    return any(i["port"] == PORT and i["id"] != but and carries_tcp(i) for i in inbounds)


def is_reality(item: dict) -> bool:
    stream = item.get("streamSettings") or {}
    return item.get("protocol") == "vless" and stream.get("security") == "reality"


def main_summary(inbounds: list[dict]) -> dict:
    """What the check needs of this server: the Reality inbound that would move (one: only
    one can hold 443; the one with clients first) and whether 443 is taken in the panel."""
    from kerberos.fixes.xui_reserve import has_clients

    running = [i for i in inbounds if i["enable"] and is_reality(i)
               and str(i.get("listen") or "").strip("[]") not in LOOPBACK
               and not on_socket(str(i.get("listen") or ""))]  # fmt: skip
    running.sort(key=lambda i: (not has_clients(i), i["id"]))
    on_443 = any(i["port"] == PORT for i in running)
    first = running[0] if running and not on_443 else None
    return {
        "inbound": {"id": first["id"], "tag": first["tag"], "port": first["port"]}
        if first
        else None,
        "busy": holds_443(inbounds, but=first["id"] if first else None),
    }


def tcp_443(listening: list) -> bool:
    """A socket on TCP 443 on the server: from `facts` ({proto, port}) or `xui-node` (ports)."""
    for entry in listening or []:
        if isinstance(entry, dict):
            if entry.get("proto") == "tcp" and entry.get("port") == PORT:
                return True
        elif entry == PORT:
            return True
    return False


def write(client: Any, change: dict, save: Callable[[], None]) -> None:
    """The old ports go into the journal first: a write cut short is undone from there."""
    ids = list(change["params"]["inbounds"])
    change["details"] = {"port": PORT,
                         "inbounds": {str(i): client.inbound(i)["port"] for i in ids}}  # fmt: skip
    save()
    for ident in ids:
        client.update_inbound_fields(ident, {"port": PORT})


def matches(client: Any, change: dict) -> bool:
    return all(client.inbound(int(i))["port"] == PORT for i in change["details"]["inbounds"])


def undo(client: Any, change: dict,
         ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """The old port back; an inbound moved again since is asked about."""
    from kerberos.panel.errors import PanelError

    before = (change.get("details") or {}).get("inbounds") or {}
    todo, mine, now = {}, {}, {}
    for ident, old in before.items():
        try:
            item = client.inbound(int(ident))
        except PanelError:
            continue  # deleted since: nothing to put back
        if item["port"] == old:
            continue  # never written, or back already
        if item["port"] != PORT:
            name = item["remark"] or ident
            mine[name], now[name] = PORT, item["port"]
        todo[ident] = old
    if now and (ask is None or not ask(diff_text(mine, now))):
        return "changed_in_panel"
    for ident, old in todo.items():
        client.update_inbound_fields(int(ident), {"port": old})
    return None
