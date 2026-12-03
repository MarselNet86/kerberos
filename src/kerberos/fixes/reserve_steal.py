"""«Свой домен» of a reserve server of 3x-ui (tech.md §7.6 «Свой домен резерва», K44, K45).

The reserve is a node of this panel: a second server with 3x-ui that KERBEROS reaches over
SSH by its record in nodes.json (K39). The site and certificate go there as on the main
server (the agent's `self_steal.site`); its Reality inbound is changed through this panel,
which pushes it to the node, as `xui.reality` changes the main's. A node of 3x-ui refuses a
pushed REALITY target on loopback or a private address (v3.12, inbound_push_guard.go), so
the site listens on the reserve's own public IPv4 there, closed to everyone else by nft
(K45). An inbound KERBEROS made in this very run has no clients with old links: only the
domain is left in its names, and there is nothing to finalize. Otherwise the old names stay
for a day, until `kerberos finalize`.
"""

from __future__ import annotations

import random
from types import SimpleNamespace
from typing import Any, Optional

from kerberos.fixes.self_steal import FINALIZE_AFTER, StepFailed
from kerberos.fixes.xui_self_steal import SelfStealXui, is_reality


def reserve_ipv4(prober: Any, address: str) -> Optional[str]:
    """The IPv4 the reserve's domain must point at: its address, or what its name resolves to."""
    import ipaddress

    try:
        ip = ipaddress.ip_address(address)
        return str(ip) if ip.version == 4 else None
    except ValueError:
        found = [a for a in (prober.resolve(address) if prober else []) if ":" not in a]
        return found[0] if found else None


def reserve_inbound(run: dict, item: Any) -> tuple[Optional[int], bool]:
    """(the reserve's inbound, made in this run): the one the check found, or the one
    `xui.reserve` of this run joined for this server."""
    ident = item.params.get("inbound")
    made = None
    for change in run.get("changes") or []:
        server = (change.get("params") or {}).get("newServer") or {}
        if change.get("fixId") != "xui.reserve" or server.get("node") != item.node_uuid:
            continue
        if change.get("state") not in ("applied", "confirmed"):
            continue
        ident = ident or (change.get("params") or {}).get("reserve")
        made = (change.get("details") or {}).get("inboundCreated")
    return (int(ident) if ident is not None else None), (made is not None and made == ident)


class ReserveSteal(SelfStealXui):
    def __init__(self, engine: Any, item: Any) -> None:  # noqa: D107 - no snapshot node here
        self.engine = engine
        self.env = engine.env
        self.session = engine.session
        self.item = item
        self.client = self.session.panel
        self.address = item.params["address"]
        self.record = self.env.state.node(item.node_uuid)
        self.node = SimpleNamespace(uuid=item.node_uuid, name=self.address, address=self.address)
        self.target = self.record.target(self.record.address) if self.record else None
        self.domain = item.params["domain"]
        self.done: list = []
        self.current: Optional[dict] = None
        self.changed: set = set()
        self.clean = True
        self.start_profile = None
        self.start_inbounds: list = []
        self.shared = False
        self.source_map: dict = {}
        self.new_inbounds: list = []
        self.rng = random.Random(item.node_uuid) if self.env.demo else random.SystemRandom()
        self.inbound: Optional[int] = None
        self.fresh = False
        self.port = 443

    def steps(self) -> Any:
        if self.target is None or self.record.access != "ok":
            raise StepFailed("no_access")
        failure = self.engine.fresh_agent(self.record)
        if failure is not None:
            raise StepFailed(failure)
        self.inbound, self.fresh = reserve_inbound(self.engine.run, self.item)
        if self.inbound is None:
            raise StepFailed("need_reserve")
        self.site()
        site = next(c for c in self.done if c["fixId"] == "self_steal.site")
        target = str(site["details"].get("listen") or "")
        if not target or target.startswith("127."):
            raise StepFailed("check_failed")  # an agent before 0.15 put the site on loopback
        change = self.change("xui.reality", self.item.target, {"domain": self.domain})
        item = self.panel_call(lambda: self.client.inbound(self.inbound))
        if not (item["enable"] and is_reality(item)):
            self.current = None  # nothing was written
            self.engine.finish(change, "failed", "no_reality")
            raise StepFailed("no_reality")
        self.port = int(item["port"])
        self.point(change, [item], keep_old=not self.fresh, target=target)
        return change

    def site(self) -> None:
        """The stub site on the reserve's public IPv4 (K45), the rest as on the main."""
        self.engine.event("apply", self.item, "running")
        params = {"domain": self.domain, "siteSeed": self.item.params.get("siteSeed", 0),
                  "listen": "public"}  # fmt: skip
        details = self.agent("self_steal.site", params)
        site = details.get("site") if isinstance(details.get("site"), dict) else {}
        name = site.get("name") or ""
        self.engine.note(self.item, "log.site_ok" if name else "log.site_ok.plain", name=name)

    def verify(self, data: Any, node_data: Any) -> None:
        """§10.4 step 5 on the reserve: TLS without SNI on the port of its Reality shows the
        domain and the site answers; then the check of the reserve reads it again."""
        ip = reserve_ipv4(self.env.prober, self.address)
        if not ip:
            raise StepFailed("check_failed")
        self.reach_site(data, ip, self.port)
        main = self.session.snapshot.nodes[0]
        try:
            data.snapshot = self.client.snapshot(self.session.location, main.address, main.name)
        except Exception:  # noqa: BLE001 - the findings below then use what was read before
            pass
        self.judge(data)

    def pending(self, change: Any) -> Optional[dict]:
        if self.fresh:
            return None
        due = self.env.clock.now() + FINALIZE_AFTER
        return {
            "changeId": change["changeId"],
            "action": "finalize",
            "due": due.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "panel": "3x-ui",
            "inbounds": change["details"]["inbounds"],
            "domain": self.domain,
            "nodeUuid": self.node.uuid,
            "nodeName": self.address,
        }
