"""Self-steal on a 3x-ui server (tech.md §7.6, §10.4).

The same site and certificate as on a Remnawave node (agent, step 1). In
3x-ui the clients' links are built from the inbound itself, so instead of
a profile, host copies and old hosts switched off, KERBEROS changes the
Reality inbounds of this server: the destination becomes the local stub
site and the own domain is the only name in serverNames (K50). 3x-ui puts a
random name of serverNames into every link and every document of the JSON
subscription: an old name left there gave part of the clients a foreign SNI.
Then the clients' links of this server go to the domain too (K31, §7.6).
"""

from __future__ import annotations

import copy
from typing import Any

from kerberos.checks import reality_port
from kerberos.fixes import xui_links
from kerberos.fixes.panel_changes import digest, save_snapshot
from kerberos.fixes.self_steal import SelfSteal, StepFailed

STUB = "127.0.0.1:8445"


def is_reality(item: dict) -> bool:
    stream = item["streamSettings"]
    return item["protocol"] == "vless" and stream.get("security") == "reality"


def with_domain(stream: dict, domain: str, target: str = STUB) -> dict:
    """Reality of one inbound pointed at the stub site, the domain its only name (K50).
    `target`: on a reserve of 3x-ui the site's public address (K45)."""
    stream = copy.deepcopy(stream)
    reality = stream.setdefault("realitySettings", {})
    # Panels before v2.8 write `dest`, newer ones `target`: keep the inbound's own word.
    key = "dest" if "dest" in reality and "target" not in reality else "target"
    reality[key] = target
    reality["serverNames"] = [domain]
    return stream


def without_old_names(stream: dict, domain: str) -> dict:
    """Finalization of a run before v63: only the own domain is left (a no-op when it is not
    there)."""
    stream = copy.deepcopy(stream)
    reality = stream.get("realitySettings") or {}
    if domain in (reality.get("serverNames") or []):
        reality["serverNames"] = [domain]
    return stream


def names_of(stream: dict) -> list:
    return list((stream.get("realitySettings") or {}).get("serverNames") or [])


class SelfStealXui(SelfSteal):
    def reality(self) -> Any:
        change = self.change("xui.reality", self.item.target, {"domain": self.domain})
        inbounds = self.panel_call(self.client.inbounds)
        targets = [i for i in inbounds if i["enable"] and is_reality(i)]
        if not targets:
            self.current = None  # nothing was written
            self.engine.finish(change, "failed", "no_reality")
            raise StepFailed("no_reality")
        self.point(change, targets)
        return change

    def point(self, change: Any, targets: list[dict], target: str = STUB) -> None:
        """Reality of these inbounds onto the stub site and the domain, nothing else."""
        self.changed = {i["tag"] for i in targets}
        run_id = self.engine.run["runId"]
        before = {str(i["id"]): i["streamSettings"] for i in targets}
        written = {str(i["id"]): with_domain(i["streamSettings"], self.domain, target)
                   for i in targets}  # fmt: skip
        # The names that left (K50: all but the domain), as a finalization once named them.
        left = {k: [n for n in names_of(v) if n != self.domain] for k, v in before.items()}
        # Both snapshots hold the Reality private key: 0600 files, never run.json.
        name = f"xui-reality-{change['changeId'][:8]}"
        change["before"] = save_snapshot(self.engine.store, run_id, name, before)
        change["details"] = {
            "domain": self.domain,
            "inbounds": sorted(written, key=int),
            "oldNames": left,
            "written": {k: digest(v) for k, v in written.items()},
            "writtenPath": save_snapshot(self.engine.store, run_id, f"{name}-written", written),
        }
        self.engine.save()
        for ident, stream in written.items():
            self.panel_call(lambda i=int(ident), s=stream: self.client.update_inbound(i, s))
        self.applied(change)

    def verify(self, data: Any, node_data: Any) -> None:
        """§10.4 step 5 without the panel's node list: 3x-ui has none, the node is here."""
        ip = node_data.ipv4 if node_data else None
        if not ip:
            raise StepFailed("check_failed")
        # K38: the port of this server's Reality, which need not be 443.
        self.reach_site(data, ip, reality_port(self.session.snapshot, self.node))
        self.read_facts(node_data)
        try:
            data.snapshot = self.client.snapshot(self.session.location, self.node.address,
                                                 self.node.name)  # fmt: skip
        except Exception:  # noqa: BLE001 - the findings below then use what was read before
            pass
        self.judge(data)

    def links(self) -> None:
        """K31: links that carry an IP point at the domain; the subscription stays where
        it is. A panel before v3.4 has no such fields: the finding stays the person's."""
        # K53: links on the panel's domain or on a telling name leave it with Reality.
        targets = self.panel_call(lambda: xui_links.to_move(self.client, self.session.snapshot,
                                                            self.domain))  # fmt: skip
        if not targets or any(i["shareAddrStrategy"] is None for i in targets):
            return
        change = self.change("xui.links_domain", "panel", {"domain": self.domain})
        self.panel_call(lambda: xui_links.write(self.client, change, targets, self.domain,
                                                self.engine.save))  # fmt: skip
        if not self.panel_call(lambda: xui_links.matches(self.client, change)):
            raise StepFailed("recheck_failed")
        self.applied(change)

    def steps(self) -> Any:
        self.site()
        change = self.reality()
        self.links()
        return change
