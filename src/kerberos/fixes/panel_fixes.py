"""Fixes in the panel (tech.md §10.5, §10.9): templates, hosts, settings, reserves.

Each is a journaled change with a snapshot of what it touches, so rollback
can put the objects back. Templates of the person are never edited: hosts
move to the KERBEROS templates instead.
"""

from __future__ import annotations

import copy
import random
import uuid as uuidlib
from typing import Any, Optional

from kerberos.fixes import subscription, xhttp
from kerberos.fixes.hosts import FIREFOX, wants_firefox
from kerberos.fixes.journal import iso
from kerberos.fixes.model import ROLLBACK_FAILED, Change, is_applied
from kerberos.fixes.panel_changes import diff_text, digest, load_snapshot, save_snapshot, undo
from kerberos.panel.errors import PanelError

PANEL_ITEMS = {
    "sub.template",
    "sub.ping_type",
    "host.fingerprint",
    "reserve",
    "xhttp.padding",
    "xhttp.uplink_get",
    "xui.links_domain",
    "xui.fingerprint",
    "xui.padding",
    "xui.sub_routing",
    "xui.ping_type",
    "xui.sub_json",
    "xui.sub_json_ua",
    "xui.xray_template",
    "xui.reserve",
    "xui.reality_port",
    "xui.sub_names",
    "reality.own_names",
}
PING_TYPE = "proxy-head"


class Refused(Exception):
    """The fix cannot run as planned; nothing was written. `code` goes to the journal."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class PanelFixes:
    """Panel changes of one run; the KERBEROS templates are made once and shared."""

    def __init__(self, engine: Any) -> None:
        self.engine = engine
        self.env = engine.env
        self.session = engine.session
        self.client = self.session.panel
        self._templates: Optional[dict] = None
        self.current: Optional[Change] = None  # the change a failing step belongs to

    # -- journal -------------------------------------------------------------
    def change(self, fix_id: str, target: str, params: Optional[dict] = None) -> Change:
        change: Change = {
            "changeId": str(uuidlib.uuid4()),
            "fixId": fix_id,
            "target": target,
            "state": "applying",
            "params": params or {},
            "before": None,
            "details": {},
            "error": None,
            "startedAt": iso(self.env.clock),
            "finishedAt": None,
        }
        self.engine.run["changes"].append(change)
        self.engine.save()
        self.current = change
        return change

    def snapshot(self, change: Change, name: str, value: Any) -> None:
        change["before"] = save_snapshot(self.engine.store, self.engine.run["runId"], name, value)
        self.engine.save()

    # -- the two KERBEROS templates (§10.9) ----------------------------------
    def fleet_domains(self) -> list[str]:
        data = self.session.data["input"]
        domains = []
        for item in data.nodes:
            domains += data.own_domains(item)
        for change in self.engine.run["changes"]:
            if change["fixId"] == "self_steal.site" and is_applied(change):
                domains.append(change["params"].get("domain", ""))
        return [d for d in dict.fromkeys(domains) if d]

    def xui_domains(self) -> list[str]:
        """K49: the own domains of a 3x-ui server for the full config of its subscription:
        those of the fleet (this server, «Свой домен» already done), those «Свой домен» of
        this run is still to write (the main server and the reserve), and the own domain of
        each reserve whose Reality stands on the site of KERBEROS (§7.6 «JSON-подписка»)."""
        from kerberos.fixes import xui_routing

        domains = self.fleet_domains()
        for other in self.engine.queue[self.engine.index :]:
            if other.fix_id == "self_steal" and other.params.get("domain"):
                domains.append(other.params["domain"])
        domains += xui_routing.reserve_domains(self.session.snapshot.panel_info or {})
        return [d for d in dict.fromkeys(str(d).lower().rstrip(".") for d in domains) if d]

    def templates(self) -> dict:
        """{"reserve": uuid, "single": uuid}, created or brought up to date once per run."""
        if self._templates is not None:
            return self._templates
        change = self.change("sub.templates", "panel")
        details: dict = {"templates": {}}
        change["details"] = details
        result = {}
        try:
            existing = {t.name: t for t in self.client.templates()}
            rng = random.Random("probe") if self.env.demo else random.SystemRandom()
            for kind, name in (("reserve", subscription.RESERVE_NAME),
                               ("single", subscription.SINGLE_NAME)):  # fmt: skip
                current = existing.get(name)
                if current is not None:
                    current = self.client.template(current.uuid)
                # The probe of the reserve is this panel's own (K26): kept once chosen.
                probe = subscription.own_probe(current.json if current else None)
                if kind == "reserve" and probe is None:
                    probe = subscription.new_probe(rng)
                wanted = subscription.build(kind, self.fleet_domains(), probe)
                if current is None:
                    current = self.client.create_template(name)
                    details["templates"][current.uuid] = {"created": True, "previousPath": None}
                    self.engine.save()
                else:
                    if current.json == wanted:
                        result[kind] = current.uuid
                        continue
                    path = save_snapshot(self.engine.store, self.engine.run["runId"],
                                         f"template-{current.uuid}", current.json)  # fmt: skip
                    details["templates"][current.uuid] = {"created": False, "previousPath": path}
                    self.engine.save()
                    edited = current.json and not subscription.own_write(kind, current.json)
                    if edited and not self.engine.ask_diff(diff_text(wanted, current.json)):
                        result[kind] = current.uuid  # the person keeps their edits
                        continue
                # What is about to be written, before the PATCH: a rollback compares the
                # panel with it, also when the answer to the PATCH never came.
                details["templates"][current.uuid].update(
                    written=digest(wanted),
                    writtenPath=save_snapshot(self.engine.store, self.engine.run["runId"],
                                              f"template-{current.uuid}-written", wanted),
                )  # fmt: skip
                self.engine.save()
                self.client.patch_template(current.uuid, wanted)
                result[kind] = current.uuid
        except Exception as exc:
            # §10.5: a template written already goes back before the error goes on.
            self.settle(change, exc.code if isinstance(exc, PanelError) else "internal_error")
            raise
        self.engine.finish(change, "applied")
        self._templates = result
        return result

    # -- one plan item ---------------------------------------------------------
    def run(self, item: Any) -> bool:
        handler = {
            "sub.template": self.sub_template,
            "sub.ping_type": self.ping_type,
            "host.fingerprint": self.fingerprint,
            "reserve": self.reserve,
            "xhttp.padding": self.padding,
            "xhttp.uplink_get": self.uplink,
            "xui.links_domain": self.links_domain,
            "xui.fingerprint": self.xui_inbounds,
            "xui.padding": self.xui_inbounds,
            "xui.sub_routing": self.xui_subscription,
            "xui.ping_type": self.xui_subscription,
            "xui.sub_json": self.xui_subscription,
            "xui.sub_json_ua": self.xui_subscription,
            "xui.xray_template": self.xui_xray,
            "xui.reserve": self.xui_reserve,
            "xui.reality_port": self.reality_port,
            "xui.sub_names": self.xui_names,
            "reality.own_names": self.own_names,
        }[item.fix_id]
        self.engine.event("backup", item, "running")
        self.current = None
        try:
            change = handler(item)
        except Refused as exc:
            if self.current is not None:
                self.engine.finish(self.current, "failed", exc.code)
            self.engine.failed += 1
            self.engine.event("apply", item, "failed", exc.code)
            return False
        except PanelError as exc:
            self.fail(item, exc.code)
            return False
        self.engine.event("backup", item, "ok")
        self.engine.event("apply", item, "ok")
        self.engine.event("confirm", item, "skipped")
        if not self.recheck(item, change):
            rolled = self.settle(change, "recheck_failed")
            self.engine.event("check", item, "rolled_back" if rolled else "failed",
                              "recheck_failed" if rolled else ROLLBACK_FAILED)  # fmt: skip
            return False
        self.engine.event("check", item, "ok")
        self.engine.finish(change, "applied")
        if item.fix_id == "xui.reality_port":
            self.read_moved_server(item)
        if item.fix_id == "reality.own_names":
            from kerberos.fixes.own_names import close_pending

            # K50: a finalization of a run before v63 has nothing left to remove here.
            close_pending(self.engine.store, change["params"]["node"], change["changeId"],
                          change["finishedAt"] or iso(self.env.clock))  # fmt: skip
        return True

    def settle(self, change: Change, code: str) -> bool:
        """What a failed change wrote goes back (§10.5); False: that failed too."""
        rolled = self.engine.settle(change, code, undo(self.client, change,
                                                       ask=self.engine.ask_undo))  # fmt: skip
        if rolled:
            self.engine.failed += 1
        return rolled

    def fail(self, item: Any, code: str) -> None:
        """A step of the fix failed: the change it belongs to is undone and finished."""
        change = self.current
        if change is not None and change["finishedAt"] is None:
            rolled = self.settle(change, code)
        elif change is None:
            self.engine.failed += 1
            rolled = True
        else:
            # Finished already (the shared templates): counted when it was settled.
            rolled = change.get("error") != ROLLBACK_FAILED
        self.engine.event("apply", item, "failed", code if rolled else ROLLBACK_FAILED)

    def abandon(self, item: Any, exc: BaseException) -> None:
        """Not a panel error (a bug, a template that cannot be filled): never left half done."""
        self.engine.store.log(self.engine.run, f"{item.fix_id}: internal error "
                                               f"{type(exc).__name__}")  # fmt: skip
        self.fail(item, "internal_error")

    def guarded(self, change: Change, action) -> Any:
        """A panel call of a change; a failure is undone and finished by `run`."""
        return action()

    def sub_template(self, item: Any) -> Change:
        """§10.5: hosts with the finding move to a KERBEROS template; theirs stay intact."""
        templates = self.templates()
        params = {"hosts": list(item.params["hosts"]), "name": item.params.get("name", "")}
        change = self.change("sub.template", item.target, params)
        hosts = {h.uuid: h for h in self.guarded(change, self.client.hosts)}
        previous = {u: hosts[u].template_uuid for u in item.params["hosts"] if u in hosts}
        self.snapshot(change, f"hosts-{change['changeId'][:8]}", previous)
        paired = set(item.params.get("paired", []))
        written = {u: templates["reserve" if u in paired else "single"] for u in previous}
        change["details"] = {"hosts": previous, "written": written}
        self.engine.save()
        for host_uuid, template in written.items():
            self.guarded(change, lambda u=host_uuid, w=template: self.client.patch_host(
                u, {"xrayJsonTemplateUuid": w}))  # fmt: skip
        return change

    def ping_type(self, item: Any) -> Change:
        """§10.5: read, merge, write: PATCH replaces the whole header object."""
        change = self.change("sub.ping_type", "panel")
        settings = self.guarded(change, self.client.sub_settings)
        self.snapshot(change, "subscription-settings", {"uuid": settings.uuid,
                                                        "headers": settings.headers})  # fmt: skip
        change["details"] = {"uuid": settings.uuid, "previous": dict(settings.headers)}
        headers = dict(settings.headers)
        headers["ping-type"] = PING_TYPE
        self.guarded(change, lambda: self.client.patch_sub_settings(settings.uuid, headers))
        return change

    def fingerprint(self, item: Any) -> Change:
        host_uuid = item.params["host"]
        params = {"host": host_uuid, "remark": item.params.get("remark", "")}
        change = self.change("host.fingerprint", item.target, params)
        hosts = {h.uuid: h for h in self.guarded(change, self.client.hosts)}
        change["details"] = {"previous": hosts[host_uuid].fingerprint if host_uuid in hosts else ""}
        wanted = {"fingerprint": FIREFOX}
        change["details"]["written"] = wanted["fingerprint"]
        self.guarded(change, lambda: self.client.patch_host(host_uuid, wanted))
        return change

    def links_domain(self, item: Any) -> Change:
        """K31: links of a 3x-ui server whose Reality is on its domain already (§7.6)."""
        from kerberos.fixes import xui_links

        domain = item.params.get("domain")
        if not domain:
            raise Refused("need_domain")
        change = self.change("xui.links_domain", item.target, {"domain": domain})
        targets = self.guarded(change, lambda: xui_links.on_ip(self.client,
                                                               self.session.snapshot))  # fmt: skip
        xui_links.write(self.client, change, targets, domain, self.engine.save)
        return change

    def xui_inbounds(self, item: Any) -> Change:
        """K34: the client fingerprint or the XHTTP padding of 3x-ui inbounds (§7.6)."""
        from kerberos.fixes import xui_inbounds

        change = self.change(item.fix_id, item.target,
                             {"inbounds": list(item.params.get("inbounds") or [])})  # fmt: skip
        rng = random.Random(item.fix_id) if self.env.demo else random.SystemRandom()
        xui_inbounds.write(self.client, change, self.engine.store, self.engine.run["runId"],
                           self.engine.save, rng=rng)  # fmt: skip
        return change

    def xui_subscription(self, item: Any) -> Change:
        """K33: the routing or the ping type in the subscription settings of 3x-ui (§7.6)."""
        from kerberos.fixes import xui_subscription

        change = self.change(item.fix_id, item.target, {})
        name = f"xui-subscription-{change['changeId'][:8]}"
        refusal = xui_subscription.write(self.client, change, self.engine.save,
                                         lambda old: self.snapshot(change, name, old),
                                         self.xui_domains())  # fmt: skip
        if refusal:
            raise Refused(refusal)
        return change

    def xui_xray(self, item: Any) -> Change:
        """K35: what the KERBEROS profile has beyond inbounds, into the Xray template of
        3x-ui (§7.6 «Шаблон Xray»)."""
        from kerberos.fixes import xui_xray

        change = self.change(item.fix_id, item.target, {})
        version = self.session.snapshot.version if self.session.snapshot else ""
        xui_xray.write(self.client, change, self.engine.store, self.engine.run["runId"],
                       self.engine.save, restart=not xui_xray.restarts_itself(version))  # fmt: skip
        return change

    def xui_names(self, item: Any) -> Change:
        """K47, K48: the configs under the balancer of KERBEROS by the countries of their
        servers, the template of names without the email and the probe of SE-auto (§7.6
        «Имена в подписке»)."""
        from kerberos.fixes import xui_names

        change = self.change("xui.sub_names", item.target, {})
        self.current = change
        rng = random.Random("probe") if self.env.demo else random.SystemRandom()
        refusal = xui_names.write(self.client, change, self.engine.save,
                                  subscription.new_probe(rng), self.server_countries,
                                  self.client.marks())  # fmt: skip
        if refusal:
            raise Refused(refusal)
        return change

    def server_countries(self, addresses: list[str]) -> dict:
        """K48: {address: country code} of the servers by whois, "" for this server, only
        with the person's consent (§10.2, topic 1). What whois tells joins the data the
        findings after are counted on, so the check sees the same names."""
        from kerberos.fixes import xui_names

        state, whois = self.env.state, getattr(self.env, "whois", None)
        if whois is None or state is None or state.answers().get("whois") is not True:
            return {}
        data = self.session.data.get("input")
        dns = dict(data.dns) if data is not None else {}
        for address in addresses:
            if xui_names.first_ipv4(address, dns) is None:
                dns[address.lower().rstrip(".")] = self.env.prober.resolve(address)
        main_ip = self.this_server_ip()
        ips = [ip for ip in [main_ip, *(xui_names.first_ipv4(a, dns) for a in addresses)] if ip]
        known = dict(data.asn or {}) if data is not None else {}
        missing = sorted({ip for ip in ips if ip not in known})
        if missing:
            known.update(whois.lookup(missing))
        if data is not None:
            data.asn = known
            data.dns.update(dns)
        return xui_names.countries(known, dns, main_ip, addresses)

    def this_server_ip(self) -> Optional[str]:
        """The public IPv4 of this 3x-ui server (§7.6: its one node)."""
        data = self.session.data.get("input")
        if data is not None and data.nodes and data.nodes[0].ipv4:
            return data.nodes[0].ipv4
        snapshot = self.session.snapshot
        return snapshot.nodes[0].address if snapshot is not None and snapshot.nodes else None

    def own_names(self, item: Any) -> Change:
        """K50: the foreign names next to the own domain leave Reality (§10.5)."""
        from kerberos.fixes import own_names
        from kerberos.fixes.xui_port import is_reality
        from kerberos.state import reserve_address

        ref = item.params.get("node") or ""
        foreign = list(item.params.get("foreign") or [])
        params: dict = {"node": ref, "foreign": foreign}
        run_id = self.engine.run["runId"]
        if self.session.snapshot.kind == "3x-ui":
            if reserve_address(ref):
                ids = [item.params["inbound"]] if item.params.get("inbound") is not None else []
            else:
                ids = [i["id"] for i in self.client.inbounds()
                       if i["enable"] and is_reality(i) and set(foreign) & set(
                           (i["streamSettings"].get("realitySettings") or {}).get("serverNames")
                           or [])]  # fmt: skip
            change = self.change("reality.own_names", item.target, {**params, "inbounds": ids})
            self.current = change
            if not ids:
                raise Refused("changed_in_panel")
            own_names.write_inbounds(self.client, self.engine.store, run_id, change,
                                     self.engine.save)  # fmt: skip
            return change
        node = self.session.snapshot.node(ref)
        profile = self.session.snapshot.node_profile(node) if node is not None else None
        change = self.change("reality.own_names", item.target,
                             {**params, "profile": profile.uuid if profile else None})  # fmt: skip
        self.current = change
        if profile is None:
            raise Refused("changed_in_panel")
        own_names.write_profile(self.client, self.engine.store, run_id, change,
                                self.engine.save)  # fmt: skip
        return change

    def reality_port(self, item: Any) -> Change:
        """K46: Reality of this server or of a reserve to 443 (§7.6 «Reality на 443»)."""
        from kerberos.fixes import xui_port

        ref = item.params.get("node") or ""
        ids = list(item.params.get("inbounds") or [])
        change = self.change("xui.reality_port", item.target, {"node": ref, "inbounds": ids})
        self.current = change
        self.engine.note(item, "log.xui.reality_port", address=item.params.get("address", ""))
        refusal = self.port_443_taken(ref, change["params"]["inbounds"])
        if refusal:
            raise Refused(refusal)
        xui_port.write(self.client, change, self.engine.save)
        return change

    def port_443_taken(self, ref: str, ids: list) -> Optional[str]:
        """Right before the write: another inbound of that server in the panel, or anything
        listening on TCP 443 there (the agent says). None: free."""
        from kerberos.fixes import xui_port
        from kerberos.nodes.transport import NodeAgentError, TransportError
        from kerberos.state import reserve_address

        if reserve_address(ref):
            same = [i for i in self.client.node_inbounds()
                    if any(i["id"] == x for x in ids) or i["port"] == xui_port.PORT]  # fmt: skip
            node_ids = {(i.get("raw") or {}).get("nodeId") for i in same if i["id"] in ids}
            same = [i for i in same if (i.get("raw") or {}).get("nodeId") in node_ids]
        else:
            same = self.client.inbounds()
        if any(xui_port.holds_443(same, but=ident) for ident in ids):
            return "port_busy"
        record = self.env.state.node(ref)
        try:
            if reserve_address(ref):
                if record is None or record.access != "ok":
                    return "no_access"
                failure = self.engine.fresh_agent(record)
                if failure is not None:
                    return failure
                listening = self.env.transport.agent(record.target(record.address),
                                                     "xui-node").get("listening")  # fmt: skip
            else:
                listening = self.env.transport.agent(self.engine.target(ref),
                                                     "facts").get("listening")  # fmt: skip
        except TransportError as exc:
            return exc.kind
        except NodeAgentError as exc:
            return exc.code
        return "port_busy" if xui_port.tcp_443(listening or []) else None

    def xui_reserve(self, item: Any) -> Change:
        """K37: the reserve server of 3x-ui — its clients, the JSON subscription for Happ, a
        balancer of the subscription (§7.6 «Резерв»)."""
        from kerberos.fixes import subscription, xui_reserve

        params = {key: copy.deepcopy(item.params.get(key))
                  for key in ("mains", "reserve", "reserveNode", "reserveTag",
                              "newNode")}  # fmt: skip
        server = item.params.get("newServer")
        if server:
            params["newServer"] = dict(server)
        # The API token of a reserve to add as a node lives in memory only (K37); a new
        # server's is minted there at this step (K39).
        token = self.session.data.get("secrets", {}).get("xui.reserve")
        if params["reserve"] is None and not (params["newNode"] and (token or server)):
            raise Refused("need_reserve")
        domain, ipv4 = self.reserve_domain(server) if server else (None, None)
        if server and not (domain and ipv4):
            # K50: a new reserve server goes only with its own domain, its DNS matching:
            # nothing is installed or written without it.
            raise Refused("need_domain")
        if server:
            params["newServer"]["domain"] = domain
        change = self.change("xui.reserve", item.target, params)
        name = f"xui-reserve-{change['changeId'][:8]}"
        rng = random.Random("probe") if self.env.demo else random.SystemRandom()

        def keep(part: str, value: Any) -> str:
            return save_snapshot(self.engine.store, self.engine.run["runId"],
                                 f"{name}-{part}", value)  # fmt: skip

        if server:
            refusal = self.reserve_server(item, change, str(domain), str(ipv4))
            if refusal:
                raise Refused(refusal)
        refusal = xui_reserve.write(self.client, change, self.engine.save, keep,
                                    subscription.new_probe(rng), token, self.server_countries,
                                    self.client.marks().get("named") or {},
                                    self.xui_domains())  # fmt: skip
        if refusal:
            raise Refused(refusal)
        return change

    def reserve_domain(self, server: dict) -> tuple[Optional[str], Optional[str]]:
        """K50: the domain of the new reserve's «Свой домен» row when the row runs in this
        run (marked, not blocked) with its DNS matching, and the IPv4 its site listens on."""
        from kerberos.fixes.reserve_steal import reserve_ipv4

        row = next((i for i in self.engine.queue if i.fix_id == "self_steal"
                    and i.node_uuid == server.get("node")), None)  # fmt: skip
        if row is None or row.params.get("dns") != "ok" or not row.params.get("domain"):
            return None, None
        return str(row.params["domain"]), reserve_ipv4(self.env.prober, server["address"])

    def reserve_server(self, item: Any, change: Change, domain: str,
                       ipv4: str) -> Optional[str]:  # fmt: skip
        """K39 (§7.6 «Новый сервер»): 3x-ui on the reserve server, from the pinned release when
        it has none; the node-sync token by the panel's own command; the node with its
        certificate pinned; its inbound of the main's kind, made there when there is none, on
        the reserve's own `domain` and site (K50). A failure before the node joined takes the
        installed 3x-ui away again; after it, the node, 3x-ui and the inbound stay (see
        xui_reserve), unless «Свой домен» of the reserve fails later in the run (K50,
        reserve_steal). None: the reserve is set."""
        from kerberos.fixes import xui_reserve
        from kerberos.nodes.transport import NodeAgentError, TransportError

        params, details = change["params"], change["details"]
        server = params["newServer"]
        record = self.env.state.node(server["node"])
        if record is None:
            return "no_access"
        target = record.target(server["address"])
        transport = self.env.transport
        details["install"], details["inboundCreated"] = None, None
        self.engine.save()
        done = any(c["fixId"] == "hostkeys.regenerate" and c["target"] == f"node:{record.uuid}"
                   and c["state"] == "confirmed" for c in self.engine.run["changes"])  # fmt: skip
        if server.get("regenerateKeys") and not done:
            # K40: the same host key as a server KERBEROS knows; a failure leaves the old keys
            # and the reserve goes on: it matters more than the key.
            self.engine.note(item, "log.hostkeys", address=server["address"])
            failure = self.engine.regenerate_reserve_keys(item, target)
            if failure is not None:
                self.engine.note(item, "log.hostkeys_failed", reason=failure)
        installed: Optional[str] = None
        try:
            info = {**transport.agent(target, "xui-node"), "address": server["address"]}
            if not info.get("present"):
                if xui_reserve.server_problem(info):
                    return "xui_arch"
                installed = str(uuidlib.uuid4())
                details["install"] = {"changeId": installed, "version": xui_reserve.RELEASE,
                                      "arch": info.get("arch"), "port": None}  # fmt: skip
                self.engine.save()
                self.engine.note(item, "log.xui_install", address=server["address"],
                                 version=xui_reserve.RELEASE)  # fmt: skip
                answer = transport.agent(target, f"apply xui.install {installed}",
                                         {"version": xui_reserve.RELEASE,
                                          "sha256": xui_reserve.RELEASE_SHA256})  # fmt: skip
                got = answer.get("details") or {}
                details["install"].update(arch=got.get("arch"), port=got.get("port"))
                self.engine.save()
                info.update(present=True, version=got.get("version"), port=got.get("port"),
                            basePath=got.get("basePath"), tls=True, pin=got.get("pin"))  # fmt: skip
                self.engine.note(item, "log.xui_installed", port=got.get("port"))
            problem = xui_reserve.server_problem(info)
            if problem:
                return {
                    "xui_reserve.server.old": "xui_old",
                    "xui_reserve.server.no_tls": "xui_no_tls",
                }.get(problem[0], "xui_arch")
            params["newNode"].update(port=info["port"], basePath=info["basePath"])
            token = str(transport.agent(target, "xui-token").get("token") or "")
            view = xui_reserve.join_node(self.client, change, self.engine.save, token,
                                         pin=str(info["pin"]),
                                         tries=xui_reserve.ADD_TRIES)  # fmt: skip
            token = ""
        except (TransportError, NodeAgentError, PanelError) as exc:
            code = exc.kind if isinstance(exc, TransportError) else exc.code
            if installed is not None and details.get("node") is None:
                self.take_back(item, change, target, installed)
            if isinstance(exc, PanelError):
                raise
            return code
        self.engine.note(item, "log.xui_node_added", node=view["id"])
        if xui_reserve.adopt(self.client, change, self.engine.save, view,
                             tries=xui_reserve.NEW_ADOPT_TRIES):  # fmt: skip
            return None
        refusal = xui_reserve.create_inbound(self.client, change, self.engine.save, view,
                                             list(info.get("listening") or []), domain,
                                             ipv4)  # fmt: skip
        if refusal is None:
            self.engine.note(item, "log.xui_inbound_made", tag=change["params"]["reserveTag"])
        return refusal

    def take_back(self, item: Any, change: Change, target: Any, installed: str) -> None:
        """3x-ui that KERBEROS put on the reserve goes away when the node never joined."""
        self.engine.note(item, "log.undo")
        error = self.engine.rollback(target, installed, missing_ok=True)
        change["details"]["install"]["rolledBack"] = error is None
        if error is not None:
            change["details"]["install"]["rollbackError"] = error
        self.engine.save()

    def reserve(self, item: Any) -> Change:
        """§10.9: copies of the main and of the reserve share tags; the reserve's are hidden."""
        main, spare = item.node_uuid, item.params["reserve"]
        params = {"reserve": spare, "node": main}
        code, hosts = self.pair_problem(item), None
        if code is None:
            hosts = {h.uuid: h for h in self.client.hosts()}
            if not any(u in hosts for u in self.copies_of(main)) or not any(
                u in hosts for u in self.copies_of(spare)
            ):
                code = "pair_not_ready"
        if code is not None:
            # Nothing is written: hiding the reserve's copies without a main that injects
            # them would take the reserve out of every subscription.
            self.change("reserve", item.target, params)
            raise Refused(code)
        templates = self.templates()
        change = self.change("reserve", item.target, params)
        main_name = self.session.snapshot.node(main).name
        tags = subscription.pair_tags(main_name)
        plan = {}
        for node_uuid, hidden in ((main, False), (spare, True)):
            for host_uuid in self.copies_of(node_uuid):
                host = hosts.get(host_uuid)
                if host is None:
                    continue
                kind = "hysteria" if self.is_hysteria(host) else "vless"
                plan[host_uuid] = ({"tags": host.tags, "isHidden": host.is_hidden,
                                    "xrayJsonTemplateUuid": host.template_uuid},
                                   {"tags": [tags[kind]], "isHidden": hidden,
                                    "xrayJsonTemplateUuid": templates["reserve"]})  # fmt: skip
        previous = {u: before for u, (before, _after) in plan.items()}
        self.snapshot(change, f"reserve-{main[:8]}", previous)
        change["details"] = {
            "hosts": previous,
            "tags": tags,
            "written": {u: after for u, (_before, after) in plan.items()},
        }
        self.engine.save()
        for host_uuid, (_before, after) in plan.items():
            self.guarded(change, lambda u=host_uuid, a=after: self.client.patch_host(u, a))
        return change

    def pair_problem(self, item: Any) -> Optional[str]:
        """Why a reserve pair cannot be linked now; None when it can."""
        main, spare = item.node_uuid, item.params["reserve"]
        for other in self.engine.queue:
            if other is item or other.fix_id != "reserve":
                continue
            # A chain A→B→C: B would be a hidden reserve and a visible main at once.
            if main == other.params.get("reserve") or spare in (
                other.node_uuid,
                other.params.get("reserve"),
            ):
                return "reserve_chain"
        if not self.copies_of(main) or not self.copies_of(spare):
            return "pair_not_ready"
        return None

    def copies_of(self, node_uuid: str) -> list[str]:
        """Host copies a self-steal of this run made for the node and kept."""
        for change in self.engine.run["changes"]:
            if (
                change["fixId"] == "self_steal.hosts"
                and is_applied(change)
                and (change["params"].get("node") == node_uuid)
            ):
                return list(change["details"].get("created", []))
        return []

    def is_hysteria(self, host: Any) -> bool:
        for profile in self.session.snapshot.profiles:
            for inbound in profile.inbounds:
                if inbound.uuid == host.inbound_uuid:
                    return inbound.type in ("hysteria", "hysteria2")
        return False

    def padding(self, item: Any) -> Change:
        """§10.6: one set of padding fields in the inbound and in every host of it."""
        node_uuid = item.params["node"]
        params = {"node": node_uuid, "inbounds": list(item.params["inbounds"])}
        change = self.change("xhttp.padding", item.target, params)
        node = self.session.snapshot.node(node_uuid)
        profiles = {p.uuid: p for p in self.client.profiles()}
        profile = profiles.get(node.profile_uuid if node else None)
        if profile is None:
            raise PanelError("bad_response", "the node has no profile")
        rng = random.Random(node_uuid) if self.env.demo else random.SystemRandom()
        config, written = xhttp.add_padding(profile.config, params["inbounds"], rng)
        uuids = {i.uuid: i.tag for i in profile.inbounds if i.tag in written}
        hosts = [h for h in self.client.hosts() if h.inbound_uuid in uuids]
        change["details"] = {"profileUuid": profile.uuid, "inbounds": sorted(written),
                             "hosts": {h.uuid: uuids[h.inbound_uuid] for h in hosts}}  # fmt: skip
        if not written:
            self.engine.save()
            return change
        self.snapshot(change, f"profile-{profile.uuid}-padding",
                      {"uuid": profile.uuid, "config": profile.config})  # fmt: skip
        # The written values live in a 0600 file, like every panel snapshot.
        change["details"]["writtenPath"] = save_snapshot(
            self.engine.store, self.engine.run["runId"], f"padding-{change['changeId'][:8]}",
            written)  # fmt: skip
        self.engine.save()
        self.client.patch_profile(profile.uuid, config)
        for host in hosts:
            if xhttp.own_extra(host.xhttp_extra) is None:
                continue  # it hands out the inbound's extra, padding included (§10.6)
            fields = written[uuids[host.inbound_uuid]]
            self.client.patch_host(host.uuid,
                                   {"xhttpExtraParams": xhttp.with_padding(host.xhttp_extra,
                                                                           fields)})  # fmt: skip
        return change

    def uplink(self, item: Any) -> Change:
        """§10.6: only the host's extra: uploads go as GET, which the CDN lets through.

        A host without its own extra hands out the inbound's: it gets a copy of that
        with the method, or it would lose the inbound's other fields.
        """
        host_uuid = item.params["host"]
        params = {"host": host_uuid, "remark": item.params.get("remark", "")}
        change = self.change("xhttp.uplink_get", item.target, params)
        host = next((h for h in self.client.hosts() if h.uuid == host_uuid), None)
        if host is None:
            raise PanelError("bad_response", "the host is gone")
        inbound = self.inbound_extra(host.inbound_uuid)
        own = xhttp.own_extra(host.xhttp_extra)
        written = xhttp.uplink_get(own if own is not None else inbound)
        previous = (xhttp.effective(host.xhttp_extra, inbound) or {}).get("uplinkHTTPMethod")
        # The extras may carry padding values: 0600 snapshots, never run.json (§10.6).
        self.snapshot(change, f"host-{host_uuid[:8]}-extra", {"extra": host.xhttp_extra})
        change["details"] = {
            "previous": previous,
            "extraWasNone": own is None,
            "writtenPath": save_snapshot(self.engine.store, self.engine.run["runId"],
                                         f"host-{host_uuid[:8]}-extra-written", written),
        }  # fmt: skip
        self.engine.save()
        self.client.patch_host(host_uuid, {"xhttpExtraParams": written})
        return change

    def inbound_extra(self, inbound_uuid: Optional[str]) -> Optional[dict]:
        """The extra of the inbound a host belongs to, as the panel holds it now."""
        for profile in self.client.profiles():
            for inbound in profile.inbounds:
                if inbound.uuid == inbound_uuid:
                    return xhttp.inbound_extra(profile.inbound_config(inbound.tag))
        return None

    # -- checking again --------------------------------------------------------
    def recheck(self, item: Any, change: Change) -> bool:
        try:
            if item.fix_id == "xui.links_domain":
                from kerberos.fixes import xui_links

                return xui_links.matches(self.client, change)
            if item.fix_id in ("xui.fingerprint", "xui.padding"):
                from kerberos.fixes import xui_inbounds

                return xui_inbounds.matches(self.client, change)
            if item.fix_id in ("xui.sub_routing", "xui.ping_type", "xui.sub_json",
                               "xui.sub_json_ua"):  # fmt: skip
                from kerberos.fixes import xui_subscription

                return xui_subscription.matches(self.client, change)
            if item.fix_id == "xui.reserve":
                from kerberos.fixes import xui_reserve

                return xui_reserve.matches(self.client, change)
            if item.fix_id == "xui.sub_names":
                from kerberos.fixes import xui_names

                return xui_names.matches(self.client, change)
            if item.fix_id == "reality.own_names":
                from kerberos.fixes import own_names

                return own_names.matches(self.client, change)
            if item.fix_id == "xui.reality_port":
                from kerberos.fixes import xui_port

                return xui_port.matches(self.client, change) and self.answers_443(item)
            if item.fix_id == "xui.xray_template":
                from kerberos.fixes import xui_xray

                return xui_xray.matches(self.client)
            if item.fix_id == "sub.ping_type":
                headers = self.client.sub_settings().headers
                return any(k.lower() == "ping-type" for k in headers)
            hosts = {h.uuid: h for h in self.client.hosts()}
            if item.fix_id == "host.fingerprint":
                host = hosts.get(item.params["host"])
                return bool(host) and not wants_firefox(host.fingerprint)
            if item.fix_id == "sub.template":
                wanted = set(self.templates().values())
                return all(hosts[u].template_uuid in wanted for u in change["details"]["hosts"]
                           if u in hosts)  # fmt: skip
            if item.fix_id == "reserve":
                for host_uuid in change["details"]["hosts"]:
                    host = hosts.get(host_uuid)
                    if host is None or not set(host.tags) & set(change["details"]["tags"].values()):
                        return False
                return True
            if item.fix_id == "xhttp.uplink_get":
                host = hosts.get(item.params["host"])
                return bool(host and (host.xhttp_extra or {}).get("uplinkHTTPMethod") == "GET")
            if item.fix_id == "xhttp.padding":
                return self.padding_matches(change, hosts)
        except PanelError:
            return False
        return True

    def answers_443(self, item: Any) -> bool:
        """K46: TLS meets Reality on <IPv4>:443 from this server; the node of a reserve
        takes a few seconds to restart its Xray."""
        from kerberos.fixes.reserve_steal import reserve_ipv4
        from kerberos.fixes.self_steal import CHECK_ATTEMPTS, CHECK_PAUSE
        from kerberos.fixes.xui_port import PORT

        ip = reserve_ipv4(self.env.prober, item.params.get("address") or "")
        if not ip:
            return False
        for attempt in range(CHECK_ATTEMPTS):
            tls = self.env.prober.tls_names(ip, PORT, None)
            self.engine.note(item, "log.check_port", ip=ip, port=PORT, attempt=attempt + 1,
                             total=CHECK_ATTEMPTS, tls=tls.error if not tls.ok else "")  # fmt: skip
            if tls.ok:
                return True
            if attempt + 1 < CHECK_ATTEMPTS:
                self.env.clock.sleep(CHECK_PAUSE)
        return False

    def read_moved_server(self, item: Any) -> None:
        """K55: the score after sees this server as Reality stands now. Its facts and the
        outside probe were taken before the move: the old port would count as a stray public
        one, and `probe.no_sni` would look for the site on 443 with a probe of the old port.
        A reserve is not among the nodes the checks read: the panel read again does for it."""
        from kerberos.fixes.xui_port import PORT
        from kerberos.nodes import schema
        from kerberos.nodes.transport import NodeAgentError, TransportError
        from kerberos.state import reserve_address

        ref = item.params.get("node") or ""
        data = self.session.data.get("input")
        node = data.node_data(ref) if data is not None and not reserve_address(ref) else None
        if node is None:
            return
        try:
            node.facts = schema.facts(self.env.transport.agent(self.engine.target(ref), "facts"))
        except (NodeAgentError, TransportError, schema.BadAnswer):
            pass  # the score after then counts the facts KERBEROS has
        prober = self.env.prober
        if prober is None or not node.ipv4:
            return
        tls = prober.tls_names(node.ipv4, PORT, None)
        data.tls[node.ipv4] = tls
        for name in tls.names:
            if data.resolves_to(name, data.node_ips(node)):
                data.pages[(node.ipv4, PORT, name, "/")] = prober.http(node.ipv4, PORT, name, "/")
                break

    def padding_matches(self, change: Change, hosts: dict) -> bool:
        """The server and every client of the inbound carry the same padding fields."""
        details = change["details"]
        if not details["inbounds"]:
            return True
        written = load_snapshot(details.get("writtenPath")) or {}
        profile = next((p for p in self.client.profiles() if p.uuid == details["profileUuid"]),
                       None)  # fmt: skip
        if profile is None:
            return False
        for tag in details["inbounds"]:
            server_extra = xhttp.inbound_extra(profile.inbound_config(tag))
            server = xhttp.padding_of(server_extra)
            if not server or server != written.get(tag):
                return False
            for host_uuid, host_tag in details["hosts"].items():
                host = hosts.get(host_uuid)
                if host_tag != tag:
                    continue
                # A client gets its host's extra, or the inbound's when the host has none.
                if (
                    host is None
                    or xhttp.padding_of(xhttp.effective(host.xhttp_extra, server_extra)) != server
                ):
                    return False
        return True
