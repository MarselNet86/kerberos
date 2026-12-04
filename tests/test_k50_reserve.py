"""K50: a reserve of 3x-ui that KERBEROS sets up goes only with its own domain (tech.md §7.6
«Новый сервер», «Свой домен резерва»). Esc on its domain means no reserve; the inbound it
makes points at the reserve's own site from the first write; `xui.reserve` waits for the
DNS of that domain; and when «Свой домен» of the reserve fails in the same run, the reserve
goes back and the inbound it made is deleted: no reserve without its own site."""

import copy
import json

from helpers import flat, seen
from test_one_button import GO, OUT, PANEL, titled
from test_reserve_server import (
    DOMAIN,
    FORM,
    NEW,
    RESERVE_DOMAIN,
    STUB,
    WHOIS,
    change_of,
    reserve_node,
    server_app,
)
from test_xui_flow import last_run
from test_xui_reserve import SPARE, signed_in, with_node

from kerberos.copy import t
from kerberos.demo.xui import RESERVE_IP, reality_stream
from kerberos.fixes import xui_reserve
from kerberos.fixes.plan import PlanItem, follow_xui_reserve
from kerberos.flow import EXIT_OK, EXIT_PARTIAL, EXIT_ROLLBACK_FAILED
from kerberos.panel.xui_fake import FakeXui, raw_inbound
from kerberos.screens.reserve_server import record_uuid

RECORD = f"A {RESERVE_DOMAIN} → {RESERVE_IP}"
TICKS = ["tick"] * 12  # the start screen resolves a waiting domain again every 10 s


def reserve_changes(app):
    return [c for c in last_run(app)["changes"] if c["fixId"] == "xui.reserve"]


def reserve_applies(app):
    return [c for a, c in app.env.transport.log if a == RESERVE_IP and c.startswith("apply ")]


def node_inbounds(panel):
    return [i for i in panel.inbounds if i.get("nodeId")]


def reality_of(stream):
    stream = json.loads(stream) if isinstance(stream, str) else stream
    return stream["realitySettings"]


# -- Esc on the domain -------------------------------------------------------------------
def test_esc_on_the_reserve_domain_means_no_reserve_and_nothing_is_written():
    app, term = server_app(FORM + ["esc"] + GO + PANEL + OUT)
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("xui_reserve.domain.ask", address=RESERVE_IP)[:60])
    assert seen(term, t("xui_reserve.skip"))
    assert reserve_changes(app) == []
    assert panel.nodes == [] and panel.balancers == [] and node_inbounds(panel) == []
    assert not [e for e in panel.log if e[1] in ("panel/api/nodes/add", "panel/api/inbounds/add")]
    assert not reserve_node(app).state["xui"]["present"]
    assert reserve_applies(app) == [], "no 3x-ui, no site: nothing changed on the server"
    plan = app.session.data["plan"]
    [item] = [i for i in plan if i.fix_id == "xui.reserve"]
    assert not item.selected and "newServer" not in item.params and "newNode" not in item.params
    assert not [i for i in plan if i.node_uuid == record_uuid(RESERVE_IP)]


# -- the inbound KERBEROS makes ----------------------------------------------------------
def test_every_write_of_the_made_inbound_has_the_own_site_and_only_the_domain():
    app, _term = server_app(NEW + GO + PANEL + OUT)
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_OK
    made = change_of(app)["details"]["inboundCreated"]
    paths = ("panel/api/inbounds/add", f"panel/api/inbounds/update/{made}")
    writes = [data for method, path, data in panel.log if method == "POST" and path in paths]
    assert len(writes) >= 2, "made, then its Reality and its name written again"
    for data in writes:
        reality = reality_of(data["streamSettings"])
        assert reality["target"] == STUB and reality["serverNames"] == [RESERVE_DOMAIN]
    assert reality_of(panel.node_stream(made))["target"] == STUB and not panel.refused
    assert reserve_node(app).state["site"] == RESERVE_DOMAIN


def test_the_inbound_is_made_on_the_main_word_for_the_target():
    """Before v2.8 3x-ui called the target `dest`: the new inbound keeps the main's word."""
    old = {"dest": "www.example.net:443", "serverNames": ["www.example.net"]}
    main = {"protocol": "vless", "settings": {"clients": []},
            "streamSettings": {"security": "reality", "realitySettings": old}}  # fmt: skip
    keys = {"privateKey": "priv", "publicKey": "pub"}
    made = xui_reserve.new_inbound(main, 3, 443, keys, RESERVE_DOMAIN, STUB, ["a" * 16])
    reality = made["streamSettings"]["realitySettings"]
    assert reality["dest"] == STUB and "target" not in reality
    assert reality["serverNames"] == [RESERVE_DOMAIN]
    assert "www.example.net" not in json.dumps(made)


# -- the DNS of the reserve's domain -----------------------------------------------------
def test_the_reserve_waits_while_the_dns_of_its_domain_does_not_match():
    app, term = server_app(FORM + DOMAIN + WHOIS + GO + PANEL + OUT, dns=False)
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("start.domain.wait", node=RESERVE_IP, record=RECORD))
    assert reserve_changes(app) == [], "not applied: no 3x-ui, no node, nothing in the panel"
    assert panel.nodes == [] and panel.balancers == [] and reserve_applies(app) == []
    [item] = [i for i in app.session.data["plan"] if i.fix_id == "xui.reserve"]
    assert not item.selected and item.params["newServer"]["domain"] is None
    # S9: the one step is the domain's record (with the reserve's IP), not «no reserve»
    final = flat(titled(term, "done.title")[-1])
    assert t("todo.domain", node=RESERVE_IP)[:40] in final and RECORD in final
    assert t("todo.xui_reserve")[:40] not in final


def record_appears_later(app):
    """The record is not there when the domain is typed; the next look finds it."""
    prober = app.env.prober
    resolve, looked = prober.resolve, []

    def later(name):
        if name == RESERVE_DOMAIN and not looked:
            looked.append(name)
            return []
        return resolve(name)

    prober.resolve = later


def test_the_reserve_goes_once_the_dns_of_its_domain_matches():
    app, term = server_app(FORM + DOMAIN + WHOIS + TICKS + GO + PANEL + OUT)
    record_appears_later(app)
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("start.domain.wait", node=RESERVE_IP, record=RECORD))
    assert seen(term, t("start.domain.ok", node=RESERVE_IP, domain=RESERVE_DOMAIN))
    [change] = reserve_changes(app)
    assert change["state"] == "applied"
    assert change["params"]["newServer"]["domain"] == RESERVE_DOMAIN
    [made] = node_inbounds(app.env.xui_transport)
    assert reality_of(made["streamSettings"])["serverNames"] == [RESERVE_DOMAIN]


def test_a_reserve_marked_while_its_domain_waits_is_refused_before_anything(monkeypatch):
    """However the plan came to mark it, the step itself checks the domain's row: nothing is
    installed on the server and nothing is written in the panel without it."""
    from kerberos.fixes import plan as plan_module
    from kerberos.screens import fix as fix_screen

    def mark(items):
        for item in items:
            if item.fix_id == "xui.reserve" and item.params.get("newServer"):
                item.selected = True

    monkeypatch.setattr(plan_module, "follow_xui_reserve", mark)
    monkeypatch.setattr(fix_screen, "follow_xui_reserve", mark)
    app, term = server_app(FORM + DOMAIN + WHOIS + GO + PANEL + OUT, dns=False)
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_PARTIAL
    assert seen(term, t("error.need_domain"))
    assert reserve_changes(app) == []
    assert panel.nodes == [] and panel.balancers == [] and node_inbounds(panel) == []
    assert not reserve_node(app).state["xui"]["present"] and reserve_applies(app) == []


# -- a reserve without its own site does not stay ----------------------------------------
def test_a_failed_own_domain_takes_the_reserve_back_and_deletes_its_inbound():
    app, term = server_app(NEW + GO + PANEL + OUT)
    reserve_node(app).state["fail"]["self_steal.site"] = "certbot_failed"
    panel = app.env.xui_transport
    clients = copy.deepcopy(panel.inbounds[0]["settings"]["clients"])
    assert app.run("fix") == EXIT_PARTIAL
    change = change_of(app)
    assert change["state"] == "rolled_back" and change["error"] == "certbot_failed"
    made = change["details"]["inboundCreated"]
    assert change["details"]["inboundDeleted"] == made
    assert ("POST", f"panel/api/inbounds/del/{made}", None) in panel.log
    assert node_inbounds(panel) == [] and panel.balancers == []
    [node] = panel.nodes  # the node and its 3x-ui stay, as after a rollback (§7.6)
    assert panel.node_remotes[node["id"]]["inbounds"] == [], "gone from the node too"
    assert made not in panel.node_applied
    assert panel.inbounds[0]["settings"]["clients"] == clients, "the main keeps its clients"
    assert reserve_node(app).state["xui"]["present"]
    assert reserve_node(app).state.get("site") is None
    assert seen(term, t("apply.rolled_back", reason=t("error.certbot_failed")))
    found = {f["checkId"]: f for f in last_run(app)["findingsAfter"]}
    assert not found["xui.reserve_missing"]["ok"], "no reserve is left in the subscription"


def test_a_reserve_that_does_not_go_back_keeps_its_inbound():
    app, _term = server_app(NEW + GO + PANEL + OUT)
    reserve_node(app).state["fail"]["self_steal.site"] = "certbot_failed"
    panel = app.env.xui_transport
    panel.fail("POST", "panel/api/sub-balancers/1/del", 500, times=10)
    assert app.run("fix") == EXIT_ROLLBACK_FAILED
    change = change_of(app)
    assert change["state"] == "applied" and change["error"] == "rollback_failed"
    assert change["details"]["failure"] == "certbot_failed"
    assert "inboundDeleted" not in change["details"]
    assert not [e for e in panel.log if e[1].startswith("panel/api/inbounds/del/")]
    assert len(node_inbounds(panel)) == 1, "`kerberos rollback` finds the reserve in place"


def test_a_reserve_in_place_that_fails_its_domain_stays_as_it_was():
    """Only an inbound this run made goes: a reserve the person had keeps its inbound."""
    from test_reserve_domain import MOVE, behind_foreign_site

    app, term = server_app(NEW + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    item = behind_foreign_site(app)
    reserve_node(app).state["fail"]["self_steal.site"] = "certbot_failed"
    term.frames.clear()
    app.env.terminal.feed(*MOVE)
    assert app.run("fix") == EXIT_PARTIAL
    panel = app.env.xui_transport
    assert [i["id"] for i in node_inbounds(panel)] == [item["id"]] and panel.balancers
    assert not [e for e in panel.log if e[1].startswith("panel/api/inbounds/del/")]
    assert reserve_changes(app) == []


# -- the fake panel, as 3x-ui v3.12 deletes an inbound -----------------------------------
def test_the_fake_deletes_an_inbound_from_the_panel_its_balancers_and_its_node():
    panel = FakeXui(release=(3, 12))
    user = {"id": "00000000-0000-4000-8000-000000000001", "email": "demo-user-1"}
    panel.inbounds = [raw_inbound(1, 443, "vless", reality_stream(), clients=[user])]
    with_node(panel)
    spare = next(i for i in panel.inbounds if i["id"] == SPARE)
    mirror = {**copy.deepcopy(spare), "tag": "inbound-443"}  # the node calls it its own way
    panel.node_remotes[1] = {"inbounds": [mirror], "busy": []}
    panel.node_applied[SPARE] = copy.deepcopy(spare["streamSettings"])
    client = signed_in(panel)
    client.create_balancer(xui_reserve.balancer_fields([1], SPARE))
    client.bulk_attach(["demo-user-1"], [SPARE])
    client.del_inbound(SPARE)
    assert ("POST", f"panel/api/inbounds/del/{SPARE}", None) in panel.log
    assert [i["id"] for i in panel.inbounds] == [1], "the main inbound stays"
    assert panel.balancers[0]["inboundIds"] == [1]
    assert panel.node_remotes[1]["inbounds"] == [] and SPARE not in panel.node_applied
    assert all(SPARE not in c["inboundIds"] for c in client.clients())
    client.del_inbound(SPARE)  # an id the panel does not hold: no error, as v3.12
    assert panel.deleted == [SPARE, SPARE]


def reserve_rows(dns, selected=True, blocked=None):
    node = record_uuid(RESERVE_IP)
    reserve = PlanItem("xui.reserve", "panel", None, {"newServer": {"node": node}})
    params = {"address": RESERVE_IP, "domain": RESERVE_DOMAIN, "dns": dns}
    steal = PlanItem("self_steal", f"node:{node}", node, params, selected=selected, blocked=blocked)
    return reserve, steal


def test_the_reserve_follows_the_row_of_its_own_domain():
    reserve, steal = reserve_rows("wait")
    reserve.selected = True
    follow_xui_reserve([reserve, steal])
    assert not reserve.selected and reserve.params["newServer"]["domain"] is None
    steal.params["dns"] = "ok"
    follow_xui_reserve([reserve, steal])
    assert reserve.selected and reserve.params["newServer"]["domain"] == RESERVE_DOMAIN
    reserve.selected = False  # the person unmarks it: a ready domain does not mark it again
    follow_xui_reserve([reserve, steal])
    assert not reserve.selected
    for row in (reserve_rows("ok", selected=False)[1], reserve_rows("ok", blocked="x")[1]):
        reserve.selected = True
        follow_xui_reserve([reserve, row])
        assert not reserve.selected and reserve.params["newServer"]["domain"] is None
