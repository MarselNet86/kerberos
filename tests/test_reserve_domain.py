"""K44: the reserve server of 3x-ui gets «Свой домен» as the main has (tech.md §7.6 «Свой
домен резерва»): the domain is asked when the reserve is chosen, the agent puts the stub site
and certificate there, and its Reality points at them through this panel. K50: a reserve
KERBEROS sets up has its own domain from the start (see test_k50_reserve)."""

import copy
import inspect

import pytest
from helpers import flat, seen, typed
from test_one_button import CHOOSE, GO, LOGIN, OUT, PANEL, titled
from test_reserve_server import FORM, NEW, WHOIS, change_of, reserve_node, server_app
from test_xui_flow import ROLLBACK, last_run

from kerberos.agent import AGENT_VERSION
from kerberos.copy import t
from kerberos.demo.xui import RESERVE_IP
from kerberos.fixes.reserve_steal import ReserveSteal
from kerberos.flow import EXIT_OK
from kerberos.nodes import fake_reserve
from kerberos.panel.xui_fake import reaches_host
from kerberos.screens.reserve_server import record_uuid

TO_DOMAIN = FORM  # up to the question of the reserve's domain
DOMAIN = "mp4.example.com"
ASK = typed(DOMAIN) + ["enter"]  # the domain of the reserve, asked right after its key
UUID = record_uuid(RESERVE_IP)
STUB = f"{RESERVE_IP}:8445"  # K45: the site on the reserve's own IPv4, closed outside by nft
FOREIGN = "www.example.net"


def domain_app(keys, dns=True, **kwargs):
    app, term = server_app(keys, dns=dns, **kwargs)
    if dns:
        app.env.prober.dns[DOMAIN] = [RESERVE_IP]
    return app, term


def behind_foreign_site(app):
    """A reserve set up before K50, behind a foreign site: its Reality, in the panel and as
    the node runs it, points at that site."""
    panel = app.env.xui_transport
    item, _ = reserve_inbound(app)
    stream = panel.stream(item["id"])
    stream["realitySettings"].update(target=f"{FOREIGN}:443", serverNames=[FOREIGN])
    panel.node_applied[item["id"]] = copy.deepcopy(stream)
    return item


def reserve_inbound(app):
    panel = app.env.xui_transport
    [node] = panel.nodes
    [item] = [i for i in panel.inbounds if i.get("nodeId") == node["id"]]
    return item, panel.stream(item["id"])["realitySettings"]


def steals(app):
    return [
        c
        for c in last_run(app)["changes"]
        if c["target"] == f"node:{UUID}" and c["fixId"] in ("self_steal.site", "xui.reality")
    ]


def test_the_reserve_is_asked_its_domain_and_gets_it():
    app, term = domain_app(TO_DOMAIN + ASK + WHOIS + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("xui_reserve.domain.ask", address=RESERVE_IP)[:50])
    item, reality = reserve_inbound(app)
    assert reality["target"] == STUB, "the node refuses a pushed target on loopback (K45)"
    assert reality["serverNames"] == [DOMAIN], "an inbound made in this run keeps no old name"
    panel = app.env.xui_transport
    assert panel.node_stream(item["id"])["realitySettings"]["target"] == STUB
    assert not panel.refused
    assert reserve_node(app).state["site"] == DOMAIN
    assert [c["fixId"] for c in steals(app)] == ["self_steal.site", "xui.reality"]
    assert all(c["state"] == "applied" for c in steals(app))
    assert change_of(app)["state"] == "applied"
    assert not [p for p in last_run(app)["pending"] if p.get("nodeUuid") == UUID]
    found = [f for f in last_run(app)["findingsAfter"] if f["checkId"] == "xui.reserve_sni"]
    assert found and all(f["ok"] for f in found)


def test_rollback_takes_the_site_off_the_reserve():
    app, _term = domain_app(TO_DOMAIN + ASK + WHOIS + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert reserve_node(app).state.get("site") is None


def test_rollback_goes_on_when_the_reserve_inbound_is_gone():
    """The person removed the reserve node and its inbound in the panel: its Reality has
    nothing to put back, and the site on the reserve still goes back."""
    app, _term = domain_app(TO_DOMAIN + ASK + WHOIS + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    item, _reality = reserve_inbound(app)
    app.env.xui_transport.inbounds.remove(item)
    app.env.terminal.feed(*ROLLBACK)
    app.run("rollback")
    reality = next(c for c in steals(app) if c["fixId"] == "xui.reality")
    assert reality["state"] == "rolled_back" and reality["error"] is None
    assert reserve_node(app).state.get("site") is None


AGAIN = CHOOSE + LOGIN + ["enter"]  # S2, S4: the start screen asks the main's domain next
MOVE = AGAIN + ["esc"] + ASK + GO + OUT  # no domain for the main; the reserve's is asked


def in_place_run():
    """A second run on a reserve that stood behind a foreign site since before K50."""
    app, term = domain_app(NEW + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    behind_foreign_site(app)
    term.frames.clear()
    app.env.terminal.feed(*MOVE)
    return app, term


def test_a_reserve_in_place_is_found_and_moved_to_its_own_site():
    app, term = in_place_run()
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("start.domain.ask")[:40]), "a reserve in place: the plain question"
    item, reality = reserve_inbound(app)
    assert reality["target"] == STUB and reality["serverNames"][0] == DOMAIN
    assert app.env.xui_transport.node_stream(item["id"])["realitySettings"]["target"] == STUB
    found = [f for f in last_run(app)["findingsAfter"] if f["checkId"] == "xui.reserve_sni"]
    assert found and all(f["ok"] for f in found)


# K50: «Свой домен» keeps no foreign name anywhere. `point()` loses `keep_old` in the change
# that does so for the main and a reserve in place; until then this one waits for it.
KEEPS_OLD = "keep_old" in inspect.signature(ReserveSteal.point).parameters


@pytest.mark.xfail(KEEPS_OLD, reason="needs point() without keep_old (K50)", strict=True)
def test_a_reserve_in_place_keeps_no_foreign_name_and_nothing_to_finalize():
    app, _term = in_place_run()
    assert app.run("fix") == EXIT_OK
    _item, reality = reserve_inbound(app)
    assert reality["serverNames"] == [DOMAIN]
    assert not [p for p in last_run(app)["pending"] if p.get("nodeUuid") == UUID]


def test_the_check_finds_a_reserve_behind_a_foreign_site():
    app, term = domain_app(NEW + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    behind_foreign_site(app)
    term.frames.clear()
    app.env.terminal.feed(*(AGAIN[:-1] + ["enter", "q", "enter"]))
    app.run("check")
    [found] = [f for f in last_run(app)["findings"] if f["checkId"] == "xui.reserve_sni"]
    assert not found["ok"] and found["target"] == f"node:{UUID}"
    assert found["fixId"] == "self_steal"
    assert seen(term, t("check.xui.reserve_sni.short").split()[0])


def test_the_start_screen_shows_the_reserves_domain():
    app, term = domain_app(TO_DOMAIN + ASK + WHOIS + ["q", "enter"])
    app.run("fix")
    screen = flat(titled(term, "start.title")[-1])
    assert t("start.domain.ok", node=RESERVE_IP, domain=DOMAIN) in screen


def test_the_detailed_plan_has_the_reserves_domain_row():
    app, term = domain_app(TO_DOMAIN + ASK + WHOIS + ["esc", "q", "enter"])
    app.run("fix")
    screen = flat(titled(term, "plan.title")[-1])
    assert DOMAIN in screen and RESERVE_IP in screen


def test_an_agent_that_puts_the_site_on_loopback_takes_the_new_reserve_back(monkeypatch):
    site = fake_reserve.apply_site

    def old_agent(node, params, change_id):  # an agent before 0.15: no `listen`, loopback
        details, undo = site(node, params, change_id)
        details.pop("listen", None)
        return details, undo

    monkeypatch.setattr(fake_reserve, "apply_site", old_agent)
    app, _term = domain_app(TO_DOMAIN + ASK + WHOIS + GO + PANEL + OUT)
    app.run("fix")
    [site_change] = steals(app)  # the panel is not touched by the reserve's own domain
    assert site_change["state"] == "rolled_back" and site_change["error"] == "check_failed"
    assert reserve_node(app).state.get("site") is None
    # K50: without its site the reserve made in this run goes, its inbound too
    reserve = change_of(app)
    assert reserve["state"] == "rolled_back" and reserve["error"] == "check_failed"
    panel = app.env.xui_transport
    assert reserve["details"]["inboundDeleted"] == reserve["details"]["inboundCreated"]
    assert not [i for i in panel.inbounds if i.get("nodeId")] and panel.balancers == []


def test_the_fake_node_refuses_a_target_that_reaches_itself_as_3x_ui_does():
    inside = ["127.0.0.1:8445", "[::1]:8445", "10.0.0.5:443", "192.168.1.2:443", "0.0.0.0:443"]
    for target in inside + ["/run/site.sock", "@site", "localhost:443", "stub:8445"]:
        assert reaches_host(target), target
    for target in (STUB, "www.example.com:443", "[2001:db8::1]:8445"):
        assert not reaches_host(target), target


def old_agent_on_reserve(app):
    """The reserve keeps the agent of an older KERBEROS: S4 checks the panel's nodes only."""
    node = reserve_node(app)
    node.agent_version, node.agent_sha = "0.14.0", "0" * 64
    return node


def reserve_commands(app):
    return [command for address, command in app.env.transport.log if address == RESERVE_IP]


def test_an_old_agent_on_the_reserve_is_updated_before_its_site():
    app, _term = in_place_run()
    node = old_agent_on_reserve(app)
    app.env.transport.log.clear()
    assert app.run("fix") == EXIT_OK
    assert node.agent_version == AGENT_VERSION
    assert app.env.state.node(UUID).agent == AGENT_VERSION
    commands = reserve_commands(app)
    update = next(i for i, c in enumerate(commands) if c.startswith("update "))
    site = next(i for i, c in enumerate(commands) if c.startswith("apply self_steal.site"))
    assert update < site
    assert sum(c == "version" for c in commands) == 1, "once a run"
    _item, reality = reserve_inbound(app)
    assert reality["target"] == STUB


def test_a_current_agent_on_the_reserve_is_left_as_it_is():
    app, _term = in_place_run()
    app.env.transport.log.clear()
    assert app.run("fix") == EXIT_OK
    assert [c for c in reserve_commands(app) if c.startswith("apply self_steal.site")]
    assert not [c for c in reserve_commands(app) if c.startswith("update ")]
