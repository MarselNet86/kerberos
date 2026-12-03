"""K46: Reality of 3x-ui on port 443 (tech.md §7.6 «Reality на 443»): a browser asks the
site of «Свой домен» on 443, so the inbound KERBEROS makes for a reserve takes 443, and a
Reality in place moves there when nothing holds 443 on its server."""

from test_one_button import GO, OUT, PANEL
from test_reserve_domain import AGAIN, UUID, reserve_commands, reserve_inbound
from test_reserve_server import NEW, server_app
from test_xui_flow import ROLLBACK, last_run, xui_app

from kerberos.copy import t
from kerberos.demo.xui import RESERVE_IP
from kerberos.fixes import plan as plan_module
from kerberos.flow import EXIT_OK, EXIT_PARTIAL

SECOND = AGAIN + ["esc", "esc"] + GO + OUT  # no domain for the main, none for the reserve
TO_START = AGAIN + ["esc", "esc"]


def reserve_on(app, port, remark=None):
    """After the first run: the reserve's inbound as if it stood on another port."""
    item, _ = reserve_inbound(app)
    remote = app.env.xui_transport.node_remotes[item["nodeId"]]
    for mirror in remote["inbounds"]:
        if mirror["port"] == item["port"]:
            mirror["port"] = port
    item["port"] = port
    if remark is not None:
        item["remark"] = remark
    return item


def first_run():
    app, term = server_app(NEW + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    return app, term


def row(app):
    return [i for i in app.session.data["plan"] if i.fix_id == "xui.reality_port"]


def port_change(app):
    return [c for c in last_run(app)["changes"] if c["fixId"] == "xui.reality_port"]


def test_a_new_reserve_inbound_takes_443_not_the_mains_port():
    app, _term = server_app(NEW + GO + PANEL + OUT)
    main = next(i for i in app.env.xui_transport.inbounds if i["id"] == 1)  # the demo's Reality
    main["port"] = 8443  # before K46 the reserve took the main's port
    assert app.run("fix") == EXIT_OK
    item, _ = reserve_inbound(app)
    assert item["port"] == 443


def test_a_reserve_kerberos_made_moves_to_443_by_default():
    app, term = first_run()
    item = reserve_on(app, 8443)
    app.env.transport.log.clear()
    term.frames.clear()
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    [plan_row] = row(app)
    assert plan_row.selected and plan_row.target == f"node:{UUID}"
    assert item["port"] == 443
    assert app.env.xui_transport.port_moves == [(item["id"], 8443, 443)]
    assert "xui-node" in reserve_commands(app), "the agent says what listens on the reserve"
    [change] = port_change(app)
    assert change["state"] == "applied" and change["details"]["inbounds"] == {
        str(item["id"]): 8443}  # fmt: skip
    assert ("tls", RESERVE_IP, 443, None) in app.env.prober.calls
    after = [f for f in last_run(app)["findingsAfter"] if f["checkId"] == "xui.reality_port"]
    assert all(f["ok"] for f in after)


def test_rollback_puts_the_old_port_back():
    app, _term = first_run()
    item = reserve_on(app, 8443)
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*ROLLBACK)
    app.run("rollback")
    assert item["port"] == 8443


def test_a_port_shut_from_outside_goes_back():
    app, _term = first_run()
    item = reserve_on(app, 8443)
    app.env.prober.closed.add((RESERVE_IP, 443))
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_PARTIAL
    [change] = port_change(app)
    assert change["state"] == "rolled_back" and change["error"] == "recheck_failed"
    assert item["port"] == 8443


def test_something_on_443_of_the_reserve_leaves_the_port():
    app, _term = first_run()
    item = reserve_on(app, 8443)
    remote = app.env.xui_transport.node_remotes[item["nodeId"]]
    remote["inbounds"].append({"port": 443})  # nginx of the person, say: xui-node lists it
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_PARTIAL
    [change] = port_change(app)
    assert change["state"] == "failed" and change["error"] == "port_busy"
    assert item["port"] == 8443 and not app.env.xui_transport.port_moves


def test_another_inbound_on_443_of_that_node_means_no_finding():
    app, _term = first_run()
    item = reserve_on(app, 8443)
    panel = app.env.xui_transport
    other = {**item, "id": max(i["id"] for i in panel.inbounds) + 1, "port": 443,
             "enable": False, "tag": "n-other-443", "remark": "off"}  # fmt: skip
    panel.inbounds.append(other)
    app.env.terminal.feed(*(TO_START + ["q", "enter"]))
    app.run("fix")
    assert not row(app)


def test_the_persons_own_reserve_inbound_is_not_marked():
    app, _term = first_run()
    reserve_on(app, 8443, remark="my reserve")
    app.env.terminal.feed(*(TO_START + ["q", "enter"]))
    app.run("fix")
    [plan_row] = row(app)
    assert not plan_row.selected and plan_row.blocked is None
    assert not plan_row.params["made"]


# -- this server -------------------------------------------------------------------------
THIS = "127.0.0.1"
# S2, S4 summary, then no domain and no reserve on the start screen
XUI_TO_START = ["down", "enter"] + list("admin") + ["enter"] + list("pw") + ["enter"] * 2
XUI_TO_START += ["esc", "esc"]


def main_on(app, port):
    panel = app.env.xui_transport
    main = next(i for i in panel.inbounds if i["id"] == 1)  # the demo's Reality
    main["port"] = port
    facts = app.env.transport.nodes[THIS].state["facts"]
    facts["listening"] = [s for s in facts["listening"] if s["port"] != 443]
    return main


def test_the_main_is_found_and_waits_for_the_person():
    app, term = xui_app(XUI_TO_START + ["q", "enter"])
    main = main_on(app, 8443)
    app.run("fix")
    [plan_row] = row(app)
    assert plan_row.target == "node:local" and plan_row.params["inbounds"] == [main["id"]]
    assert not plan_row.selected, "links of the person's clients change port"
    found = [f for f in last_run(app)["findings"] if f["checkId"] == "xui.reality_port"]
    assert found and not found[0]["ok"] and found[0]["evidence"]["port"] == 8443


def test_the_main_moves_when_marked(monkeypatch):
    original = plan_module.port_plan

    def marked(items, findings, data):
        original(items, findings, data)
        for item in items.values():
            if item.fix_id == "xui.reality_port":
                item.selected = True

    monkeypatch.setattr(plan_module, "port_plan", marked)
    app, term = xui_app(XUI_TO_START + GO + PANEL + OUT)
    main = main_on(app, 8443)
    assert app.run("fix") == EXIT_OK
    assert main["port"] == 443
    [change] = port_change(app)
    assert change["state"] == "applied" and change["target"] == "node:local"
    assert t("fix.xui_port.warning", address=app.session.snapshot.nodes[0].address)[:30]


def test_ufw_on_this_server_blocks_the_row():
    app, _term = xui_app(XUI_TO_START + ["q", "enter"])
    main_on(app, 8443)
    app.env.transport.nodes[THIS].state["facts"]["firewall"] = {"ufw": "active"}
    app.run("fix")
    [plan_row] = row(app)
    assert plan_row.blocked == "ufw_active" and not plan_row.selected


def test_443_held_on_this_server_means_no_finding():
    app, _term = xui_app(XUI_TO_START + ["q", "enter"])
    main_on(app, 8443)
    facts = app.env.transport.nodes[THIS].state["facts"]
    nginx = {"proto": "tcp", "address": "0.0.0.0", "port": 443, "process": "nginx",
             "docker": False, "firewalled": False}  # fmt: skip
    facts["listening"].append(nginx)
    app.run("fix")
    assert not row(app)
