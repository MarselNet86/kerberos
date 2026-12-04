"""K40: a reserve server of 3x-ui from the image of a server KERBEROS knows shows the same
host key; the key screen says so and its keys are made anew while the reserve is set up
(tech.md §7.6 «Новый сервер»), as `hostkeys.regenerate` on a node (§10.3)."""

from helpers import flat, seen
from test_one_button import CHOOSE, GO, LOGIN, OUT, PANEL, titled
from test_reserve_server import NEW, reserve_node, server_app
from test_xui_flow import ROLLBACK, last_run

from kerberos.agent import AGENT_VERSION
from kerberos.copy import t
from kerberos.demo.xui import RESERVE_IP
from kerberos.flow import EXIT_OK, EXIT_PARTIAL
from kerberos.screens import start
from kerberos.screens.reserve_server import record_uuid

THIS = "127.0.0.1"  # the 3x-ui server reaches itself over SSH here (§7.6)


def same_key_app(keys, **kwargs):
    """The reserve shows the host key of this server: one image of the hoster."""
    app, term = server_app(keys, **kwargs)
    reserve_node(app).host_key = app.env.transport.nodes[THIS].host_key
    return app, term


def key_change(app):
    return next(c for c in last_run(app)["changes"] if c["fixId"] == "hostkeys.regenerate")


def warned(term):
    return seen(term, t("xui_reserve.server.key_same", servers=t("xui_reserve.server.this"),
                        address=RESERVE_IP))  # fmt: skip


def test_the_key_screen_says_the_key_is_this_servers():
    app, term = same_key_app(NEW + ["q", "enter"])
    app.run("fix")
    assert warned(term)
    [item] = [i for i in app.session.data["plan"] if i.fix_id == "xui.reserve"]
    server = item.params["newServer"]
    assert server["regenerateKeys"] and server["sharedWith"] == [t("xui_reserve.server.this")]


def test_the_start_screen_warns_before_the_one_button():
    app, term = same_key_app(NEW + ["space", "q", "enter"])
    app.run("fix")
    screen = flat(titled(term, "start.title")[-1])
    wanted = t("fix.xui_reserve.warning.hostkeys", address=RESERVE_IP,
               servers=t("xui_reserve.server.this"))  # fmt: skip
    assert flat(wanted)[:60] in screen


def test_the_reserve_gets_new_keys_pinned_and_confirmed():
    app, term = same_key_app(NEW + GO + PANEL + OUT)
    old = reserve_node(app).host_key
    assert app.run("fix") == EXIT_OK
    new = reserve_node(app).host_key
    assert new.blob != old.blob
    assert app.env.state.pinned(RESERVE_IP, 22) == new.blob
    change = key_change(app)
    assert change["state"] == "confirmed" and change["error"] is None
    assert change["target"] == f"node:{record_uuid(RESERVE_IP)}"
    assert change["details"]["previousKey"] == old.blob
    assert next(c for c in last_run(app)["changes"]
                if c["fixId"] == "xui.reserve")["state"] == "applied"  # fmt: skip
    assert any(t("log.hostkeys_done", address=RESERVE_IP, fingerprint=new.fingerprint) in flat(f)
               for f in titled(term, "s8.title"))  # fmt: skip
    end = flat(titled(term, "done.title")[-1])
    assert t("s9.save.hostkeys", nodes=RESERVE_IP, command=f"ssh-keygen -R {RESERVE_IP}") in end


def test_a_different_key_is_left_as_it_is():
    app, term = server_app(NEW + GO + PANEL + OUT)
    old = reserve_node(app).host_key
    assert app.run("fix") == EXIT_OK
    assert not warned(term)
    assert reserve_node(app).host_key == old
    assert not any(c["fixId"] == "hostkeys.regenerate" for c in last_run(app)["changes"])


def test_a_confirm_that_fails_brings_the_old_key_back_and_the_reserve_goes_on():
    app, term = same_key_app(NEW + GO + PANEL + OUT)
    old = reserve_node(app).host_key
    reserve_node(app).state["confirm_fails"] = True
    assert app.run("fix") == EXIT_PARTIAL
    assert reserve_node(app).host_key == old
    assert app.env.state.pinned(RESERVE_IP, 22) == old.blob
    change = key_change(app)
    assert change["state"] == "rolled_back" and change["error"] == "confirm_failed"
    assert next(c for c in last_run(app)["changes"]
                if c["fixId"] == "xui.reserve")["state"] == "applied"  # fmt: skip
    assert any(t("log.hostkeys_failed", reason=t("error.confirm_failed"))[:40] in flat(f)
               for f in titled(term, "s8.title"))  # fmt: skip


def test_rollback_brings_the_old_key_back():
    app, _term = same_key_app(NEW + GO + PANEL + OUT)
    old = reserve_node(app).host_key
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert reserve_node(app).host_key == old
    assert app.env.state.pinned(RESERVE_IP, 22) == old.blob


def test_new_keys_add_to_the_estimate():
    class Item:
        def __init__(self, **params):
            self.fix_id, self.params = "xui.reserve", params

    plain = start.estimate([Item(reserveInstall=True, newServer={})])
    keys = start.estimate([Item(reserveInstall=True, newServer={"regenerateKeys": True})])
    assert plain == t("start.minutes", n=2) and keys == t("start.minutes", n=3)
    assert start.estimate([Item(newServer={"regenerateKeys": True})]) == t("start.under_minute")


def test_a_reserve_kerberos_reached_before_gets_new_keys_too():
    """The key was pinned in an earlier run: no key screen, the same key is still found."""
    from test_reserve_server import DOMAIN, SERVER
    from test_xui_reserve import ADD, ASKED

    app, term = same_key_app(NEW + ["q", "enter"])
    app.run("fix")
    term.frames.clear()
    app.env.terminal.feed(*(ASKED + ADD + SERVER + DOMAIN + ["q", "enter"]))
    app.run("fix")
    assert not seen(term, t("xui_reserve.server.key_ok")), "the key was pinned before"
    [item] = [i for i in app.session.data["plan"] if i.fix_id == "xui.reserve"]
    assert item.params["newServer"]["regenerateKeys"]


# -- K41: a reserve that is in place already ------------------------------------
def reserve_in_place(keys):
    """A reserve set up by K39 that kept the key of this server (its new keys did not come
    up), then a second run of «Исправление» with `keys`."""
    app, term = same_key_app(NEW + GO + PANEL + OUT)
    reserve_node(app).state["confirm_fails"] = True
    assert app.run("fix") == EXIT_PARTIAL
    reserve_node(app).state["confirm_fails"] = False
    term.frames.clear()
    app.env.terminal.feed(*keys)
    return app, term


# S2, S4; the start screen asks the main's domain: skipped. The reserve has its own (K50).
AGAIN = CHOOSE + LOGIN + ["enter", "esc"]
CHECK = CHOOSE + LOGIN + ["enter"]  # «Проверка» asks no domain


def test_the_check_finds_a_reserve_with_this_servers_key():
    app, term = reserve_in_place(CHECK + ["q", "enter"])
    app.run("check")
    [found] = [f for f in last_run(app)["findings"] if f["checkId"] == "xui.reserve_hostkey"]
    assert not found["ok"] and found["target"] == f"node:{record_uuid(RESERVE_IP)}"
    assert found["evidence"]["with"] == [app.env.state.node("local").name]
    assert seen(term, t("check.xui.reserve_hostkey.short"))


def test_fix_gives_the_reserve_in_place_new_keys():
    app, term = reserve_in_place(AGAIN + GO + OUT)
    old = reserve_node(app).host_key
    assert app.run("fix") == EXIT_OK
    [item] = [i for i in app.session.data["plan"] if i.fix_id == "hostkeys.regenerate"]
    assert item.selected and item.node_uuid == record_uuid(RESERVE_IP)
    assert reserve_node(app).host_key.blob != old.blob
    assert app.env.state.pinned(RESERVE_IP, 22) == reserve_node(app).host_key.blob
    assert key_change(app)["state"] == "confirmed"
    assert t("s9.save.hostkeys", nodes=RESERVE_IP, command=f"ssh-keygen -R {RESERVE_IP}") in flat(
        titled(term, "done.title")[-1]
    )
    found = [f for f in last_run(app)["findingsAfter"] if f["checkId"] == "xui.reserve_hostkey"]
    assert found and all(f["ok"] for f in found)


def test_the_reserve_in_place_gets_the_current_agent_before_its_keys():
    app, _term = reserve_in_place(AGAIN + GO + OUT)
    node = reserve_node(app)
    node.agent_version, node.agent_sha = "0.14.0", "0" * 64
    app.env.transport.log.clear()
    assert app.run("fix") == EXIT_OK
    commands = [c for a, c in app.env.transport.log if a == RESERVE_IP]
    update = next(i for i, c in enumerate(commands) if c.startswith("update "))
    keys = next(i for i, c in enumerate(commands) if c.startswith("apply hostkeys.regenerate"))
    assert update < keys and node.agent_version == AGENT_VERSION
    assert key_change(app)["state"] == "confirmed"


def test_a_third_run_plans_nothing_for_the_reserve():
    app, _term = reserve_in_place(AGAIN + GO + OUT)
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*(AGAIN + ["q", "enter"]))
    app.run("fix")
    assert not any(i.fix_id == "hostkeys.regenerate" for i in app.session.data["plan"])


def test_rollback_of_the_second_run_brings_the_old_key_back():
    app, _term = reserve_in_place(AGAIN + GO + OUT)
    old = reserve_node(app).host_key
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert reserve_node(app).host_key == old
    assert app.env.state.pinned(RESERVE_IP, 22) == old.blob


def test_the_rule_compares_the_reserves_with_the_servers_kerberos_knows():
    from types import SimpleNamespace

    from kerberos.checks import CheckInput
    from kerberos.checks.rules import xui_reserve_hostkey

    def server(uuid, fp, name=""):
        address = uuid.partition(":")[2] or "127.0.0.1"
        return {"uuid": uuid, "name": name or address, "address": address, "fingerprint": fp}

    data = CheckInput(snapshot=SimpleNamespace(kind="3x-ui"), nodes=[])
    data.server_keys = [
        server("local", "A", "main"),
        server("reserve:192.0.2.7", "A"),
        server("reserve:192.0.2.8", "B"),
        server("reserve:192.0.2.9", "B"),
    ]
    found = {f["target"]: f for f in xui_reserve_hostkey(data)}
    assert set(found) == {
        "node:reserve:192.0.2.7",
        "node:reserve:192.0.2.8",
        "node:reserve:192.0.2.9",
    }, "this server itself is no finding"
    assert found["node:reserve:192.0.2.7"]["evidence"]["with"] == ["main"]
    assert found["node:reserve:192.0.2.8"]["evidence"]["with"] == ["192.0.2.9"]
    assert not any(f["ok"] for f in found.values())
    data.server_keys = data.server_keys[:1] + data.server_keys[2:3]
    assert [f["ok"] for f in xui_reserve_hostkey(data)] == [True]
