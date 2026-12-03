"""K40: a reserve server of 3x-ui from the image of a server KERBEROS knows shows the same
host key; the key screen says so and its keys are made anew while the reserve is set up
(tech.md §7.6 «Новый сервер»), as `hostkeys.regenerate` on a node (§10.3)."""

from helpers import flat, seen
from test_one_button import GO, OUT, PANEL, titled
from test_reserve_server import NEW, reserve_node, server_app
from test_xui_flow import ROLLBACK, last_run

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
    assert t("s9.save.hostkeys", nodes=RESERVE_IP) in end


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
    from test_reserve_server import SERVER
    from test_xui_reserve import ADD, ASKED

    app, term = same_key_app(NEW + ["q", "enter"])
    app.run("fix")
    term.frames.clear()
    app.env.terminal.feed(*(ASKED + ADD + SERVER + ["q", "enter"]))
    app.run("fix")
    assert not seen(term, t("xui_reserve.server.key_ok")), "the key was pinned before"
    [item] = [i for i in app.session.data["plan"] if i.fix_id == "xui.reserve"]
    assert item.params["newServer"]["regenerateKeys"]
