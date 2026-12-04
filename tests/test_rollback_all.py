"""«Откатить всё»: every run at once, one panel sign-in (tech.md §11.4, K42)."""

import pytest
from helpers import seen
from test_xui_flow import APPLY, LOGIN, PANEL, ROLLBACK, TO_PLAN, local_node, reality, steal
from test_xui_flow import xui_app as make_xui

import kerberos.screens.panel as panel_screen
from kerberos.copy import t
from kerberos.fixes.journal import RunStore
from kerberos.fixes.panel_changes import PANEL_FIXES
from kerberos.flow import EXIT_INTERRUPTED, EXIT_OK, EXIT_ROLLBACK_FAILED
from kerberos.nodes.transport import NodeAgentError
from kerberos.screens.rollback import rollback_runs

ALL = ["enter", "enter"]  # the first row «Откатить всё», then the consent


def store_of(app):
    return RunStore(app.env.state, app.env.clock)


def two_runs():
    """Two «Исправление» runs on the 3x-ui demo server: the first moves the panel to a
    secret port and path and changes the panel's subscription; the second puts the server
    on its own domain (K31), the panel staying where it is (K53)."""
    app, term = make_xui(TO_PLAN + APPLY + PANEL + ["enter"])
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*(TO_PLAN + steal() + APPLY + ["enter"]))
    assert app.run("fix") == EXIT_OK
    newer, older = rollback_runs(store_of(app))
    assert newer["startedAt"] > older["startedAt"]
    return app, term, newer, older


def count_sign_ins(monkeypatch):
    calls = []
    original = panel_screen.open_panel

    def counted(app, kind=None, write=True):
        calls.append(kind)
        return original(app, kind=kind, write=write)

    monkeypatch.setattr(panel_screen, "open_panel", counted)
    return calls


def rollback_records(app):
    return [r for r in store_of(app).runs() if r["mode"] == "rollback"]


def test_all_runs_go_back_with_one_sign_in(monkeypatch):
    app, term, newer, older = two_runs()
    calls = count_sign_ins(monkeypatch)
    app.env.terminal.feed(*ALL, *LOGIN, "x")
    assert app.run("rollback") == EXIT_OK
    assert term.remaining == [], "the password was asked once"
    assert calls == ["3x-ui"]
    total = len(newer["changes"]) + len(older["changes"])
    assert seen(term, t("rb.all", runs=2, n=total))
    for run in (newer, older):
        back = store_of(app).load(run["runId"])
        assert all(c["state"] == "rolled_back" for c in back["changes"]), run["runId"]
    # The newer run went back first: its rollback run is the older record.
    records = rollback_records(app)
    assert [r["rolledBackRun"] for r in records] == [older["runId"], newer["runId"]]
    assert all(r["changes"] for r in records)
    assert reality(app)["serverNames"] == ["www.example.net"]
    assert local_node(app).state["facts"]["ssh"]["passwordAuthentication"] is True
    from kerberos.screens.rollback import run_when

    for run in (newer, older):
        line = t("rb.all.done", when=run_when(run), mode=t("report.mode.fix"),
                 ok=len(run["changes"]), total=len(run["changes"]))  # fmt: skip
        assert seen(term, line)


def test_consent_lists_the_runs_newest_first():
    app, term, newer, older = two_runs()
    app.env.terminal.feed("enter", "esc", "esc")  # «Откатить всё», back to the list, out
    assert app.run("rollback") == EXIT_OK
    consent = next(f for f in reversed(term.frames) if t("rb.accept") in f)
    from kerberos.screens.rollback import run_label

    first = consent.find(run_label(app, newer, len(newer["changes"])))
    second = consent.find(run_label(app, older, len(older["changes"])))
    assert 0 <= first < second
    assert t("rb.keys.all") in consent
    assert all(c["state"] != "rolled_back" for c in store_of(app).load(older["runId"])["changes"])


def test_one_run_has_no_all_row():
    app, term = make_xui(TO_PLAN + APPLY + PANEL + ["enter"])
    app.run("fix")
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert not seen(term, t("rb.all", runs=1, n=1).split(":")[0])


def test_the_single_run_of_the_list_still_goes_back_alone():
    app, term, newer, older = two_runs()
    app.env.terminal.feed("down", "enter", "enter", "enter", *LOGIN, "x")  # the newer run
    assert app.run("rollback") == EXIT_OK
    assert all(c["state"] == "rolled_back"
               for c in store_of(app).load(newer["runId"])["changes"])  # fmt: skip
    assert all(c["state"] != "rolled_back"
               for c in store_of(app).load(older["runId"])["changes"])  # fmt: skip


def test_no_sign_in_without_changes_of_the_panel(monkeypatch):
    app, term, newer, older = two_runs()
    store = store_of(app)
    for run in (newer, older):  # only the changes on the server itself are left
        for change in run["changes"]:
            if change["fixId"] in PANEL_FIXES or change["target"] == "panel":
                change["state"] = "rolled_back"
        store.save(run)
    calls = count_sign_ins(monkeypatch)
    app.env.terminal.feed(*ALL, "x")
    assert app.run("rollback") == EXIT_OK
    assert calls == [] and term.remaining == []


def test_a_failure_in_the_newer_run_keeps_the_node_in_the_older_one():
    app, term, newer, older = two_runs()
    node = local_node(app)
    site = next(c for c in newer["changes"] if c["fixId"] == "self_steal.site")
    original = node.handlers["rollback"]

    def rollback(node_, args, data):
        if args[0] == site["changeId"]:
            raise NodeAgentError("change_conflict", "the site changed after KERBEROS")
        return original(node_, args, data)

    node.handlers["rollback"] = rollback
    app.env.terminal.feed(*ALL, *LOGIN, "x")
    assert app.run("rollback") == EXIT_ROLLBACK_FAILED
    old = store_of(app).load(older["runId"])["changes"]
    on_node = [c for c in old if c["target"] == "node:local"]
    assert on_node and all(c["error"] == "rollback_skipped" for c in on_node)
    assert all(c["state"] != "rolled_back" for c in on_node)
    assert node.state["facts"]["ssh"]["passwordAuthentication"] is False
    in_panel = [c for c in old if c["target"] == "panel"]
    assert in_panel and all(c["state"] == "rolled_back" for c in in_panel), "the panel goes on"
    assert len(rollback_records(app)) == 2, "both runs get their rollback run"
    assert seen(term, t("rb.failed")[:30])


def test_ctrl_c_leaves_the_older_runs_alone():
    app, term, newer, older = two_runs()
    app.env.terminal.feed(*ALL, *LOGIN, "ctrl-c", "x")
    assert app.run("rollback") == EXIT_INTERRUPTED
    assert all(c["state"] == "rolled_back"
               for c in store_of(app).load(newer["runId"])["changes"])  # fmt: skip
    assert all(c["state"] != "rolled_back"
               for c in store_of(app).load(older["runId"])["changes"])  # fmt: skip
    assert [r["rolledBackRun"] for r in rollback_records(app)] == [newer["runId"]]
    assert seen(term, t("rb.all.stopped", n=1))


def moved_runs():
    """The first run leaves the panel where it is; the second moves it to a new port
    (xui.panel_hide), and the first run's changes of the panel wait at the old one."""
    panel_off = ["home", "down", "down", "down", "space"]  # the group «Вход в панель»
    app, term = make_xui(TO_PLAN + panel_off + APPLY + ["enter"])
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*(TO_PLAN + APPLY + PANEL + ["enter"]))
    assert app.run("fix") == EXIT_OK
    newer, older = rollback_runs(store_of(app))
    assert [c["fixId"] for c in newer["changes"]] == ["xui.panel_hide"]
    assert newer["changes"][0]["details"]["newPort"] != newer["changes"][0]["details"]["oldPort"]
    assert any(c["fixId"] in PANEL_FIXES for c in older["changes"])
    return app, term, newer, older


@pytest.mark.parametrize("answers", [True, False])
def test_the_client_follows_the_panel_back(monkeypatch, answers):
    """After the newer run's xui.panel_hide went back, the older run's panel changes reach
    the panel at its old port with the same session; when it does not answer there,
    KERBEROS asks to sign in again (§11.4)."""
    import kerberos.screens.rollback as rollback_screen

    app, term, newer, older = moved_runs()
    if not answers:
        monkeypatch.setattr(rollback_screen, "follow_panel", lambda app, client: None)
    calls = count_sign_ins(monkeypatch)
    keys = [*ALL, *LOGIN] + ([] if answers else LOGIN) + ["x"]
    app.env.terminal.feed(*keys)
    assert app.run("rollback") == EXIT_OK
    assert term.remaining == []
    assert calls == ["3x-ui"] * (1 if answers else 2)
    old = store_of(app).load(older["runId"])["changes"]
    assert all(c["state"] == "rolled_back" for c in old)


def test_a_client_left_at_the_moved_port_would_not_reach_the_panel(monkeypatch):
    """The reason the client follows: the older run's panel changes cannot go back at the
    port the newer run moved the panel to."""
    import kerberos.screens.rollback as rollback_screen

    app, term, newer, older = moved_runs()
    monkeypatch.setattr(rollback_screen, "follow_panel", lambda app, client: client)
    app.env.terminal.feed(*ALL, *LOGIN, "x")
    assert app.run("rollback") == EXIT_ROLLBACK_FAILED
    old = store_of(app).load(older["runId"])["changes"]
    assert {c["error"] for c in old if c["fixId"] in PANEL_FIXES} == {"unreachable"}
