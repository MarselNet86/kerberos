"""K32: one button — the start screen of «Исправление», its tasks with their times, and
the end with what the person does next (tech.md §6)."""

import pytest
from helpers import assert_snapshot, flat, make_app, seen, typed

from kerberos.copy import t
from kerberos.demo.xui import XUI_DOMAIN, XUI_IP
from kerberos.fixes.journal import RunStore
from kerberos.flow import EXIT_OK, EXIT_PARTIAL
from kerberos.panel.discover import XUI_DB
from kerberos.screens import start
from kerberos.screens.fix import warning_of

CHOOSE = ["down", "enter"]  # 3x-ui is the second panel of the demo server
LOGIN = typed("admin") + ["enter"] + typed("pw") + ["enter"]
TO_START = CHOOSE + LOGIN + ["enter"]  # the summary of S4; S3 is not there on 3x-ui
TO_START += ["esc", "esc"]  # K37: the start screen asks the domain, then the reserve: none
DOMAIN = ["d"] + list(XUI_DOMAIN) + ["enter"]
GO = ["enter"]  # the one button
PANEL = ["enter"]  # S8: the person logged in at the panel's new link
OUT = ["enter"]  # leave the end screen


def xui_fix(keys, **kwargs):
    app, term = make_app(keys, panel_kind=None, height=kwargs.pop("height", 44), **kwargs)
    return app, term


def titled(term, key):
    head = f"/// kerberos  {t(key)}"
    return [f for f in term.frames if f.splitlines()[0].startswith(head)]


def last_run(app):
    return RunStore(app.env.state, app.env.clock).runs()[0]


def test_the_start_screen_takes_the_place_of_s6_in_fix():
    app, term = xui_fix(TO_START + ["q", "enter"])
    app.run("fix")
    assert titled(term, "start.title") and not titled(term, "s6.title")
    screen = flat(titled(term, "start.title")[-1])
    assert t("start.block.do") in screen and t("start.button") in screen
    assert t("task.access") in screen and t("start.under_minute") in screen
    assert t("start.domain.none", node="panel") in screen
    # K34: the padding of the demo's XHTTP inbound brings its own warning; K35 the restart
    # of Xray for its template.
    assert t("start.warnings", n=4) in screen, "the warnings are folded"
    assert t("fix.key_only.warning") not in screen


def test_check_keeps_its_red_report():
    app, term = xui_fix(TO_START[:-2] + ["enter", "enter"])  # no questions in a check
    assert app.run("check") == EXIT_OK
    assert titled(term, "s6.title") and not titled(term, "start.title")


def test_space_shows_the_warnings_word_for_word():
    app, term = xui_fix(TO_START + ["space", "q", "enter"])
    app.run("fix")
    screen = flat(titled(term, "start.title")[-1])
    assert t("fix.key_only.warning") in screen
    items = app.session.data["plan"]
    hide = next(i for i in items if i.fix_id == "xui.panel_hide")
    assert flat(warning_of(hide, "3x-ui"))[:60] in screen


def test_one_button_fixes_what_is_marked_without_a_consent_screen():
    app, term = xui_fix(TO_START + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    assert not titled(term, "consent.title") and not titled(term, "plan.title")
    run = last_run(app)
    fixed = {c["fixId"] for c in run["changes"] if c["state"] in ("applied", "confirmed")}
    marked = {i.fix_id for i in app.session.data["plan"] if i.selected and not i.blocked}
    assert marked and marked <= fixed | {"access.admin_keys"}
    assert "self_steal" not in marked, "no domain: «Свой домен» waits for the person"
    assert run["scoreAfter"] > run["scoreBefore"]


def test_esc_opens_the_plan_and_esc_there_comes_back():
    app, term = xui_fix(TO_START + ["esc", "esc", "q", "enter"])
    app.run("fix")
    heads = [f.splitlines()[0] for f in term.frames]
    plan = next(i for i, h in enumerate(heads) if h.startswith(f"/// kerberos  {t('plan.title')}"))
    assert any(h.startswith(f"/// kerberos  {t('start.title')}") for h in heads[plan:])


def test_the_detailed_path_keeps_its_consent():
    app, term = xui_fix(TO_START + ["esc", "enter", "enter"] + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    assert titled(term, "consent.title") and titled(term, "done.title")
    assert not seen(term, t("final.block.done")), "S9 of the detailed path as before"


def test_a_domain_typed_on_the_start_screen_goes_first():
    app, term = xui_fix(TO_START + DOMAIN + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    screen = flat(titled(term, "start.title")[-1])
    assert t("start.domain.ok", node="panel", domain=XUI_DOMAIN) in screen
    assert screen.index(t("task.domain")) < screen.index(t("task.access"))
    run = last_run(app)
    assert any(c["fixId"] == "xui.reality" and c["state"] == "applied" for c in run["changes"])


def test_the_tasks_show_their_times():
    app, term = xui_fix(TO_START + DOMAIN + GO + PANEL + OUT)
    app.run("fix")
    board = flat(titled(term, "s8.title")[-1])
    assert f"✓ 1. {t('task.domain')}" in board
    end = flat(titled(term, "done.title")[-1])
    progress = app.session.data["progress"]
    assert t("final.took", time=progress.total()) in end
    assert t("final.score", before=last_run(app)["scoreBefore"],
             after=last_run(app)["scoreAfter"]) in end  # fmt: skip
    assert t("final.block.done") in end


def test_the_end_lists_the_steps_left_with_lines_to_copy():
    app, term = xui_fix(TO_START + GO + PANEL + OUT)
    app.run("fix")
    end = flat(titled(term, "done.title")[-1])
    # K37: the reserve was skipped at its question: the next run asks it again.
    # K53: the panel on an IP and without TLS are the person's now (its own domain).
    assert t("final.block.todo", n=5) in end
    assert t("check.xui.panel_ip.how")[1:40] in end
    assert t("todo.xui_reserve")[:40] in end
    assert f"A {t('todo.your_domain')} → {XUI_IP}" in end, "the record for the domain"
    assert "kerberos fix" in end, "and the command to run again"
    # K33: KERBEROS turns the routing on itself; the line to paste is left only to panels
    # before v3.2 (test_xui_subscription.py).
    assert t("todo.xui_routing")[:40] not in end


def test_no_key_of_the_person_gives_the_ssh_copy_id_line():
    app, term = xui_fix(TO_START + GO + PANEL + OUT)
    node = app.env.transport.nodes["127.0.0.1"]
    node.state["facts"]["ssh"]["adminKeys"] = 0
    app.run("fix")
    end = flat(titled(term, "done.title")[-1])
    assert t("todo.admin_key", node="panel")[:30] in end
    assert f"ssh-copy-id root@{XUI_IP}" in end


def test_a_task_that_fails_says_why():
    app, term = xui_fix(TO_START + GO + OUT)
    # K33: the routing of the subscription writes the settings first, the panel second.
    app.env.xui_transport.fail("POST", "panel/api/setting/update", 500, times=2)
    app.env.host.databases[XUI_DB]["webDomain"] = ""
    # The panel goes back once no domain can be written: here the CLI refuses the port.
    from kerberos.host import CommandResult
    from kerberos.panel.discover import XUI_BIN

    app.env.host.on([XUI_BIN, "setting"], CommandResult(0, "Failed to set port\n"))
    assert app.run("fix") == EXIT_PARTIAL
    board = flat(titled(term, "s8.title")[-1])
    assert f"✗ 3. {t('task.panel_login')}" in board
    assert t("error.xui_setting_failed") in board
    assert t("s9.block.failed") in flat(titled(term, "done.title")[-1])


def test_nothing_marked_says_so_and_does_not_start():
    # In S7 `a` marks everything, again clears it all; back on the start screen nothing
    # is left to run.
    app, term = xui_fix(TO_START + ["esc", "a", "a", "esc"] + GO + ["q", "enter"])
    app.run("fix")
    assert not any(i.selected for i in app.session.data["plan"])
    assert seen(term, t("start.nothing"))
    assert not titled(term, "s8.title")


def test_the_start_screen_reads_at_80x24_and_without_colour():
    app, term = xui_fix(TO_START + ["q", "enter"], width=80, height=24)
    app.run("fix")
    screen = titled(term, "start.title")[-1]
    assert t("start.button") in flat(screen) and t("start.block.do") in flat(screen)
    assert all(len(line) <= 80 for line in screen.splitlines())


def test_start_screen_snapshot():
    app, term = xui_fix(TO_START + ["q", "enter"], width=100)
    app.run("fix")
    assert_snapshot("start", titled(term, "start.title")[-1])


@pytest.mark.parametrize("seconds, text", [(0.2, "1 с"), (38, "38 с"), (161, "2 мин 41 с")])
def test_times_read_like_the_mockup(seconds, text):
    assert start.took(seconds) == text


def test_estimates_round_up_to_minutes():
    class Item:
        def __init__(self, fix_id, **params):
            self.fix_id, self.params = fix_id, params

    assert start.estimate([Item("mptcp.guard")]) == t("start.under_minute")
    assert start.estimate([Item("self_steal")]) == t("start.minutes", n=3)
    assert start.estimate([Item("xui.reserve")]) == t("start.under_minute")
    assert start.estimate([Item("xui.reserve", reserveInstall=True)]) == t("start.minutes", n=2)


def test_a_long_task_shows_it_runs_before_it_ends():
    app, term = xui_fix(TO_START + DOMAIN + GO + PANEL + OUT)
    app.run("fix")
    boards = [flat(f) for f in titled(term, "s8.title")]
    running = t("time.running", time="")
    assert any(f"… 1. {t('task.domain')}" in b and running.strip() in b for b in boards)


def test_a_server_without_its_domain_gets_one_step_for_it():
    """K31 lab: the panel on its secret path and port has nothing to move (K53: it no
    longer waits for a domain either); the end says once how to give the server one."""
    app, term = xui_fix(TO_START + GO + OUT)
    table = app.env.host.databases[XUI_DB]
    table.update(webPort="40123", webBasePath="/s3cr3tpath/")
    app.env.xui_transport.base, app.env.xui_transport.port = "/s3cr3tpath/", 40123
    app.run("fix")
    items = app.session.data["plan"]
    assert not any(i.fix_id == "xui.panel_hide" for i in items)
    assert t("task.panel_login") not in flat(titled(term, "start.title")[-1])
    end = flat(titled(term, "done.title")[-1])
    assert end.count(f"A {t('todo.your_domain')} → {XUI_IP}") == 1


def test_a_rollback_run_is_never_offered_for_rollback():
    from kerberos.screens.rollback import rollback_runs

    app, _term = xui_fix(TO_START + GO + PANEL + OUT)
    app.run("fix")
    store = RunStore(app.env.state, app.env.clock)
    fixed = store.runs()[0]
    record = store.new_run("rollback", fixed["panel"], fixed["nodes"])
    record["changes"] = [dict(fixed["changes"][0], state="confirmed", error="rollback_failed")]
    store.save(record)
    assert [r["runId"] for r in rollback_runs(store)] == [fixed["runId"]]
