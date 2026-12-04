"""K51: the 3x-ui session kept on the server (tech.md v64, §5.4, §7.6, §16).

The owner signed in to the 3x-ui panel in every run: «Исправление», rollback, «Откатить
всё». Now a password login leaves the panel's session cookie (never the password) in
/var/lib/kerberos/xui.session, 0600; the next runs sign in with it, until the panel's own
expiry (sessionMaxAge, 360 minutes by default) and never longer than a day.
"""

import json
import stat
from datetime import timedelta

import pytest
from helpers import seen
from test_xui_flow import APPLY, CHOOSE, LOGIN, PANEL, TO_PLAN, steal, xui_app

from kerberos.copy import t
from kerberos.fixes.journal import RunStore
from kerberos.flow import EXIT_OK

pytestmark = pytest.mark.xui_session

HOST = "127.0.0.1"  # the panel of the demo 3x-ui server, as discovery finds it
ROLLBACK_SAVED = ["enter", "enter", "enter", "x"]  # run, all changes, consent, result
ROLLBACK_LOGIN = ["enter", "enter", "enter", *LOGIN, "x"]


def fixed():
    """A first «Исправление» signed in with the password; the panel moves on the way."""
    app, term = xui_app(TO_PLAN + steal() + APPLY + PANEL + ["enter"])
    assert app.run("fix") == EXIT_OK
    return app, term


def saved(app):
    return json.loads(app.env.state.xui_session_file.read_text(encoding="utf-8"))


def new_process(app):
    """The next `sudo ./kerberos`: its session starts with an empty cookie jar."""
    app.env.xui_transport.cookie = None
    app.env.terminal.frames.clear()


def test_a_password_login_leaves_the_cookie_and_never_the_password():
    app, _term = fixed()
    path = app.env.state.xui_session_file
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    data = saved(app)
    assert set(data) == {"name", "value", "host", "loggedAt", "expires"}
    assert data["name"] == "3x-ui" and data["host"] == HOST
    assert data["value"] == app.env.xui_transport.cookie
    assert data["loggedAt"] == "2026-11-16T12:00:00Z"
    assert data["expires"] == "2026-11-16T18:00:00Z", "sessionMaxAge 360"
    assert "admin-password" not in path.read_text(encoding="utf-8")
    store = RunStore(app.env.state, app.env.clock)
    run_dir = store.path(store.runs()[0]["runId"])
    for name in ("run.json", "kerberos.log", "report.md", "report.json"):
        text = (run_dir / name).read_text(encoding="utf-8")
        assert data["value"] not in text and "admin-password" not in text, name


def test_the_next_run_signs_in_with_the_saved_cookie():
    app, _term = fixed()
    assert app.env.xui_transport.port is not None, "the panel moved to its secret port"
    new_process(app)
    app.env.terminal.feed(*ROLLBACK_SAVED)
    assert app.run("rollback") == EXIT_OK
    assert app.env.terminal.remaining == [], "no password asked"
    assert app.env.xui_transport.resumed == [HOST]
    assert not seen(app.env.terminal, t("panel.xui.login"))
    assert app.env.xui_transport.stream(1)["realitySettings"]["serverNames"] == [
        "www.example.net"], "the rollback went through"  # fmt: skip


def test_the_screen_over_s4_says_the_saved_session_signed_in():
    app, _term = fixed()
    new_process(app)
    app.env.terminal.feed(*CHOOSE, "enter", "enter", "enter")  # S4, its summary, S6
    assert app.run("check") == EXIT_OK
    assert seen(app.env.terminal, t("panel.xui.session.used", time="16.11 18:00 UTC"))


def test_after_the_panels_time_the_password_is_asked_and_saved_again():
    app, _term = fixed()
    first = saved(app)["value"]
    app.env.clock.advance(timedelta(hours=6, seconds=1).total_seconds())
    new_process(app)
    app.env.terminal.feed(*ROLLBACK_LOGIN)
    assert app.run("rollback") == EXIT_OK
    assert app.env.terminal.remaining == [], "the password was asked"
    assert app.env.xui_transport.resumed == [], "an expired file is not even tried"
    again = saved(app)
    assert again["value"] != first and again["loggedAt"] > "2026-11-16T18:00:00Z"


def test_never_longer_than_a_day_whatever_the_panel_keeps():
    app, _term = xui_app([])
    app.env.xui_transport.session_max_age = 7 * 24 * 60
    app.env.terminal.feed(*TO_PLAN, *steal(), *APPLY, *PANEL, "enter")
    assert app.run("fix") == EXIT_OK
    assert saved(app)["expires"] == "2026-11-17T12:00:00Z"


def test_a_cookie_the_panel_no_longer_takes_is_forgotten_and_the_password_asked():
    """The password changed in the panel (its LoginEpoch) or its secret: old cookies go."""
    app, _term = fixed()
    first = saved(app)["value"]
    app.env.xui_transport.end_sessions()
    new_process(app)
    app.env.terminal.feed(*ROLLBACK_LOGIN)
    assert app.run("rollback") == EXIT_OK
    assert app.env.terminal.remaining == []
    assert app.env.xui_transport.resumed == [HOST], "tried, refused"
    assert saved(app)["value"] != first, "the new login's cookie"


def test_a_cookie_of_another_host_is_never_sent():
    app, _term = fixed()
    data = {**saved(app), "host": "198.51.100.9"}
    app.env.state.write_xui_session(data)
    new_process(app)
    app.env.terminal.feed(*ROLLBACK_LOGIN)
    assert app.run("rollback") == EXIT_OK
    assert app.env.xui_transport.resumed == []
    assert app.env.terminal.remaining == [], "the password was asked"


def test_a_broken_file_asks_the_password():
    app, _term = fixed()
    app.env.state.xui_session_file.write_text("{not json", encoding="utf-8")
    new_process(app)
    app.env.terminal.feed(*ROLLBACK_LOGIN)
    assert app.run("rollback") == EXIT_OK
    assert app.env.terminal.remaining == []


def test_remnawave_runs_keep_no_session_of_3xui():
    from test_self_steal_flow import fleet, run_fix

    app, _term, _code = run_fix(["q", "enter"], *fleet())  # S7, out
    assert not app.env.state.xui_session_file.exists()


# -- the state file --------------------------------------------------------------------------
def test_the_state_reads_only_a_whole_file_of_this_host_before_its_time(tmp_path):
    from datetime import datetime, timezone

    from kerberos.state import State

    state = State(tmp_path)
    now = datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc)
    data = {"name": "3x-ui", "value": "c0ffee", "host": HOST,
            "loggedAt": "2026-11-16T11:00:00Z", "expires": "2026-11-16T13:00:00Z"}  # fmt: skip
    state.write_xui_session({**data, "extra": "dropped"})
    assert json.loads(state.xui_session_file.read_text(encoding="utf-8")) == data
    assert state.read_xui_session(HOST, now) == data
    assert state.read_xui_session("203.0.113.9", now) is None
    assert state.xui_session_file.exists(), "another host does not remove it"
    assert state.read_xui_session(HOST, now + timedelta(hours=1)) is None
    assert not state.xui_session_file.exists(), "past its time it goes"
    for broken in ({**data, "value": ""}, {**data, "expires": "tomorrow"}, ["3x-ui"]):
        state.xui_session_file.write_text(json.dumps(broken), encoding="utf-8")
        assert state.read_xui_session(HOST, now) is None


def test_the_live_jar_gives_back_and_takes_the_cookie_for_its_host_only():
    """XuiSession: the cookie the panel set, then the same cookie in a fresh jar, sent on any
    path of that host and to no other host."""
    import http.cookiejar
    import time
    import urllib.request

    from kerberos.panel.xui import XuiSession

    first = XuiSession()
    first.jar.set_cookie(http.cookiejar.Cookie(
        0, "3x-ui", "signed", None, False, HOST, False, False, "/secret/", True, False,
        int(time.time()) + 3600, False, None, None, {},
    ))  # fmt: skip
    cookie = first.export(HOST)
    assert cookie["name"] == "3x-ui" and cookie["value"] == "signed"
    assert 3590 <= cookie["maxAge"] <= 3600
    assert first.export("203.0.113.9") is None
    second = XuiSession()
    second.resume(HOST, cookie)
    for url, sent in ((f"http://{HOST}:23456/other/panel/api/inbounds/list", True),
                      ("http://203.0.113.9:2053/panel/api/inbounds/list", False)):  # fmt: skip
        request = urllib.request.Request(url)
        second.jar.add_cookie_header(request)
        assert ("3x-ui=signed" in (request.get_header("Cookie") or "")) is sent, url
    second.drop(HOST)
    assert second.export(HOST) is None
