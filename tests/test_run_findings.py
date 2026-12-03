"""Found by a run on the owner's 3x-ui server (2026-12-03): the K37 form took a wrong
address left above the token, the end screen promised a menu that a command has not,
finalization did not say when it can run, and Ctrl+U did not clear a field."""

from helpers import flat, seen, typed
from test_one_button import GO, OUT, PANEL, titled, xui_fix
from test_review_texts import fix_with_self_steal, store_of
from test_xui_reserve import ADD, ASKED, HAVE_PANEL, TOKEN, adding_app

from kerberos.copy import t
from kerberos.fixes.finalize import parse_time
from kerberos.flow import EXIT_OK
from kerberos.ui.keys import KeyDecoder
from kerberos.ui.widgets import TextInput


def test_a_wrong_panel_address_left_above_the_token_stops_the_form():
    keys = ASKED + ADD + HAVE_PANEL + typed("panel.example") + ["tab"] + typed(TOKEN)
    keys += ["enter", "esc", "esc"] + GO + PANEL + OUT
    app, term = adding_app(keys)
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("xui_reserve.address.invalid"))
    assert not any(i.fix_id == "xui.reserve" and i.selected for i in app.session.data["plan"])
    assert "xui.reserve" not in app.session.data.get("secrets", {})
    assert app.env.xui_transport.nodes == []


def test_the_end_screen_of_a_command_says_enter_leaves():
    app, term = xui_fix(ASKED + ["esc"] + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    [last] = titled(term, "done.title")[-1:]
    assert f"Enter {t('keys.quit')}" in flat(last)
    assert f"Enter {t('keys.menu')}" not in flat(last)


def test_enter_goes_back_to_the_menu_only_from_the_menu():
    app, _term = xui_fix(["q"])
    assert app.end_key() == t("keys.quit")
    app.in_menu = True
    assert app.end_key() == t("keys.menu")


def test_finalization_before_its_time_says_when():
    app, term = fix_with_self_steal()
    [item] = store_of(app).runs()[0]["pending"]
    due = parse_time(item["due"])
    term.feed("x")
    assert app.run("finalize") == EXIT_OK
    when = t("run.when", date=due.strftime("%d.%m.%Y"), time=due.strftime("%H:%M"))
    assert seen(term, t("fin.later", when=when)[:40])
    assert any(when in flat(f) for f in term.frames)


def test_ctrl_u_clears_the_field_before_the_cursor():
    assert KeyDecoder().feed(b"\x15") == ["ctrl-u"]
    field = TextInput("address", value="not a host!")
    field.handle("ctrl-u")
    assert field.value == "" and field.pos == 0
    field = TextInput("address", value="abcdef")
    for _ in range(3):
        field.handle("left")
    field.handle("ctrl-u")
    assert field.value == "def" and field.pos == 0
