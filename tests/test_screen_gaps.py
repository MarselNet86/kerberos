"""The start screen and S2 read from the top: in a tall terminal no gap of empty lines
stands between their head and the rest (found on the owner's run on a real 3x-ui
server, 03.12: the start screen kept its blocks at the bottom of a 55-line window)."""

from helpers import login_keys, make_app
from rich.text import Text
from test_one_button import TO_START, titled, xui_fix

from kerberos.copy import t
from kerberos.ui.terminal import FakeTerminal
from kerberos.ui.widgets import Screen, Stack

LEAVE = ["esc", "esc", "esc"]  # S3 back to S2, S1, out


def render(renderable, width=80, height=24):
    term = FakeTerminal(width=width, height=height)
    term.draw(renderable)
    return term.last


def longest_gap(lines, first, last):
    """The longest run of empty lines between two lines of a frame."""
    run = best = 0
    for line in lines[first + 1 : last]:
        run = run + 1 if not line.strip(" │") else 0
        best = max(best, run)
    return best


def index_of(lines, text):
    return next(i for i, line in enumerate(lines) if text in line)


def test_stack_without_fill_follows_from_the_top():
    body = Stack(Text("head"), Text("next"), Text("button"), flex=0, fill=False)
    lines = render(Screen("x", body), height=30).splitlines()
    assert index_of(lines, "next") == index_of(lines, "head") + 1
    pinned = render(Screen("x", Stack(Text("head"), Text("next"), flex=0)), height=30)
    lines = pinned.splitlines()
    assert index_of(lines, "next") - index_of(lines, "head") > 10, "the default still pins"


def test_stack_without_fill_still_keeps_the_bottom_in_a_low_terminal():
    head = Text("\n".join(f"head {i}" for i in range(30)))
    frame = render(Screen("x", Stack(head, Text("button"), flex=0, fill=False)), height=12)
    assert "button" in frame and "head 29" not in frame


def test_the_start_screen_has_no_gap_in_a_tall_terminal():
    app, term = xui_fix(TO_START + ["q", "enter"], height=60)
    app.run("fix")
    lines = titled(term, "start.title")[-1].splitlines()
    score = index_of(lines, t("start.score", score="", after="").split(" ")[0])
    button = index_of(lines, t("start.button"))
    assert longest_gap(lines, score, button) <= 1
    assert button < 30, "the button is under the blocks, not at the bottom of 60 lines"


def test_s2_login_has_no_gap_in_a_tall_terminal():
    app, term = make_app(login_keys() + LEAVE, height=60)
    app.run("check")
    frame = next(f for f in term.frames if t("panel.admin.login") in f)
    lines = frame.splitlines()
    assert index_of(lines, t("panel.admin.login")) < 20
