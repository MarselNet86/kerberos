"""K38: the log under the tasks of S8 (owner, after the first run on a real 3x-ui server:
«когда выполняются пункты, внизу отображать логи»). Every change says when it begins and
ends, a long one says each of its steps, and the outside check of «Свой домен» says what
it saw on each try: the same lines go to kerberos.log."""

from helpers import flat, seen
from test_domain_question import TO_ASK
from test_one_button import GO, OUT, PANEL, TO_START, titled, xui_fix

from kerberos.copy import t
from kerberos.demo.xui import XUI_DOMAIN, XUI_IP
from kerberos.fixes.journal import RunStore
from kerberos.flow import EXIT_PARTIAL
from kerberos.probe import TlsResult

WITH_DOMAIN = TO_ASK + list(XUI_DOMAIN) + ["enter", "esc"]  # the domain, then no reserve


def log_lines(frame):
    """The lines inside the log's frame, without its borders."""
    lines = frame.splitlines()
    top = next((i for i, line in enumerate(lines) if f" {t('log.title')} " in line), None)
    if top is None:
        return []  # no line yet: no frame either
    inside = []
    for line in lines[top + 1 :]:
        if line.strip().startswith("╰"):
            break
        inside.append(line.strip().strip("│").strip())
    return inside


def kerberos_log(app):
    run = RunStore(app.env.state, app.env.clock).runs()[0]
    path = RunStore(app.env.state, app.env.clock).path(run["runId"]) / "kerberos.log"
    return path.read_text(encoding="utf-8")


def test_the_log_shows_every_change_and_the_steps_of_own_domain():
    app, term = xui_fix(WITH_DOMAIN + GO + PANEL + OUT)
    app.run("fix")
    lines = [line for f in titled(term, "s8.title") for line in log_lines(f)]
    text = " ".join(lines)
    assert t("log.begin") in text and t("log.done") in text
    for key in ("log.self_steal.site", "log.xui.reality", "log.xui.links_domain"):
        assert t(key) in text, key
    check = t("log.check_site", ip=XUI_IP, port=443, attempt=1, total=6, seen=t("log.seen.ok"))
    assert any(check[:40] in line for line in lines), "what the outside check saw"
    assert lines[0].startswith("0:00  "), "each line has the time since S8 began"


def test_the_newest_lines_stay_when_the_terminal_is_low():
    app, term = xui_fix(WITH_DOMAIN + GO + PANEL + OUT, height=24)
    app.run("fix")
    last = titled(term, "s8.title")[-1]
    shown = log_lines(last)
    assert shown and len(last.splitlines()) <= 24
    assert t("log.done") in shown[-1], "the last line is the newest event"
    for line in last.splitlines():
        assert len(line) <= 100, "a long line wraps inside the frame"


def failing_site(app, answer=None):
    """Port 443 answers no TLS: what the owner's server did after its self-steal."""
    original = app.env.prober.tls_names
    answer = answer or TlsResult(False, [], "ConnectionResetError")

    def tls_names(ip, port=443, sni=None):
        if ip == XUI_IP and port == 443:
            return answer
        return original(ip, port, sni)

    app.env.prober.tls_names = tls_names


def test_a_failed_check_says_what_it_saw_on_screen_and_in_kerberos_log():
    app, term = xui_fix(WITH_DOMAIN + GO + PANEL + OUT)
    failing_site(app)
    assert app.run("fix") == EXIT_PARTIAL
    seen_text = t("log.seen.no_tls", error="ConnectionResetError")
    assert seen(term, seen_text)
    assert seen(term, t("log.check_site", ip=XUI_IP, port=443, attempt=6, total=6,
                        seen=seen_text)[:45])  # fmt: skip
    assert seen(term, t("log.undo"))
    log = kerberos_log(app)
    assert "log.check_site" in log and "tls=ConnectionResetError" in log and "attempt=6" in log
    assert "self_steal node:" in log and "check rolled_back check_failed" in log


def test_the_detailed_path_has_the_log_under_its_board():
    app, term = xui_fix(TO_START + ["esc", "enter", "enter"] + PANEL + OUT)
    app.run("fix")
    board = titled(term, "s8.title")[-1]
    assert t("board.node") in board and f" {t('log.title')} " in board
    assert t("log.done") in flat(board)


OTHER = "mail.hoster.ru"  # a name of somebody's certificate: masked like any address


def test_a_certificate_of_another_name_is_named_and_masked():
    for mask in (False, True):
        app, term = xui_fix(WITH_DOMAIN + GO + PANEL + OUT, mask=mask)
        failing_site(app, TlsResult(True, [OTHER]))
        app.run("fix")
        lines = " ".join(line for f in titled(term, "s8.title") for line in log_lines(f))
        assert t("log.seen.other_cert", names="")[:20] in lines
        assert (OTHER in lines) is not mask, "with --mask the name is hidden"


def test_no_color_keeps_the_marks():
    app, term = xui_fix(WITH_DOMAIN + GO + PANEL + OUT)  # the fake terminal has no colour
    failing_site(app)
    app.run("fix")
    lines = [line for f in titled(term, "s8.title") for line in log_lines(f)]
    assert any("✗" in line for line in lines) and any("✓" in line for line in lines)
