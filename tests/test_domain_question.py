"""K37: the start screen asks the domain of «Свой домен» by itself (owner, 03.12: self-SNI
is offered, not left behind the `d` key). Node by node, only where KERBEROS had nothing to
put in (K25); Esc leaves this node and the rest without one; `d` asks again later."""

from helpers import S4_KEYS, flat, login_keys, seen
from test_fewer_steps import ADMIN, one_panel_app, panel_with_host_address
from test_one_button import CHOOSE, GO, LOGIN, OUT, PANEL, titled, xui_fix

from kerberos.copy import t
from kerberos.demo.fleet import build_nodes
from kerberos.demo.xui import XUI_DOMAIN
from kerberos.flow import EXIT_OK

TO_ASK = CHOOSE + LOGIN + ["enter"]  # 3x-ui: S2, the summary of S4, then the question
REMNAWAVE_TO_ASK = login_keys() + ["enter"] + S4_KEYS + ADMIN + ["enter", "enter"]
LEAVE = ["q", "enter"]  # the start screen: quit


def asked(term):
    """Frames of the question: the start screen's title, its explanation and Esc."""
    return [f for f in titled(term, "start.title") if t("start.domain.skip") in f]


def nodes_asked(term):
    return {line.strip() for f in asked(term) for line in f.splitlines()
            if line.strip().startswith(t("plan.domain.label", node="").strip())}  # fmt: skip


def test_the_domain_typed_at_the_question_runs_own_domain_at_once():
    app, term = xui_fix(TO_ASK + list(XUI_DOMAIN) + ["enter", "esc"] + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    question = flat(asked(term)[0])
    assert t("start.domain.ask")[:40] in question, "it says what the domain is for"
    assert t("start.domain.ok", node="panel", domain=XUI_DOMAIN) in titled(term, "start.title")[-1]
    boards = [flat(f) for f in titled(term, "s8.title")]
    assert any(t("task.domain") in b for b in boards), "«Свой домен» goes with the button"


def test_esc_skips_it_and_it_is_not_asked_again():
    keys = TO_ASK + ["esc", "esc", "esc", "esc"] + LEAVE  # no domain, reserve; S7 and back
    app, term = xui_fix(keys)
    app.run("fix")
    question = [i for i, f in enumerate(term.frames) if t("start.domain.skip") in f]
    plan = [i for i, f in enumerate(term.frames) if f in titled(term, "plan.title")]
    assert question and plan and max(question) < min(plan), "back from S7: no question"
    last = titled(term, "start.title")[-1]
    assert t("start.domain.none", node="panel") in last, "the line and `d` stay"
    assert titled(term, "plan.title"), "Esc on the start screen still opens S7"


def test_d_asks_again_with_its_own_keys():
    keys = TO_ASK + ["esc", "esc", "d"] + list(XUI_DOMAIN) + ["enter"] + LEAVE  # no reserve
    app, term = xui_fix(keys)
    app.run("fix")
    later = [f for f in term.frames if t("plan.domain.label", node="panel") in f]
    assert t("keys.back") in later[-1] and t("start.domain.skip") not in later[-1]
    assert t("start.domain.ok", node="panel", domain=XUI_DOMAIN) in titled(term, "start.title")[-1]


def test_remnawave_asks_node_by_node_and_esc_leaves_the_rest():
    app, term = one_panel_app(REMNAWAVE_TO_ASK + ["esc"] + LEAVE, height=40)
    app.run("fix")
    assert len(nodes_asked(term)) == 1, "Esc on the first node: no more questions"
    keys = REMNAWAVE_TO_ASK + list("nl-1.example.com") + ["enter", "esc"] + LEAVE
    app, term = one_panel_app(keys, height=40)
    app.run("fix")
    assert len(nodes_asked(term)) == 2, "a domain for the first, then the next node"


def first_asked(term):
    first = next(f for f in asked(term))
    return next(line.strip() for line in first.splitlines()
                if line.strip().startswith(t("plan.domain.label", node="").strip()))  # fmt: skip


def test_no_question_where_a_domain_is_put_in():
    panel = panel_with_host_address("nl-1.example.com")
    app, term = one_panel_app(REMNAWAVE_TO_ASK + ["esc"] + LEAVE, panel=panel, height=40)
    app.env.prober.dns["nl-1.example.com"] = ["203.0.113.10"]
    app.run("fix")
    assert first_asked(term) == t("plan.domain.label", node="nl-2"), "K25 filled in nl-1"


def test_no_question_where_own_domain_is_blocked():
    nodes = build_nodes()
    nl1 = next(n for n in nodes if n.name == "nl-1")
    nl1.state["facts"]["certbot"]["stopsNginx"] = True  # plan.blocked.certbot_hook (K17)
    app, term = one_panel_app(REMNAWAVE_TO_ASK + ["esc"] + LEAVE, nodes=nodes, height=40)
    app.run("fix")
    row = next(i for i in app.session.data["plan"] if i.fix_id == "self_steal"
               and app.session_name(i.node_uuid) == "nl-1")  # fmt: skip
    assert row.blocked
    assert first_asked(term) == t("plan.domain.label", node="nl-2")


def test_a_check_asks_no_domain():
    app, term = xui_fix(TO_ASK + ["enter", "enter"])
    assert app.run("check") == EXIT_OK
    assert not asked(term) and not seen(term, t("start.domain.skip"))
