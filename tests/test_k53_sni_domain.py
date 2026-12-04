"""K53: no name in Reality's SNI gives the server away (tech.md §6, §7.6, §10.2, §10.4).

Found on the owner's 3x-ui server: the start screen took the name of the panel's certificate
for «Свой домен», and Reality showed the panel's own domain in every ClientHello. Now the
panel's domain is never put in, a typed name that is the panel's or carries a telling word
is refused under the field, and `reality.panel_domain` moves a Reality already on such a
name to a new domain.
"""

import json

from helpers import seen
from hypothesis import given
from hypothesis import strategies as st
from test_one_button import CHOOSE, GO, LOGIN, OUT, PANEL, titled, xui_fix
from test_xui_flow import ROLLBACK, last_run, local_node

from kerberos.checks import run_checks
from kerberos.copy import t
from kerberos.demo.xui import XUI_DOMAIN, XUI_IP
from kerberos.domain_rule import (
    TELLING_WORDS,
    example_for,
    panel_names,
    refusal,
    refused,
    telling_word,
)
from kerberos.flow import EXIT_OK

TELLING = "vpn.example.net"  # Reality on its own site, yet on a name that says what it is
TO_ASK = CHOOSE + LOGIN + ["enter"]  # 3x-ui: S2, the summary of S4, then the domain question


# -- the pure rule ---------------------------------------------------------------------------
LABEL = st.text("abcdefghijklmnopqrstuvwxyz0123456789-", min_size=1, max_size=12)
PLAIN = LABEL.filter(lambda label: telling_word(label) is None)
ZONE = st.sampled_from(["example.com", "example.net"])


@given(PLAIN, ZONE, st.sampled_from(["", ".", "  "]), st.booleans())
def test_the_panels_domain_is_refused_whatever_its_case_or_dot(label, zone, tail, upper):
    name = f"{label}.{zone}"
    typed = (name.upper() if upper else name) + tail
    key, params = refusal(typed, [name])
    assert key == "domain.refused.panel"
    assert params["example"] != name and not refused(params["example"], [name])


@given(PLAIN, st.sampled_from(TELLING_WORDS), PLAIN, ZONE)
def test_a_telling_word_in_the_first_label_is_refused(before, word, after, zone):
    name = f"{before}{word}{after}.{zone}"
    key, params = refusal(name, [])
    assert key == "domain.refused.word" and params["word"] in name.split(".")[0]
    assert not refused(params["example"], []), "the example itself may go"


@given(PLAIN, st.sampled_from(TELLING_WORDS), ZONE)
def test_a_telling_word_further_right_is_no_matter(label, word, zone):
    """Only the first label is the name a censor reads; the zone is the person's."""
    assert not refused(f"{label}.{word}.{zone}", [])


@given(PLAIN, ZONE, st.lists(st.sampled_from(["panel.example.com", "www.example.com"])))
def test_a_plain_name_not_the_panels_goes(label, zone, panels):
    name = f"{label}.{zone}"
    assert refused(name, panels) == (name in panels)


def test_the_example_is_never_the_panels_domain():
    assert example_for("panel.example.com", ["www.example.com"]) == "site.example.com"
    assert refusal("www.example.com", ["www.example.com"])[1]["example"] == "site.example.com"


def test_panel_names_take_every_name_of_the_panel():
    class Snap:
        panel_domain = "Panel.Example.com."
        panel_info = {"certDomain": "admin.example.net"}

    class Location:
        panel_domain = "panel.example.com"

    assert panel_names(Snap(), Location()) == ["panel.example.com", "admin.example.net"]
    assert panel_names(object()) == []


# -- the field refuses what gives the server away --------------------------------------------
def test_a_telling_word_typed_at_the_question_is_refused_under_the_field():
    keys = TO_ASK + list(TELLING) + ["enter", "ctrl-u"] + list(XUI_DOMAIN) + ["enter", "esc"]
    app, term = xui_fix(keys + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    reason = t("domain.refused.word", word="vpn", example="www.example.net")
    assert seen(term, t("input.invalid", reason=reason))
    row = next(i for i in app.session.data["plan"] if i.fix_id == "self_steal")
    assert row.params["domain"] == XUI_DOMAIN


def test_d_on_the_start_screen_refuses_the_same():
    keys = TO_ASK + ["esc", "esc", "d"] + list("panel.example.com") + ["enter", "esc"]
    app, term = xui_fix(keys + ["q", "enter"])
    app.env.prober.dns["panel.example.com"] = [XUI_IP]
    app.run("fix")
    reason = t("domain.refused.word", word="panel", example="www.example.com")
    assert seen(term, t("input.invalid", reason=reason))
    row = next(i for i in app.session.data["plan"] if i.fix_id == "self_steal")
    assert row.params["domain"] is None


# -- the check -------------------------------------------------------------------------------
def on_telling_name(app, name=TELLING):
    """The demo server, Reality already on its own site, but on a telling name; the links
    of its clients on that name too (K31)."""
    panel = app.env.xui_transport
    raw = panel.inbound(1)
    stream = panel.stream(1)
    stream["realitySettings"].update(target="127.0.0.1:8445", serverNames=[name])
    raw["streamSettings"] = json.dumps(stream) if isinstance(raw["streamSettings"], str) else stream
    raw["shareAddrStrategy"], raw["shareAddr"] = "custom", name
    app.env.prober.dns[name] = [XUI_IP]
    local_node(app).state["site"] = name


def findings_of(run, check_id, key="findings"):
    return [f for f in run[key] if f["checkId"] == check_id]


def test_the_check_finds_reality_on_a_telling_name():
    app, term = xui_fix(TO_ASK[:-1] + ["enter", "enter", "enter"])  # «Проверка»: S4, S6
    on_telling_name(app)
    assert app.run("check") == EXIT_OK
    [found] = findings_of(last_run(app), "reality.panel_domain")
    assert not found["ok"] and found["fixId"] == "self_steal" and found["risk"] == "medium"
    assert found["evidence"]["names"] == [TELLING]
    assert app.env.xui_transport.mutations == [], "«Проверка» changes nothing"


def test_reality_on_its_own_plain_domain_gives_no_finding():
    app, _term = xui_fix(TO_ASK + list(XUI_DOMAIN) + ["enter", "esc"] + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    run = last_run(app)
    assert not findings_of(run, "reality.panel_domain", "findingsAfter")
    assert not findings_of(run, "reality.panel_domain"), "behind a foreign site: another check"


def test_the_demo_fleet_has_no_such_finding():
    from test_checks import demo_input

    found = [f for f in run_checks(demo_input()[1]) if f["checkId"] == "reality.panel_domain"]
    assert not found, "a finding only where so: the demo's score stays"


# -- 3x-ui: from a telling name to a new domain ----------------------------------------------
def moved_app(keys):
    app, term = xui_fix(keys)
    on_telling_name(app)
    return app, term


MOVE = TO_ASK + list(XUI_DOMAIN) + ["enter", "esc"] + GO + PANEL + OUT  # Esc: no reserve


def test_the_start_screen_asks_and_does_not_put_the_telling_name_in():
    app, term = moved_app(TO_ASK + ["esc", "esc", "q", "enter"])
    app.run("fix")
    assert [f for f in titled(term, "start.title") if t("start.domain.skip") in f], "asked"
    row = next(i for i in app.session.data["plan"] if i.fix_id == "self_steal")
    assert "reality.panel_domain" in row.checks and row.params["domain"] is None


def test_reality_and_links_move_to_the_new_domain_and_the_old_name_leaves():
    app, _term = moved_app(MOVE)
    assert app.run("fix") == EXIT_OK
    reality = app.env.xui_transport.stream(1)["realitySettings"]
    assert reality["target"] == "127.0.0.1:8445" and reality["serverNames"] == [XUI_DOMAIN]
    first = app.env.xui_transport.inbound(1)
    assert (first["shareAddrStrategy"], first["shareAddr"]) == ("custom", XUI_DOMAIN)
    assert local_node(app).state["site"] == XUI_DOMAIN
    run = last_run(app)
    assert not findings_of(run, "reality.panel_domain", "findingsAfter"), "only where so"
    links = next(c for c in run["changes"] if c["fixId"] == "xui.links_domain")
    assert links["state"] == "applied"
    assert run["pending"] == [], "the old name leaves at once (K50)"


def test_rollback_puts_the_old_name_and_links_back():
    app, _term = moved_app(MOVE)
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    reality = app.env.xui_transport.stream(1)["realitySettings"]
    assert reality["serverNames"] == [TELLING]
    assert app.env.xui_transport.inbound(1)["shareAddr"] == TELLING


def test_a_second_run_plans_no_move():
    app, term = moved_app(MOVE)
    assert app.run("fix") == EXIT_OK
    term.frames.clear()
    app.env.terminal.feed(*CHOOSE, *LOGIN, "enter", "esc", "q", "enter")  # no reserve; out
    app.run("fix")
    plan = app.session.data["plan"]
    assert not any(i.fix_id in ("self_steal", "xui.links_domain") for i in plan)


# -- Remnawave: a node on a telling name gets «Свой домен» again -----------------------------
NL1 = "203.0.113.10"
NL_TELLING = "vpn-nl.example.net"


def remnawave_on_telling_name():
    from test_self_steal_flow import fleet, profile_of, reality_of

    panel, nodes = fleet()
    settings = reality_of(profile_of(panel, "nl-1"))["streamSettings"]["realitySettings"]
    settings.update(dest="127.0.0.1:8445", serverNames=[NL_TELLING])
    return panel, nodes


def nl1_names(panel):
    from test_self_steal_flow import profile_of, reality_of

    return reality_of(profile_of(panel, "nl-1"))["streamSettings"]["realitySettings"]


def test_remnawave_a_node_on_a_telling_name_moves_to_the_new_domain():
    from test_self_steal_flow import APPLY, NL1_SELF_STEAL, domain_keys, run_fix

    panel, nodes = remnawave_on_telling_name()
    keys = domain_keys(NL1_SELF_STEAL, "nl-1.example.com") + APPLY
    app, _term, code = run_fix(keys, panel, nodes)
    found = [f for f in app.session.data["findings"] if f["checkId"] == "reality.panel_domain"]
    assert [f["evidence"]["names"] for f in found] == [[NL_TELLING]]
    assert code == EXIT_OK
    settings = nl1_names(panel)
    assert settings["serverNames"] == ["nl-1.example.com"] and settings["dest"] == "127.0.0.1:8445"
    run = last_run(app)
    assert not findings_of(run, "reality.panel_domain", "findingsAfter"), "only where so"


def test_remnawave_rollback_puts_the_telling_name_back():
    from test_self_steal_flow import APPLY, NL1_SELF_STEAL, domain_keys, run_fix

    panel, nodes = remnawave_on_telling_name()
    app, _term, code = run_fix(domain_keys(NL1_SELF_STEAL, "nl-1.example.com") + APPLY,
                               panel, nodes)  # fmt: skip
    assert code == EXIT_OK
    app.env.terminal.feed("enter", "enter", "enter")  # run, all changes, consent
    app.env.terminal.feed(*list("admin"), "enter", *list("admin-password"), "enter", "x")
    assert app.run("rollback") == EXIT_OK
    assert nl1_names(panel)["serverNames"] == [NL_TELLING]


# -- the reserve of 3x-ui on a telling name --------------------------------------------------
RESERVE_TELLING = "proxy2.example.net"
RESERVE_NEW = "cdn.example.com"


def reserve_on_telling_name():
    import copy

    from test_reserve_domain import NEW, domain_app, reserve_inbound

    from kerberos.demo.xui import RESERVE_IP

    app, term = domain_app(NEW + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    panel = app.env.xui_transport
    item, _ = reserve_inbound(app)
    stream = panel.stream(item["id"])
    stream["realitySettings"]["serverNames"] = [RESERVE_TELLING]
    raw = panel.inbound(item["id"])
    raw["streamSettings"] = json.dumps(stream) if isinstance(raw["streamSettings"], str) else stream
    panel.node_applied[item["id"]] = copy.deepcopy(stream)
    app.env.prober.dns[RESERVE_TELLING] = [RESERVE_IP]
    app.env.prober.dns[RESERVE_NEW] = [RESERVE_IP]
    term.frames.clear()
    return app, term


def test_the_check_finds_a_reserve_on_a_telling_name():
    from test_reserve_domain import UUID

    app, _term = reserve_on_telling_name()
    app.env.terminal.feed(*CHOOSE, *LOGIN, "enter", "enter", "q", "enter")
    app.run("check")
    [found] = findings_of(last_run(app), "reality.panel_domain")
    assert not found["ok"] and found["target"] == f"node:{UUID}"
    assert found["fixId"] == "self_steal" and found["evidence"]["names"] == [RESERVE_TELLING]


def test_a_reserve_on_a_telling_name_moves_to_the_new_domain():
    from test_reserve_domain import reserve_inbound

    app, _term = reserve_on_telling_name()
    app.env.terminal.feed(*CHOOSE, *LOGIN, "enter", "esc", *RESERVE_NEW, "enter", *GO, *OUT)
    assert app.run("fix") == EXIT_OK
    _item, reality = reserve_inbound(app)
    assert reality["serverNames"] == [RESERVE_NEW]
    assert not findings_of(last_run(app), "reality.panel_domain", "findingsAfter")


def test_reality_on_the_panels_own_domain_moves_off_it():
    """The owner's server: Reality on the name of the panel's certificate (K38)."""
    from test_panel_cert_domain import with_panel_cert

    own = "cp.example.com"  # no telling word: only the panel's certificate gives it away
    app, _term = with_panel_cert(MOVE, names=(own,))
    on_telling_name(app, own)
    assert app.run("fix") == EXIT_OK
    [found] = findings_of(last_run(app), "reality.panel_domain")
    assert found["evidence"]["names"] == [own]
    assert app.env.xui_transport.stream(1)["realitySettings"]["serverNames"] == [XUI_DOMAIN]
    assert app.env.xui_transport.inbound(1)["shareAddr"] == XUI_DOMAIN
