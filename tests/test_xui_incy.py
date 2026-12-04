"""K54: the JSON subscription of the 3x-ui reserve, and «🔄 Авто» with it, for Incy too
(tech.md §7.6 «Резерв», §10.2 `xui.sub_json_incy`).

3x-ui serves the JSON subscription on the plain URL only to User-Agents its regex matches
(internal/sub/controller.go). KERBEROS wrote `(?i)\\bhapp\\b`, and Incy, which sends
`INCY/<version>/<platform>`, got bare links: no reserve to switch to."""

import re

from hypothesis import given
from hypothesis import strategies as st
from test_reality_443 import SECOND, first_run
from test_reserve_domain import AGAIN
from test_sub_names import NEWER_RUN, balancer
from test_xui_flow import last_run
from test_xui_reserve import HAPP

from kerberos.checks import spec
from kerberos.copy import t
from kerberos.fixes import xui_reserve, xui_subscription
from kerberos.flow import EXIT_OK
from kerberos.report.areas import plan_group
from kerberos.screens.fix import warning_of

INCY = "INCY/1.0/ios"
CHECK, FIX = "xui.sub_json_incy", xui_subscription.UA
AGENTS = [HAPP, "Happ/2.7.1/Android", "happ/1.0", INCY, "INCY/2.3.0/android", "incy/1.0"]
OTHERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "v2rayNG/1.9.16",
    "HiddifyNext/2.5.7",
    "Streisand/1.6",
    "v2rayN/7.0",
    "Happiness/1.0",
    "Incyte/2.0",
    "",
]
AUTO = t("names.auto")


def names(app, agent):
    docs = app.env.xui_transport.json_sub("sub-1", agent)
    return None if docs is None else [d["remarks"] for d in docs]


def as_before_k54(app, regex=xui_reserve.HAPP_REGEX):
    """The reserve as a KERBEROS of before K54 left it: the JSON subscription for Happ alone."""
    panel = app.env.xui_transport
    panel.settings["subJsonUserAgentRegex"] = regex
    panel.start_sub()


def incy_findings(app, key="findings"):
    return [f for f in last_run(app)[key] if f["checkId"] == CHECK]


def rows(app):
    return [i for i in app.session.data["plan"] if i.fix_id == FIX]


def ua_changes(app):
    return [c for c in last_run(app)["changes"] if c["fixId"] == FIX]


def second_run(app, term):
    term.frames.clear()
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK


# -- the regex -------------------------------------------------------------------------
def test_the_regex_finds_happ_and_incy_and_nothing_else():
    for agent in AGENTS:
        assert re.search(xui_reserve.UA_REGEX, agent), agent
    for agent in OTHERS:
        assert not re.search(xui_reserve.UA_REGEX, agent), agent
    assert xui_reserve.matches_clients(xui_reserve.UA_REGEX)
    assert not xui_reserve.matches_clients(xui_reserve.HAPP_REGEX), "Happ alone: the gap"


@given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 /.;()-_", max_size=60))
def test_no_other_user_agent_is_matched(agent):
    words = re.findall(r"[a-z0-9_]+", agent.lower())
    if "happ" in words or "incy" in words:
        return
    assert not re.search(xui_reserve.UA_REGEX, agent)


def test_kerberos_own_old_value_is_replaced_without_a_question():
    assert xui_reserve.wanted_regex("") == xui_reserve.UA_REGEX
    assert xui_reserve.wanted_regex(xui_reserve.HAPP_REGEX) == xui_reserve.UA_REGEX
    assert xui_reserve.wanted_regex(xui_reserve.UA_REGEX) is None


def test_the_persons_regex_is_extended_once():
    new = xui_reserve.wanted_regex("v2rayNG")
    assert new == r"(?:v2rayNG)|(?i:\b(?:happ|incy)\b)"
    assert xui_reserve.wanted_regex(new) is None, "once"
    # K37–K53 joined the Happ-only part: it is replaced, not joined to
    old = r"(?:v2rayNG)|(?i:\bhapp\b)"
    assert xui_reserve.wanted_regex(old) == new
    assert xui_reserve.wanted_regex(r"(?i)(happ|incy|v2ray)") is None, "theirs finds both"


@given(st.text(alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/",
               min_size=1, max_size=20))  # fmt: skip
def test_an_extended_regex_finds_both_and_still_what_it_found(word):
    new = xui_reserve.wanted_regex(word)
    if new is None:
        assert xui_reserve.matches_clients(word)
        return
    assert xui_reserve.matches_clients(new)
    assert re.search(new, word), "what the person's regex found is still found"
    assert xui_reserve.wanted_regex(new) is None


def test_the_gap_is_seen_only_where_the_json_subscription_is_served():
    view = {"subJsonEnable": True, "subJsonAutoDetect": True,
            "subJsonUserAgentRegex": xui_reserve.HAPP_REGEX}  # fmt: skip
    assert xui_reserve.incy_gap(view) == {"ok": False, "kerberos": True}
    assert xui_reserve.incy_gap({**view, "subJsonUserAgentRegex": xui_reserve.UA_REGEX})["ok"]
    assert xui_reserve.incy_gap({**view, "subJsonAutoDetect": False}) is None
    assert xui_reserve.incy_gap({**view, "subJsonEnable": "false"}) is None
    assert xui_reserve.incy_gap(None) is None, "settings not read (before v3.2)"


class Data:
    def __init__(self, reserve):
        self.snapshot = type("Snapshot", (), {"panel_info": {"reserve": reserve}})()


def test_no_finding_without_a_balancer_of_kerberos():
    rule = spec(CHECK).rule
    assert rule(Data({"names": None, "incy": None})) == []
    assert rule(Data(None)) == []
    [found] = rule(Data({"incy": {"ok": False, "kerberos": True}}))
    assert not found["ok"] and found["fixId"] == FIX and found["risk"] == "medium"
    assert rule(Data({"incy": {"ok": True, "kerberos": False}})) == [], "scores stay"


# -- a new reserve ---------------------------------------------------------------------
def test_a_new_reserve_serves_incy_the_json_subscription():
    app, _term = first_run()
    assert app.env.xui_transport.settings["subJsonUserAgentRegex"] == xui_reserve.UA_REGEX
    assert names(app, INCY)[-1] == AUTO
    assert names(app, HAPP) == names(app, INCY)
    assert names(app, "v2rayNG/1.9.16") is None, "other programs: links, as before"
    assert not incy_findings(app, "findingsAfter")


# -- a reserve set up before -----------------------------------------------------------
def test_a_reserve_of_before_k54_gets_incy_in():
    app, term = first_run()
    as_before_k54(app)
    assert names(app, INCY) is None, "Incy got bare links"
    assert names(app, HAPP)[-1] == AUTO
    restarts = app.env.xui_transport.restarts
    second_run(app, term)
    [found] = incy_findings(app)
    assert not found["ok"] and found["evidence"] == {"kerberos": True}
    [row] = rows(app)
    assert row.selected, "marked by default"
    assert plan_group(row.fix_id) == "reserve"
    assert warning_of(row, "3x-ui") == t("fix.xui_incy.warning")
    assert app.env.xui_transport.settings["subJsonUserAgentRegex"] == xui_reserve.UA_REGEX
    assert app.env.xui_transport.restarts > restarts, "the panel restarted: the sub reads it"
    assert names(app, INCY)[-1] == AUTO
    [change] = ua_changes(app)
    assert change["state"] == "applied"
    assert change["details"]["old"] == {"subJsonUserAgentRegex": xui_reserve.HAPP_REGEX}
    assert change["details"]["written"] == {"subJsonUserAgentRegex": xui_reserve.UA_REGEX}
    assert not incy_findings(app, "findingsAfter")


def test_a_second_run_plans_nothing():
    app, term = first_run()
    as_before_k54(app)
    second_run(app, term)
    term.frames.clear()
    app.env.terminal.feed(*(AGAIN + ["esc", "q", "enter"]))  # nothing left: leave
    assert app.run("fix") == EXIT_OK
    assert not incy_findings(app) and not rows(app)
    assert not ua_changes(app)


def test_the_persons_regex_keeps_finding_what_it_found():
    app, term = first_run()
    as_before_k54(app, r"(?:v2rayNG)|(?i:\bhapp\b)")
    second_run(app, term)
    regex = app.env.xui_transport.settings["subJsonUserAgentRegex"]
    assert regex == r"(?:v2rayNG)|(?i:\b(?:happ|incy)\b)"
    assert names(app, INCY)[-1] == AUTO and names(app, "v2rayNG/1.9.16")[-1] == AUTO


def test_no_finding_with_the_json_subscription_off_on_the_plain_url():
    app, term = first_run()
    as_before_k54(app)
    app.env.xui_transport.settings["subJsonAutoDetect"] = False
    second_run(app, term)
    assert not incy_findings(app) and not rows(app)


def test_rollback_puts_the_happ_only_regex_back():
    app, term = first_run()
    as_before_k54(app)
    second_run(app, term)
    app.env.terminal.feed(*NEWER_RUN)
    app.run("rollback")
    assert app.env.xui_transport.settings["subJsonUserAgentRegex"] == xui_reserve.HAPP_REGEX
    assert names(app, INCY) is None and names(app, HAPP)[-1] == AUTO
    assert balancer(app)["remark"] == AUTO, "the reserve itself stays"


def test_a_regex_edited_since_is_asked_about():
    app, term = first_run()
    as_before_k54(app)
    second_run(app, term)
    [change] = ua_changes(app)
    app.env.xui_transport.settings["subJsonUserAgentRegex"] = "(?i)mine"
    asked = []
    refusal = xui_subscription.undo(app.session.panel, change,
                                    lambda diff: asked.append(diff) or False)  # fmt: skip
    assert refusal == "changed_in_panel" and asked
    assert app.env.xui_transport.settings["subJsonUserAgentRegex"] == "(?i)mine"
    assert xui_subscription.undo(app.session.panel, change, lambda _diff: True) is None
    assert app.env.xui_transport.settings["subJsonUserAgentRegex"] == xui_reserve.HAPP_REGEX


def test_a_regex_put_right_since_the_plan_writes_nothing():
    app, _term = first_run()
    as_before_k54(app)
    panel = app.env.xui_transport
    panel.settings["subJsonUserAgentRegex"] = xui_reserve.UA_REGEX
    writes = len(panel.mutations)
    change = {"fixId": FIX, "details": {}}
    refusal = xui_subscription.write(app.session.panel, change, lambda: None, lambda _o: None)
    assert refusal == "changed_in_panel" and len(panel.mutations) == writes
