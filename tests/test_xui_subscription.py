"""K33: the subscription of 3x-ui written by KERBEROS — Russian sites directly and Happ's
ping through the tunnel (tech.md §7.6 «Подписка», §10.2)."""

import base64
import json

import pytest
from helpers import flat, seen
from hypothesis import given
from hypothesis import strategies as st
from test_one_button import GO, PANEL, TO_START, titled, xui_fix
from test_xui_flow import CHECK_REPORT, ROLLBACK, TO_PLAN, last_run, xui_app

import kerberos.checks.rules  # noqa: F401  (registers the checks)
from kerberos.checks import spec
from kerberos.copy import t
from kerberos.fixes import xui_routing, xui_subscription
from kerberos.fixes.journal import RunStore
from kerberos.flow import EXIT_OK, EXIT_PARTIAL
from kerberos.panel.discover import XUI_DB
from kerberos.panel.fake import ContractError
from kerberos.panel.xui import RESTART_WAIT, XuiClient
from kerberos.panel.xui_fake import FakeXui
from kerberos.screens.fix import warning_of

HAPP = "Happ/3.0.0"
LINK = xui_routing.routing_link()  # K49: the short profile, the line to paste
FULL = xui_routing.written_link()  # K49: the full profile, without own domains
FIXES = ("xui.sub_routing", "xui.ping_type")


def own_link(**profile) -> str:
    """A routing profile of the person's own, without Russia directly."""
    body = {"Name": "mine", "DirectSites": ["geosite:private"], **profile}
    return "happ://routing/onadd/" + base64.b64encode(json.dumps(body).encode()).decode()


class Clock:
    def __init__(self):
        self.slept = []

    def sleep(self, seconds):
        self.slept.append(seconds)


def signed_in(panel, clock=None):
    client = XuiClient("http://127.0.0.1:2053/", panel, clock or Clock())
    client.login("admin", "admin-password")
    return client


def settings_panel(release=(3, 12), **settings):
    panel = FakeXui(release=release)
    panel.settings = {"webPort": "2053", "subPort": "2096", "tgBotToken": "TG-SECRET-1",
                      "twoFactorToken": "", **settings}  # fmt: skip
    panel.start_sub()  # the panel started with these settings
    return panel


def full(link) -> bool:
    """K49: a link of the full profile «KERBEROS ROUTING», whatever own domains it holds."""
    return xui_routing.is_full_profile(xui_routing.parse_routing(link or ""))


def table(app):
    return app.env.host.databases[XUI_DB]


def kept(app):
    return {k: table(app).get(k) for k in xui_subscription.KEYS}


def changes_of(app, *fix_ids):
    return [c for c in last_run(app)["changes"] if c["fixId"] in fix_ids]


# -- the panel as the source has it ---------------------------------------------------
@pytest.mark.parametrize("release, keys", [
    ((3, 4), {"subEnableRouting", "subRoutingRules", "subJsonEnable", "subJsonRules",
              "remarkTemplate"}),
    ((3, 5), {"subEnableRouting", "subRoutingRules", "subIncyEnableRouting",
              "subIncyRoutingRules", "subJsonEnable", "subJsonRules", "remarkTemplate"}),
    # K47: the template of names (v3.4) and the probe of the balancers (v3.7); K54: the
    # JSON auto-detection and its regex of User-Agents (v3.6)
    ((3, 8), {*xui_subscription.KEYS, "remarkTemplate", "subJsonObservatory",
              "subJsonAutoDetect", "subJsonUserAgentRegex"}),
])  # fmt: skip
def test_the_read_has_the_keys_of_its_release(release, keys):
    client = signed_in(settings_panel(release))
    assert set(client.subscription_settings("3.12.0")) == keys


def test_a_panel_known_older_than_v3_2_is_not_even_read():
    panel = settings_panel((3, 1))
    client = signed_in(panel)
    assert client.subscription_settings("3.1.4") is None
    assert not [p for _m, p, _ in panel.log if "setting" in p], "its read carries secrets"
    assert client.subscription_settings("?") is None, "unknown: the read itself tells"


def test_a_bool_sent_as_a_string_fails_the_write():
    client = signed_in(settings_panel())
    view = {k: v for k, v in client.settings().items() if not k.startswith("has")}
    view["subEnableRouting"] = "true"
    with pytest.raises(ContractError):
        client.request("POST", "panel/api/setting/update", view)


def test_the_subscription_serves_a_write_only_after_a_restart():
    panel = settings_panel()
    clock = Clock()
    client = signed_in(panel, clock)
    client.update_settings({"subEnableRouting": True, "subRoutingRules": LINK})
    assert "Routing" not in panel.sub_headers(HAPP), "read at the start of the server"
    client.restart_panel()
    assert panel.sub_headers(HAPP) == {"Routing-Enable": "true", "Routing": LINK}
    assert RESTART_WAIT in clock.slept, "the panel restarts 3 s after it answers"


@pytest.mark.parametrize("release, path", [
    ((3, 3), "panel/setting/restartPanel"), ((3, 12), "panel/api/setting/restartPanel"),
])  # fmt: skip
def test_the_restart_is_the_panels_own(release, path):
    panel = settings_panel(release)
    signed_in(panel).restart_panel()
    assert ("POST", path) in [(m, p) for m, p, _ in panel.log]
    assert panel.log[-1][:2] == ("GET", "panel/api/inbounds/list"), "it answers again"


def test_the_trap_the_ping_type_must_not_set():
    """With the Happ headers on and the routing off, Happ is told to switch routing off."""
    panel = settings_panel(subHappAutoDetect="true", subHappPingType="proxy-head")
    assert panel.sub_headers(HAPP) == {"Routing-Enable": "0", "Ping-Type": "proxy-head"}
    assert panel.sub_headers("v2rayNG/1.9") == {}


# -- the checks ------------------------------------------------------------------------
class Data:
    def __init__(self, routing):
        self.snapshot = type("Snapshot", (), {"panel_info": {"routing": routing}})()


def routing(view, version="3.12.0", table=None):
    base = xui_routing.routing_info(version, table or {})
    return xui_routing.with_settings(base, view)


def view(**values):
    keys = dict.fromkeys(xui_subscription.KEYS, "")
    keys.update(subEnableRouting=False, subIncyEnableRouting=False, subHappAutoDetect=False)
    keys.update(values)
    return keys


def found(check_id, info):
    return spec(check_id).rule(Data(info))


def test_routing_off_is_fixed_by_kerberos_where_it_may_write():
    [item] = found("xui.sub_ru_direct", routing(view()))
    assert item["ok"] is False and item["fixId"] == "xui.sub_routing"
    [manual] = found("xui.sub_ru_direct", routing(None))
    assert manual["fixId"] is None and manual["evidence"]["routing"] == LINK, "v3.0-3.1"


def test_a_profile_at_a_url_stays_the_persons():
    url = "https://example.com/routing.json"
    assert found("xui.sub_ru_direct", routing(view(subEnableRouting=True,
                                                   subRoutingRules=url))) == []  # fmt: skip
    [off] = found("xui.sub_ru_direct", routing(view(subRoutingRules=url)))
    assert off["ok"] is False and off["fixId"] is None, "switched off, yet never replaced"


@pytest.mark.parametrize("values, ok, shown", [
    ({}, False, None),
    ({"subHappPingType": "proxy-head"}, False, None),
    ({"subHappAutoDetect": True}, False, None),
    ({"subHappAutoDetect": True, "subHappPingType": "tcp"}, True, "tcp"),
    ({"subHappAutoDetect": True, "subHappPingType": "proxy-head"}, True, "proxy-head"),
])  # fmt: skip
def test_ping_type_counts_only_what_happ_gets(values, ok, shown):
    [item] = found("xui.ping_type", routing(view(**values)))
    assert item["ok"] is ok and item["evidence"] == {"ping-type": shown}
    assert item["fixId"] == "xui.ping_type" and item["risk"] == "medium"


def test_no_happ_keys_no_ping_check():
    older = {k: v for k, v in view().items() if not k.startswith("subHapp")}
    assert found("xui.ping_type", routing(older)) == []
    assert found("xui.ping_type", routing(None)) == []
    assert spec("xui.ping_type").panels == ("3x-ui",)


# -- the plan (§6 S7) ---------------------------------------------------------------------
def planned(values):
    from kerberos.checks import CheckInput
    from kerberos.fixes.plan import build_plan
    from kerberos.panel.xui_model import snapshot

    info = {"routing": routing(view(**values))}
    data = CheckInput(snapshot("3.12.0", [], "203.0.113.50", "vpn-1", info), [])
    findings = [f for check_id in ("xui.sub_ru_direct", "xui.ping_type")
                for f in spec(check_id).rule(data)]  # fmt: skip
    return {i.fix_id: i for i in build_plan(findings, data, None, {})}


def test_routing_off_marks_both():
    items = planned({})
    assert items["xui.sub_routing"].selected and items["xui.ping_type"].selected
    assert items["xui.ping_type"].blocked is None


def test_the_persons_own_profile_is_theirs_to_replace():
    items = planned({"subRoutingRules": own_link()})
    routing_item, ping = items["xui.sub_routing"], items["xui.ping_type"]
    assert routing_item.params == {"own": True, "short": None} and not routing_item.selected
    assert ping.blocked == "xui_routing_off" and not ping.selected
    assert warning_of(routing_item, "3x-ui") == t("fix.xui_routing.warning.own")
    routing_item.selected = True  # the person marks it in S7
    xui_subscription.follow(list(items.values()))
    assert ping.blocked is None and ping.selected
    routing_item.selected = False
    xui_subscription.follow(list(items.values()))
    assert ping.blocked == "xui_routing_off" and not ping.selected


def test_with_the_routing_on_the_ping_type_does_not_wait():
    items = planned({"subEnableRouting": True, "subRoutingRules": own_link()})
    assert not items["xui.sub_routing"].selected
    assert items["xui.ping_type"].selected and items["xui.ping_type"].blocked is None


# -- the whole flow on the 3x-ui demo -------------------------------------------------------
def test_one_button_turns_the_routing_and_the_ping_type_on():
    app, term = xui_fix(TO_START + GO + PANEL + ["enter"])
    panel = app.env.xui_transport
    panel.start_sub()
    assert app.run("fix") == EXIT_OK
    headers = panel.sub_headers(HAPP)
    assert set(headers) == {"Routing-Enable", "Routing", "Ping-Type"}
    assert headers["Routing-Enable"] == "true" and headers["Ping-Type"] == "proxy-head"
    assert full(headers["Routing"]), "K49: the full profile, with the server's own domains"
    assert panel.restarts >= 2
    done = {c["fixId"]: c for c in changes_of(app, *FIXES)}
    assert {c["state"] for c in done.values()} == {"applied"}
    assert done["xui.sub_routing"]["details"]["old"] == {
        "subEnableRouting": False,
        "subRoutingRules": "",
        "subIncyEnableRouting": False,
        "subIncyRoutingRules": "",
    }, "3.11 has Incy too, with no profile of its own"
    after = {f["checkId"]: f for f in last_run(app)["findingsAfter"]}
    assert after["xui.sub_ru_direct"]["ok"] and after["xui.ping_type"]["ok"]
    end = flat(titled(term, "done.title")[-1])
    # The tasks are numbered as the start screen shows them (K34 adds «Туннель за CDN»,
    # K35 «Конфиг сервера»).
    assert f"✓ 6. {t('task.subscription')}" in end
    assert t("todo.xui_routing")[:40] not in end


def test_incy_gets_the_same_line_when_it_has_none():
    app, _term = xui_fix(TO_START + GO + PANEL + ["enter"])
    assert app.run("fix") == EXIT_OK
    assert kept(app)["subIncyEnableRouting"] == "true"
    assert kept(app)["subIncyRoutingRules"] == kept(app)["subRoutingRules"]
    assert full(kept(app)["subIncyRoutingRules"])


def test_incy_of_the_person_stays():
    app, _term = xui_fix(TO_START + GO + PANEL + ["enter"])
    table(app)["subIncyRoutingRules"] = "incy://routing/mine"
    assert app.run("fix") == EXIT_OK
    assert kept(app)["subIncyRoutingRules"] == "incy://routing/mine"
    assert full(kept(app)["subRoutingRules"])


def test_check_reads_the_settings_and_changes_nothing():
    app, _term = xui_app(CHECK_REPORT + ["enter"])
    assert app.run("check") == EXIT_OK
    panel = app.env.xui_transport
    assert panel.mutations == [] and panel.restarts == 0
    failing = {f["checkId"]: f for f in last_run(app)["findings"] if not f["ok"]}
    assert failing["xui.ping_type"]["fixId"] == "xui.ping_type"


def test_rollback_puts_the_settings_back_and_restarts():
    app, _term = xui_fix(TO_START + GO + PANEL + ["enter"])
    app.run("fix")
    panel = app.env.xui_transport
    restarts = panel.restarts
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    now = kept(app)
    assert now["subEnableRouting"] == "false" and now["subRoutingRules"] == ""
    assert now["subHappAutoDetect"] == "false" and now["subHappPingType"] == ""
    assert panel.restarts > restarts and panel.sub_headers(HAPP) == {}
    assert {c["state"] for c in changes_of(app, *FIXES)} == {"rolled_back"}


def test_an_own_profile_is_not_written_while_its_row_is_unmarked():
    app, _term = xui_fix(TO_START + GO + PANEL + ["enter"])
    mine = own_link()
    table(app).update(subEnableRouting="true", subRoutingRules=mine)
    assert app.run("fix") == EXIT_OK
    assert kept(app)["subRoutingRules"] == mine
    assert not changes_of(app, "xui.sub_routing")
    ping = changes_of(app, "xui.ping_type")
    assert ping and ping[0]["state"] == "applied", "the routing is on: the ping type goes"


def test_s7_marks_the_own_profile_with_its_warning_and_rollback_returns_it():
    # S7 rows: access, port, scanners, panel, subscription, watch, own domain (K23).
    keys = TO_PLAN + ["end", "up", "up", "space", "enter", "enter"] + PANEL + ["enter"]
    app, term = xui_app(keys)
    mine = own_link()
    table(app).update(subRoutingRules=mine)  # switched off, with a profile of their own
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("fix.xui_routing.warning.own")[:50])
    assert full(kept(app)["subRoutingRules"]) and kept(app)["subEnableRouting"] == "true"
    assert changes_of(app, "xui.ping_type")[0]["state"] == "applied"
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert kept(app)["subRoutingRules"] == mine and kept(app)["subEnableRouting"] == "false"


def test_the_second_run_plans_nothing_of_k33():
    from kerberos.fixes.plan import build_plan

    app, _term = xui_fix(TO_START + GO + PANEL + ["enter"])
    app.run("fix")
    data = app.session.data["input"]
    plan = build_plan(last_run(app)["findingsAfter"], data, None, {})
    assert not [i for i in plan if i.fix_id in FIXES]


# -- failures ----------------------------------------------------------------------------
def test_a_refused_write_changes_nothing_and_the_ping_type_waits():
    app, _term = xui_fix(TO_START + GO + PANEL + ["enter"])
    panel = app.env.xui_transport
    panel.start_sub()
    panel.fail("POST", "panel/api/setting/update", 500)
    assert app.run("fix") == EXIT_PARTIAL
    routing_change = changes_of(app, "xui.sub_routing")[0]
    ping = changes_of(app, "xui.ping_type")[0]
    assert routing_change["state"] == "rolled_back" and routing_change["error"] == "server_error"
    assert ping["state"] == "failed" and ping["error"] == "xui_routing_off"
    assert kept(app)["subHappAutoDetect"] in (None, "false")
    assert panel.sub_headers(HAPP).get("Routing-Enable") != "0", "never the trap"


def test_a_failed_restart_takes_the_write_back():
    app, _term = xui_fix(TO_START + GO + PANEL + ["enter"])
    app.env.xui_transport.fail("POST", "panel/api/setting/restartPanel", 500)
    assert app.run("fix") == EXIT_PARTIAL
    routing_change = changes_of(app, "xui.sub_routing")[0]
    assert routing_change["state"] == "rolled_back"
    assert kept(app)["subEnableRouting"] == "false" and kept(app)["subRoutingRules"] == ""


def test_a_panel_before_v3_2_still_gets_the_line_to_paste():
    app, term = xui_fix(TO_START[:-1] + GO + PANEL + ["enter"])  # no reserve before v3.7
    app.env.xui_transport.release = (3, 1)
    assert app.run("fix") == EXIT_OK
    assert not changes_of(app, *FIXES) and app.env.xui_transport.restarts == 0
    end = flat(titled(term, "done.title")[-1])
    assert t("todo.xui_routing")[:40] in end
    assert "grep -o 'happ://[^ ]*'" in end
    path = RunStore(app.env.state, app.env.clock).path(last_run(app)["runId"]) / "report.md"
    assert "happ://routing/onadd/" in path.read_text(encoding="utf-8"), "grep finds it there"


def test_a_panel_without_the_happ_keys_gets_the_routing_alone():
    app, _term = xui_fix(TO_START[:-1] + GO + PANEL + ["enter"])  # no reserve before v3.7
    app.env.xui_transport.release = (3, 4)
    assert app.run("fix") == EXIT_OK
    assert [c["fixId"] for c in changes_of(app, *FIXES)] == ["xui.sub_routing"]
    assert set(changes_of(app, "xui.sub_routing")[0]["details"]["written"]) == {
        "subEnableRouting", "subRoutingRules"}, "no Incy keys before v3.5"  # fmt: skip
    assert "xui.ping_type" not in {f["checkId"] for f in last_run(app)["findings"]}


# -- rollback rules ---------------------------------------------------------------------------
def applied_change(client, fix_id):
    change = {"fixId": fix_id, "details": {}}
    assert xui_subscription.write(client, change, lambda: None, lambda _old: None) is None
    return change


def test_the_routing_does_not_go_back_off_under_the_happ_headers():
    panel = settings_panel()
    client = signed_in(panel)
    routing_change = applied_change(client, "xui.sub_routing")
    ping = applied_change(client, "xui.ping_type")
    assert xui_subscription.undo(client, routing_change) == "xui_ping_on"
    assert panel.settings["subEnableRouting"] == "true"
    assert xui_subscription.undo(client, ping) is None
    assert xui_subscription.undo(client, routing_change) is None
    assert panel.settings["subEnableRouting"] == "false"


def test_values_edited_since_are_asked_about():
    panel = settings_panel()
    client = signed_in(panel)
    change = applied_change(client, "xui.sub_routing")
    panel.settings["subRoutingRules"] = own_link(Name="edited")
    asked = []
    assert xui_subscription.undo(client, change, ask=lambda d: asked.append(d) or False) == (
        "changed_in_panel")  # fmt: skip
    assert asked and "subRoutingRules" in asked[0]
    assert xui_subscription.undo(client, change, ask=lambda _d: True) is None
    assert panel.settings["subRoutingRules"] == ""


def test_the_ping_type_refuses_with_the_routing_off():
    panel = settings_panel()
    client = signed_in(panel)
    change = {"fixId": "xui.ping_type", "details": {}}
    assert xui_subscription.write(client, change, lambda: None, lambda _o: None) == (
        "xui_routing_off")  # fmt: skip
    assert change["details"] == {} and not [p for _m, p, _ in panel.log if "update" in p]


# -- a property ------------------------------------------------------------------------------
values = st.one_of(st.booleans(), st.text(max_size=40), st.sampled_from(["true", "false"]))


@given(st.fixed_dictionaries({key: values for key in xui_subscription.KEYS}))
def test_once_written_the_checks_pass_and_a_second_write_changes_nothing(start):
    current = dict(start)
    for fix_id in FIXES:
        changes, refusal = xui_subscription.wanted(fix_id, current)
        assert refusal is None
        current.update(changes)
    info = routing(current)
    assert found("xui.sub_ru_direct", info)[0]["ok"]
    assert found("xui.ping_type", info)[0]["ok"]
    for fix_id in FIXES:
        changes, _refusal = xui_subscription.wanted(fix_id, current)
        assert xui_subscription.same(changes, current), "idempotent"
