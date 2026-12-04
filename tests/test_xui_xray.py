"""K35: the owner's config on 3x-ui — the Xray template of the server and the rules of the
JSON subscription (tech.md §7.6 «Шаблон Xray», «JSON-подписка», §10.2)."""

import copy
import json
import os
import stat

import pytest
from helpers import flat
from hypothesis import given
from hypothesis import strategies as st
from test_one_button import GO, PANEL, TO_START, titled, xui_fix
from test_xui_flow import CHECK_REPORT, ROLLBACK, last_run, xui_app
from test_xui_subscription import Clock, settings_panel, signed_in

import kerberos.checks.rules  # noqa: F401  (registers the checks)
from kerberos.checks import CheckInput, spec
from kerberos.copy import t
from kerberos.fixes import xui_routing, xui_subscription, xui_xray
from kerberos.fixes.journal import RunStore
from kerberos.fixes.plan import build_plan
from kerberos.flow import EXIT_OK, EXIT_PARTIAL
from kerberos.host import CommandResult
from kerberos.panel.discover import XUI_BIN, XUI_DB
from kerberos.panel.fake import ContractError
from kerberos.panel.xui_fake import DEFAULT_TEMPLATE, TEST_URL, FakeXui
from kerberos.panel.xui_model import snapshot
from kerberos.screens.fix import warning_of
from kerberos.templates import PROFILE, load

PRIVATE_KEY = "WG-PRIVATE-KEY-OF-THE-PERSON"
PEER = {"publicKey": "PEER", "endpoint": "198.51.100.8:2408"}
WARP = {"tag": "warp", "protocol": "wireguard",
        "settings": {"secretKey": PRIVATE_KEY, "address": ["198.51.100.7/32"],
                     "peers": [PEER]}}  # fmt: skip
OWN_RULE = {"type": "field", "outboundTag": "warp", "domain": ["geosite:openai"]}
ONE_BUTTON = TO_START + GO + PANEL + ["enter"]


def template_of(app):
    return app.env.xui_transport.template


def changes_of(app, fix_id):
    return [c for c in last_run(app)["changes"] if c["fixId"] == fix_id]


# -- the panel as its source has it -----------------------------------------------------
def test_the_template_is_read_as_a_string_and_written_only_as_a_form():
    panel = settings_panel()
    client = signed_in(panel)
    read = client.xray_template()
    assert read == {"template": DEFAULT_TEMPLATE, "testUrl": TEST_URL}
    assert isinstance(json.loads(panel._xray_view()[1])["obj"], str), "jsonObj sends a string"
    with pytest.raises(ContractError):
        client.request("POST", "panel/api/xray/update", {"xraySetting": "{}"})
    assert panel.template == DEFAULT_TEMPLATE, "a JSON body reaches nothing"


def test_the_test_url_goes_back_as_read():
    panel = settings_panel()
    client = signed_in(panel)
    panel.test_url = "https://cp.cloudflare.com/generate_204"
    read = client.xray_template()
    client.update_xray_template(read["template"], read["testUrl"])
    assert panel.test_url == "https://cp.cloudflare.com/generate_204"
    client.update_xray_template(read["template"], None)
    assert panel.test_url == TEST_URL, "what v3.0+ does without it: why it is sent"


@pytest.mark.parametrize("release, path, restarts", [
    ((3, 2), "panel/xray/", 0), ((3, 3), "panel/api/xray/", 0), ((3, 4), "panel/api/xray/", 1),
])  # fmt: skip
def test_the_template_moved_in_v3_3_and_applies_itself_from_v3_4(release, path, restarts):
    panel = settings_panel(release)
    client = signed_in(panel)
    read = client.xray_template()
    client.update_xray_template(read["template"], read["testUrl"])
    assert ("POST", path + "update") in [(m, p) for m, p, _ in panel.log]
    assert panel.xray_restarts == restarts
    assert xui_xray.restarts_itself(".".join(map(str, release)) + ".0") is bool(restarts)
    assert not xui_xray.restarts_itself(""), "an unknown release is restarted by KERBEROS"


def test_a_wrapped_template_is_taken_out_as_the_panel_does():
    panel = settings_panel()
    panel.settings["xrayTemplateConfig"] = json.dumps({"xraySetting": json.dumps(DEFAULT_TEMPLATE)})
    assert signed_in(panel).xray_template()["template"] == DEFAULT_TEMPLATE


def test_a_rule_to_a_missing_outbound_is_refused_by_the_fake():
    panel = settings_panel()
    client = signed_in(panel)
    broken = copy.deepcopy(DEFAULT_TEMPLATE)
    broken["routing"]["rules"].append({"type": "field", "outboundTag": "ru", "ip": ["geoip:ru"]})
    with pytest.raises(ContractError):
        client.update_xray_template(broken, TEST_URL)


# -- what KERBEROS adds -------------------------------------------------------------------
def test_the_default_template_gets_ru_ipcheck_the_counters_and_dns():
    new, added = xui_xray.merged(DEFAULT_TEMPLATE)
    tags = [o["tag"] for o in new["outbounds"]]
    assert tags == ["direct", "blocked", "ru", "ipcheck"], "the first outbound stays the default"
    direct = DEFAULT_TEMPLATE["outbounds"][0]["settings"]
    assert all(xui_xray.outbound(new, tag)["settings"] == direct for tag in ("ru", "ipcheck")), (
        "they drop private addresses as 3x-ui's direct does")  # fmt: skip
    rules = new["routing"]["rules"]
    assert rules[:3] == DEFAULT_TEMPLATE["routing"]["rules"], "the panel's rules first"
    counted = [
        r for r in load(PROFILE)["routing"]["rules"] if r["outboundTag"] in ("ru", "ipcheck")
    ]
    assert rules[3:] == counted, "in the profile's order"
    first = next(r for r in rules if "domain:2ip.ru" in r.get("domain", []) or "domain:ru" in r.get(
        "domain", []))  # fmt: skip
    assert first["outboundTag"] == "ipcheck", "2ip.ru is an IP check, not a Russian site"
    assert new["policy"]["system"]["statsOutboundUplink"] is True
    assert new["policy"]["system"]["statsOutboundDownlink"] is True
    assert new["policy"]["system"]["statsInboundUplink"] is True, "the rest of policy stays"
    assert new["dns"] == load(PROFILE)["dns"] and added["dns"] == new["dns"]
    assert added["stats"] == {"statsOutboundUplink": False, "statsOutboundDownlink": False}
    assert [o["tag"] for o in added["outbounds"]] == ["ru", "ipcheck"]
    assert xui_xray.blocks(new) == {"private": True, "torrent": True}
    assert all(xui_xray.counting(new).values())
    assert sum(1 for r in rules if "bittorrent" in r.get("protocol", [])) == 1, "not twice"


def test_what_the_person_has_stays_theirs():
    template = copy.deepcopy(DEFAULT_TEMPLATE)
    template["outbounds"] += [WARP, {"tag": "ru", "protocol": "vless", "settings": {}}]
    template["routing"]["rules"].append(OWN_RULE)
    template["dns"] = {"servers": ["1.1.1.1"]}
    new, added = xui_xray.merged(template)
    assert new["dns"] == {"servers": ["1.1.1.1"]} and added["dns"] is None
    assert xui_xray.outbound(new, "ru") == {"tag": "ru", "protocol": "vless", "settings": {}}
    assert not [r for r in new["routing"]["rules"] if r["outboundTag"] == "ru"], (
        "their ru is a proxy: KERBEROS's rules would send Russian sites into it")  # fmt: skip
    assert new["routing"]["rules"][: len(template["routing"]["rules"])] == template["routing"][
        "rules"]  # fmt: skip
    assert xui_xray.outbound(new, "warp") == WARP
    assert xui_xray.counting(new)["ru"], "an outbound of theirs counts as there"


def test_a_template_without_blocks_gets_them_after_the_api_rule():
    template = copy.deepcopy(DEFAULT_TEMPLATE)
    template["routing"]["rules"] = [template["routing"]["rules"][0], OWN_RULE]
    template["outbounds"] = [template["outbounds"][0], WARP]
    new, added = xui_xray.merged(template)
    rules = new["routing"]["rules"]
    assert rules[0]["outboundTag"] == "api"
    assert rules[1]["ip"] == ["geoip:private"] and rules[1]["outboundTag"] == "blocked"
    assert rules[2]["protocol"] == ["bittorrent"] and rules[3] == OWN_RULE
    assert {"tag": "blocked", "protocol": "blackhole", "settings": {}} in added["outbounds"]


def test_a_block_rule_switched_off_does_not_count():
    template = copy.deepcopy(DEFAULT_TEMPLATE)
    template["routing"]["rules"][2]["enabled"] = False
    assert xui_xray.blocks(template) == {"private": True, "torrent": False}
    new, _added = xui_xray.merged(template)
    assert xui_xray.blocks(new)["torrent"]


def test_the_tag_blocked_of_something_else_is_not_taken():
    template = {"outbounds": [{"tag": "direct", "protocol": "freedom"},
                              {"tag": "blocked", "protocol": "freedom"}]}  # fmt: skip
    new, _added = xui_xray.merged(template)
    assert xui_xray.outbound(new, "kerberos-block")["protocol"] == "blackhole"
    assert xui_xray.outbound(new, "ru") == {"tag": "ru", "protocol": "freedom"}, (
        "a direct without settings gives none")  # fmt: skip


def test_a_bare_template_gets_everything():
    new, _added = xui_xray.merged({})
    assert xui_xray.blocks(new) == {"private": True, "torrent": True}
    assert all(xui_xray.counting(new).values())


# -- rollback of what was added ---------------------------------------------------------------
def test_rollback_takes_only_what_kerberos_added():
    new, added = xui_xray.merged(DEFAULT_TEMPLATE)
    later = copy.deepcopy(new)
    later["outbounds"].append(WARP)
    later["routing"]["rules"].append(OWN_RULE)
    back, mine, now = xui_xray.reverted(later, added)
    assert mine == {} and now == {}
    expected = copy.deepcopy(DEFAULT_TEMPLATE)
    expected["outbounds"].append(WARP)
    expected["routing"]["rules"].append(OWN_RULE)
    assert back == expected, "the person's later outbound and rule stay"


def test_an_outbound_a_rule_of_the_person_points_at_stays():
    new, added = xui_xray.merged(DEFAULT_TEMPLATE)
    later = copy.deepcopy(new)
    later["routing"]["rules"].append({"type": "field", "outboundTag": "ru", "domain": ["x.ru"]})
    back, mine, _now = xui_xray.reverted(later, added)
    assert mine == {} and xui_xray.outbound(back, "ru") is not None, "or Xray would not start"
    assert xui_xray.outbound(back, "ipcheck") is None


def test_edited_parts_are_shown_without_the_contents_of_outbounds():
    new, added = xui_xray.merged(DEFAULT_TEMPLATE)
    later = copy.deepcopy(new)
    xui_xray.outbound(later, "ipcheck")["settings"] = {"secretKey": PRIVATE_KEY}
    later["policy"]["system"]["statsOutboundUplink"] = False
    back, mine, now = xui_xray.reverted(later, added)
    assert set(mine) == {"outbound ipcheck", "counters"}
    assert PRIVATE_KEY not in json.dumps(now), "the diff never shows keys of outbounds"
    assert xui_xray.outbound(back, "ipcheck") is not None, "without a yes it stays"
    forced, _m, _n = xui_xray.reverted(later, added, force=True)
    assert xui_xray.outbound(forced, "ipcheck") is None
    assert "statsOutboundUplink" in forced["policy"]["system"]


rule = st.fixed_dictionaries({
    "type": st.just("field"),
    "outboundTag": st.sampled_from(["direct", "blocked", "warp", "api"]),
    "domain": st.lists(st.sampled_from(["geosite:openai", "domain:example.com"]), max_size=2),
})  # fmt: skip
outbound = st.sampled_from([
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "blocked", "protocol": "blackhole"},
    WARP,
    {"tag": "ru", "protocol": "freedom"},
    {"tag": "ipcheck", "protocol": "vless"},
])  # fmt: skip
template = st.builds(
    lambda outs, rules, counters, dns: {
        "outbounds": list({o["tag"]: o for o in outs}.values()),
        "routing": {"rules": rules},
        "policy": {"system": {"statsOutboundUplink": counters, "statsOutboundDownlink": counters}},
        **({"dns": {"servers": ["1.1.1.1"]}} if dns else {}),
    },
    st.lists(outbound, max_size=5), st.lists(rule, max_size=4), st.booleans(), st.booleans(),
)  # fmt: skip


@given(template)
def test_merge_keeps_theirs_is_idempotent_and_rolls_back_exactly(start):
    tags = {o["tag"] for o in start["outbounds"]} | {"api"}
    start["routing"]["rules"] = [r for r in start["routing"]["rules"] if r["outboundTag"] in tags]
    new, added = xui_xray.merged(start)
    assert all(o in new["outbounds"] for o in start["outbounds"])
    assert all(r in new["routing"]["rules"] for r in start["routing"]["rules"])
    assert xui_xray.blocks(new) == {"private": True, "torrent": True}
    again, more = xui_xray.merged(new)
    assert xui_xray.nothing(more) and again == new
    back, mine, _now = xui_xray.reverted(new, added)
    assert mine == {} and back == start


# -- the checks ---------------------------------------------------------------------------
def data_of(xray=None, routing=None):
    info = {"xray": xray, "routing": routing}
    return CheckInput(snapshot("3.12.0", [], "203.0.113.50", "vpn-1", info), [])


def found(check_id, data):
    return spec(check_id).rule(data)


def test_the_default_template_is_found_for_counting_only():
    data = data_of(xui_xray.summary(DEFAULT_TEMPLATE, True))
    [block] = found("xui.xray_block", data)
    [stats] = found("xui.xray_stats", data)
    assert block["ok"] and block["risk"] == "medium"
    assert stats["ok"] is False and stats["risk"] == "low" and stats["fixId"] == "xui.xray_template"
    assert stats["evidence"] == {"missing": ["ru", "ipcheck", "counters"]}
    assert found("xui.xray_block", data_of()) == [], "no template read: no finding"
    assert spec("xui.xray_stats").panels == ("3x-ui",)


def test_v2_gets_the_finding_without_a_fix():
    [stats] = found("xui.xray_stats", data_of(xui_xray.summary(DEFAULT_TEMPLATE, False)))
    assert stats["ok"] is False and stats["fixId"] is None


def test_the_row_is_marked_by_default_though_its_risk_is_low():
    data = data_of(xui_xray.summary(DEFAULT_TEMPLATE, True))
    findings = found("xui.xray_block", data) + found("xui.xray_stats", data)
    [item] = [i for i in build_plan(findings, data, None, {}) if i.fix_id == "xui.xray_template"]
    assert item.selected and item.risk == "low" and item.blocked is None
    assert warning_of(item, "3x-ui") == t("fix.xui_xray.warning")


# -- the whole flow on the 3x-ui demo ------------------------------------------------------
def test_check_only_reads_the_template():
    app, _term = xui_app(CHECK_REPORT + ["enter"])
    assert app.run("check") == EXIT_OK
    panel = app.env.xui_transport
    assert panel.mutations == [] and panel.xray_restarts == 0
    failing = {f["checkId"]: f for f in last_run(app)["findings"] if not f["ok"]}
    assert failing["xui.xray_stats"]["fixId"] == "xui.xray_template"


def test_one_button_writes_the_template_once_and_keeps_secrets_out_of_run_json():
    app, term = xui_fix(ONE_BUTTON)
    panel = app.env.xui_transport
    start = copy.deepcopy(DEFAULT_TEMPLATE)
    start["outbounds"].append(WARP)
    panel.template = start
    assert app.run("fix") == EXIT_OK
    now = template_of(app)
    assert xui_xray.outbound(now, "warp") == WARP
    assert all(xui_xray.counting(now).values())
    assert panel.xray_restarts == 1, "3.11 applies the write itself: no second restart"
    assert ("POST", "panel/api/server/restartXrayService") not in [
        (m, p) for m, p, _ in panel.log]  # fmt: skip
    [change] = changes_of(app, "xui.xray_template")
    assert change["state"] == "applied" and change["details"]["restart"] is False
    assert stat.S_IMODE(os.stat(change["before"]).st_mode) == 0o600
    run_dir = RunStore(app.env.state, app.env.clock).path(last_run(app)["runId"])
    assert PRIVATE_KEY not in (run_dir / "run.json").read_text(encoding="utf-8")
    assert PRIVATE_KEY not in (run_dir / "report.md").read_text(encoding="utf-8")
    after = {f["checkId"]: f for f in last_run(app)["findingsAfter"]}
    assert after["xui.xray_stats"]["ok"] and after["xui.xray_block"]["ok"]
    end = flat(titled(term, "done.title")[-1])
    assert t("task.server") in end


def test_the_second_run_plans_nothing_of_k35():
    app, _term = xui_fix(ONE_BUTTON)
    app.run("fix")
    data = app.session.data["input"]
    plan = build_plan(last_run(app)["findingsAfter"], data, None, {})
    assert not [i for i in plan if i.fix_id in ("xui.xray_template", "xui.sub_json")]


def test_rollback_returns_the_template_with_the_persons_later_edits():
    app, _term = xui_fix(ONE_BUTTON)
    app.run("fix")
    panel = app.env.xui_transport
    later = panel.template
    later["outbounds"].append(WARP)
    later["routing"]["rules"].append(OWN_RULE)
    panel.template = later
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    expected = copy.deepcopy(DEFAULT_TEMPLATE)
    expected["outbounds"].append(WARP)
    expected["routing"]["rules"].append(OWN_RULE)
    assert template_of(app) == expected
    assert changes_of(app, "xui.xray_template")[0]["state"] == "rolled_back"


def test_a_refused_write_leaves_the_template_as_it_was():
    app, _term = xui_fix(ONE_BUTTON)
    app.env.xui_transport.fail("POST", "panel/api/xray/update", 500)
    assert app.run("fix") == EXIT_PARTIAL
    assert template_of(app) == DEFAULT_TEMPLATE
    [change] = changes_of(app, "xui.xray_template")
    assert change["state"] == "rolled_back" and change["error"] == "server_error"


def test_before_v3_4_kerberos_restarts_xray_itself():
    app, _term = xui_fix(TO_START[:-1] + GO + PANEL + ["enter"])  # no reserve before v3.7
    panel = app.env.xui_transport
    panel.release = (3, 2)
    app.env.host.on([XUI_BIN, "-v"], CommandResult(0, "3.2.8\n"))
    assert app.run("fix") == EXIT_OK
    assert ("POST", "panel/api/server/restartXrayService") in [(m, p) for m, p, _ in panel.log]
    assert panel.xray_restarts == 1
    assert changes_of(app, "xui.xray_template")[0]["details"]["restart"] is True


def test_undo_asks_about_an_edited_part_and_keeps_it_without_a_yes():
    panel = settings_panel()
    client = signed_in(panel)
    change = {"fixId": "xui.xray_template", "details": {}}
    new, added = xui_xray.merged(panel.template)
    client.update_xray_template(new, TEST_URL)
    change["details"] = {"added": added, "restart": False}
    edited = panel.template
    xui_xray.outbound(edited, "ipcheck")["settings"] = {"domainStrategy": "UseIPv4"}
    panel.template = edited
    asked = []
    assert xui_xray.undo(client, change, ask=lambda d: asked.append(d) or False) == (
        "changed_in_panel")  # fmt: skip
    assert asked and "ipcheck" in asked[0] and xui_xray.outbound(panel.template, "ru")
    assert xui_xray.undo(client, change, ask=lambda _d: True) is None
    assert panel.template == DEFAULT_TEMPLATE
    assert xui_xray.undo(client, change) is None, "back already: nothing to write"


# -- the JSON subscription -------------------------------------------------------------------
def json_view(**values):
    keys = dict.fromkeys(xui_subscription.KEYS, "")
    keys.update(subEnableRouting=False, subIncyEnableRouting=False, subHappAutoDetect=False,
                subJsonEnable=True)  # fmt: skip
    keys.update(values)
    return keys


def json_routing(view, version="3.12.0"):
    return xui_routing.with_settings(xui_routing.routing_info(version, {}), view)


def json_found(view, version="3.12.0"):
    return found("xui.sub_json_ru", data_of(routing=json_routing(view, version)))


def test_the_json_subscription_on_without_rules_is_fixed_by_kerberos():
    [item] = json_found(json_view())
    assert item["ok"] is False and item["fixId"] == "xui.sub_json" and item["risk"] == "medium"
    assert json_found(json_view(subJsonEnable=False)) == [], "off: nobody gets it"
    for rules in (xui_routing.full_json_rules(), xui_routing.old_json_rules()):
        [done] = json_found(json_view(subJsonRules=json.dumps(rules)))
        assert done["ok"], "Russia directly: K49 judges the rest (xui.sub_json_full)"


def test_a_json_routing_profile_is_the_persons():
    good = "happ://routing/onadd/" + xui_routing.routing_link().rsplit("/", 1)[1]
    [ok] = json_found(json_view(subJsonRoutingRules=good))
    assert ok["ok"]
    [own] = json_found(json_view(subJsonRoutingRules='{"DirectSites": ["geosite:private"]}'))
    assert own["ok"] is False and own["fixId"] is None
    assert json_found(json_view(subJsonRoutingRules="https://example.com/r.json")) == []
    [garbage] = json_found(json_view(subJsonRules="not json"))
    assert garbage["ok"] is False and garbage["fixId"] is None, "never written over"


def test_v2_is_judged_by_the_old_check_alone():
    table = {"subJsonEnable": "true", "subJsonRules": ""}
    routing = xui_routing.with_settings(xui_routing.routing_info("2.6.7", table), None)
    assert found("xui.sub_json_ru", data_of(routing=routing)) == []


def test_kerberos_rules_go_after_the_persons_once():
    mine = [{"type": "field", "outboundTag": "block", "domain": ["domain:vk.com"]}]
    changes, refusal = xui_subscription.wanted("xui.sub_json", json_view(subJsonRules=json.dumps(
        mine)))  # fmt: skip
    assert refusal is None
    rules = json.loads(changes["subJsonRules"])
    assert rules == mine + xui_routing.full_json_rules(), "their block of vk.com still wins"
    again, _ = xui_subscription.wanted("xui.sub_json", json_view(**changes))
    assert json.loads(again["subJsonRules"]) == rules


@pytest.mark.parametrize("values", [
    {"subJsonEnable": False}, {"subJsonRoutingRules": "{}"}, {"subJsonRules": "{"},
])  # fmt: skip
def test_the_json_fix_refuses_what_changed_since(values):
    assert xui_subscription.wanted("xui.sub_json", json_view(**values)) == ({}, "changed_in_panel")


def test_one_button_puts_the_rules_into_the_json_subscription_and_rollback_takes_them():
    app, _term = xui_fix(ONE_BUTTON)
    panel = app.env.xui_transport
    app.env.host.databases[XUI_DB]["subJsonEnable"] = "true"
    panel.start_sub()
    assert app.run("fix") == EXIT_OK
    # K49: the 16 full rules, with the server's own domains, then the panel's own rule
    served = panel.sub_json_rules()
    assert len(served) == 17 and all(xui_routing.is_full_rule(r) for r in served[:16])
    assert served[-1]["outboundTag"] == "proxy", "the panel's own rule last"
    assert xui_routing.is_kerberos_dns(json.loads(app.env.host.databases[XUI_DB]["subJsonDns"]))
    [change] = changes_of(app, "xui.sub_json")
    assert change["state"] == "applied"
    assert change["details"]["old"] == {"subJsonRules": "", "subJsonDns": ""}
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert app.env.host.databases[XUI_DB]["subJsonRules"] == ""
    assert app.env.host.databases[XUI_DB].get("subJsonDns", "") == "", "the DNS back too"
    assert panel.sub_json_rules() == [{"type": "field", "network": "tcp,udp",
                                       "outboundTag": "proxy"}]  # fmt: skip


def test_the_json_rules_say_what_the_happ_profile_says():
    rules = xui_routing.full_json_rules(["home.example.com"])
    assert xui_routing.json_rules_ru_direct(json.dumps(rules))
    [block] = [r for r in rules if r["outboundTag"] == "block"]
    profile = xui_routing.full_profile(["home.example.com"])
    assert sorted(block["domain"]) == sorted(profile["BlockSites"]) == [
        "domain:max.ru", "domain:oneme.ru"]  # fmt: skip
    direct = {d for r in rules if r["outboundTag"] == "direct" for d in r.get("domain", [])}
    assert direct == set(profile["DirectSites"]) and "domain:example.com" in direct


def test_clock_is_not_needed_for_a_template_write():
    panel = FakeXui(release=(3, 12))
    clock = Clock()
    client = signed_in(panel, clock)
    read = client.xray_template()
    client.update_xray_template(read["template"], read["testUrl"])
    assert clock.slept == [], "no wait: the write answers once Xray took the template"
