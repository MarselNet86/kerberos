"""K36: the sites checking the IP go directly in KERBEROS's own client routing (tech.md
§7.6 «Подписка», §10.2, §10.9). An app that asks such a site its IP sees the address its
Russian server sees, not the node's; the person's own routing stays theirs."""

import base64
import copy
import json
import uuid as uuidlib

import pytest
from demo_input import demo_input
from helpers import seen
from test_no_common_signature import APPLY, run_fix
from test_one_button import GO, PANEL, TO_START, xui_fix
from test_xui_flow import ROLLBACK, last_run
from test_xui_subscription import FULL, LINK, found, full, kept, own_link, routing, table, view

import kerberos.checks.rules  # noqa: F401  (registers the checks)
from kerberos import templates
from kerberos.checks import CheckInput, spec
from kerberos.checks.rules import ipcheck_direct
from kerberos.copy import t
from kerberos.demo.fleet import build_panel
from kerberos.fixes import subscription, xui_routing, xui_subscription
from kerberos.fixes.plan import build_plan
from kerberos.flow import EXIT_OK
from kerberos.panel.xui_model import snapshot

SITES = templates.ipcheck_sites()
OLD_COMPACT = json.dumps(xui_routing.BEFORE_K36, separators=(",", ":"), ensure_ascii=False)
OLD_LINK = "happ://routing/onadd/" + base64.b64encode(OLD_COMPACT.encode()).decode()
OWN_PROBE = {"interval": "75s", "destination": subscription.PROBE_URLS[2]}


# -- the configs ----------------------------------------------------------------------------
def test_the_sites_are_the_ones_the_profile_counts():
    profile = templates.load(templates.PROFILE)
    [rule] = [r for r in profile["routing"]["rules"] if r.get("outboundTag") == "ipcheck"]
    assert SITES == rule["domain"] and len(SITES) == 26
    assert "domain:ipify.org" in SITES and "domain:2ip.ru" in SITES


@pytest.mark.parametrize("name", [templates.RESERVE, templates.SINGLE])
def test_both_client_templates_send_them_directly_after_the_block_of_max(name):
    rules = templates.load(name)["routing"]["rules"]
    mine = {"type": "field", "domain": SITES, "outboundTag": "direct"}
    assert rules.count(mine) == 1
    at = rules.index(mine)
    assert rules[at - 1]["outboundTag"] == "block", "MAX stays blocked first"
    assert at < len(rules) - 1
    assert ipcheck_direct(templates.load(name))


@pytest.mark.parametrize("kind", ["reserve", "single"])
def test_kerberos_template_of_before_is_its_own_and_a_hand_edit_is_not(kind):
    now = subscription.build(kind, ["nl-1.example.com"], OWN_PROBE)
    old = subscription.before_k36(now)
    assert ipcheck_direct(now) and not ipcheck_direct(old)
    assert subscription.own_write(kind, now) and subscription.own_write(kind, old)
    edited = copy.deepcopy(old)
    edited["routing"]["rules"].insert(0, {"type": "field", "port": "25", "outboundTag": "block"})
    assert not subscription.own_write(kind, edited)
    # The template of before K26 too: the old probe and no sites checking the IP.
    assert subscription.own_write(kind, subscription.before_k36(subscription.build(kind, [])))


def test_the_happ_profile_and_the_json_rules_carry_them():
    # K49: the short profile (the line to paste) and the full one both carry them
    for link in (LINK, FULL):
        profile = xui_routing.parse_routing(link)
        assert xui_routing.profile_ipcheck_direct(profile), link[:40]
        assert xui_routing.profile_ru_direct(profile), "Russia directly, as before"
    assert xui_routing.is_kerberos(xui_routing.parse_routing(OLD_LINK))
    assert not xui_routing.profile_ipcheck_direct(xui_routing.BEFORE_K36)
    rules = xui_routing.full_json_rules()
    assert rules.count({"type": "field", "domain": SITES, "outboundTag": "direct"}) == 1
    assert xui_routing.json_rules_ru_direct(json.dumps(rules))


def test_json_rules_of_before_give_way_to_the_full_ones_once():
    old = xui_routing.old_json_rules()[:3]  # the rules of before K36
    values = view(subJsonEnable=True, subJsonRules=json.dumps(old))
    changes, refusal = xui_subscription.wanted("xui.sub_json", values)
    assert refusal is None
    assert json.loads(changes["subJsonRules"]) == xui_routing.full_json_rules()
    again, _ = xui_subscription.wanted("xui.sub_json", {**values, **changes})
    assert again == changes, "a second write changes nothing"


# -- Remnawave: sub.ipcheck -------------------------------------------------------------------
def test_the_persons_templates_are_not_judged():
    _env, data = demo_input()
    assert spec("sub.ipcheck").rule(data) == [], "the demo hosts are on the person's template"
    assert spec("sub.ipcheck").risk == "low" and spec("sub.ipcheck").panels == ("remnawave",)


def panel_on(template_json, name=subscription.SINGLE_NAME):
    """The demo panel with every host on one KERBEROS template."""
    panel = build_panel()
    uuid = str(uuidlib.uuid4())
    panel.templates.append({"uuid": uuid, "name": name, "templateType": "XRAY_JSON",
                            "templateJson": copy.deepcopy(template_json)})  # fmt: skip
    for host in panel.hosts:
        host["xrayJsonTemplateUuid"] = uuid
    return panel, uuid


def template_of(panel, uuid):
    return next(x for x in panel.templates if x["uuid"] == uuid)["templateJson"]


def test_kerberos_template_of_before_is_brought_up_to_date_without_a_question():
    old = subscription.before_k36(subscription.build("single", []))
    panel, uuid = panel_on(old)
    app, term, code, panel, _nodes = run_fix(APPLY, panel=panel)
    assert code == EXIT_OK
    assert not seen(term, t("tpl.diff.question"))
    run = last_run(app)
    [before] = [f for f in run["findings"] if f["checkId"] == "sub.ipcheck"]
    assert before["target"] == f"template:{uuid}" and before["fixId"] == "sub.template"
    assert ipcheck_direct(template_of(panel, uuid))
    assert subscription.own_write("single", template_of(panel, uuid))
    assert not [f for f in run["findingsAfter"] if f["checkId"] == "sub.ipcheck"]


def test_an_up_to_date_kerberos_template_gives_no_finding():
    panel, _uuid = panel_on(subscription.build("single", []))
    app, _term, code, _panel, _nodes = run_fix(APPLY, panel=panel)
    assert code == EXIT_OK
    assert not [f for f in last_run(app)["findings"] if f["checkId"] == "sub.ipcheck"]


def test_a_hand_edited_kerberos_template_is_asked_about():
    edited = subscription.before_k36(subscription.build("single", []))
    edited["routing"]["rules"].insert(0, {"type": "field", "port": "25", "outboundTag": "block"})
    panel, uuid = panel_on(edited)
    _app, term, _code, panel, _nodes = run_fix(APPLY + ["esc", "enter"], panel=panel)
    assert seen(term, t("tpl.diff.question"))


# -- 3x-ui: xui.sub_ipcheck -------------------------------------------------------------------
def test_kerberos_profile_of_before_is_found_and_fixed_by_kerberos():
    [item] = found("xui.sub_ipcheck", routing(view(subEnableRouting=True,
                                                   subRoutingRules=OLD_LINK)))  # fmt: skip
    assert item["ok"] is False and item["risk"] == "low"
    assert item["fixId"] == "xui.sub_routing" and item["evidence"] == {"routing": LINK}
    old_table = {"subEnableRouting": "true", "subRoutingRules": OLD_LINK}
    [manual] = found("xui.sub_ipcheck", routing(None, table=old_table))
    assert manual["fixId"] is None, "v3.0-3.1: the line to paste"


@pytest.mark.parametrize("rules", [LINK, own_link(), "https://example.com/r.json", ""])
def test_no_finding_on_the_current_profile_nor_on_the_persons(rules):
    assert found("xui.sub_ipcheck", routing(view(subEnableRouting=True,
                                                 subRoutingRules=rules))) == []  # fmt: skip


def test_kerberos_profile_of_before_is_not_the_persons_and_its_row_is_marked():
    info = {"routing": routing(view(subEnableRouting=True, subRoutingRules=OLD_LINK))}
    data = CheckInput(snapshot("3.12.0", [], "203.0.113.50", "vpn-1", info), [])
    findings = [f for c in ("xui.sub_ru_direct", "xui.sub_ipcheck")
                for f in spec(c).rule(data) if not f["ok"]]  # fmt: skip
    [item] = build_plan(findings, data, None, {})
    assert item.fix_id == "xui.sub_routing" and item.risk == "low"
    assert item.params == {"own": False, "short": None} and item.selected


def test_incy_with_kerberos_link_of_before_gets_the_new_one_as_it_is_switched():
    values = view(subEnableRouting=True, subRoutingRules=OLD_LINK,
                  subIncyEnableRouting=False, subIncyRoutingRules=OLD_LINK)  # fmt: skip
    changes, refusal = xui_subscription.wanted("xui.sub_routing", values)
    assert refusal is None
    assert changes == {"subEnableRouting": True, "subRoutingRules": FULL,
                       "subIncyRoutingRules": FULL}, "Incy stays switched off"  # fmt: skip
    theirs = view(subIncyRoutingRules="incy://routing/mine")
    assert "subIncyRoutingRules" not in xui_subscription.wanted("xui.sub_routing", theirs)[0]


def test_one_button_brings_the_profile_up_to_date_and_rollback_returns_it():
    app, _term = xui_fix(TO_START + GO + PANEL + ["enter"])
    table(app).update(subEnableRouting="true", subRoutingRules=OLD_LINK,
                      subIncyEnableRouting="true", subIncyRoutingRules=OLD_LINK)  # fmt: skip
    assert app.run("fix") == EXIT_OK
    assert full(kept(app)["subRoutingRules"])
    assert kept(app)["subIncyRoutingRules"] == kept(app)["subRoutingRules"]
    run = last_run(app)
    assert any(f["checkId"] == "xui.sub_ipcheck" for f in run["findings"])
    assert not any(f["checkId"] == "xui.sub_ipcheck" for f in run["findingsAfter"])
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert kept(app)["subRoutingRules"] == OLD_LINK and kept(app)["subIncyRoutingRules"] == OLD_LINK
