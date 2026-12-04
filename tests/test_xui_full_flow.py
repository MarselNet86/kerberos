"""K49: the whole run on 3x-ui gives the clients the full config of KERBEROS (tech.md §7.6
«Подписка», «JSON-подписка», §10.2 `xui.sub_json_full`, `xui.sub_json_base`)."""

import json

from helpers import seen
from test_one_button import GO, PANEL, xui_fix
from test_xui_flow import CHECK_REPORT, ROLLBACK, last_run, xui_app
from test_xui_reserve import ASKED, HAPP, OUT, PICK, reserve_app
from test_xui_xray import ONE_BUTTON

from kerberos.copy import t
from kerberos.fixes import xui_routing
from kerberos.fixes.plan import build_plan
from kerberos.flow import EXIT_OK
from kerberos.panel.discover import XUI_DB

MINE = {"type": "field", "outboundTag": "block", "domain": ["domain:example.net"]}
K49_FIXES = ("xui.sub_json", "xui.sub_routing")


def with_json(app, **values):
    """The JSON subscription switched on in the panel, as the person had it."""
    app.env.host.databases[XUI_DB].update(subJsonEnable="true", **values)
    app.env.xui_transport.start_sub()


def test_happ_and_incy_get_kerberos_routing_with_the_full_lists():
    app, _term = xui_fix(ONE_BUTTON)
    assert app.run("fix") == EXIT_OK
    link = app.env.xui_transport.sub_headers(HAPP)["Routing"]
    profile = xui_routing.parse_routing(link)
    assert profile["Name"] == "KERBEROS ROUTING"
    assert xui_routing.is_full_profile(profile) and len(link) <= xui_routing.HAPP_MAX
    assert profile["RemoteDNSType"] == "DoH" and profile["RouteOrder"] == "block-proxy-direct"
    db = app.env.host.databases[XUI_DB]
    if "subIncyRoutingRules" in app.env.xui_transport._typed():
        assert db["subIncyRoutingRules"] == link, "Incy gets the same profile"


def test_the_rules_of_before_v62_become_the_full_config_once():
    app, _term = xui_fix(ONE_BUTTON)
    with_json(app, subJsonRules=json.dumps([MINE, *xui_routing.old_json_rules()]))
    assert app.run("fix") == EXIT_OK
    served = app.env.xui_transport.sub_json_rules()
    assert served[0] == MINE, "the person's rule first"
    assert len(served) == 1 + 16 + 1, "the full rules once, then the panel's own"
    assert all(xui_routing.is_full_rule(r) for r in served[1:17])
    assert served[-1] == {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
    [change] = [c for c in last_run(app)["changes"] if c["fixId"] == "xui.sub_json"]
    assert change["state"] == "applied"


def test_the_persons_dns_stays_as_it_is():
    own = json.dumps({"servers": ["https://dns.example.net/dns-query"]})
    app, _term = xui_fix(ONE_BUTTON)
    with_json(app, subJsonDns=own)
    assert app.run("fix") == EXIT_OK
    assert app.env.host.databases[XUI_DB]["subJsonDns"] == own
    assert app.env.xui_transport.sub_json_rules()[0] != MINE


def test_rollback_returns_the_rules_of_before_v62_and_no_dns():
    app, _term = xui_fix(ONE_BUTTON)
    before = json.dumps([MINE, *xui_routing.old_json_rules()])
    with_json(app, subJsonRules=before)
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    db = app.env.host.databases[XUI_DB]
    assert db["subJsonRules"] == before and db.get("subJsonDns", "") == ""


def test_a_second_run_plans_nothing_of_k49():
    app, _term = xui_fix(ONE_BUTTON)
    with_json(app, subJsonRules=json.dumps(xui_routing.old_json_rules()))
    assert app.run("fix") == EXIT_OK
    after = last_run(app)["findingsAfter"]
    assert not [f for f in after if f["checkId"] == "xui.sub_json_full" and not f["ok"]]
    plan = build_plan(after, app.session.data["input"], None, {})
    assert not [i for i in plan if i.fix_id in K49_FIXES]


def test_in_the_auto_config_doh_goes_to_the_balancer():
    app, _term = reserve_app(ASKED + PICK + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    docs = app.env.xui_transport.json_sub("sub-1", HAPP)
    [auto] = [d for d in docs if d["routing"].get("balancers")]
    rules = auto["routing"]["rules"]
    assert not [r for r in rules if r.get("outboundTag") == "proxy"]
    doh = [r for r in rules if "domain:dns.google" in (r.get("domain") or [])]
    assert doh and all(r["balancerTag"] == "balancer" for r in doh)


def test_the_check_names_the_short_config_and_the_explanation():
    app, term = xui_app(CHECK_REPORT + ["q", "enter"])
    with_json(app, subJsonRules=json.dumps(xui_routing.old_json_rules()))
    app.run("check")
    found = {f["checkId"]: f for f in last_run(app)["findings"]}
    assert found["xui.sub_json_full"]["fixId"] == "xui.sub_json"
    assert found["xui.sub_json_base"]["risk"] == "info"
    assert seen(term, t("check.xui.sub_json_full.short"))
