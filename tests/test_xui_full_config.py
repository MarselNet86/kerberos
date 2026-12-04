"""K49: the full config of KERBEROS in the subscription of 3x-ui — the rules and the DNS of
templates/subscription-reserve.json in the JSON subscription, the same lists in the Happ and
Incy profile «KERBEROS ROUTING» (tech.md §7.6 «Подписка», «JSON-подписка», §10.2, §15)."""

import base64
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from test_one_button import GO, OUT, PANEL
from test_xui_flow import last_run
from test_xui_reserve import ASKED, HAPP, PICK, SPARE, reserve_app
from test_xui_subscription import own_link, routing, view

import kerberos.checks.rules  # noqa: F401  (registers the checks)
from kerberos import templates
from kerberos.checks import CheckInput, spec
from kerberos.checks.score import score
from kerberos.copy import TEXT, t
from kerberos.fixes import subscription, xui_routing, xui_subscription
from kerberos.fixes.model import WEIGHTS
from kerberos.fixes.plan import build_plan
from kerberos.flow import EXIT_OK
from kerberos.panel.xui_model import snapshot

DOMAINS = ["home.example.com", "spare.example.net"]
OWN = ["domain:example.com", "domain:example.net"]
MINE = [{"type": "field", "outboundTag": "block", "domain": ["domain:vk.com"]},
        {"type": "field", "outboundTag": "proxy", "port": "25"}]  # fmt: skip
THEIR_DNS = '{"servers":["https://dns.example.net/dns-query"]}'
SITES = templates.ipcheck_sites()


def link_of(profile) -> str:
    return "happ://routing/onadd/" + base64.b64encode(json.dumps(profile).encode()).decode()


def json_view(**values):
    """The settings read of v3.12 with the JSON subscription on, nothing set yet."""
    return view(**{"subJsonEnable": True, **values})


def data_of(values=None, info=None):
    """`values` None: a panel KERBEROS does not write the settings of."""
    base = {"routing": routing(values)}
    base.update(info or {})
    return CheckInput(snapshot("3.12.0", [], "203.0.113.50", "vpn-1", base), [])


def found(check_id, data):
    return spec(check_id).rule(data)


# -- the builders -------------------------------------------------------------------------
def test_the_full_rules_are_the_template_as_3xui_takes_them():
    rules = xui_routing.full_json_rules(DOMAINS)
    assert len(rules) == 16
    text = json.dumps(rules)
    assert "dns-out" not in text and "balancerTag" not in text and "__" not in text
    doh = [r for r in rules if r["outboundTag"] == "proxy"]
    assert [r.get("domain") or r.get("ip") for r in doh] == [
        ["domain:one.one", "domain:dns.google"], ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]
    ]  # fmt: skip
    # The order of the template, its udp 53 and its final rule left out
    template = templates.load(templates.RESERVE)["routing"]["rules"]
    assert len(template) == 18 and template[0]["outboundTag"] == "dns-out"
    assert set(template[-1]) == {"type", "network", "balancerTag"}
    [banks] = [r for r in rules if "domain:example.com" in r.get("domain", [])]
    assert banks["outboundTag"] == "direct" and banks["domain"][-2:] == OWN
    assert {"type": "field", "domain": SITES, "outboundTag": "direct"} in rules
    assert xui_routing.json_rules_ru_direct(text), "Russian sites and addresses directly"


def test_the_dns_is_the_templates_with_the_own_domains():
    dns = xui_routing.full_dns(DOMAINS)
    assert dns == subscription.build("reserve", DOMAINS)["dns"]
    assert dns["servers"][-1] == {"address": "localhost", "domains": OWN}
    assert "__" not in json.dumps(dns)
    assert json.loads(xui_routing.dns_text(DOMAINS)) == dns
    assert " " not in xui_routing.dns_text(DOMAINS).replace("dns_inbound", ""), "compact"
    bare = xui_routing.full_dns()
    assert all(s != {"address": "localhost", "domains": []} for s in bare["servers"])


def test_the_full_profile_carries_every_list_and_fits_the_header():
    profile = xui_routing.full_profile(DOMAINS)
    link = xui_routing.link_of(profile)
    assert len(link) < xui_routing.HAPP_MAX
    assert xui_routing.parse_routing(link) == profile
    assert profile["Name"] == "KERBEROS ROUTING" == t("xui_routing.profile.name")
    assert "geosite:category-ru" in profile["DirectSites"] and "geoip:ru" in profile["DirectIp"]
    assert set(SITES) <= set(profile["DirectSites"]) and set(OWN) <= set(profile["DirectSites"])
    assert len(profile["DirectSites"]) == len(set(profile["DirectSites"])), "each once"
    assert profile["BlockSites"] == ["domain:oneme.ru", "domain:max.ru"]
    assert xui_routing.profile_ru_direct(profile) and xui_routing.profile_ipcheck_direct(profile)


def test_the_full_profile_has_the_dns_and_the_order_of_a_happ_profile():
    profile = xui_routing.full_profile(DOMAINS)
    hosts = templates.load(templates.RESERVE)["dns"]["hosts"]
    assert profile["RemoteDNSType"] == "DoH" == profile["DomesticDNSType"]
    assert profile["RemoteDNSDomain"] == "https://one.one.one.one/dns-query"
    assert profile["RemoteDNSIP"] == "1.1.1.1"
    assert profile["DomesticDNSDomain"] == "https://common.dot.dns.yandex.net/dns-query"
    assert profile["DomesticDNSIP"] == "77.88.8.8"
    assert profile["DnsHosts"] == {k: v[0] if isinstance(v, list) else v for k, v in hosts.items()}
    assert all(isinstance(v, str) for v in profile["DnsHosts"].values())
    assert profile["RouteOrder"] == "block-proxy-direct" and profile["FakeDNS"] == "false"
    assert profile["ProxySites"] == ["domain:one.one", "domain:dns.google"]
    assert profile["ProxyIp"] == ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]
    assert profile["GlobalProxy"] == "true" and profile["DomainStrategy"] == "IPIfNonMatch"
    assert profile["BlockIp"] == []
    assert not {"Geoipurl", "Geositeurl", "LastUpdated"} & set(profile), "same from run to run"


def test_the_short_profile_has_the_lists_of_before_under_the_new_name():
    short = xui_routing.short_profile()
    full = xui_routing.full_profile(DOMAINS)
    assert short["Name"] == "KERBEROS ROUTING"
    for key in ("DirectSites", "DirectIp", "BlockSites"):
        assert short[key] == xui_routing.PROFILE[key]
    shared = ("RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP", "DomesticDNSType",
              "DomesticDNSDomain", "DomesticDNSIP", "DnsHosts", "FakeDNS", "RouteOrder",
              "ProxySites", "ProxyIp")  # fmt: skip
    assert {k: short[k] for k in shared} == {k: full[k] for k in shared}
    assert xui_routing.routing_link() == xui_routing.link_of(short), "the line to paste"


def test_a_profile_too_long_or_behind_a_proxy_goes_short(monkeypatch):
    assert xui_routing.short_reason(DOMAINS) is None
    assert xui_routing.written_profile(DOMAINS) == xui_routing.full_profile(DOMAINS)
    assert xui_routing.short_reason(DOMAINS, proxied=True) == xui_routing.SHORT_PROXIED
    assert xui_routing.written_profile(DOMAINS, True) == xui_routing.short_profile()
    monkeypatch.setattr(xui_routing, "HAPP_MAX", 2000)
    assert xui_routing.short_reason(DOMAINS) == xui_routing.SHORT_LONG
    short = xui_routing.parse_routing(xui_routing.written_link(DOMAINS))
    assert short == xui_routing.short_profile() and short["Name"] == "KERBEROS ROUTING"
    assert TEXT[xui_routing.SHORT_PROXIED] and TEXT[xui_routing.SHORT_LONG]


@pytest.mark.parametrize("profile", [
    xui_routing.PROFILE,  # «KERBEROS» of K36 to K48
    xui_routing.BEFORE_K36,
    xui_routing.short_profile(),
    xui_routing.full_profile(DOMAINS),
    xui_routing.full_profile(["other.example.net"]),
    xui_routing.full_profile(),
])  # fmt: skip
def test_every_profile_of_kerberos_is_its_own(profile):
    assert xui_routing.is_kerberos(profile)
    assert xui_routing.is_kerberos(xui_routing.parse_routing(link_of(profile)))


@pytest.mark.parametrize("profile", [
    {"Name": "mine", "DirectSites": ["geosite:private"]},
    {**xui_routing.full_profile(DOMAINS), "DirectSites": ["geosite:category-ru"]},
    {**xui_routing.full_profile(DOMAINS), "Name": "mine"},
    {}, "remote", None,
])  # fmt: skip
def test_the_persons_profile_is_not_kerberos(profile):
    assert not xui_routing.is_kerberos(profile)


def test_the_current_profile_is_the_one_kerberos_would_write():
    full = xui_routing.full_profile(["other.example.net"])
    assert xui_routing.profile_current(full, DOMAINS), "own domains not in the count"
    assert not xui_routing.profile_current(xui_routing.short_profile(), DOMAINS)
    assert not xui_routing.profile_current(xui_routing.PROFILE, DOMAINS)
    assert xui_routing.profile_current(xui_routing.short_profile(), DOMAINS, proxied=True)
    assert not xui_routing.profile_current(full, DOMAINS, proxied=True), "502 behind nginx"


def test_the_own_domain_of_a_reserve_on_the_site_of_kerberos():
    info = {"reserve": {"sites": [
        {"own": True, "names": ["spare.example.net", "www.example.com"]},
        {"own": False, "names": ["www.example.com"]},
        {"own": True, "names": []},
    ]}}  # fmt: skip
    assert xui_routing.reserve_domains(info) == ["spare.example.net"]
    assert xui_routing.reserve_domains({}) == []


# -- what xui.sub_json and xui.sub_routing write ------------------------------------------
def wanted(values, fix_id="xui.sub_json", domains=DOMAINS):
    return xui_subscription.wanted(fix_id, values, domains)


def test_the_persons_rules_go_first_then_the_full_ones():
    changes, refusal = wanted(json_view(subJsonRules=json.dumps(MINE)))
    assert refusal is None
    assert json.loads(changes["subJsonRules"]) == MINE + xui_routing.full_json_rules(DOMAINS)
    assert changes["subJsonDns"] == xui_routing.dns_text(DOMAINS)


def test_the_four_rules_of_before_v62_give_way_without_duplicates():
    old = [MINE[0], *xui_routing.old_json_rules(), MINE[1]]
    changes, _ = wanted(json_view(subJsonRules=json.dumps(old)))
    rules = json.loads(changes["subJsonRules"])
    assert rules == MINE + xui_routing.full_json_rules(DOMAINS)
    # The fourth (the sites checking the IP) is a full rule too: once, in its own place
    assert not [r for r in xui_routing.old_json_rules()[:3] if r in rules]
    assert all(rules.count(r) == 1 for r in rules)


def test_full_rules_with_other_own_domains_are_replaced():
    old = xui_routing.full_json_rules(["old.example.org"]) + MINE
    changes, _ = wanted(json_view(subJsonRules=json.dumps(old)))
    rules = json.loads(changes["subJsonRules"])
    assert rules == MINE + xui_routing.full_json_rules(DOMAINS)
    assert "domain:example.org" not in json.dumps(rules)


def test_a_second_write_changes_nothing():
    values = json_view(subJsonRules=json.dumps(MINE))
    changes, _ = wanted(values)
    again, refusal = wanted({**values, **changes})
    assert refusal is None and again == changes


def test_the_dns_of_the_person_stays_and_kerberos_dns_is_brought_up_to_date():
    changes, _ = wanted(json_view(subJsonDns=THEIR_DNS))
    assert "subJsonDns" not in changes
    changes, _ = wanted(json_view(subJsonDns="not json"))
    assert "subJsonDns" not in changes, "not KERBEROS's: the panel judges what it takes"
    older = xui_routing.dns_text(["old.example.org"])
    changes, _ = wanted(json_view(subJsonDns=older))
    assert changes["subJsonDns"] == xui_routing.dns_text(DOMAINS)


def test_without_the_dns_key_nothing_is_written_for_it():
    values = {k: v for k, v in json_view().items() if k != "subJsonDns"}  # before v3.8
    changes, refusal = wanted(values)
    assert refusal is None and set(changes) == {"subJsonRules"}


@pytest.mark.parametrize("values, refusal", [
    ({"subJsonEnable": False}, "changed_in_panel"),
    ({"subJsonRoutingRules": "{}"}, "changed_in_panel"),
    ({"subJsonRules": "{"}, "changed_in_panel"),
    ({"subJsonRules": '{"a": 1}'}, "changed_in_panel"),
])  # fmt: skip
def test_the_refusals_stay_as_they_were(values, refusal):
    assert wanted(json_view(**values)) == ({}, refusal)
    older = {k: v for k, v in json_view().items() if not k.startswith("subJson")}
    assert wanted(older) == ({}, "xui_settings_old")


def test_happ_and_incy_get_the_full_profile_or_the_short_one_behind_a_proxy():
    full = xui_routing.written_link(DOMAINS)
    changes, _ = wanted(view(), "xui.sub_routing")
    assert changes == {"subEnableRouting": True, "subRoutingRules": full,
                       "subIncyEnableRouting": True, "subIncyRoutingRules": full}  # fmt: skip
    behind = view(subURI="https://sub.example.com/sub/")
    changes, _ = wanted(behind, "xui.sub_routing")
    short = xui_routing.link_of(xui_routing.short_profile())
    assert changes["subRoutingRules"] == short == changes["subIncyRoutingRules"]


@pytest.mark.parametrize("incy, replaced", [
    (link_of(xui_routing.PROFILE), True),  # «KERBEROS» of before v62: its own
    (link_of(xui_routing.BEFORE_K36), True),
    (link_of(xui_routing.full_profile(["other.example.net"])), True),
    (own_link(), False),
    ("incy://routing/mine", False),
])  # fmt: skip
def test_incy_gets_the_new_link_only_over_one_of_kerberos(incy, replaced):
    changes, _ = wanted(view(subIncyEnableRouting=True, subIncyRoutingRules=incy),
                        "xui.sub_routing")  # fmt: skip
    got = changes.get("subIncyRoutingRules")
    assert (got == xui_routing.written_link(DOMAINS)) is replaced
    assert "subIncyEnableRouting" not in changes, "its switch stays as it is"


def test_an_old_kerberos_happ_profile_is_replaced_without_a_question():
    old = link_of(xui_routing.PROFILE)
    info = routing(view(subEnableRouting=True, subRoutingRules=old))
    assert not xui_subscription.own_profile(info)
    changes, _ = wanted(view(subEnableRouting=True, subRoutingRules=old), "xui.sub_routing")
    assert xui_routing.parse_routing(changes["subRoutingRules"])["Name"] == "KERBEROS ROUTING"


# -- the checks (§10.2) ------------------------------------------------------------------------
def parts(data):
    return {f["evidence"]["part"]: f for f in found("xui.sub_json_full", data)}


def test_both_parts_are_found_and_fixed_by_their_own_rows():
    values = json_view(subEnableRouting=True, subRoutingRules=link_of(xui_routing.PROFILE))
    got = parts(data_of(values))
    assert set(got) == {"json", "happ"}
    assert got["json"]["fixId"] == "xui.sub_json" and got["happ"]["fixId"] == "xui.sub_routing"
    for item in got.values():
        assert item["ok"] is False and item["target"] == "panel" and item["risk"] == "medium"
        assert item["topic"] == "routing"
    assert spec("xui.sub_json_full").panels == ("3x-ui",)


def test_the_full_config_passes():
    values = json_view(subEnableRouting=True, subRoutingRules=xui_routing.written_link(),
                       subJsonRules=json.dumps(MINE + xui_routing.full_json_rules(DOMAINS)),
                       subJsonDns=xui_routing.dns_text(DOMAINS))  # fmt: skip
    assert found("xui.sub_json_full", data_of(values)) == []


def test_full_rules_with_an_empty_dns_are_found():
    values = json_view(subJsonRules=json.dumps(xui_routing.full_json_rules(DOMAINS)))
    assert set(parts(data_of(values))) == {"json"}
    older = {k: v for k, v in values.items() if k != "subJsonDns"}  # before v3.8: no DNS
    assert parts(data_of(older)) == {}


def test_the_persons_own_is_not_judged():
    values = json_view(subJsonRoutingRules=own_link(), subEnableRouting=True,
                       subRoutingRules=own_link())  # fmt: skip
    assert parts(data_of(values)) == {}
    values = json_view(subJsonRules=json.dumps(xui_routing.full_json_rules()),
                       subJsonDns=THEIR_DNS)  # fmt: skip
    assert parts(data_of(values)) == {}, "their DNS is theirs"
    assert parts(data_of(view(subJsonEnable=False))) == {}, "nobody gets the JSON"


def test_nothing_where_kerberos_does_not_write_the_settings():
    table = {"subEnableRouting": "true", "subRoutingRules": link_of(xui_routing.PROFILE),
             "subJsonEnable": "true"}  # fmt: skip
    info = {"routing": xui_routing.with_settings(xui_routing.routing_info("3.1.0", table), None)}
    data = CheckInput(snapshot("3.1.0", [], "203.0.113.50", "vpn-1", info), [])
    assert found("xui.sub_json_full", data) == []
    assert found("xui.sub_json_base", data) == []


def test_rules_that_are_not_an_array_are_the_persons_to_fix():
    [item] = found("xui.sub_json_full", data_of(json_view(subJsonRules='{"a": 1}')))
    assert item["evidence"] == {"part": "json"} and item["fixId"] is None
    assert TEXT["check.xui.sub_json_full.manual"]


def test_behind_a_proxy_the_short_profile_passes():
    proxied = {"subURI": "https://sub.example.com/sub/", "subEnableRouting": True}
    short = xui_routing.link_of(xui_routing.short_profile())
    assert parts(data_of(view(subRoutingRules=short, **proxied))) == {}
    full = xui_routing.written_link(DOMAINS)
    assert set(parts(data_of(view(subRoutingRules=full, **proxied)))) == {"happ"}
    assert set(parts(data_of(view(subRoutingRules=short, subEnableRouting=True)))) == {"happ"}


def test_the_explanation_is_there_only_with_the_json_subscription_on():
    [item] = found("xui.sub_json_base", data_of(json_view()))
    assert item["ok"] is False and item["fixId"] is None and item["risk"] == "info"
    assert WEIGHTS[spec("xui.sub_json_base").risk] == 0
    assert found("xui.sub_json_base", data_of(view())) == [], "JSON off"
    assert found("xui.sub_json_base", data_of(json_view(subJsonRoutingRules="{}"))) == []
    others = found("xui.sub_json_full", data_of(json_view()))
    assert score(others + [item]) == score(others), "an explanation weighs nothing"
    assert TEXT["check.xui.sub_json_base.how"] and TEXT["check.xui.sub_json_base.title"]


def test_both_rows_are_marked_and_the_row_says_why_the_profile_is_short():
    values = json_view(subEnableRouting=True, subRoutingRules=link_of(xui_routing.PROFILE),
                       subURI="https://sub.example.com/sub/")  # fmt: skip
    data = data_of(values)
    items = {i.fix_id: i for i in build_plan(found("xui.sub_json_full", data), data, None, {})}
    assert items["xui.sub_json"].selected and items["xui.sub_routing"].selected
    assert items["xui.sub_routing"].params["short"] == xui_routing.SHORT_PROXIED
    data = data_of(json_view(subEnableRouting=True, subRoutingRules=link_of(xui_routing.PROFILE)))
    items = {i.fix_id: i for i in build_plan(found("xui.sub_json_full", data), data, None, {})}
    assert items["xui.sub_routing"].params["short"] is None


# -- the property (§17) ----------------------------------------------------------------------
LABELS = st.from_regex(r"[a-z]{1,8}", fullmatch=True)
PERSON_RULE = st.fixed_dictionaries({
    "type": st.just("field"),
    "outboundTag": st.sampled_from(["direct", "block", "proxy"]),
    "domain": st.lists(LABELS.map(lambda x: f"domain:{x}.example.com"), min_size=1, max_size=3),
})  # fmt: skip


@settings(max_examples=40, deadline=None)
@given(st.lists(PERSON_RULE, max_size=5), st.booleans())
def test_the_persons_rules_lead_and_the_full_ones_come_once(mine, with_old):
    mine = [r for r in mine if not xui_routing.is_kerberos_rule(r)]
    rules = mine + (xui_routing.old_json_rules() if with_old else [])
    values = json_view(subJsonRules=json.dumps(rules))
    changes, refusal = wanted(values)
    assert refusal is None
    got = json.loads(changes["subJsonRules"])
    assert got[: len(mine)] == mine
    for rule in xui_routing.full_json_rules(DOMAINS):
        assert got.count(rule) == 1
    again, _ = wanted({**values, **changes})
    assert again == changes


# -- the whole flow: a new reserve gets the same config ------------------------------------
def test_a_new_reserve_gives_every_json_document_the_full_config():
    app, _term = reserve_app(ASKED + PICK + GO + PANEL + OUT)
    panel = app.env.xui_transport
    panel.start_sub()
    assert app.run("fix") == EXIT_OK
    docs = panel.json_sub("sub-1", HAPP)
    assert docs and all(xui_routing.is_kerberos_dns(d["dns"]) for d in docs)
    plain = [d for d in docs if not d["routing"].get("balancers")]
    assert plain and all(xui_routing.has_full_rules(d["routing"]["rules"]) for d in plain)
    [auto] = [d for d in docs if d["routing"].get("balancers")]
    assert len(auto["routing"]["rules"]) == 17, "the 16 rules and the panel's own"
    assert SPARE in panel.balancers[0]["inboundIds"]
    after = [f for f in last_run(app)["findingsAfter"] if f["checkId"] == "xui.sub_json_full"]
    assert not after, "nothing left of K49 after the run"
