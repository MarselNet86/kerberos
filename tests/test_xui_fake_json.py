"""K49: the fake 3x-ui serves the JSON subscription as v3.12.0 does (tech.md §7.6
«JSON-подписка», «Подписка»; §21 K49).

What is expected comes from the 3x-ui source, not from the fake: internal/sub/default.json
(the client template every document starts from), json_service.go (NewSubJsonService,
bakedTemplate, getConfig, buildBalancerConfig), json_dns.go with xray/dnsconf (subJsonDns),
json_routing.go (applyJsonRouting), web/service/setting.go (validateSubJsonDnsSetting),
controller.go and remote_routing.go (the Routing header, remoteRoutingHappMaxValue)."""

import base64
import json

import pytest

from kerberos.panel.client import PanelError
from kerberos.panel.xui import XuiClient
from kerberos.panel.xui_fake import FakeXui, raw_inbound

HAPP = "Happ/3.0.0"
LIMIT = 8 << 10  # remoteRoutingHappMaxValue
# internal/sub/default.json of v3.12.0
TEMPLATE_DNS = {"tag": "dns_out", "queryStrategy": "UseIP",
                "servers": [{"address": "8.8.8.8", "skipFallback": False}]}  # fmt: skip
TEMPLATE_INBOUNDS = [
    {"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
     "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
     "sniffing": {"destOverride": ["http", "tls", "quic", "fakedns"], "enabled": True},
     "tag": "mixed"},
    {"listen": "127.0.0.1", "port": 10809, "protocol": "http", "settings": {"userLevel": 8},
     "tag": "http"},
]  # fmt: skip
TEMPLATE_POLICY = {
    "levels": {"8": {"connIdle": 300, "downlinkOnly": 1, "handshake": 4, "uplinkOnly": 1}},
    "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True},
}
TEMPLATE_OUTBOUNDS = [
    {"tag": "direct", "protocol": "freedom", "settings": {"redirect": ""}},
    {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}},
]
ALL_TO_PROXY = {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
MINE = [
    {"type": "field", "outboundTag": "block", "domain": ["domain:example.net"]},
    {"type": "field", "outboundTag": "direct", "ip": ["geoip:ru"]},
    {"type": "field", "outboundTag": "proxy", "domain": ["domain:example.com"]},
]
REALITY = {
    "network": "tcp",
    "security": "reality",
    "realitySettings": {"target": "203.0.113.5:443", "serverNames": ["example.com"]},
}


class Clock:
    def sleep(self, seconds):
        pass


def panel_with(release=(3, 12), **settings) -> FakeXui:
    """This server's inbound and a node's one, the same client on both, a balancer of the
    two; the JSON subscription answers Happ on the plain URL."""
    panel = FakeXui(release=release)
    client = {"id": "uuid-1", "email": "user-1", "subId": "sub-1", "enable": True}
    spare = raw_inbound(2, 443, "vless", REALITY, remark="spare", clients=[dict(client)])
    spare.update(nodeId=1, tag="n1-inbound-443")
    panel.inbounds = [raw_inbound(1, 443, "vless", REALITY, remark="main",
                                  clients=[dict(client)]), spare]  # fmt: skip
    panel.nodes = [{"id": 1, "name": "fi-1", "address": "198.51.100.20", "status": "online",
                    "enable": True}]  # fmt: skip
    panel.balancers = [{"id": 1, "remark": "Auto", "strategy": "leastLoad", "inboundIds": [1, 2],
                        "memberWeights": {"2": 100}, "sortOrder": 1, "enabled": True}]  # fmt: skip
    panel.settings = {"subJsonEnable": "true", "subJsonAutoDetect": "true",
                      "subJsonUserAgentRegex": r"(?i)\bhapp\b", **settings}  # fmt: skip
    panel.start_sub()
    return panel


def signed_in(panel) -> XuiClient:
    client = XuiClient("http://127.0.0.1:2053/", panel, Clock())
    client.login("admin", "admin-password")
    return client


def documents(panel):
    """The documents of the inbounds, then the balancer's."""
    docs = panel.json_sub("sub-1", HAPP)
    inbounds = [d for d in docs if "balancers" not in d.get("routing", {})]
    [balancer] = [d for d in docs if "balancers" in d.get("routing", {})]
    return inbounds, balancer


def deeplink(profile: dict) -> str:
    return "happ://routing/onadd/" + base64.b64encode(json.dumps(profile).encode()).decode()


# -- every document is the client template ---------------------------------------------
def test_each_inbound_document_is_the_client_template_with_its_proxy():
    inbounds, balancer = documents(panel_with())
    assert [d["remarks"] for d in inbounds] == ["main-user-1", "spare-user-1"]
    for doc in [*inbounds, balancer]:
        assert doc["dns"] == TEMPLATE_DNS and doc["inbounds"] == TEMPLATE_INBOUNDS
        assert doc["policy"] == TEMPLATE_POLICY and doc["log"] == {"loglevel": "warning"}
        assert doc["stats"] == {} and doc["routing"]["domainStrategy"] == "AsIs"
        assert doc["outbounds"][-2:] == TEMPLATE_OUTBOUNDS, "direct and block after the proxy"
    for doc in inbounds:
        assert [o["tag"] for o in doc["outbounds"]] == ["proxy", "direct", "block"]
        assert doc["routing"] == {"domainStrategy": "AsIs", "rules": [ALL_TO_PROXY]}


def test_the_json_rules_go_before_the_templates_own_rule():
    panel = panel_with(subJsonRules=json.dumps(MINE))
    inbounds, _ = documents(panel)
    for doc in inbounds:
        assert doc["routing"]["rules"] == [*MINE, ALL_TO_PROXY]
    assert panel.sub_json_rules() == [*MINE, ALL_TO_PROXY]


@pytest.mark.parametrize("rules", ["{", '{"type": "field"}', "null", "  "])
def test_json_rules_that_are_no_array_are_ignored(rules):
    inbounds, _ = documents(panel_with(subJsonRules=rules))
    assert inbounds[0]["routing"]["rules"] == [ALL_TO_PROXY]


PROFILE = {"DirectSites": ["geosite:category-ru"], "DirectIp": ["geoip:ru"],
           "BlockSites": ["domain:example.net"]}  # fmt: skip


@pytest.mark.parametrize("profile", [json.dumps(PROFILE), deeplink(PROFILE)])
def test_a_json_routing_profile_replaces_routing_and_dns_and_leaves_the_rules_out(profile):
    """applyJsonRouting: block, direct, proxy groups, then all to the proxy; the domestic
    DoH for the direct sites; IPIfNonMatch unless the profile says otherwise."""
    panel = panel_with(subJsonRules=json.dumps(MINE), subJsonRoutingRules=profile)
    inbounds, _ = documents(panel)
    assert inbounds[0]["routing"] == {"domainStrategy": "IPIfNonMatch", "rules": [
        {"type": "field", "domain": ["domain:example.net"], "outboundTag": "block"},
        {"type": "field", "domain": ["geosite:category-ru"], "outboundTag": "direct"},
        {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"},
        ALL_TO_PROXY,
    ]}  # fmt: skip
    assert inbounds[0]["dns"] == {"tag": "dns_out", "queryStrategy": "UseIP", "servers": [
        {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:category-ru"]},
        {"address": "https://8.8.8.8/dns-query", "skipFallback": False},
    ]}  # fmt: skip


@pytest.mark.parametrize("profile", ["https://example.com/routing.json", "not a profile"])
def test_an_unusable_profile_still_keeps_the_json_rules_out(profile):
    """A profile set at all stops subJsonRules; a cold remote or a broken one gives the
    template's routing."""
    inbounds, _ = documents(panel_with(subJsonRules=json.dumps(MINE),
                                       subJsonRoutingRules=profile))  # fmt: skip
    assert inbounds[0]["routing"] == {"domainStrategy": "AsIs", "rules": [ALL_TO_PROXY]}
    assert inbounds[0]["dns"] == TEMPLATE_DNS


# -- subJsonDns -------------------------------------------------------------------------
DNS_OBJECT = {"tag": "dns_inbound", "queryStrategy": "UseIPv4", "disableCache": False,
              "hosts": {"dns.google": ["8.8.8.8", "8.8.4.4"]},
              "servers": ["https://dns.google/dns-query",
                          {"address": "localhost", "domains": ["domain:example.com"]}]}  # fmt: skip
DNS_ARRAY = ["https://one.one.one.one/dns-query", {"address": "1.1.1.1", "skipFallback": True}]


@pytest.mark.parametrize("value, expected", [
    (DNS_OBJECT, DNS_OBJECT),
    (DNS_ARRAY, {"servers": DNS_ARRAY}),
])  # fmt: skip
def test_a_valid_dns_replaces_the_dns_of_every_document(value, expected):
    panel = panel_with(subJsonRules=json.dumps(MINE))
    client = signed_in(panel)
    client.update_settings({"subJsonDns": "\n " + json.dumps(value) + " \n"})
    assert panel.settings["subJsonDns"] == json.dumps(value), "stored trimmed"
    client.restart_panel()
    inbounds, balancer = documents(panel)
    for doc in [*inbounds, balancer]:
        assert doc["dns"] == expected
    assert inbounds[0]["routing"]["rules"] == [*MINE, ALL_TO_PROXY], "the routing stays"


def test_the_dns_also_replaces_the_one_of_a_routing_profile():
    panel = panel_with(subJsonRoutingRules=json.dumps(PROFILE), subJsonDns=json.dumps(DNS_ARRAY))
    inbounds, balancer = documents(panel)
    assert inbounds[0]["dns"] == balancer["dns"] == {"servers": DNS_ARRAY}
    assert inbounds[0]["routing"]["domainStrategy"] == "IPIfNonMatch"


@pytest.mark.parametrize("value", [
    "{",                                                   # not JSON
    '"8.8.8.8"',                                           # neither an object nor an array
    "[]",                                                  # no server
    '{"tag": "dns_inbound"}',                              # no server
    '{"servers": []}',
    '[" "]',                                               # a blank server
    '[{"skipFallback": true}]',                            # a server without an address
    '[{"address": ""}]',
    "[42]",                                                # neither a string nor an object
    '{"servers": "8.8.8.8"}',                              # xray's schema refuses it
    '{"servers": ["8.8.8.8"], "clientIp": "example.com"}',  # clientIp is no IP
])  # fmt: skip
def test_an_invalid_dns_is_refused_and_nothing_is_saved(value):
    panel = panel_with()
    client = signed_in(panel)
    before = dict(panel.settings)
    with pytest.raises(PanelError) as refused:
        client.update_settings({"subJsonDns": value, "subJsonRules": json.dumps(MINE)})
    assert refused.value.code == "bad_request"
    assert panel.settings == before, "validateSubJsonDnsSetting fails the whole write"
    client.restart_panel()
    inbounds, balancer = documents(panel)
    assert inbounds[0]["dns"] == balancer["dns"] == TEMPLATE_DNS


def test_an_invalid_dns_already_in_the_table_is_ignored():
    """SetDnsConfig logs an unusable value and keeps the template's DNS."""
    inbounds, balancer = documents(panel_with(subJsonDns='{"servers": []}'))
    assert inbounds[0]["dns"] == balancer["dns"] == TEMPLATE_DNS


def test_no_dns_setting_before_v3_8():
    inbounds, _ = documents(panel_with(release=(3, 7), subJsonDns=json.dumps(DNS_ARRAY)))
    assert inbounds[0]["dns"] == TEMPLATE_DNS


# -- the balancer document --------------------------------------------------------------
def test_in_the_balancer_document_every_rule_to_the_proxy_goes_to_the_balancer():
    inbounds, auto = documents(panel_with(subJsonRules=json.dumps(MINE)))
    rules = auto["routing"]["rules"]
    assert not [r for r in rules if r.get("outboundTag") == "proxy"]
    assert rules == [
        MINE[0], MINE[1],
        {"type": "field", "domain": ["domain:example.com"], "balancerTag": "balancer"},
        {"type": "field", "network": "tcp,udp", "balancerTag": "balancer"},
    ]  # fmt: skip
    [balancer] = auto["routing"]["balancers"]
    tags = [o["tag"] for o in auto["outbounds"]]
    assert tags == ["bal-1-vless", "bal-1-vless-2", "direct", "block"]
    assert balancer["selector"] == ["bal-1-"] and balancer["fallbackTag"] == "bal-1-vless"
    assert balancer["strategy"]["settings"]["costs"][1] == {
        "regexp": True, "match": "^bal-1-vless-2$", "value": 100}  # fmt: skip
    assert auto["burstObservatory"]["subjectSelector"] == ["bal-1-"]
    assert auto["remarks"] == "Auto"
    assert inbounds[0]["routing"]["rules"][2]["outboundTag"] == "proxy", "only the balancer's"


def test_no_costs_when_no_member_of_this_subscriber_has_a_weight():
    """leastLoadCosts: all-1.0 costs are left out."""
    panel = panel_with()
    panel.balancers[0]["memberWeights"] = {"7": 100}
    _, auto = documents(panel)
    assert auto["routing"]["balancers"][0]["strategy"] == {"type": "leastLoad"}


# -- the Routing header -----------------------------------------------------------------
def link_of(sites: int) -> str:
    """A Happ deeplink of the person's own with this many direct sites."""
    names = [f"domain:s{i:05d}.example.com" for i in range(sites)]
    return deeplink({"Name": "mine", "DirectSites": names})


def test_an_inline_routing_value_is_sent_whatever_its_length():
    """resolveRoutingSource hands an inline value back as it is: no cap on the Happ profile
    of the settings (K49: the 8 KB cap is KERBEROS's own)."""
    over = link_of(230)
    assert len(over) > LIMIT
    panel = panel_with(subEnableRouting="true", subRoutingRules=over)
    assert panel.sub_headers(HAPP) == {"Routing-Enable": "true", "Routing": over}
    roomy = json.dumps({"DirectSites": [f"domain:s{i:05d}.example.com" for i in range(200)]},
                       indent=8)  # fmt: skip
    panel = panel_with(subEnableRouting="true", subRoutingRules=roomy)
    assert panel.sub_headers(HAPP)["Routing"] == roomy, "sent as it is set"


def test_a_remote_happ_profile_is_cold():
    panel = panel_with(subEnableRouting="true", subRoutingRules="https://example.com/r.json")
    assert panel.sub_headers(HAPP) == {"Routing-Enable": "true"}


def test_without_a_happ_profile_the_json_profile_rides_the_header():
    """ApplyCommonHeaders falls back to jsonRoutingHeaderSource: the JSON routing profile as
    a deeplink of its compact JSON, nothing over 8 KB."""
    panel = panel_with(subJsonRoutingRules=json.dumps(PROFILE))
    link = panel.sub_headers(HAPP)["Routing"]
    assert link.startswith("happ://routing/onadd/")
    decoded = base64.b64decode(link.removeprefix("happ://routing/onadd/"))
    assert json.loads(decoded) == PROFILE
    assert b" " not in decoded, "compact"
    big = {"DirectSites": [f"domain:s{i:05d}.example.com" for i in range(400)]}
    assert "Routing" not in panel_with(subJsonRoutingRules=json.dumps(big)).sub_headers(HAPP)
