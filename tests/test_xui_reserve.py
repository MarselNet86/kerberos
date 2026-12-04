"""K37: the reserve server of 3x-ui — another node of the same panel stands in for this server;
Happ goes over to it by itself (tech.md §7.6 «Резерв», §10.2 `xui.reserve_missing`)."""

import copy
import json

import pytest
from test_one_button import GO, OUT, PANEL, TO_START, titled, xui_fix
from test_xui_flow import ROLLBACK, last_run

import kerberos.checks.rules  # noqa: F401  (registers the checks)
from kerberos.checks import spec
from kerberos.copy import t
from kerberos.demo.xui import reality_stream
from kerberos.fixes import subscription, xui_reserve
from kerberos.fixes.xui_routing import dns_text, full_json_rules
from kerberos.flow import EXIT_OK
from kerberos.panel.discover import XUI_DB
from kerberos.panel.fake import ContractError
from kerberos.panel.xui import XuiClient
from kerberos.panel.xui_fake import FakeXui, raw_inbound
from kerberos.panel.xui_model import inbound as parse_inbound

NODE = {"id": 1, "name": "fi-1", "address": "198.51.100.20", "status": "online", "enable": True}
SPARE = 10  # the reserve inbound, on the node
HAPP = "Happ/3.0.0"
PICK = ["enter"]  # the reserve question: the first server offered
SKIP = ["esc"]  # the reserve question: without a reserve
ASKED = TO_START[:-1]  # up to the reserve question: the domain is skipped


def with_node(panel, enable=True):
    """The demo panel gets a second server: a node with a VLESS Reality inbound."""
    panel.nodes = [dict(NODE)]
    spare = raw_inbound(SPARE, 443, "vless", reality_stream(), remark="fi-1 Reality",
                        enable=enable)  # fmt: skip
    spare["nodeId"], spare["tag"] = NODE["id"], "n1-inbound-443"
    panel.inbounds.append(spare)
    for i, client in enumerate(panel.inbounds[0]["settings"]["clients"], 1):
        client["subId"] = f"sub-{i}"
    return panel


def reserve_app(keys, **kwargs):
    app, term = xui_fix(keys, **kwargs)
    with_node(app.env.xui_transport)
    # K48: with a node whois is asked at S5; these runs answered it before
    app.env.state.remember(whois=True)
    return app, term


def on_reserve(panel):
    return {c["email"] for c in panel.inbound(SPARE)["settings"]["clients"]}


class Clock:
    def sleep(self, _seconds):
        pass


def signed_in(panel):
    client = XuiClient("http://127.0.0.1:2053/", panel, Clock())
    client.login("admin", "admin-password")
    return client


# -- the panel as the source has it -----------------------------------------------------
def test_a_balancer_is_a_form_with_repeated_ids_and_weights_as_one_json_field():
    panel = FakeXui(release=(3, 12))
    client = signed_in(panel)
    row = client.create_balancer(xui_reserve.balancer_fields([1], SPARE))
    assert row["inboundIds"] == [1, SPARE] and row["strategy"] == "leastLoad"
    assert row["memberWeights"] == {SPARE: xui_reserve.RESERVE_WEIGHT}


def test_a_json_body_loses_the_inbounds_as_on_the_panel():
    panel = FakeXui(release=(3, 12))
    client = signed_in(panel)
    from kerberos.panel.errors import PanelError

    with pytest.raises(PanelError):
        client.request("POST", "panel/api/sub-balancers", {"remark": "x", "inboundIds": [1]})


def test_weights_only_for_least_load_and_before_v3_8_not_kept():
    panel = FakeXui(release=(3, 12))
    client = signed_in(panel)
    from kerberos.panel.errors import PanelError

    fields = {**xui_reserve.balancer_fields([1], SPARE), "strategy": "random"}
    with pytest.raises(PanelError):
        client.create_balancer(fields)
    old = FakeXui(release=(3, 7))
    row = signed_in(old).create_balancer(xui_reserve.balancer_fields([1], SPARE))
    assert row["memberWeights"] == {}, "v3.7 has no weights: the panel leaves them out"


def test_bulk_attach_takes_json_only():
    panel = FakeXui(release=(3, 12))
    signed_in(panel)
    with pytest.raises(ContractError):
        panel("POST", "http://127.0.0.1:2053/panel/api/clients/bulkAttach",
              {"content-type": "application/x-www-form-urlencoded",
               "x-csrf-token": panel.csrf}, b"emails=a", 15)  # fmt: skip


def test_balancers_are_not_there_before_v3_7():
    assert signed_in(FakeXui(release=(3, 6))).balancers() is None


# -- pure: who stands in for whom ----------------------------------------------------------
def demo_inbounds(panel):
    return [parse_inbound(i) for i in panel.inbounds]


def test_mains_are_running_vless_reality_inbounds_with_clients():
    panel = with_node(xui_fix([])[0].env.xui_transport)
    here = [i for i in demo_inbounds(panel) if not i["raw"].get("nodeId")]
    assert [i["id"] for i in xui_reserve.mains(here)] == [1], "XHTTP and the off one are not"


def test_a_candidate_has_the_kind_of_the_main_and_runs():
    panel = with_node(xui_fix([])[0].env.xui_transport)
    items = demo_inbounds(panel)
    here = [i for i in items if not i["raw"].get("nodeId")]
    there = [i for i in items if i["raw"].get("nodeId")]
    found = xui_reserve.candidates(xui_reserve.mains(here), there, [NODE])
    assert found == [{"id": SPARE, "tag": "n1-inbound-443", "port": 443, "node": "fi-1",
                      "nodeId": 1, "address": "198.51.100.20"}]  # fmt: skip
    off = with_node(xui_fix([])[0].env.xui_transport, enable=False)
    there = [i for i in demo_inbounds(off) if i["raw"].get("nodeId")]
    assert xui_reserve.candidates(xui_reserve.mains(here), there, [NODE]) == []
    xhttp = copy.deepcopy(there[0])
    xhttp["enable"], xhttp["streamSettings"] = True, {"network": "xhttp", "security": "tls"}
    assert xui_reserve.candidates(xui_reserve.mains(here), [xhttp], [NODE]) == []


def test_a_balancer_of_a_main_and_a_node_inbound_is_a_reserve():
    rows = [{"id": 1, "inboundIds": [1, SPARE], "enabled": True}]
    assert xui_reserve.has_reserve(rows, [1], [SPARE])
    assert not xui_reserve.has_reserve([{**rows[0], "enabled": False}], [1], [SPARE])
    assert not xui_reserve.has_reserve([{**rows[0], "inboundIds": [1, 4]}], [1], [SPARE])
    assert not xui_reserve.has_reserve(None, [1], [SPARE])


PROBE = {"interval": "75s", "destination": subscription.PROBE_URLS[1]}


def test_settings_turn_json_on_for_happ_with_the_probe_and_the_rules():
    view = {"subJsonEnable": False, "subJsonAutoDetect": False, "subJsonUserAgentRegex": "",
            "subJsonObservatory": "", "subJsonRules": "", "subJsonRoutingRules": "",
            "subJsonDns": ""}  # fmt: skip
    domains = ["home.example.com", "spare.example.net"]
    changes = xui_reserve.wanted_settings(view, PROBE, domains)
    assert changes["subJsonEnable"] is True and changes["subJsonAutoDetect"] is True
    assert changes["subJsonUserAgentRegex"] == xui_reserve.UA_REGEX  # K54: Happ and Incy
    # K47: the interval and the address of this panel, the rest as the owner's SE-auto
    assert json.loads(changes["subJsonObservatory"]) == {
        "destination": PROBE["destination"], "interval": "75s", "sampling": 1,
        "timeout": "10s", "httpMethod": "HEAD"}  # fmt: skip
    # K49: the full rules and the DNS of the template, with the own domains of both servers
    assert json.loads(changes["subJsonRules"]) == full_json_rules(domains)
    assert changes["subJsonDns"] == dns_text(domains)
    done = {**view, **changes}
    assert xui_reserve.wanted_settings(done, PROBE, domains) == {}, "a second write: nothing"
    no_dns = {k: v for k, v in view.items() if k != "subJsonDns"}
    assert "subJsonDns" not in xui_reserve.wanted_settings(no_dns, PROBE), "before v3.8"


def test_what_the_person_set_stays():
    view = {"subJsonEnable": True, "subJsonAutoDetect": True,
            "subJsonUserAgentRegex": "v2rayNG", "subJsonObservatory": '{"interval":"2m"}',
            "subJsonRules": "", "subJsonRoutingRules": "happ://routing/onadd/e30=",
            "subJsonDns": ""}  # fmt: skip
    changes = xui_reserve.wanted_settings(view, PROBE)
    assert changes == {"subJsonUserAgentRegex": r"(?:v2rayNG)|(?i:\b(?:happ|incy)\b)"}, (
        "no rules or DNS"
    )
    mine = '{"servers":["https://dns.example.net/dns-query"]}'
    view.update(subJsonRoutingRules="", subJsonDns=mine)
    assert "subJsonDns" not in xui_reserve.wanted_settings(view, PROBE), "their DNS stays"
    joined = changes["subJsonUserAgentRegex"]
    assert xui_reserve.matches_clients(joined) and __import__("re").search(joined, "v2rayNG/1.9")


# -- the check (§10.2) ----------------------------------------------------------------------
class Data:
    def __init__(self, reserve):
        self.snapshot = type("Snapshot", (), {"panel_info": {"reserve": reserve}})()


def check(reserve):
    return spec("xui.reserve_missing").rule(Data(reserve))


CANDIDATE = {"id": SPARE, "tag": "n1-inbound-443", "port": 443, "node": "fi-1", "nodeId": 1,
             "address": "198.51.100.20"}  # fmt: skip


@pytest.mark.parametrize("reserve, ok, fix", [
    ({"supported": True, "writable": True, "mains": [1], "candidates": [CANDIDATE],
      "done": False}, False, "xui.reserve"),
    ({"supported": True, "writable": True, "mains": [1], "candidates": [], "done": False},
     False, "xui.reserve"),
    ({"supported": False, "writable": False, "mains": [1], "candidates": [CANDIDATE],
      "done": False}, False, None),
    ({"supported": True, "writable": False, "mains": [1], "candidates": [CANDIDATE],
      "done": False}, False, None),
    ({"supported": True, "writable": True, "mains": [1], "candidates": [CANDIDATE],
      "done": True}, True, None),
])  # fmt: skip
def test_the_check_fixes_only_where_kerberos_can(reserve, ok, fix):
    [item] = check(reserve)
    assert item["ok"] is ok and item["fixId"] == fix and item["risk"] == "medium"
    assert spec("xui.reserve_missing").panels == ("3x-ui",)


def test_no_main_inbound_no_finding():
    assert check(None) == []


# -- the whole flow on the 3x-ui demo -------------------------------------------------------
def test_one_button_with_a_reserve_and_rollback_takes_only_its_own():
    app, term = reserve_app(ASKED + PICK + GO + PANEL + OUT)
    panel = app.env.xui_transport
    panel.start_sub()
    assert app.run("fix") == EXIT_OK
    question = [f for f in titled(term, "start.title") if t("xui_reserve.skip") in f]
    assert question and t("xui_reserve.option", node="fi-1", tag="n1-inbound-443",
                          port=443) in question[0]  # fmt: skip
    assert any(t("task.reserve") in f for f in titled(term, "s8.title"))
    [row] = panel.balancers
    assert row["inboundIds"] == [1, SPARE] and row["strategy"] == "leastLoad"
    assert row["remark"] == xui_reserve.REMARK and row["memberWeights"] == {
        str(SPARE): xui_reserve.RESERVE_WEIGHT}  # fmt: skip
    assert on_reserve(panel) == {"demo-user-1", "demo-user-2", "demo-user-3"}
    docs = panel.json_sub("sub-1", HAPP)
    auto = next(d for d in docs if d["remarks"] == xui_reserve.REMARK)
    balancer = auto["routing"]["balancers"][0]
    # K49: the outbounds of the client template of 3x-ui (`direct`, `block`) come after them
    members = [o["settings"]["address"] for o in auto["outbounds"]
               if o["tag"] not in ("direct", "block")]  # fmt: skip
    assert members == ["server", NODE["address"]], "the main first, the reserve after"
    assert balancer["fallbackTag"] == auto["outbounds"][0]["tag"]
    assert auto["burstObservatory"]["pingConfig"]["destination"] in subscription.PROBE_URLS
    assert panel.json_sub("sub-1", "v2rayNG/1.9") is None, "other programs get links"
    run = last_run(app)
    assert "demo-user" not in json.dumps(run), "the users' emails stay out of run.json"
    after = {f["checkId"]: f for f in run["findingsAfter"]}
    assert after["xui.reserve_missing"]["ok"]
    restarts = panel.restarts
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert panel.balancers == [] and on_reserve(panel) == set()
    assert panel.json_sub("sub-1", HAPP) is None and panel.restarts > restarts
    table = app.env.host.databases[XUI_DB]
    assert str(table.get("subJsonEnable", "false")).lower() != "true"


def test_without_a_reserve_nothing_of_k37_is_written():
    app, term = reserve_app(ASKED + SKIP + GO + PANEL + OUT)
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_OK
    assert panel.balancers == [] and on_reserve(panel) == set()
    run = last_run(app)
    assert not [c for c in run["changes"] if c["fixId"] == "xui.reserve"]
    after = {f["checkId"]: f for f in run["findingsAfter"]}
    assert after["xui.reserve_missing"]["ok"] is False


def test_r_on_the_start_screen_asks_again():
    keys = ASKED + SKIP + ["r"] + PICK + GO + PANEL + OUT
    app, _term = reserve_app(keys)
    assert app.run("fix") == EXIT_OK
    assert len(app.env.xui_transport.balancers) == 1


def test_the_second_run_plans_nothing_of_k37():
    from kerberos.fixes.plan import build_plan

    app, _term = reserve_app(ASKED + PICK + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    assert any(i.fix_id == "xui.reserve" for i in app.session.data["plan"])
    plan = build_plan(last_run(app)["findingsAfter"], app.session.data["input"], None, {})
    assert not [i for i in plan if i.fix_id == "xui.reserve"]


def test_a_failed_balancer_takes_the_clients_and_settings_back():
    app, _term = reserve_app(ASKED + PICK + GO + PANEL + OUT)
    panel = app.env.xui_transport
    panel.fail("POST", "panel/api/sub-balancers", 500)
    app.run("fix")
    [change] = [c for c in last_run(app)["changes"] if c["fixId"] == "xui.reserve"]
    assert change["state"] == "rolled_back"
    assert on_reserve(panel) == set() and panel.balancers == []
    assert panel._typed()["subJsonEnable"] is False


def test_a_reserve_switched_off_since_the_plan_writes_nothing():
    app, _term = reserve_app(ASKED + PICK + GO + PANEL + OUT)
    panel = app.env.xui_transport
    write_template = panel._update_xray

    def and_switch_the_reserve_off(data, form):
        # The person switches the reserve off while KERBEROS works on the earlier rows.
        panel.inbound(SPARE)["enable"] = False
        return write_template(data, form)

    panel._update_xray = and_switch_the_reserve_off
    app.run("fix")
    [change] = [c for c in last_run(app)["changes"] if c["fixId"] == "xui.reserve"]
    assert change["error"] == "changed_in_panel" and change["state"] == "failed"
    assert panel.balancers == [] and on_reserve(panel) == set()


def test_a_balancer_edited_since_is_asked_about():
    app, _term = reserve_app(ASKED + PICK + GO + PANEL + OUT)
    panel = app.env.xui_transport
    app.run("fix")
    panel.balancers[0]["remark"] = "my own"
    # The question: Esc keeps it as it is; the summary then says what did not go back.
    app.env.terminal.feed(*ROLLBACK[:-1], "esc", "x", "x")
    app.run("rollback")
    assert panel.balancers and panel.balancers[0]["remark"] == "my own"
    summary = next(f for f in reversed(app.env.terminal.frames) if "Откачено" in f)
    assert "Резервный сервер: fi-1" in summary, "the change is named by its reserve"


def test_r_in_the_plan_picks_the_reserve_of_its_row():
    from kerberos.screens.fix import plan_rows

    probe, _term = reserve_app(ASKED + SKIP + ["esc", "q", "enter"])
    try:
        probe.run("fix")
    except Exception:  # noqa: BLE001 — only the plan of this run is wanted
        pass
    upper, _domains = plan_rows(probe.session.data["plan"], set())
    index = next(n for n, r in enumerate(upper) if r.kind == "group" and r.group == "reserve")
    keys = ASKED + SKIP + ["esc", "home"] + ["down"] * index + ["r"] + PICK
    keys += ["enter", "enter"] + PANEL + ["enter"]  # S7 → consent → accept; S8; S9
    app, term = reserve_app(keys)
    assert app.run("fix") == EXIT_OK
    plan_frames = titled(term, "plan.title")
    assert any(t("plan.xui_reserve.none") in f for f in plan_frames), "r: выбрать, at first"
    assert any(t("plan.xui_reserve.ok", node="fi-1", tag="n1-inbound-443") in f
               for f in plan_frames), "then the reserve it got"  # fmt: skip
    assert len(app.env.xui_transport.balancers) == 1


# -- a reserve that is not a node yet (K37, part 3) -----------------------------------------
from helpers import seen, typed  # noqa: E402
from hypothesis import given  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

REMOTE = "https://198.51.100.20:2053/secret/"
TOKEN = "node-sync-token-0123456789abcdef"
ADD = ["enter"]  # the reserve question without nodes: «Добавить резервный сервер…» first


HAVE_PANEL = ["tab", "tab", "enter"]  # K39: the row under the server's address and SSH port


def form(url=REMOTE, token=TOKEN):
    """The form of part 3, by the row «У меня уже стоит 3x-ui» of the server form (K39),
    then whois for the names by country (K48)."""
    return HAVE_PANEL + typed(url) + ["enter"] + typed(token) + ["enter", "enter"]


def with_remote(panel, inbounds=None, tokens=(TOKEN,)):
    """A second 3x-ui the panel can reach: its token and its VLESS Reality inbound."""
    spare = raw_inbound(1, 443, "vless", reality_stream(), remark="reserve Reality")
    for i, client in enumerate(panel.inbounds[0]["settings"]["clients"], 1):
        client["subId"] = f"sub-{i}"
    panel.remotes[REMOTE] = {"tokens": list(tokens),
                             "inbounds": [spare] if inbounds is None else inbounds}  # fmt: skip
    return panel


def adding_app(keys, **remote):
    app, term = xui_fix(keys)
    with_remote(app.env.xui_transport, **remote)
    return app, term


@pytest.mark.parametrize("text, panel", [
    (REMOTE, {"scheme": "https", "address": "198.51.100.20", "port": 2053, "basePath": "/secret/"}),
    ("http://203.0.113.20:2053", {"scheme": "http", "address": "203.0.113.20", "port": 2053,
                                  "basePath": "/"}),
    ("https://home.example.com/a/b", {"scheme": "https", "address": "home.example.com",
                                     "port": 443, "basePath": "/a/b/"}),
    ("ftp://example.com/", None), ("example.com:2053", None), ("https://", None),
    ("https://example.com:99999/", None),
])  # fmt: skip
def test_the_address_of_a_panel_is_read_as_its_owner_opens_it(text, panel):
    assert xui_reserve.parse_panel_url(text) == panel


@given(st.text())
def test_any_text_is_read_without_an_error(text):
    xui_reserve.parse_panel_url(text)


def test_the_node_name_is_free_in_the_panel():
    assert xui_reserve.node_name([]) == "kerberos-reserve"
    assert xui_reserve.node_name(["kerberos-reserve", "kerberos-reserve-2"]) == "kerberos-reserve-3"


def test_the_panel_adds_a_node_only_with_a_token_it_can_use():
    panel = FakeXui(release=(3, 12))
    panel.remotes[REMOTE] = {"tokens": [TOKEN], "inbounds": []}
    client = signed_in(panel)
    from kerberos.panel.errors import PanelError

    base = {"name": "x", "scheme": "https", "address": "198.51.100.20", "port": 2053,
            "basePath": "/secret/", "enable": True}  # fmt: skip
    for token in ("", "wrong"):
        with pytest.raises(PanelError):
            client.add_node({**base, "apiToken": token})
    with pytest.raises(PanelError):
        client.add_node({**base, "address": "198.51.100.99", "apiToken": TOKEN})
    node = client.add_node({**base, "apiToken": TOKEN})
    assert node["name"] == "x" and [n["name"] for n in panel.nodes] == ["x"]
    with pytest.raises(PanelError):
        client.add_node({**base, "apiToken": TOKEN})  # the name is taken


def test_one_button_adds_the_reserve_as_a_node_and_rollback_leaves_the_node():
    app, term = adding_app(ASKED + ADD + form() + GO + PANEL + OUT)
    panel = app.env.xui_transport
    panel.start_sub()
    assert app.run("fix") == EXIT_OK
    [node] = panel.nodes
    assert node["name"] == "kerberos-reserve" and node["address"] == "198.51.100.20"
    [spare] = [i for i in panel.inbounds if i.get("nodeId") == node["id"]]
    [row] = panel.balancers
    assert row["inboundIds"] == [1, spare["id"]]
    assert {c["email"] for c in spare["settings"]["clients"]} == {"demo-user-1", "demo-user-2",
                                                                  "demo-user-3"}  # fmt: skip
    assert any(t("task.reserve") in f for f in titled(term, "s8.title"))
    run = last_run(app)
    text = json.dumps(run)
    assert TOKEN not in text and "demo-user" not in text, "no token, no emails in run.json"
    assert not any(TOKEN in f for f in term.frames), "the token never shows"
    [change] = [c for c in run["changes"] if c["fixId"] == "xui.reserve"]
    assert change["details"]["node"] == node["id"]
    assert change["params"]["newNode"]["address"] == "198.51.100.20"
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert panel.balancers == [] and not spare["settings"]["clients"]
    assert panel.nodes == [node], "the node stays: 3x-ui would drop its inbounds with it"


def test_kerberos_waits_for_the_panel_to_adopt_the_node_inbound():
    app, _term = adding_app(ASKED + ADD + form() + GO + PANEL + OUT)
    panel = app.env.xui_transport
    panel.adopt_after = 3
    assert app.run("fix") == EXIT_OK
    assert len(panel.balancers) == 1


def test_a_reserve_without_a_vless_reality_inbound_adds_nothing_but_the_node():
    xhttp = raw_inbound(1, 8443, "vless", {"network": "xhttp", "security": "tls"})
    app, term = adding_app(ASKED + ADD + form() + GO + PANEL + OUT, inbounds=[xhttp])
    panel = app.env.xui_transport
    app.run("fix")
    [change] = [c for c in last_run(app)["changes"] if c["fixId"] == "xui.reserve"]
    assert change["error"] == "no_reserve_inbound"
    assert panel.balancers == [] and len(panel.nodes) == 1
    assert panel._typed()["subJsonEnable"] is False, "nothing else is written"
    assert seen(term, t("error.no_reserve_inbound")[:40])


def test_a_token_the_reserve_refuses_writes_nothing():
    app, _term = adding_app(ASKED + ADD + form(token="not-the-token") + GO + PANEL + OUT)
    panel = app.env.xui_transport
    app.run("fix")
    [change] = [c for c in last_run(app)["changes"] if c["fixId"] == "xui.reserve"]
    assert change["state"] in ("rolled_back", "failed") and change["error"]
    assert panel.nodes == [] and panel.balancers == []
    assert panel._typed()["subJsonEnable"] is False


def test_esc_in_the_form_leaves_no_reserve_and_a_bad_address_is_said_under_the_field():
    keys = ASKED + ADD + HAVE_PANEL + typed("not a url") + ["enter", "esc", "esc"] + GO
    keys += PANEL + OUT
    app, term = adding_app(keys)
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("xui_reserve.address.invalid"))
    assert app.env.xui_transport.nodes == []
    assert "xui.reserve" not in app.session.data.get("secrets", {})
