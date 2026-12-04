"""K52: firefox wherever KERBEROS sets a uTLS fingerprint (tech.md v65, §6, §7.6, §10.2,
§10.4, §10.5).

The owner, 04.12: «поставь firefox везде вместо хром», and Chrome the person set changes too.
Chrome's template is the one proxy configs use most, so its connections are picked out
first. A host of Remnawave, an inbound of 3x-ui and the reserve of its balancer with Chrome's
fingerprint get firefox, their row marked whatever its low risk; one with none gets firefox
as before, by the default of a low risk; any other choice of the person's stays.
"""

import copy
import json

import pytest
from hypothesis import given
from hypothesis import strategies as st
from test_own_profile import checked
from test_subscription_flow import APPLY, ROLLBACK, run_fix
from test_xui_inbounds import (
    INFO,
    ONE_BUTTON,
    XHTTP,
    change,
    last_run,
    signed_in,
    tls_stream,
    write,
    xui_app,
    xui_data,
)
from test_xui_inbounds import ROLLBACK as XUI_ROLLBACK
from test_xui_reserve import SPARE, with_node

from kerberos.checks import CheckInput, NodeData, run_checks
from kerberos.copy import t
from kerberos.demo.fleet import build_nodes, build_panel
from kerberos.demo.nodes import base_facts
from kerberos.demo.xui import XUI_IP, build_xui, reality_stream
from kerberos.fixes import xui_inbounds, xui_reserve
from kerberos.fixes.hosts import FIREFOX, copy_fields, fresh_host, wants_firefox
from kerberos.fixes.plan import build_plan
from kerberos.flow import EXIT_OK
from kerberos.panel import schema
from kerberos.panel.xui_fake import raw_inbound
from kerberos.panel.xui_model import inbound, snapshot
from kerberos.report.areas import check_short
from kerberos.report.view import fill


# -- which value gets firefox ----------------------------------------------------------------
@pytest.mark.parametrize("value, wanted", [
    ("", True), (None, True), ("  ", True),
    ("chrome", True), ("Chrome", True), ("hellochrome_131", True), ("chrome_120", True),
    ("firefox", False), ("safari", False), ("ios", False), ("android", False),
    ("edge", False), ("360", False), ("qq", False), ("random", False), ("randomized", False),
])  # fmt: skip
def test_none_and_chromes_get_firefox_any_other_choice_stays(value, wanted):
    assert wants_firefox(value) is wanted


@given(st.sampled_from(["chrome", "Chrome", "CHROME", "hellochrome", " chrome"]),
       st.text(alphabet="_0123456789abcdefghijklmnopqrstuvwxyz", max_size=12))  # fmt: skip
def test_every_spelling_of_chrome_gets_firefox(prefix, suffix):
    assert wants_firefox(prefix + suffix)


@given(st.text(max_size=20).filter(lambda s: s.strip() and "chrome" not in s.lower()))
def test_any_other_choice_stays(value):
    assert not wants_firefox(value)


@given(st.one_of(st.none(), st.text(max_size=20)))
def test_once_written_firefox_wants_nothing_more(value):
    after = FIREFOX if wants_firefox(value) else value
    assert not wants_firefox(after), "a second run changes nothing"


# -- Remnawave: hosts --------------------------------------------------------------------------
def host_of(panel, remark):
    return next(h for h in panel.hosts if h["remark"] == remark)


def chrome_fleet():
    """The demo fleet, with Chrome's fingerprint on the host «DE Reality»; «NL Reality» has
    none, the other hosts firefox."""
    panel = build_panel()
    host_of(panel, "DE Reality")["fingerprint"] = "chrome"
    return panel, {n.name: n for n in build_nodes()}


def fingerprint_findings(findings):
    return {f["evidence"]["host"]: f for f in findings if f["checkId"] == "host.fingerprint"}


def test_a_host_with_chromes_fingerprint_is_found_and_its_row_marked():
    findings, plan, _names = checked(*chrome_fleet())
    found = fingerprint_findings(findings)
    assert not found["DE Reality"]["ok"] and found["DE Reality"]["evidence"]["chrome"]
    assert not found["NL Reality"]["ok"] and "chrome" not in found["NL Reality"]["evidence"]
    assert found["FI Reality"]["ok"], "firefox is what KERBEROS gives"
    rows = {i.params["remark"]: i for i in plan if i.fix_id == "host.fingerprint"}
    assert rows["DE Reality"].selected, "Chrome's: marked whatever the low risk"
    assert not rows["NL Reality"].selected, "none: a low risk is not marked, as before"


def test_a_host_with_a_choice_of_its_own_is_no_finding():
    panel, nodes = chrome_fleet()
    host_of(panel, "DE Reality")["fingerprint"] = "safari"
    found = fingerprint_findings(checked(panel, nodes)[0])
    assert found["DE Reality"]["ok"]


def test_chromes_fingerprint_says_so():
    evidence = {"host": "DE Reality", "chrome": True}
    assert fill("check.host.fingerprint.title", evidence) == t(
        "check.host.fingerprint.title.chrome", host="DE Reality")  # fmt: skip
    assert fill("check.host.fingerprint.threat", evidence) == t(
        "check.host.fingerprint.threat.chrome")  # fmt: skip
    for check_id in ("host.fingerprint", "xui.fingerprint"):
        assert check_short(check_id, "", {"chrome": True}) == t(f"check.{check_id}.short.chrome")
        assert check_short(check_id, "", {}) == t(f"check.{check_id}.short")


def test_the_fix_writes_firefox_and_rollback_puts_chrome_back():
    panel, nodes = chrome_fleet()
    app, _term, code, panel, nodes = run_fix(APPLY, panel=panel, nodes=nodes)
    assert code == EXIT_OK
    assert host_of(panel, "DE Reality")["fingerprint"] == FIREFOX
    assert host_of(panel, "NL Reality")["fingerprint"] == "", "not marked: left as it was"
    run = last_run(app)
    [change_] = [c for c in run["changes"] if c["fixId"] == "host.fingerprint"]
    assert change_["state"] == "applied"
    assert change_["details"] == {"previous": "chrome", "written": FIREFOX}
    after = fingerprint_findings(run["findingsAfter"])
    assert after["DE Reality"]["ok"]
    _findings, plan, _names = checked(panel, nodes)
    assert not [i for i in plan if i.fix_id == "host.fingerprint"
                and i.params["remark"] == "DE Reality"], "a second run plans nothing"  # fmt: skip
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert host_of(panel, "DE Reality")["fingerprint"] == "chrome"


@pytest.mark.parametrize("source, copied", [
    ("chrome", FIREFOX), ("hellochrome_131", FIREFOX), ("", FIREFOX),
    ("firefox", "firefox"), ("safari", "safari"),
])  # fmt: skip
def test_a_copy_of_self_steal_takes_firefox_for_chromes_and_none(source, copied):
    raw = {"uuid": "h-1", "viewPosition": 3, "remark": "DE Reality", "address": "198.51.100.20",
           "port": 443, "path": "", "sni": "www.example.net", "fingerprint": source,
           "isDisabled": False, "isHidden": False, "overrideSniFromAddress": False,
           "tags": [], "xhttpExtraParams": None, "xrayJsonTemplateUuid": None,
           "inbound": {"configProfileUuid": "p", "configProfileInboundUuid": "i"}}  # fmt: skip
    assert copy_fields(schema.host(raw, "tags"), "de-1.example.com")["fingerprint"] == copied


def test_a_new_host_of_kerberos_has_firefox():
    host = fresh_host("🇩🇪 de-1", "198.51.100.20", 443, "de-1.example.com", "p", "i")
    assert host["fingerprint"] == FIREFOX


# -- 3x-ui: inbounds of this server -----------------------------------------------------------
def fingerprint_row(data):
    [row] = [i for i in build_plan(run_checks(data), data, None, {})
             if i.fix_id == "xui.fingerprint"]  # fmt: skip
    return row


def test_an_inbound_with_chromes_fingerprint_is_found_and_its_row_marked():
    data = xui_data([raw_inbound(1, 443, "vless", tls_stream("chrome"))])
    [found] = [f for f in run_checks(data) if f["checkId"] == "xui.fingerprint"]
    assert not found["ok"]
    assert found["evidence"] == {"inbounds": ["inbound-443"], "chrome": True}
    assert fill("check.xui.fingerprint.title", found["evidence"]) == t(
        "check.xui.fingerprint.title.chrome", inbounds="inbound-443")  # fmt: skip
    row = fingerprint_row(data)
    assert row.selected and row.params == {"inbounds": ["inbound-443"], "chrome": True}


def test_an_inbound_with_none_keeps_the_default_of_a_low_risk():
    data = xui_data([raw_inbound(1, 443, "vless", tls_stream())])
    row = fingerprint_row(data)
    assert not row.selected and "chrome" not in row.params


def chrome_main(app):
    panel = app.env.xui_transport
    panel.inbound(1)["streamSettings"]["realitySettings"]["settings"]["fingerprint"] = "chrome"
    return panel


def test_one_button_gives_every_link_firefox_and_rollback_takes_it_back():
    app, _term = xui_app(ONE_BUTTON)
    panel = chrome_main(app)
    before = {i: copy.deepcopy(panel.stream(i)) for i in (1, XHTTP)}
    assert app.run("fix") == EXIT_OK
    assert panel.link(1)["fp"] == FIREFOX, "Chrome's: the one button takes it"
    assert panel.link(XHTTP)["fp"] == FIREFOX, "the same row: the inbound with none as well"
    run = last_run(app)
    [fp] = [c for c in run["changes"] if c["fixId"] == "xui.fingerprint"]
    assert fp["state"] == "applied" and set(fp["details"]["written"].values()) == {FIREFOX}
    after = {f["checkId"]: f for f in run["findingsAfter"]}
    assert after["xui.fingerprint"]["ok"]
    app.env.terminal.feed(*XUI_ROLLBACK, "x")
    assert app.run("rollback") == EXIT_OK
    assert {i: panel.stream(i) for i in (1, XHTTP)} == before


# -- 3x-ui: the reserve of the balancer -------------------------------------------------------
def reserve_panel(spare="chrome"):
    """The demo 3x-ui with a second server, its inbound in a balancer with the main."""
    panel = with_node(build_xui())
    panel.inbound(SPARE)["streamSettings"]["realitySettings"]["settings"]["fingerprint"] = spare
    client = signed_in(panel)
    client.create_balancer(xui_reserve.balancer_fields([1], SPARE))
    return panel, client


def reserve_data(client):
    reserve = client.reserve_summary(client.inbounds(), {"writable": True})
    info = {**INFO, "csrf": True, "reserve": reserve}
    snap = snapshot("3.11.0", client.inbounds(), XUI_IP, "vpn-1", info)
    node = NodeData(node=snap.nodes[0], access="ok", ipv4=XUI_IP, facts=base_facts(XUI_IP))
    return CheckInput(snapshot=snap, nodes=[node])


def test_the_reserve_of_the_balancer_is_found_with_this_server():
    _panel, client = reserve_panel()
    data = reserve_data(client)
    [site] = data.snapshot.panel_info["reserve"]["sites"]
    assert site["fingerprint"] == "chrome"
    [found] = [f for f in run_checks(data) if f["checkId"] == "xui.fingerprint"]
    assert not found["ok"] and found["evidence"]["chrome"]
    assert found["evidence"]["inbounds"] == ["inbound-2083", "n1-inbound-443"]
    row = fingerprint_row(data)
    assert row.selected and "n1-inbound-443" in row.params["inbounds"]


def test_a_reserve_with_firefox_or_out_of_any_balancer_is_no_finding():
    _panel, client = reserve_panel(spare="firefox")
    [found] = [f for f in run_checks(reserve_data(client)) if f["checkId"] == "xui.fingerprint"]
    assert "n1-inbound-443" not in found["evidence"].get("inbounds", [])
    panel, client = reserve_panel()
    panel.balancers.clear()
    [found] = [f for f in run_checks(reserve_data(client)) if f["checkId"] == "xui.fingerprint"]
    assert "n1-inbound-443" not in found["evidence"].get("inbounds", []), "no reserve of ours"


def test_the_reserve_takes_firefox_through_this_panel_and_gives_chrome_back(tmp_path):
    panel, client = reserve_panel()
    fp = change("xui.fingerprint", ["inbound-2083", "n1-inbound-443"])
    write(client, fp, tmp_path)
    assert panel.link(SPARE)["fp"] == FIREFOX and panel.link(XHTTP)["fp"] == FIREFOX
    written = {str(XHTTP): "inbound-2083", str(SPARE): "n1-inbound-443"}
    assert fp["details"]["inbounds"] == written
    assert panel.inbound(SPARE)["nodeId"] == 1, "the panel keeps it on its node"
    assert xui_inbounds.matches(client, fp)
    assert "DEMO_KEY" not in json.dumps(fp["details"]), "the Reality key stays in the snapshot"
    sent = len(panel.mutations)
    again = change("xui.fingerprint", ["inbound-2083", "n1-inbound-443"])
    write(client, again, tmp_path)
    assert len(panel.mutations) == sent, "a second run writes nothing"
    assert xui_inbounds.undo(client, fp) is None
    assert panel.link(SPARE)["fp"] == "chrome"


def test_a_new_reserve_inbound_takes_firefox_not_the_mains_chrome():
    main = reality_stream()
    keys = {"publicKey": "PUBLIC", "privateKey": "PRIVATE"}
    for fingerprint, made in (("chrome", FIREFOX), ("", FIREFOX), ("safari", "safari")):
        main["realitySettings"]["settings"]["fingerprint"] = fingerprint
        source = inbound(raw_inbound(1, 443, "vless", main))
        item = xui_reserve.new_inbound(source, 1, 443, keys, "mp4.example.com",
                                       "203.0.113.60:8445", ["ab", "cd"])  # fmt: skip
        stream = item["streamSettings"]
        stream = json.loads(stream) if isinstance(stream, str) else stream
        assert stream["realitySettings"]["settings"]["fingerprint"] == made
