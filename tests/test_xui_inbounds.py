"""K34: the client fingerprint and the XHTTP padding of 3x-ui inbounds, as KERBEROS sets
them for the hosts and profiles of Remnawave (tech.md §7.6 «Отпечаток и паддинг», §10.2).
"""

import copy
import json
import os
import random
import re
import stat
from datetime import timedelta

import pytest
from helpers import flat, make_app, typed
from hypothesis import given
from hypothesis import strategies as st

from kerberos.checks import CheckInput, NodeData, run_checks
from kerberos.clock import FakeClock
from kerberos.copy import t
from kerberos.demo.nodes import base_facts
from kerberos.demo.xui import XUI_DOMAIN, XUI_IP, reality_stream, xhttp_stream
from kerberos.fixes import xhttp, xui_inbounds
from kerberos.fixes.hosts import FINGERPRINTS
from kerberos.fixes.journal import RunStore
from kerberos.fixes.plan import build_plan
from kerberos.flow import EXIT_OK, EXIT_PARTIAL, EXIT_ROLLBACK_FAILED
from kerberos.host import CommandResult
from kerberos.panel import xui_model
from kerberos.panel.discover import XUI_BIN, XUI_DB
from kerberos.panel.errors import PanelError
from kerberos.panel.fake import ContractError
from kerberos.panel.xui import XuiClient
from kerberos.panel.xui_fake import FakeXui, check_stream, raw_inbound
from kerberos.panel.xui_model import PADDING_FIELDS, inbound, padding_state, snapshot
from kerberos.report.view import action
from kerberos.screens.fix import warning_of
from kerberos.state import State

CHOOSE = ["down", "enter"]  # 3x-ui is the second panel of the demo server
LOGIN = typed("admin") + ["enter"] + typed("pw") + ["enter"]
TO_START = CHOOSE + LOGIN + ["enter"]  # the summary of S4, then the start screen (K32)
TO_START += ["esc", "esc"]  # K37: it asks the domain, then the reserve: none
PANEL = ["enter"]  # S8: the person logged in at the panel's new link
ONE_BUTTON = TO_START + ["enter"] + PANEL + ["enter"]
# S7 by Esc: `a` marks the fingerprint too (a low risk is not marked by default), consent.
EVERYTHING = TO_START + ["esc", "a", "enter", "enter"] + PANEL + ["enter"]
ROLLBACK = ["enter", "enter", "enter"] + LOGIN  # the run, its changes, consent, sign-in
CHECK = CHOOSE + LOGIN + ["enter", "enter", "enter"]  # S4 explains, S4 summary, S6
XHTTP, XHTTP_TAG = 4, "inbound-2083"  # the XHTTP inbound of the demo server
DOMAIN = ["d"] + list(XUI_DOMAIN) + ["enter"]


def xui_app(keys, height=44):
    return make_app(keys, panel_kind=None, height=height)


def last_run(app):
    return RunStore(app.env.state, app.env.clock).runs()[0]


def change_of(run, fix_id):
    return next(c for c in run["changes"] if c["fixId"] == fix_id)


def padding(stream):
    return xhttp.padding_of(stream.get("xhttpSettings"))


def private(path):
    return stat.S_IMODE(os.stat(path).st_mode) == 0o600


# -- what a link carries (§7.6), pure ----------------------------------------------------
def tls_stream(fp="", **extra):
    stream = {"network": "tcp", "security": "tls",
              "tlsSettings": {"serverName": "", "settings": {"fingerprint": fp}}}  # fmt: skip
    stream.update(extra)
    return stream


@pytest.mark.parametrize("protocol, listen, stream, needs", [
    ("vless", "", tls_stream(), True),
    ("vless", "", tls_stream("chrome"), False),
    ("trojan", "", tls_stream(), True),
    ("vless", "", {**reality_stream(), "realitySettings": {"settings": {}}}, True),
    ("vless", "", reality_stream(), False),
    ("hysteria", "", tls_stream(), False),  # QUIC: no uTLS fingerprint at all
    ("vless", "127.0.0.1", tls_stream(), False),  # shows the security of its front
    ("vless", "@xhttp.sock", tls_stream(), False),
    ("vless", "", {"network": "tcp", "security": "none"}, False),
    ("socks", "", tls_stream(), False),
    ("vless", "", tls_stream(externalProxy=[{"dest": "cdn.example.com", "fingerprint": "edge"}]),
     False),
    ("vless", "", tls_stream(externalProxy=[{"dest": "cdn.example.com"}]), True),
])  # fmt: skip
def test_which_links_lack_a_fingerprint(protocol, listen, stream, needs):
    assert xui_model.needs_fingerprint(protocol, listen, stream) is needs


def xhttp_settings(**fields):
    return {"network": "xhttp", "security": "none", "xhttpSettings": {"path": "/x", **fields}}


@pytest.mark.parametrize("stream, state", [
    (xhttp_settings(), "none"),
    (xhttp_stream(), "none"),  # the form's own 100-1000 is no padding of the inbound's own
    (xhttp_settings(xPaddingBytes=0), "none"),
    (xhttp_settings(xPaddingBytes="200-900"), "own"),
    (xhttp_settings(xPaddingBytes="100-1000", xPaddingObfsMode=True), "own"),
    (xhttp_settings(xPaddingKey="abcdef"), "manual"),  # set in part
    (xhttp_settings(xPaddingMethod="tokenish", xPaddingObfsMode=False), "manual"),
    (xhttp_settings(extra={"xPaddingBytes": "200-900"}), "manual"),  # v3.12 reads only extra
    (xhttp_settings(extra=None), "manual"),
    ({"network": "tcp", "security": "none"}, ""),
])  # fmt: skip
def test_what_counts_as_padding_of_its_own(stream, state):
    assert padding_state(stream) == state


@pytest.mark.parametrize("version, csrf, carries", [
    ("3.0.0", None, True), ("3.12.0", False, True), ("v3.4.1", None, True),
    ("2.8.11", True, False), ("2.6.7", None, False), ("?", True, True), ("?", False, False),
])  # fmt: skip
def test_links_carry_padding_from_v3(version, csrf, carries):
    assert xui_model.padding_in_links(version, csrf) is carries


# -- the fake keeps to 3x-ui ---------------------------------------------------------------
def test_the_fake_builds_links_as_3xui_does():
    panel = FakeXui()
    stream = xhttp_stream()
    stream["xhttpSettings"].update(xPaddingBytes="80-900", xPaddingObfsMode=True,
                                   xPaddingKey="abcdefg", xPaddingHeader="")  # fmt: skip
    panel.inbounds = [raw_inbound(1, 443, "vless", reality_stream()),
                      raw_inbound(2, 2083, "vless", stream)]  # fmt: skip
    assert panel.link(1) == {"fp": "chrome", "extra": {}}
    assert panel.link(2) == {"fp": "", "extra": {"xPaddingBytes": "80-900",
                                                 "xPaddingObfsMode": True,
                                                 "xPaddingKey": "abcdefg"}}  # fmt: skip
    panel.release = (2, 8)
    assert panel.link(2)["extra"] == {}, "v2 links carry no padding"


@pytest.mark.parametrize("bad", [
    tls_stream("chrom"),
    xhttp_settings(xPaddingBytes="lots"),
    xhttp_settings(xPaddingBytes="900-100"),
    xhttp_settings(xPaddingObfsMode="true"),
    xhttp_settings(xPaddingPlacement="body"),
    xhttp_settings(xPaddingMethod="zeros"),
])  # fmt: skip
def test_the_fake_refuses_what_xray_refuses(bad):
    with pytest.raises(ContractError):
        check_stream(bad)
    good = xui_inbounds.with_value(xui_inbounds.PADDING, xhttp_stream(),
                                   xhttp.padding_fields(random.Random(1)))  # fmt: skip
    check_stream(good)


# -- checks and plan -----------------------------------------------------------------------
INFO = {"port": 2053, "secretPath": True, "tls": True, "listen": "", "subPort": 2096,
        "twoFactor": True, "subDomain": "", "db": XUI_DB, "dbFolder": "", "envPort": False,
        "routing": None}  # fmt: skip


def xui_data(raws, version="3.12.0", csrf=True):
    snap = snapshot(version, [inbound(r) for r in raws], XUI_IP, "vpn-1",
                    {**INFO, "csrf": csrf})  # fmt: skip
    node = NodeData(node=snap.nodes[0], access="ok", ipv4=XUI_IP, facts=base_facts(XUI_IP))
    return CheckInput(snapshot=snap, nodes=[node])


def found(data, check_id):
    return [f for f in run_checks(data) if f["checkId"] == check_id]


def test_findings_name_the_inbounds_and_the_plan_takes_them():
    plain = xhttp_settings()
    data = xui_data([raw_inbound(1, 443, "vless", tls_stream()),
                     raw_inbound(2, 2083, "vless", plain),
                     raw_inbound(3, 2087, "vless", tls_stream(), enable=False)])  # fmt: skip
    [fp] = found(data, "xui.fingerprint")
    assert (fp["ok"], fp["target"], fp["fixId"]) == (False, "panel", "xui.fingerprint")
    assert fp["evidence"] == {"inbounds": ["inbound-443"]}, "a switched off inbound is no one's"
    [pad] = found(data, "xui.padding")
    assert (pad["ok"], pad["risk"]) == (False, "medium")
    assert pad["evidence"] == {"inbounds": ["inbound-2083"]}
    items = {i.fix_id: i for i in build_plan(run_checks(data), data, None, {}, random.Random(1))}
    assert items["xui.fingerprint"].params == {"inbounds": ["inbound-443"]}
    assert items["xui.padding"].params == {"inbounds": ["inbound-2083"]}
    assert items["xui.padding"].selected, "a medium risk is marked by default"
    assert not items["xui.fingerprint"].selected, "a low one is not, as host.fingerprint"
    assert warning_of(items["xui.padding"], "3x-ui") == t("fix.padding.warning")


def test_fingerprint_and_padding_of_their_own_pass():
    stream = tls_stream("firefox", network="xhttp", xhttpSettings={"xPaddingBytes": "90-800"})
    [fp], [pad] = (found(xui_data([raw_inbound(1, 443, "vless", stream)]), c)
                   for c in ("xui.fingerprint", "xui.padding"))  # fmt: skip
    assert fp["ok"] and pad["ok"]
    assert found(xui_data([raw_inbound(1, 80, "vless", {"security": "none"})]),
                 "xui.fingerprint") == [], "no Reality or TLS: nothing to judge"  # fmt: skip


def test_padding_set_in_part_is_manual_and_stays_after_the_fix():
    partial = xhttp_settings(xPaddingKey="abcdef")
    data = xui_data([raw_inbound(1, 2083, "vless", xhttp_settings()),
                     raw_inbound(2, 2087, "vless", partial)])  # fmt: skip
    [pad] = found(data, "xui.padding")
    assert pad["fixId"] == "xui.padding"
    assert pad["evidence"] == {"inbounds": ["inbound-2083"], "manual": ["inbound-2087"]}
    alone = found(xui_data([raw_inbound(2, 2087, "vless", partial)]), "xui.padding")[0]
    assert (alone["ok"], alone["fixId"]) == (False, None)
    assert action(alone)[0] == t("action.manual", how=t("check.xui.padding.manual"))


@pytest.mark.parametrize("version, csrf", [("2.8.11", None), ("?", False)])
def test_before_v3_the_padding_is_manual(version, csrf):
    data = xui_data([raw_inbound(1, 2083, "vless", xhttp_settings())], version, csrf)
    [pad] = found(data, "xui.padding")
    assert (pad["ok"], pad["fixId"], pad["evidence"]["version"]) == (False, None, "2")
    items = build_plan(run_checks(data), data, None, {}, random.Random(1))
    assert not any(i.fix_id == "xui.padding" for i in items)


def test_remnawave_has_neither_check():
    from demo_input import demo_input

    _env, data = demo_input()
    assert not {f["checkId"] for f in run_checks(data)} & {"xui.fingerprint", "xui.padding"}


# -- the change, against the fake panel -----------------------------------------------------
class Clock:
    def sleep(self, _seconds):
        pass


def signed_in(panel):
    client = XuiClient("http://127.0.0.1:2053/", panel, Clock())
    client.login("admin", "admin-password")
    return client


def change(fix_id, tags):
    return {"changeId": "0123456789abcdef", "fixId": fix_id, "target": "panel",
            "params": {"inbounds": list(tags)}, "before": None, "details": {}}  # fmt: skip


def write(client, item, tmp_path, address=XUI_IP, seed=1):
    store = RunStore(State(tmp_path), FakeClock())
    xui_inbounds.write(client, item, store, "run-1", lambda: None, address=address,
                       rng=random.Random(seed))  # fmt: skip


@pytest.mark.parametrize("version", [2, 3])
def test_write_read_back_and_write_again_changes_nothing(tmp_path, version):
    panel = FakeXui(version=version)
    reality = reality_stream()
    reality["realitySettings"]["settings"]["fingerprint"] = ""
    panel.inbounds = [raw_inbound(1, 443, "vless", reality),
                      raw_inbound(4, 2083, "vless", xhttp_stream())]  # fmt: skip
    client = signed_in(panel)
    fp = change("xui.fingerprint", ["inbound-443", "inbound-2083"])
    write(client, fp, tmp_path)
    assert xui_inbounds.matches(client, fp)
    assert panel.link(1)["fp"] == xui_inbounds.fingerprint_for(XUI_IP, "inbound-443")
    assert panel.link(4)["fp"] == xui_inbounds.fingerprint_for(XUI_IP, "inbound-2083")
    assert panel.stream(1)["realitySettings"]["privateKey"] == "DEMO_KEY_XUI"
    assert set(fp["details"]["written"].values()) <= set(FINGERPRINTS)
    assert private(fp["before"]), "the old streams hold the Reality key: 0600"
    assert "DEMO_KEY_XUI" in open(fp["before"], encoding="utf-8").read()
    assert "DEMO_KEY_XUI" not in json.dumps(fp["details"])
    sent = len(panel.mutations)
    again = change("xui.fingerprint", ["inbound-443", "inbound-2083"])
    write(client, again, tmp_path)
    assert len(panel.mutations) == sent and again["details"] == {"inbounds": {}}, "idempotent"
    assert xui_inbounds.undo(client, fp) is None
    assert panel.stream(1) == reality and panel.stream(4) == xhttp_stream()
    assert xui_inbounds.undo(client, fp) is None and len(panel.mutations) == sent + 2


def test_padding_goes_to_the_server_and_every_link(tmp_path):
    panel = FakeXui()
    panel.inbounds = [raw_inbound(4, 2083, "vless", xhttp_stream()),
                      raw_inbound(5, 2087, "vless", xhttp_settings())]  # fmt: skip
    client = signed_in(panel)
    pad = change("xui.padding", ["inbound-2083", "inbound-2087"])
    write(client, pad, tmp_path)
    assert xui_inbounds.matches(client, pad)
    written = json.load(open(pad["details"]["writtenPath"], encoding="utf-8"))
    assert private(pad["details"]["writtenPath"]) and "writtenPath" in pad["details"]
    for ident in (4, 5):
        fields = padding(panel.stream(ident))
        assert fields == written[str(ident)] and set(fields) == set(PADDING_FIELDS)
        assert panel.link(ident)["extra"] == fields, "the link carries what the server reads"
        assert panel.stream(ident)["xhttpSettings"]["path"] in ("/xh", "/x")
    assert written["4"] != written["5"], "each inbound its own"
    assert written["4"]["xPaddingKey"] not in json.dumps(pad["details"])
    assert xui_inbounds.undo(client, pad) is None
    assert panel.stream(4) == xhttp_stream() and panel.stream(5) == xhttp_settings()


def test_a_value_edited_since_is_asked_about(tmp_path):
    panel = FakeXui()
    panel.inbounds = [raw_inbound(4, 2083, "vless", xhttp_stream())]
    client = signed_in(panel)
    pad = change("xui.padding", ["inbound-2083"])
    write(client, pad, tmp_path)
    edited = panel.stream(4)
    edited["xhttpSettings"]["xPaddingBytes"] = "300-900"
    client.update_inbound(4, edited)
    asked = []
    assert xui_inbounds.undo(client, pad, ask=lambda d: asked.append(d) or False) == (
        "changed_in_panel")  # fmt: skip
    assert "300-900" in asked[0] and panel.stream(4) == edited, "nothing is overwritten"
    assert xui_inbounds.undo(client, pad, ask=lambda _d: True) is None
    assert panel.stream(4) == xhttp_stream(), "agreed: the padding goes, as before KERBEROS"


def test_a_failed_write_leaves_what_landed_for_the_undo(tmp_path):
    panel = FakeXui()
    panel.inbounds = [raw_inbound(4, 2083, "vless", xhttp_stream()),
                      raw_inbound(5, 2087, "vless", xhttp_settings())]  # fmt: skip
    client = signed_in(panel)
    panel.fail("POST", "panel/api/inbounds/update/5", 500)
    pad = change("xui.padding", ["inbound-2083", "inbound-2087"])
    with pytest.raises(PanelError):  # it goes up to PanelFixes, which undoes the change
        write(client, pad, tmp_path)
    assert padding(panel.stream(4)) != padding(xhttp_stream()), "the first one landed"
    assert xui_inbounds.undo(client, pad) is None
    assert panel.stream(4) == xhttp_stream() and panel.stream(5) == xhttp_settings()


def test_an_inbound_not_in_the_plan_is_left_alone(tmp_path):
    panel = FakeXui()
    panel.inbounds = [raw_inbound(4, 2083, "vless", xhttp_stream()),
                      raw_inbound(5, 2087, "vless", xhttp_settings())]  # fmt: skip
    client = signed_in(panel)
    write(client, change("xui.padding", ["inbound-2083"]), tmp_path)
    assert panel.stream(5) == xhttp_settings(), "added after the consent: not in it"


# -- properties ----------------------------------------------------------------------------
@given(st.integers(0, 2**32))
def test_generated_padding_is_always_in_range(seed):
    fields = xui_inbounds.padding_fields(random.Random(seed))
    low, high = (int(x) for x in fields["xPaddingBytes"].split("-"))
    assert 64 <= low <= 256 and 768 <= high <= 1536
    assert re.fullmatch(r"[a-z]{6,10}", fields["xPaddingKey"])
    assert re.fullmatch(r"X-[A-Z][a-z]+-[A-Z][a-z]{3}", fields["xPaddingHeader"])
    assert (fields["xPaddingObfsMode"], fields["xPaddingPlacement"],
            fields["xPaddingMethod"]) == (True, "queryInHeader", "tokenish")  # fmt: skip
    check_stream(xui_inbounds.with_value(xui_inbounds.PADDING, xhttp_settings(), fields))


ADDRESSES = st.sampled_from(["203.0.113.50", "198.51.100.7", "192.0.2.1"])
TAGS = st.from_regex(r"inbound-[0-9]{2,5}(-[a-z]{2,5})?", fullmatch=True)


@given(ADDRESSES, TAGS)
def test_an_inbound_gets_the_same_fingerprint_every_time(address, tag):
    first = xui_inbounds.fingerprint_for(address, tag)
    assert first in FINGERPRINTS and first == xui_inbounds.fingerprint_for(address, tag)


def test_one_tag_on_many_servers_gets_both_fingerprints():
    servers = [f"203.0.113.{i}" for i in range(1, 40)]
    assert {xui_inbounds.fingerprint_for(s, "inbound-443") for s in servers} == set(FINGERPRINTS)


SETTINGS = st.one_of(st.none(), st.fixed_dictionaries({}, optional={
    "fingerprint": st.sampled_from(["", "chrome", "ios"]),
    "publicKey": st.just("DEMO_PUBLIC")}))  # fmt: skip


@st.composite
def secured_streams(draw):
    security = draw(st.sampled_from(["reality", "tls"]))
    block = {"serverNames": ["a.example.com"]} if security == "reality" else {"serverName": ""}
    settings = draw(SETTINGS)
    if settings is not None:
        block["settings"] = settings
    return {"network": "tcp", "security": security, f"{security}Settings": block}


PADDING_VALUES = st.fixed_dictionaries({}, optional={
    "xPaddingBytes": st.sampled_from(["", "100-1000", "0"]), "xPaddingObfsMode": st.just(False),
    "xPaddingKey": st.just(""), "xPaddingMethod": st.just(""),
    "path": st.just("/x"), "mode": st.sampled_from(["auto", "packet-up"])})  # fmt: skip


@given(secured_streams(), st.sampled_from(FINGERPRINTS))
def test_the_fingerprint_goes_back_exactly(stream, fp):
    written = xui_inbounds.with_value(xui_inbounds.FINGERPRINT, stream, fp)
    assert xui_inbounds.part(xui_inbounds.FINGERPRINT, written) == fp
    assert xui_inbounds.restored(xui_inbounds.FINGERPRINT, written, stream) == stream
    assert xui_inbounds.comparable(written) == xui_inbounds.comparable(stream)


@given(PADDING_VALUES, st.integers(0, 2**32))
def test_the_padding_goes_back_exactly(settings, seed):
    stream = {"network": "xhttp", "security": "none", "xhttpSettings": settings}
    fields = xui_inbounds.padding_fields(random.Random(seed))
    written = xui_inbounds.with_value(xui_inbounds.PADDING, stream, fields)
    assert xui_inbounds.part(xui_inbounds.PADDING, written) == fields
    assert xui_inbounds.restored(xui_inbounds.PADDING, written, stream) == stream
    assert padding_state(written) == "own" and padding_state(stream) == "none"


SCALARS = st.none() | st.booleans() | st.integers() | st.text(max_size=5)
JSON = st.recursive(SCALARS, lambda inner: st.lists(inner, max_size=3)
                    | st.dictionaries(st.text(max_size=8), inner, max_size=3),
                    max_leaves=12)  # fmt: skip
KEYS = st.sampled_from(["security", "network", "realitySettings", "tlsSettings",
                        "xhttpSettings", "externalProxy", "settings", "fingerprint",
                        *PADDING_FIELDS])  # fmt: skip


@given(st.dictionaries(KEYS, JSON, max_size=6), st.text(max_size=12))
def test_any_stream_is_judged_without_an_error(stream, listen):
    assert padding_state(stream) in ("", "none", "own", "manual")
    assert xui_model.needs_fingerprint("vless", listen, stream) in (True, False)


# -- the whole flow on the 3x-ui demo -------------------------------------------------------
def test_one_button_pads_the_xhttp_inbound_and_its_links():
    app, term = xui_app(ONE_BUTTON)
    assert app.run("fix") == EXIT_OK
    panel = app.env.xui_transport
    fields = padding(panel.stream(XHTTP))
    low, high = (int(x) for x in fields["xPaddingBytes"].split("-"))
    assert 64 <= low <= 256 and 768 <= high <= 1536 and fields["xPaddingObfsMode"] is True
    assert panel.link(XHTTP)["extra"] == fields
    assert panel.stream(XHTTP)["xhttpSettings"]["path"] == "/xh"
    assert panel.link(XHTTP)["fp"] == "", "the fingerprint waits for its mark"
    run = last_run(app)
    pad = change_of(run, "xui.padding")
    assert pad["state"] == "applied" and pad["details"]["inbounds"] == {str(XHTTP): XHTTP_TAG}
    assert fields["xPaddingKey"] not in json.dumps(run), "the padding stays out of run.json"
    assert private(pad["before"]) and private(pad["details"]["writtenPath"])
    after = {f["checkId"]: f for f in run["findingsAfter"]}
    assert after["xui.padding"]["ok"] and not after["xui.fingerprint"]["ok"]


def test_the_padding_warning_is_on_the_start_screen():
    app, term = xui_app(TO_START + ["space", "q", "enter"])
    app.run("fix")
    start = [f for f in term.frames if f.startswith(f"/// kerberos  {t('start.title')}")]
    assert t("fix.padding.warning")[:60] in flat(start[-1])


def test_marked_in_the_plan_the_fingerprint_reaches_every_link():
    app, term = xui_app(EVERYTHING)
    reality = app.env.xui_transport.inbound(1)["streamSettings"]["realitySettings"]
    reality["settings"]["fingerprint"] = ""
    assert app.run("fix") == EXIT_OK
    assert any(t("fix.padding.warning")[:60] in flat(f) for f in term.frames
               if t("consent.title") in f), "the consent says it"  # fmt: skip
    panel = app.env.xui_transport
    assert panel.link(1)["fp"] == xui_inbounds.fingerprint_for(XUI_IP, "inbound-443")
    assert panel.link(XHTTP)["fp"] == xui_inbounds.fingerprint_for(XUI_IP, XHTTP_TAG)
    run = last_run(app)
    fp = change_of(run, "xui.fingerprint")
    assert fp["state"] == "applied" and set(fp["details"]["written"]) == {"1", str(XHTTP)}
    assert "DEMO_KEY_XUI" not in json.dumps(run), "the Reality key stays in the 0600 snapshot"
    assert "DEMO_KEY_XUI" in open(fp["before"], encoding="utf-8").read()


def test_rollback_puts_the_inbounds_back_exactly():
    app, _term = xui_app(EVERYTHING)
    panel = app.env.xui_transport
    before = {i: copy.deepcopy(panel.stream(i)) for i in (1, XHTTP)}
    app.run("fix")
    app.env.terminal.feed(*ROLLBACK, "x")
    assert app.run("rollback") == EXIT_OK
    assert {i: panel.stream(i) for i in (1, XHTTP)} == before


@pytest.mark.parametrize("answer, code, kept", [
    ("enter", EXIT_OK, False),
    ("esc", EXIT_ROLLBACK_FAILED, True),
])  # fmt: skip
def test_rollback_asks_about_padding_edited_since(answer, code, kept):
    app, term = xui_app(ONE_BUTTON)
    app.run("fix")
    panel = app.env.xui_transport
    panel.inbound(XHTTP)["streamSettings"]["xhttpSettings"]["xPaddingBytes"] = "300-900"
    app.env.terminal.feed(*ROLLBACK, "esc", answer, "x")  # leave the diff, answer, close
    assert app.run("rollback") == code
    settings = panel.stream(XHTTP)["xhttpSettings"]
    assert (settings["xPaddingBytes"] == "300-900") is kept
    if not kept:
        assert padding(panel.stream(XHTTP)) == padding(xhttp_stream())


def test_a_panel_error_takes_the_padding_back():
    app, term = xui_app(ONE_BUTTON)
    app.env.xui_transport.fail("POST", f"panel/api/inbounds/update/{XHTTP}", 500)
    assert app.run("fix") == EXIT_PARTIAL
    pad = change_of(last_run(app), "xui.padding")
    assert (pad["state"], pad["error"]) == ("rolled_back", "server_error")
    assert app.env.xui_transport.stream(XHTTP) == xhttp_stream()


def test_a_panel_that_does_not_keep_the_padding_fails_the_recheck():
    app, term = xui_app(ONE_BUTTON)
    panel = app.env.xui_transport
    real = panel._update

    def ignoring(ident, data):  # a panel that keeps its own padding, whatever it is sent
        stream = json.loads(data["streamSettings"])
        settings, old = stream.get("xhttpSettings") or {}, panel.stream(ident)["xhttpSettings"]
        for key in PADDING_FIELDS:
            settings.pop(key, None)
            if key in old:
                settings[key] = old[key]
        return real(ident, {**data, "streamSettings": json.dumps(stream)})

    panel._update = ignoring
    assert app.run("fix") == EXIT_PARTIAL
    pad = change_of(last_run(app), "xui.padding")
    assert (pad["state"], pad["error"]) == ("rolled_back", "recheck_failed")
    assert panel.stream(XHTTP) == xhttp_stream()


def test_a_second_fix_has_nothing_left_of_k34():
    app, term = xui_app(EVERYTHING)
    app.run("fix")
    app.env.terminal.feed(*TO_START, "q", "enter")
    app.run("fix")
    current = {f["checkId"]: f for f in app.session.data["findings"]}
    assert current["xui.padding"]["ok"] and current["xui.fingerprint"]["ok"]
    assert not {i.fix_id for i in app.session.data["plan"]} & set(xui_inbounds.FIXES)


def test_an_older_panel_gets_the_fingerprint_and_leaves_the_padding_to_the_person():
    app, term = xui_app(TO_START[:-1] + EVERYTHING[len(TO_START) :])  # no reserve in v2 (K37)
    panel = app.env.xui_transport
    panel.version, panel.release = 2, (2, 6)
    app.env.host.on([XUI_BIN, "-v"], CommandResult(0, "2.6.7\n"))
    before = copy.deepcopy(panel.stream(XHTTP))
    assert app.run("fix") == EXIT_OK
    assert panel.link(XHTTP)["fp"] in FINGERPRINTS, "v2 links carry the fingerprint"
    assert padding(panel.stream(XHTTP)) == padding(before)
    pad = next(f for f in last_run(app)["findings"] if f["checkId"] == "xui.padding")
    assert (pad["fixId"], pad["evidence"]["version"]) == (None, "2")


def test_check_finds_both_and_changes_nothing():
    app, term = xui_app(CHECK)
    assert app.run("check") == EXIT_OK
    failing = {f["checkId"] for f in last_run(app)["findings"] if not f["ok"]}
    assert {"xui.fingerprint", "xui.padding"} <= failing
    assert app.env.xui_transport.mutations == []


def test_reality_rollback_after_finalize_does_not_ask_about_the_fingerprint():
    app, term = xui_app(TO_START + DOMAIN + ["esc", "a", "enter", "enter"] + PANEL + ["enter"])
    panel = app.env.xui_transport
    panel.inbound(1)["streamSettings"]["realitySettings"]["settings"]["fingerprint"] = ""
    before = copy.deepcopy(panel.stream(1))
    assert app.run("fix") == EXIT_OK
    assert change_of(last_run(app), "xui.reality")["state"] == "applied"
    assert panel.link(1)["fp"] in FINGERPRINTS
    app.env.clock.advance(timedelta(hours=25).total_seconds())
    app.env.terminal.feed(*LOGIN, "enter", "x")
    assert app.run("finalize") == EXIT_OK
    app.env.terminal.feed(*ROLLBACK, "x")  # no diff question on the way
    assert app.run("rollback") == EXIT_OK
    assert panel.stream(1) == before
