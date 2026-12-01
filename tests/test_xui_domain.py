"""K31: a 3x-ui server on its own domain — the panel, the clients' links, Reality (tech.md
§7.6, §10.2, §10.10)."""

import json
import os
import random
import subprocess

import pytest
from helpers import seen
from hypothesis import given
from hypothesis import strategies as st
from test_xui_flow import (
    APPLY,
    CHOOSE,
    LOGIN,
    PANEL,
    TO_PLAN,
    TO_REPORT,
    last_run,
    reality,
    steal,
    xui_app,
)

from kerberos.checks import CheckInput, NodeData, run_checks
from kerberos.copy import t
from kerberos.demo.nodes import base_facts
from kerberos.demo.xui import XUI_DOMAIN, XUI_IP, reality_stream
from kerberos.fixes import portal, xui_links
from kerberos.fixes.plan import PlanItem, build_plan, follow_xui_domain
from kerberos.flow import EXIT_OK, EXIT_PARTIAL
from kerberos.panel.discover import XUI_DB
from kerberos.panel.errors import PanelError
from kerberos.panel.fake import ContractError
from kerberos.panel.xui import SettingsTooOld, XuiClient
from kerberos.panel.xui_fake import FakeXui, raw_inbound
from kerberos.panel.xui_model import inbound, link_address, links_on_ip, snapshot

SECRET = "TG-SECRET-7731"
ROLLBACK_ALL = ["enter", "enter", "enter"] + LOGIN + ["x"]


class Clock:
    def sleep(self, _seconds):
        pass


def signed_in(panel, domain=None):
    client = XuiClient("http://127.0.0.1:2053" + panel.base, panel, Clock(), domain)
    client.login("admin", "admin-password")
    return client


def settings_panel(release=(3, 12)):
    panel = FakeXui(release=release)
    panel.settings = {"webPort": "2053", "webDomain": "", "webCertFile": "", "webKeyFile": "",
                      "subDomain": "", "subPort": "2096", "tgBotToken": SECRET,
                      "twoFactorToken": "", "xrayTemplateConfig": "{}"}  # fmt: skip
    return panel


# -- the settings of 3x-ui (§7.6 «Настройки») -------------------------------------------
@pytest.mark.parametrize("release, calls", [
    ((3, 3), ["panel/api/setting/all", "panel/setting/all", "panel/setting/update"]),
    ((3, 4), ["panel/api/setting/all", "panel/api/setting/update"]),
])  # fmt: skip
def test_settings_live_where_the_version_keeps_them(release, calls):
    """v3.4 moved them under the API; an older panel answers 404 there first."""
    panel = settings_panel(release)
    client = signed_in(panel)
    client.update_settings({"webDomain": "vpn.example.com"})
    assert [p for m, p, _ in panel.log if m == "POST" and "setting" in p] == calls
    client.update_settings({"webDomain": "vpn.example.com"})
    assert len([p for _m, p, _ in panel.log if "setting" in p]) == len(calls) + 2, (
        "the place is remembered")  # fmt: skip


def test_a_write_sends_every_setting_and_keeps_the_hidden_secret():
    panel = settings_panel()
    client = signed_in(panel)
    view = client.settings()
    assert view["tgBotToken"] == "" and view["hasTgBotToken"] is True
    assert SECRET not in json.dumps(view), "KERBEROS never sees the secret"
    old = client.update_settings({"webDomain": "vpn.example.com"})
    assert old == {"webDomain": ""}
    body = panel.log[-1][2]
    assert not [k for k in body if k.startswith("has")], "read-only flags are not sent"
    assert panel.settings["tgBotToken"] == SECRET and panel.settings["webDomain"] == (
        "vpn.example.com")  # fmt: skip


def test_a_panel_that_shows_its_secrets_is_never_written():
    panel = settings_panel((3, 1))
    client = signed_in(panel)
    with pytest.raises(SettingsTooOld):
        client.update_settings({"webDomain": "vpn.example.com"})
    assert not [p for m, p, _ in panel.log if p.endswith("update")]


def test_the_fake_refuses_a_partial_settings_object():
    panel = settings_panel()
    client = signed_in(panel)
    with pytest.raises(ContractError):
        client.request("POST", "panel/api/setting/update", {"webDomain": "x.example.com"})


def test_a_certificate_needs_its_key_and_the_file():
    panel = settings_panel()
    panel.exists = lambda path: False
    client = signed_in(panel)
    with pytest.raises(PanelError):
        client.update_settings({"webCertFile": "/etc/letsencrypt/live/a/fullchain.pem",
                                "webKeyFile": "/etc/letsencrypt/live/a/privkey.pem"})  # fmt: skip
    assert panel.settings["webCertFile"] == ""


def test_share_fields_change_alone():
    panel = FakeXui()
    panel.inbounds = [raw_inbound(1, 443, "vless", reality_stream())]
    client = signed_in(panel)
    after = client.update_inbound_fields(1, {"shareAddrStrategy": "custom",
                                             "shareAddr": "vpn.example.com"})  # fmt: skip
    assert (after["shareAddrStrategy"], after["shareAddr"]) == ("custom", "vpn.example.com")
    assert after["streamSettings"] == reality_stream()


# -- where the links point (§7.6 «Ссылки на домене») ---------------------------------
def item(listen="", strategy="node", address="", enable=True, protocol="vless", stream=None):
    raw = raw_inbound(1, 443, protocol, stream or reality_stream(), enable=enable)
    raw["listen"] = listen
    if strategy is None:
        raw.pop("shareAddrStrategy")
        raw.pop("shareAddr")
    else:
        raw["shareAddrStrategy"], raw["shareAddr"] = strategy, address
    return inbound(raw)


@pytest.mark.parametrize("case, sub, web, on_ip", [
    (item(), "", "", True),
    (item(strategy="custom", address="vpn.example.com"), "", "", False),
    (item(strategy="custom", address="203.0.113.7"), "", "", True),
    (item(), "sub.example.com", "", False),
    (item(), "", "panel.example.com", False),  # v3.4+: the panel's domain is the fallback
    (item(strategy=None), "", "panel.example.com", True),  # before v3.4 it is not
    (item(listen="203.0.113.9"), "", "panel.example.com", True),
    (item(listen="127.0.0.1"), "", "", False),  # never advertised
    (item(listen="@xray.sock"), "", "", False),
    (item(enable=False), "", "", False),
    (item(protocol="dokodemo-door"), "", "", False),
    (item(stream={"network": "ws", "externalProxy": [{"dest": "cdn.example.com"}]}), "", "",
     False),  # behind a CDN
])  # fmt: skip
def test_links_on_ip(case, sub, web, on_ip):
    assert bool(links_on_ip([case], sub, web)["ip"]) is on_ip


def test_a_panel_before_v3_4_is_not_fixable():
    assert links_on_ip([item(strategy=None)], "", "")["fixable"] is False
    assert links_on_ip([item()], "", "")["fixable"] is True


@given(st.text(max_size=20), st.sampled_from(["node", "listen", "custom", None]),
       st.text(max_size=20), st.text(max_size=12), st.text(max_size=12))  # fmt: skip
def test_link_address_never_fails(listen, strategy, address, sub, web):
    case = item(listen=listen, strategy=strategy, address=address)
    assert isinstance(link_address(case, sub, web), str)
    links_on_ip([case], sub, web)


@given(st.lists(st.sampled_from(["", "0.0.0.0", "203.0.113.5", "127.0.0.1"]), max_size=5))
def test_written_links_are_never_on_ip_again(listens):
    cases = [item(listen=listen) for listen in listens]
    for case in cases:
        if case["id"] in links_on_ip(cases, "", "")["ip"]:
            case["shareAddrStrategy"], case["shareAddr"] = "custom", "vpn.example.com"
    assert links_on_ip(cases, "", "")["ip"] == []


# -- checks and plan ---------------------------------------------------------------
def xui_data(panel_domain=None, dns=None, inbounds=None):
    raws = inbounds or [raw_inbound(1, 443, "vless", reality_stream())]
    info = {"port": 2053, "secretPath": False, "tls": False, "listen": "", "subPort": 2096,
            "twoFactor": False, "subDomain": "", "db": XUI_DB, "dbFolder": "", "envPort": False,
            "routing": None}  # fmt: skip
    snap = snapshot("3.12.0", [inbound(r) for r in raws], XUI_IP, "vpn-1", info, panel_domain)
    node = NodeData(node=snap.nodes[0], access="ok", ipv4=XUI_IP, facts=base_facts(XUI_IP))
    return CheckInput(snapshot=snap, nodes=[node], dns=dict(dns or {}))


def plan_of(data):
    findings = run_checks(data)
    return findings, build_plan(findings, data, None, {}, random.Random(1))


def test_links_and_panel_on_ip_are_findings_with_fixes():
    findings, items = plan_of(xui_data())
    found = {f["checkId"]: f for f in findings}
    assert not found["xui.ip_only"]["ok"] and found["xui.ip_only"]["fixId"] == "xui.links_domain"
    assert not found["xui.panel_ip"]["ok"] and found["xui.panel_ip"]["fixId"] == "xui.panel_hide"
    steal_item = next(i for i in items if i.fix_id == "self_steal")
    assert "xui.ip_only" in steal_item.checks, "self-steal takes the links along"
    assert not any(i.fix_id == "xui.links_domain" for i in items)
    hide = next(i for i in items if i.fix_id == "xui.panel_hide")
    assert hide.selected, "K31: the panel moves by default"


def test_the_panel_domain_resolving_here_is_the_servers_domain():
    stream = reality_stream()
    stream["realitySettings"].update(target="127.0.0.1:8445", serverNames=["vpn.example.com"])
    data = xui_data(panel_domain=None, dns={"vpn.example.com": [XUI_IP]},
                    inbounds=[raw_inbound(1, 443, "vless", stream)])  # fmt: skip
    findings = [f for f in run_checks(data) if f["checkId"] == "xui.ip_only"]
    items = build_plan(findings, data, None, {}, random.Random(1))
    links = next(i for i in items if i.fix_id == "xui.links_domain")
    assert links.params["domain"] == "vpn.example.com" and links.selected


def test_links_without_a_domain_wait_for_one():
    data = xui_data(dns={})
    findings = [f for f in run_checks(data) if f["checkId"] == "xui.ip_only"]
    links = build_plan(findings, data, None, {}, random.Random(1))[0]
    assert links.blocked == "need_domain" and not links.selected


def test_only_an_ip_moves_the_panel_to_the_domain_alone():
    data = xui_data(panel_domain=None, dns={"vpn.example.com": [XUI_IP]})
    stream = reality_stream()
    stream["realitySettings"].update(target="127.0.0.1:8445", serverNames=["vpn.example.com"])
    data = xui_data(dns={"vpn.example.com": [XUI_IP]},
                    inbounds=[raw_inbound(1, 443, "vless", stream)])  # fmt: skip
    data.snapshot.panel_info.update(port=40123, secretPath=True)
    findings = [f for f in run_checks(data) if f["checkId"].startswith("xui.panel")]
    hide = next(i for i in build_plan(findings, data, None, {}, random.Random(1))
                if i.fix_id == "xui.panel_hide")  # fmt: skip
    assert hide.params["port"] is None and hide.params["domain"] == "vpn.example.com"
    assert hide.selected and hide.blocked is None


def test_a_panel_with_nothing_to_move_waits_for_the_domain():
    """K31 lab: port and path in place, no domain: no empty move on every run."""
    data = xui_data()
    data.snapshot.panel_info.update(port=40123, secretPath=True)
    findings = [f for f in run_checks(data) if f["checkId"].startswith("xui.panel")]
    items = build_plan(findings, data, None, {}, random.Random(1))
    hide = next(i for i in items if i.fix_id == "xui.panel_hide")
    assert hide.blocked == "need_domain" and not hide.selected
    steal_item = PlanItem("self_steal", "node:local", "local",
                          {"domain": "vpn.example.com", "dns": "ok"}, selected=True)  # fmt: skip
    follow_xui_domain([*items, steal_item])
    assert hide.blocked is None and hide.selected, "«Свой домен» gives it one"
    steal_item.selected = False
    follow_xui_domain([*items, steal_item])
    assert hide.blocked == "need_domain" and not hide.selected


def test_the_panel_follows_the_domain_typed_for_the_server():
    _findings, items = plan_of(xui_data())
    hide = next(i for i in items if i.fix_id == "xui.panel_hide")
    steal_item = next(i for i in items if i.fix_id == "self_steal")
    steal_item.params.update(domain="vpn.example.com", dns="ok")
    steal_item.selected = True
    follow_xui_domain(items)
    assert hide.params["domain"] == "vpn.example.com"
    steal_item.selected = False
    follow_xui_domain(items)
    assert hide.params["domain"] is None


# -- the whole flow on the demo server ------------------------------------------------
def fix_with_domain(prepare=None):
    app, term = xui_app(TO_PLAN + steal() + APPLY + PANEL + ["enter"])
    app.env.host.databases[XUI_DB]["tgBotToken"] = SECRET
    if prepare:
        prepare(app)
    return app, term


def test_fix_puts_reality_links_and_panel_on_the_domain():
    app, term = fix_with_domain()
    assert app.run("fix") == EXIT_OK
    panel = app.env.xui_transport
    first, disabled = panel.inbound(1), panel.inbound(2)
    assert (first["shareAddrStrategy"], first["shareAddr"]) == ("custom", XUI_DOMAIN)
    assert disabled["shareAddrStrategy"] == "node", "a stopped inbound hands out no links"
    settings = app.env.host.databases[XUI_DB]
    assert settings["subDomain"] == "", "the subscription keeps its address"
    assert settings["webDomain"] == XUI_DOMAIN and settings["tgBotToken"] == SECRET
    run = last_run(app)
    after = {f["checkId"]: f for f in run["findingsAfter"]}
    assert after["xui.ip_only"]["ok"] and after["xui.panel_ip"]["ok"]
    hide = next(c for c in run["changes"] if c["fixId"] == "xui.panel_hide")
    assert seen(term, f"https://{XUI_DOMAIN}:{hide['details']['newPort']}/")
    assert seen(term, t("fix.xui_links.warning", domain=XUI_DOMAIN)[:50])
    assert seen(term, t("fix.xui_domain.warning", domain=XUI_DOMAIN)[:50])
    state = app.env.state.root
    for path in state.rglob("*"):
        if path.is_file():
            assert SECRET not in path.read_text(encoding="utf-8", errors="replace"), path


def test_rollback_puts_links_and_panel_back():
    app, _term = fix_with_domain()
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*ROLLBACK_ALL)
    assert app.run("rollback") == EXIT_OK
    first = app.env.xui_transport.inbound(1)
    assert (first["shareAddrStrategy"], first["shareAddr"]) == ("node", "")
    settings = app.env.host.databases[XUI_DB]
    assert (settings["webDomain"], settings["webPort"]) == ("", "2053")
    assert reality(app)["target"] == "www.example.net:443"


def test_a_failed_links_write_takes_the_whole_self_steal_back():
    def refuse_links(app):
        panel = app.env.xui_transport
        original = panel._update

        def update(ident, data):
            if data.get("shareAddrStrategy") == "custom":
                return 500, b"{}"
            return original(ident, data)

        panel._update = update

    app, _term = fix_with_domain(refuse_links)
    assert app.run("fix") == EXIT_PARTIAL
    run = last_run(app)
    steps = [c for c in run["changes"]
             if c["fixId"] in ("self_steal.site", "xui.reality", "xui.links_domain")]  # fmt: skip
    assert {c["state"] for c in steps} <= {"rolled_back", "failed"}
    assert reality(app)["target"] == "www.example.net:443"
    assert app.env.xui_transport.inbound(1)["shareAddrStrategy"] == "node"
    # No domain of this run: the panel moves port and path only.
    assert app.env.host.databases[XUI_DB]["webDomain"] == ""


def test_a_refused_settings_write_takes_the_panel_back():
    app, _term = xui_app(TO_PLAN + steal() + APPLY + ["enter"])
    # K33: the routing of the subscription writes the settings first (the ping type then
    # waits for it and writes nothing), the panel's domain second.
    app.env.xui_transport.fail("POST", "panel/api/setting/update", 500, times=2)
    assert app.run("fix") == EXIT_PARTIAL
    hide = next(c for c in last_run(app)["changes"] if c["fixId"] == "xui.panel_hide")
    assert hide["state"] == "rolled_back"
    settings = app.env.host.databases[XUI_DB]
    moved = (settings["webDomain"], settings["webPort"], settings["webBasePath"])
    assert moved == ("", "2053", "/")
    assert portal.XUI_HOOK not in app.env.host.files


def test_a_panel_before_v3_2_moves_port_and_path_only():
    app, term = fix_with_domain(lambda a: setattr(a.env.xui_transport, "release", (3, 1)))
    assert app.run("fix") == EXIT_OK
    run = last_run(app)
    hide = next(c for c in run["changes"] if c["fixId"] == "xui.panel_hide")
    assert hide["details"]["domainSkipped"] == "xui_settings_old"
    assert app.env.host.databases[XUI_DB]["webDomain"] == ""
    assert seen(term, f"http://{XUI_IP}:{hide['details']['newPort']}/")
    after = {f["checkId"]: f for f in run["findingsAfter"]}
    assert not after["xui.panel_ip"]["ok"], "the panel on an IP stays the person's"


def test_after_the_fix_the_server_has_nothing_left_of_k31():
    app, _term = fix_with_domain()
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*(CHOOSE + LOGIN + ["enter", "enter", "enter"]))
    assert app.run("check") == EXIT_OK
    found = {f["checkId"]: f for f in last_run(app)["findings"]}
    assert found["xui.ip_only"]["ok"] and found["xui.panel_ip"]["ok"]
    assert found["xui.panel_exposed"]["ok"] and found["reality.foreign_sni"]["ok"]


def test_check_shows_both_findings_and_changes_nothing():
    app, _term = xui_app(TO_REPORT + ["enter", "enter"])
    assert app.run("check") == EXIT_OK
    failing = {f["checkId"] for f in last_run(app)["findings"] if not f["ok"]}
    assert {"xui.ip_only", "xui.panel_ip"} <= failing
    assert app.env.xui_transport.mutations == []


# -- rollback of edited links and the renewal hook ------------------------------------
def test_links_edited_after_kerberos_are_asked_about():
    panel = FakeXui()
    panel.inbounds = [raw_inbound(1, 443, "vless", reality_stream())]
    client = signed_in(panel)
    change = {"fixId": "xui.links_domain", "details": {}}
    xui_links.write(client, change, client.inbounds(), "vpn.example.com", lambda: None)
    client.update_inbound_fields(1, {"shareAddr": "mine.example.com"})
    assert xui_links.undo(client, change) == "changed_in_panel"
    assert client.inbound(1)["shareAddr"] == "mine.example.com"
    assert xui_links.undo(client, change, ask=lambda _diff: True) is None
    assert (client.inbound(1)["shareAddrStrategy"], client.inbound(1)["shareAddr"]) == ("node", "")
    assert xui_links.undo(client, change) is None, "twice: nothing left to do"


@pytest.mark.parametrize("lineage, hup", [
    ("/etc/letsencrypt/live/vpn.example.com", True),
    ("/etc/letsencrypt/live/other.example.com", False),
])  # fmt: skip
def test_the_renewal_hook_restarts_the_panel_for_its_domain_only(tmp_path, lineage, hup):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "systemctl").write_text("#!/bin/sh\necho 4242\n")
    (bin_dir / "kill").write_text(f'#!/bin/sh\necho "$@" > {tmp_path / "killed"}\n')
    for name in ("systemctl", "kill"):
        os.chmod(bin_dir / name, 0o755)
    hook = tmp_path / "hook"
    # `kill` is a shell builtin: `env` runs the stub of PATH instead.
    hook.write_text(portal.xui_hook("vpn.example.com").replace("kill -HUP", "env kill -HUP"))
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "RENEWED_LINEAGE": lineage}
    assert subprocess.run(["sh", str(hook)], env=env, check=False).returncode == 0
    killed = tmp_path / "killed"
    assert killed.exists() is hup
    if hup:
        assert killed.read_text().split() == ["-HUP", "4242"]


def test_every_list_names_the_domain_of_the_panel():
    from kerberos.report.areas import fix_short, label_key

    both = {"port": 24865, "domain": "vpn.example.com"}
    assert t(label_key("xui.panel_hide", both), **both).startswith("Панель 3x-ui на домен")
    assert label_key("xui.panel_hide", {"port": None, "domain": "vpn.example.com"}).endswith(
        ".domain_only")  # fmt: skip
    assert (
        label_key("xui.panel_hide", {"port": 24865, "domain": None}) == "fix.xui.panel_hide.label"
    )
    assert fix_short("xui.panel_hide", both) == t("fix.xui.panel_hide.short.domain")
    assert fix_short("xui.links_domain") == t("fix.xui.links_domain.short")
