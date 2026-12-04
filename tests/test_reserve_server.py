"""K39: the reserve server of 3x-ui by its address and root password (tech.md §7.6 «Новый
сервер»). KERBEROS gets to the server as S4 gets to a node, its agent installs the pinned
3x-ui when there is none, the token comes from the panel's own command and stays in memory,
the node is added with its certificate pinned, and an inbound of the main's kind is made on
it through this panel when it has none, on the reserve's own domain (K50). Part 2 then
joins the main and the reserve."""

import json

import pytest
from helpers import seen, typed
from test_one_button import GO, OUT, PANEL, titled, xui_fix
from test_xui_flow import ROLLBACK, last_run
from test_xui_reserve import ADD, ASKED

from kerberos.copy import t
from kerberos.demo.xui import RESERVE_IP, XUI_DOMAIN, XUI_IP, reality_stream
from kerberos.fixes import xui_reserve
from kerberos.flow import EXIT_OK
from kerberos.nodes.fake_reserve import panel_url, reserve_server
from kerberos.panel.xui_fake import raw_inbound
from kerberos.screens.fix import parse_server_address
from kerberos.screens.reserve_server import record_uuid

SERVER = typed(RESERVE_IP) + ["enter", "enter"]  # the address, then port 22 as it stands
KEY_OK = ["enter"]  # «Ключ мой, продолжить»
RESERVE_DOMAIN = "mp4.example.com"
# K44, K50: the reserve's own domain is asked next, and there is no reserve without it
DOMAIN = typed(RESERVE_DOMAIN) + ["enter"]
WHOIS = ["enter"]  # K48: with a reserve whois is asked, once: the countries for the names
FORM = ASKED + ADD + SERVER + KEY_OK  # up to the question of the reserve's domain
NEW = FORM + DOMAIN + WHOIS
STUB = f"{RESERVE_IP}:8445"  # K45: the reserve's own site, on its own IPv4
PIN = "ab" * 32
PRESENT = {"version": "3.11.0", "port": 2053, "basePath": "/secret/", "tls": True, "pin": PIN}


def server_app(keys, present=None, arch="amd64", dns=True, **kwargs):
    app, term = xui_fix(keys, **kwargs)
    if dns:
        app.env.prober.dns[RESERVE_DOMAIN] = [RESERVE_IP]
    panel = app.env.xui_transport
    for i, client in enumerate(panel.inbounds[0]["settings"]["clients"], 1):
        client["subId"] = f"sub-{i}"
    if present is not None or arch != "amd64":
        node = reserve_server("reserve-1", RESERVE_IP, panel.remotes, present=present,
                              arch=arch, panel_ip="203.0.113.50")  # fmt: skip
        app.env.transport.nodes[RESERVE_IP] = node
        app.env.prober.by_address[RESERVE_IP] = node  # its own site, seen from outside
    panel.start_sub()
    return app, term


def reserve_node(app):
    return app.env.transport.nodes[RESERVE_IP]


def change_of(app):
    return next(c for c in last_run(app)["changes"] if c["fixId"] == "xui.reserve")


def test_a_clean_server_becomes_the_reserve_with_3x_ui_kerberos_installs():
    app, term = server_app(NEW + GO + PANEL + OUT)
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_OK
    server = reserve_node(app)
    assert server.state["xui"]["present"] and server.state["xui"]["version"] == "3.12.0"
    assert app.env.transport.interactive_logins == 1, "root's password went to ssh, once"
    [node] = panel.nodes
    assert node["address"] == RESERVE_IP and node["name"] == "kerberos-reserve"
    fields = panel.node_fields[node["id"]]
    assert fields["scheme"] == "https" and fields["tlsVerifyMode"] == "pin"
    assert fields["pinnedCertSha256"] == server.state["xui"]["pin"]
    assert fields["port"] == server.state["xui"]["port"]
    assert fields["basePath"] == server.state["xui"]["basePath"]
    [made] = [i for i in panel.inbounds if i.get("nodeId") == node["id"]]
    assert made["remark"] == "🇵🇱 Польша (Резерв)" and made["port"] == 443  # K48
    reality = made["streamSettings"]["realitySettings"]
    assert reality["serverNames"] == [RESERVE_DOMAIN] and reality["target"] == STUB  # K50
    assert reality["privateKey"].startswith("demo-private-")
    assert len(reality["shortIds"]) == 2 and all(len(s) == 16 for s in reality["shortIds"])
    assert {c["email"] for c in made["settings"]["clients"]} == {"demo-user-1", "demo-user-2",
                                                                 "demo-user-3"}  # fmt: skip
    [row] = panel.balancers
    assert row["inboundIds"] == [1, made["id"]]
    change = change_of(app)
    assert change["state"] == "applied" and change["error"] is None
    assert change["params"]["newServer"] == {"address": RESERVE_IP, "sshPort": 22,
                                             "node": record_uuid(RESERVE_IP),
                                             "domain": RESERVE_DOMAIN}  # fmt: skip
    install = change["details"]["install"]
    assert install["version"] == "3.12.0" and install["arch"] == "amd64"
    assert install["port"] == server.state["xui"]["port"]
    assert change["details"]["inboundCreated"] == made["id"]
    record = app.env.state.node(record_uuid(RESERVE_IP))
    assert record is not None and record.access == "ok" and record.ssh_port == 22
    assert any(t("log.xui_installed", port=install["port"]) in f
               for f in titled(term, "s8.title"))  # fmt: skip


def test_the_token_stays_in_memory():
    app, term = server_app(NEW + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    server = reserve_node(app)
    minted = f"node-sync-reserve-1-{server.state['minted']:02d}"
    xui = server.state["xui"]
    url = panel_url(RESERVE_IP, xui["port"], xui["basePath"])
    assert minted in app.env.xui_transport.remotes[url]["tokens"]
    run_dir = app.env.state.root / "runs" / last_run(app)["runId"]
    for path in run_dir.rglob("*"):
        if path.is_file():
            assert minted not in path.read_text(encoding="utf-8", errors="ignore"), path.name
    assert not any(minted in f for f in term.frames)


def test_rollback_leaves_the_node_3x_ui_and_the_inbound_it_made():
    app, _term = server_app(NEW + GO + PANEL + OUT)
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_OK
    [node] = panel.nodes
    [made] = [i for i in panel.inbounds if i.get("nodeId") == node["id"]]
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert panel.balancers == [] and not made["settings"]["clients"]
    assert panel.nodes == [node] and made in panel.inbounds
    assert reserve_node(app).state["xui"]["present"], "3x-ui stays on the reserve"


def test_3x_ui_already_there_is_taken_as_it_is():
    spare = raw_inbound(1, 443, "vless", reality_stream(), remark="reserve Reality")
    app, _term = server_app(NEW + GO + PANEL + OUT, present={**PRESENT, "inbounds": [spare]})
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_OK
    server = reserve_node(app)
    assert not any("xui.install" in entry for _a, entry in app.env.transport.log)
    [node] = panel.nodes
    assert panel.node_fields[node["id"]]["pinnedCertSha256"] == PIN
    assert panel.node_fields[node["id"]]["basePath"] == "/secret/"
    adopted = [i for i in panel.inbounds if i.get("nodeId") == node["id"]]
    assert len(adopted) == 1 and adopted[0]["remark"] == "reserve Reality"
    change = change_of(app)
    assert change["details"]["install"] is None and change["details"]["inboundCreated"] is None
    assert server.state["xui"]["version"] == "3.11.0"


@pytest.mark.parametrize("present, arch, key", [
    ({**PRESENT, "version": "3.8.2"}, "amd64", "xui_reserve.server.old"),
    ({**PRESENT, "tls": False}, "amd64", "xui_reserve.server.no_tls"),
    (None, "riscv64", "xui_reserve.server.arch"),
])  # fmt: skip
def test_a_server_kerberos_cannot_use_says_what_to_do(present, arch, key):
    # The form stays open with what to do: Esc leaves it, no domain is asked.
    app, term = server_app(FORM + ["esc"] + GO + PANEL + OUT, present=present, arch=arch)
    panel = app.env.xui_transport
    assert app.run("fix") == EXIT_OK
    shown = t(key, address=RESERVE_IP, version="3.8.2", arch=arch)
    assert seen(term, shown[:50])
    assert panel.nodes == [] and panel.balancers == []
    assert not any(c["fixId"] == "xui.reserve" for c in last_run(app)["changes"])


def test_a_server_that_does_not_answer_is_said_in_the_form():
    keys = ASKED + ADD + typed("203.0.113.99") + ["enter", "enter", "esc"] + GO + PANEL + OUT
    app, term = server_app(keys)
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("xui_reserve.server.unreachable", address="203.0.113.99", port=22))
    assert app.env.xui_transport.nodes == []


def test_a_host_key_not_confirmed_installs_nothing():
    keys = ASKED + ADD + SERVER + ["esc", "esc"] + GO + PANEL + OUT
    app, term = server_app(keys)
    assert app.run("fix") == EXIT_OK
    assert seen(term, reserve_node(app).host_key.fingerprint)
    assert reserve_node(app).authorized_keys == [], "no agent and no key without the person's yes"
    assert app.env.state.pinned(RESERVE_IP, 22) is None
    assert app.env.xui_transport.nodes == []


@pytest.mark.parametrize("address", [XUI_IP, "127.0.0.1", "::1", XUI_DOMAIN])
def test_the_main_server_itself_is_not_taken_as_its_reserve(address):
    """Found on the owner's 3x-ui server: with its own address KERBEROS would log in to
    itself, swap the from= of its own key and make the panel a node of itself."""
    keys = ASKED + ADD + typed(address) + ["enter", "enter", "esc"] + GO + PANEL + OUT
    app, term = server_app(keys)
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("xui_reserve.server.self", address=address))
    asked = t("xui_reserve.server.key", address=address, fingerprint="")
    assert not any(asked in f for f in term.frames), "no host key asked: KERBEROS did not go"
    assert app.env.state.node(record_uuid(address)) is None
    local = app.env.state.node("local")
    assert local.access == "ok" and local.panel_ip == "127.0.0.1", "its own key stays as it was"
    assert app.env.xui_transport.nodes == []
    assert not any(c["fixId"] == "xui.reserve" for c in last_run(app)["changes"])


@pytest.mark.parametrize("address, resolved, own, wanted", [
    ("203.0.113.50", [], ["203.0.113.50"], True),
    ("127.0.0.1", [], [], True),
    ("::1", [], [], True),
    ("0.0.0.0", [], [], True),
    ("::ffff:203.0.113.50", [], ["203.0.113.50"], True),
    ("home.example.com", ["203.0.113.50"], ["203.0.113.50"], True),
    ("home.example.com", ["2001:db8::5"], ["203.0.113.50", "2001:db8::5"], True),
    ("203.0.113.60", [], ["203.0.113.50", "2001:db8::5"], False),
    ("reserve.example.net", ["203.0.113.60"], ["203.0.113.50"], False),
    ("reserve.example.net", [], ["203.0.113.50", "not an ip"], False),
])  # fmt: skip
def test_this_server_is_known_by_any_of_its_addresses(address, resolved, own, wanted):
    assert xui_reserve.is_this_server(address, resolved, own) is wanted


def test_a_bad_address_is_said_under_the_field():
    keys = ASKED + ADD + typed("not an address") + ["enter", "esc"] + GO + PANEL + OUT
    app, term = server_app(keys)
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("xui_reserve.server.address.invalid"))


def test_an_install_that_fails_leaves_nothing():
    app, term = server_app(NEW + GO + PANEL + OUT)
    reserve_node(app).state["fail"]["xui.install"] = "download_failed"
    app.run("fix")
    change = change_of(app)
    assert change["state"] == "failed" and change["error"] == "download_failed"
    assert not reserve_node(app).state["xui"]["present"]
    assert app.env.xui_transport.nodes == [] and app.env.xui_transport.balancers == []
    assert seen(term, t("error.download_failed"))


def test_a_node_the_panel_never_takes_takes_3x_ui_away_again():
    app, _term = server_app(NEW + GO + PANEL + OUT)
    reserve_node(app).state["starting"] = 99  # the new panel never answers the probe
    app.run("fix")
    change = change_of(app)
    assert change["error"] == "bad_request"
    assert change["details"]["install"]["rolledBack"] is True
    assert not reserve_node(app).state["xui"]["present"]
    assert app.env.xui_transport.remotes == {}
    assert app.env.xui_transport.nodes == [] and app.env.xui_transport.balancers == []


def test_a_panel_still_starting_is_tried_again():
    app, _term = server_app(NEW + GO + PANEL + OUT)
    reserve_node(app).state["starting"] = 3
    assert app.run("fix") == EXIT_OK
    assert change_of(app)["state"] == "applied"
    assert len(app.env.xui_transport.nodes) == 1


def test_the_plan_names_the_install_and_the_warning_says_what_happens():
    app, term = server_app(NEW + ["space", "q", "enter"])
    app.run("fix")
    warning = t("fix.xui_reserve.warning.install", address=RESERVE_IP, version="3.12.0")
    assert seen(term, warning[:40])
    [item] = [i for i in app.session.data["plan"] if i.fix_id == "xui.reserve"]
    assert item.selected and item.params["reserveInstall"] is True
    assert seen(term, t("start.minutes", n=2)), "the install counts in the time of the task"


def test_a_second_run_plans_no_reserve():
    app, _term = server_app(NEW + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    findings = {f["checkId"]: f for f in last_run(app)["findingsAfter"]}
    assert findings["xui.reserve_missing"]["ok"]


# -- pure parts ------------------------------------------------------------------------
@pytest.mark.parametrize("text, wanted", [
    ("203.0.113.20", "203.0.113.20"), (" 203.0.113.20 ", "203.0.113.20"),
    ("2001:db8::1", "2001:db8::1"), ("Reserve.Example.com", "reserve.example.com"),
    ("https://203.0.113.20:2053/", None), ("example", None), ("-a.example.com", None),
    ("", None), ("a b.example.com", None),
])  # fmt: skip
def test_the_server_is_named_by_an_ip_or_a_domain(text, wanted):
    assert parse_server_address(text) == wanted


@pytest.mark.parametrize("info, problem", [
    ({"present": False, "arch": "amd64"}, None),
    ({"present": False, "arch": "arm64"}, None),
    ({"present": False, "arch": "riscv64"}, "xui_reserve.server.arch"),
    ({"present": True, "version": "3.9.0", "tls": True, "pin": PIN}, None),
    ({"present": True, "version": "v3.12.0", "tls": True, "pin": PIN}, None),
    ({"present": True, "version": "3.8.9", "tls": True, "pin": PIN}, "xui_reserve.server.old"),
    ({"present": True, "version": "", "tls": True, "pin": PIN}, "xui_reserve.server.old"),
    ({"present": True, "version": "3.10.0", "tls": False}, "xui_reserve.server.no_tls"),
])  # fmt: skip
def test_what_kerberos_needs_of_a_server(info, problem):
    found = xui_reserve.server_problem({**info, "address": RESERVE_IP})
    assert (found[0] if found else None) == problem


def test_the_own_site_is_the_reserves_ipv4_on_the_stub_port():
    assert xui_reserve.own_site("203.0.113.20") == "203.0.113.20:8445"
    assert not hasattr(xui_reserve, "REALITY_SITES"), "K50: no list of foreign sites"


def test_the_port_is_443_else_the_mains_else_none():
    # K46: a site of «Свой домен» behind Reality answers a browser on 443 only
    assert xui_reserve.free_port(8443, [22, 2053]) == 443
    assert xui_reserve.free_port(8443, [22, 443]) == 8443
    assert xui_reserve.free_port(8443, [8443, 443]) is None


def test_the_new_inbound_has_no_clients_and_its_own_keys():
    main = {"protocol": "vless", "settings": {"clients": [{"email": "x"}], "decryption": "none"},
            "streamSettings": reality_stream(), "sniffing": {"enabled": True}}  # fmt: skip
    keys = {"privateKey": "priv", "publicKey": "pub"}
    made = xui_reserve.new_inbound(main, 7, 443, keys, "mp4.example.com", "203.0.113.20:8445",
                                   ["a" * 16, "b" * 16])  # fmt: skip
    assert made["settings"] == {"clients": [], "decryption": "none"} and made["nodeId"] == 7
    reality = made["streamSettings"]["realitySettings"]
    assert reality["privateKey"] == "priv" and reality["serverNames"] == ["mp4.example.com"]
    assert reality["target"] == "203.0.113.20:8445"
    assert main["streamSettings"]["realitySettings"]["privateKey"] != "priv", "the main is kept"
    assert json.dumps(made).count("203.0.113.20:8445") == 1
