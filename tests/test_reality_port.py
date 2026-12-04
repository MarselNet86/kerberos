"""K38: on 3x-ui the outside check of «Свой домен» goes to the port of the server's Reality.

A 3x-ui Reality inbound listens wherever the person put it. KERBEROS tried TLS without
SNI on 443 only: with Reality on another port and 443 free, the plan let «Свой домен»
run and its check could never pass («проверка снаружи не увидела свой домен»)."""

from helpers import seen
from test_apply_log import WITH_DOMAIN, kerberos_log
from test_one_button import GO, OUT, PANEL, xui_fix

from kerberos.checks import reality_port
from kerberos.copy import t
from kerberos.demo.xui import XUI_IP
from kerberos.flow import EXIT_OK
from kerberos.probe import TlsResult

PORT = 8443


def reality_on(app, port=PORT, listen=""):
    """The demo's Reality inbound moved to `port`; the outside answers where the inbound
    stands, not on 443, until K55 moves it back to 443."""
    inbound = next(i for i in app.env.xui_transport.inbounds if i["id"] == 1)
    inbound["port"], inbound["listen"] = port, listen
    node = app.env.transport.nodes["127.0.0.1"]
    for socket in node.state["facts"]["listening"]:
        if socket["port"] == 443 and socket["proto"] == "tcp":
            socket["port"] = port
    prober = app.env.prober
    tls, http = prober.tls_names, prober.http

    def tls_names(ip, at=443, sni=None):
        if ip == XUI_IP and at == inbound["port"]:
            return tls(ip, 443, sni)
        if ip == XUI_IP and at == 443:
            return TlsResult(False, [], "ConnectionRefusedError")
        return tls(ip, at, sni)

    def pages(ip, at, host, path="/", **kwargs):
        moved = ip == XUI_IP and at == inbound["port"]
        return http(ip, 443 if moved else at, host, path, **kwargs)

    prober.tls_names, prober.http = tls_names, pages


def test_own_domain_is_checked_on_the_port_of_reality():
    app, term = xui_fix(WITH_DOMAIN + GO + PANEL + OUT)
    reality_on(app)
    assert app.run("fix") == EXIT_OK
    steal = next(c for c in app.session.data["run"]["changes"] if c["fixId"] == "xui.reality")
    assert steal["state"] == "applied" and steal["error"] is None
    assert seen(term, f"{XUI_IP}:{PORT}")
    assert f"port={PORT}" in kerberos_log(app)
    # K55: after the check on its own port, Reality moves to the free 443 by default
    moved = next(c for c in app.session.data["run"]["changes"] if c["fixId"] == "xui.reality_port")
    assert moved["state"] == "applied" and moved["details"]["inbounds"] == {"1": PORT}


def test_the_check_reads_the_site_on_that_port():
    app, _term = xui_fix(WITH_DOMAIN + ["q", "enter"])
    reality_on(app)
    app.run("fix")
    data = app.session.data["input"]
    assert reality_port(data.snapshot, data.nodes[0].node) == PORT
    found = {f["checkId"]: f for f in app.session.data["run"]["findings"]}
    assert found["probe.no_sni"]["evidence"]["port"] == PORT
    assert found["probe.no_sni"]["evidence"]["error"] == "", "TLS answered on the inbound's port"


def test_443_wins_and_loopback_does_not_count():
    app, _term = xui_fix(WITH_DOMAIN + ["q", "enter"])
    reality_on(app, listen="127.0.0.1")  # behind somebody's SNI split: not reached outside
    app.run("fix")
    data = app.session.data["input"]
    assert reality_port(data.snapshot, data.nodes[0].node) == 443


def test_remnawave_stays_on_443():
    from test_domain_question import REMNAWAVE_TO_ASK
    from test_fewer_steps import one_panel_app

    app, _term = one_panel_app(REMNAWAVE_TO_ASK + ["esc", "q", "enter"], height=40)
    app.run("fix")
    data = app.session.data["input"]
    assert {reality_port(data.snapshot, n.node) for n in data.nodes} == {443}
    assert t("log.title")  # the text exists for both panels


def test_the_score_after_sees_reality_moved_to_443():
    """K55: found on the owner's server — after Reality moved to 443 the score went down: the
    old port counted as a stray public one (facts of before the move) and the site was looked
    for on 443 with the probe taken on the old port. The server is read again after it."""
    app, _term = xui_fix(WITH_DOMAIN + GO + PANEL + OUT)
    reality_on(app)
    assert app.run("fix") == EXIT_OK
    run = app.session.data["run"]
    moved = next(c for c in run["changes"] if c["fixId"] == "xui.reality_port")
    assert moved["state"] == "applied"
    after = {f["checkId"]: f for f in run["findingsAfter"]}
    assert f"{PORT}/tcp" not in after["ports.public"]["evidence"]["ports"]
    assert after["probe.no_sni"]["ok"], after["probe.no_sni"]["evidence"]
    assert "port" not in after["probe.no_sni"]["evidence"]
    assert run["scoreAfter"] >= run["scoreBefore"]
