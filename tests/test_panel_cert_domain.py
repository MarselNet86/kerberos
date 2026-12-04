"""K38: the domain of the 3x-ui panel's certificate is the panel's domain.

Found by the owner's run on a real 3x-ui server: its installer issues the panel a
certificate of the person's domain and leaves webDomain empty. KERBEROS saw no domain,
asked for one, and named the panel's new link by IP, where the browser refuses the
certificate. The person opens the panel by that domain.

K53 (owner, 04.12): K38 also put that domain into «Свой домен», and Reality showed the
panel's name in every ClientHello. The panel's domain is never the domain of «Свой домен»
now: the start screen asks one, and the panel's domain typed there is refused.
"""

from helpers import seen
from test_domain_question import TO_ASK, asked
from test_one_button import GO, OUT, PANEL, titled, xui_fix

from kerberos.copy import t
from kerberos.demo.xui import XUI_DOMAIN, XUI_IP
from kerberos.fixes.journal import RunStore
from kerberos.flow import EXIT_OK
from kerberos.panel.discover import XUI_DB
from kerberos.probe import TlsResult

PANEL_DOMAIN = "panel.example.com"  # the installer's certificate; webDomain stays empty


def with_panel_cert(keys, names=(PANEL_DOMAIN,), resolves=True):
    app, term = xui_fix(keys)
    app.env.host.databases[XUI_DB]["webCertFile"] = f"/root/cert/{PANEL_DOMAIN}/fullchain.pem"
    app.env.host.databases[XUI_DB]["webKeyFile"] = f"/root/cert/{PANEL_DOMAIN}/privkey.pem"
    app.env.prober.tls[("127.0.0.1", None)] = TlsResult(True, list(names))
    exists = app.env.xui_transport.exists  # the panel checks its certificate files
    app.env.xui_transport.exists = lambda path: path.startswith("/root/cert/") or exists(path)
    if resolves:
        app.env.prober.dns[PANEL_DOMAIN] = [XUI_IP]
    return app, term


def test_the_panel_domain_is_never_put_in_the_start_screen_asks():
    app, term = with_panel_cert(TO_ASK + ["esc", "esc"] + GO + PANEL + OUT)  # no domain, reserve
    assert app.run("fix") == EXIT_OK
    assert asked(term), "K53: the panel's domain is no domain of «Свой домен»"
    start = titled(term, "start.title")[-1]
    assert t("start.domain.none", node="panel") in start
    row = next(i for i in app.session.data["plan"] if i.fix_id == "self_steal")
    assert row.params["domain"] is None and row.node_uuid not in app.session.data["domain_from"]
    assert app.env.xui_transport.stream(1)["realitySettings"]["serverNames"] != [PANEL_DOMAIN]


def test_the_panel_domain_typed_at_the_question_is_refused_under_the_field():
    keys = TO_ASK + list(PANEL_DOMAIN) + ["enter", "ctrl-u"] + list(XUI_DOMAIN) + ["enter"]
    app, term = with_panel_cert(keys + ["esc"] + GO + PANEL + OUT)  # Esc: no reserve
    assert app.run("fix") == EXIT_OK
    refused = t("domain.refused.panel", example="www.example.com")
    assert seen(term, t("input.invalid", reason=refused))
    row = next(i for i in app.session.data["plan"] if i.fix_id == "self_steal")
    assert row.params["domain"] == XUI_DOMAIN, "another name of the zone goes"
    assert app.env.xui_transport.stream(1)["realitySettings"]["serverNames"] == [XUI_DOMAIN]


def test_the_new_panel_link_names_the_domain_not_the_ip():
    app, term = with_panel_cert(TO_ASK + ["esc", "esc"] + GO + PANEL + OUT)
    app.run("fix")
    login = [f for f in titled(term, "s8.title") if f"https://{PANEL_DOMAIN}:" in f]
    assert login, "the person opens the panel by its domain"
    assert not seen(term, f"https://{XUI_IP}:"), "by IP the browser refuses the certificate"


def test_a_panel_on_its_certificates_domain_does_not_open_by_ip():
    app, _term = with_panel_cert(TO_ASK + ["esc", "esc", "q", "enter"])
    app.run("fix")
    found = {f["checkId"]: f for f in app.session.data["run"]["findings"]}
    assert found["xui.panel_ip"]["ok"]


def test_a_name_that_is_not_this_server_is_not_its_domain():
    app, term = with_panel_cert(TO_ASK + ["esc", "esc", "q", "enter"], resolves=False)
    app.run("fix")
    assert asked(term), "the certificate's name points elsewhere: KERBEROS asks"


def test_a_wildcard_or_an_address_is_no_domain():
    app, term = with_panel_cert(TO_ASK + ["esc", "esc", "q", "enter"],
                                names=("*.example.com", XUI_IP))  # fmt: skip
    app.run("fix")
    assert asked(term)


def earlier_domain(app, domain=XUI_DOMAIN):
    """The owner's server: «Свой домен» of an earlier run went back, so this run takes
    that domain again, while the panel is on its certificate's other domain."""
    store = RunStore(app.env.state, app.env.clock)
    run = store.new_run("fix", {}, [])
    run["changes"].append({"changeId": "c1", "fixId": "xui.reality", "target": "node:local",
                           "state": "rolled_back", "params": {"domain": domain, "node": "local"},
                           "before": None, "details": {}, "error": "check_failed",
                           "startedAt": run["startedAt"], "finishedAt": None})  # fmt: skip
    store.save(run)


def test_the_panel_stays_on_its_certificates_domain():
    app, term = with_panel_cert(TO_ASK + ["esc"] + GO + PANEL + OUT)
    earlier_domain(app)
    assert app.run("fix") == EXIT_OK
    steal = next(i for i in app.session.data["plan"] if i.fix_id == "self_steal")
    assert steal.params["domain"] == XUI_DOMAIN, "Reality goes to the other domain"
    run = app.session.data["run"]
    hide = next(c for c in run["changes"] if c["fixId"] == "xui.panel_hide")
    assert hide["state"] == "confirmed" and "domain" not in hide["details"]
    settings = app.env.host.databases[XUI_DB]
    assert settings.get("webDomain", "") == "", "the panel is on a domain already"
    assert settings["webCertFile"] == f"/root/cert/{PANEL_DOMAIN}/fullchain.pem"
    assert seen(term, f"https://{PANEL_DOMAIN}:{hide['details']['newPort']}/")
    assert not seen(term, f"https://{XUI_DOMAIN}:{hide['details']['newPort']}/")
