"""K47: names of the 3x-ui reserve in Happ and its probe (tech.md §7.6 «Имена в подписке»).

Happ showed «conf-1-<email>», «KERBEROS резерв», «KERBEROS авто»: the main inbound was named
by the default template of 3x-ui v3.5+, with the client's email. The owner wants «KERBEROS
основной», «KERBEROS резерв», «KERBEROS авто», and the probe of his Remnawave template
SE-auto: one sample, 10 s to answer, HEAD."""

import json

from test_one_button import GO, OUT, PANEL
from test_reality_443 import SECOND, first_run
from test_reserve_server import NEW, server_app
from test_xui_flow import LOGIN, ROLLBACK, last_run
from test_xui_reserve import HAPP

from kerberos.fixes import subscription, xui_names
from kerberos.fixes.journal import RunStore
from kerberos.flow import EXIT_OK
from kerberos.panel.xui_fake import config_name, observatory

NAMES = ["KERBEROS основной", "KERBEROS резерв", "KERBEROS авто"]
NEWER_RUN = ["down", "enter", "enter", "enter", *LOGIN, "x"]  # not «Откатить всё»
OLD_PROBE = {"destination": subscription.PROBE_URLS[1], "interval": "85s"}


def happ_names(app):
    return [d["remarks"] for d in app.env.xui_transport.json_sub("sub-1", HAPP)]


def happ_probe(app):
    docs = app.env.xui_transport.json_sub("sub-1", HAPP)
    return next(d for d in docs if d["remarks"] == xui_names.BALANCER)["burstObservatory"][
        "pingConfig"
    ]


def main_inbound(app):
    return next(i for i in app.env.xui_transport.inbounds if i["id"] == 1)


def as_before_k47(app, remark="conf-1"):
    """The reserve as a KERBEROS of before K47 left it: the main under its own name, the
    default template of names, the probe of two fields."""
    panel = app.env.xui_transport
    main_inbound(app)["remark"] = remark
    store = RunStore(app.env.state, app.env.clock)
    run = store.runs()[0]
    for change in run["changes"]:
        change["details"].pop("names", None)  # the journal of before K47 has no names
    store.save(run)
    panel.settings.pop("remarkTemplate", None)
    panel.settings["subJsonObservatory"] = json.dumps(OLD_PROBE)
    panel.start_sub()


def names_rows(app):
    return [i for i in app.session.data["plan"] if i.fix_id == xui_names.FIX]


def names_changes(app):
    return [c for c in last_run(app)["changes"] if c["fixId"] == xui_names.FIX]


def test_a_new_reserve_shows_main_reserve_auto_without_the_email():
    app, _term = first_run()
    assert happ_names(app) == NAMES
    ping = happ_probe(app)
    assert (ping["sampling"], ping["timeout"], ping["httpMethod"]) == (1, "10s", "HEAD")
    assert ping["destination"] in subscription.PROBE_URLS, "the address of this panel (K26)"
    [reserve] = [c for c in last_run(app)["changes"] if c["fixId"] == "xui.reserve"]
    assert reserve["details"]["names"] == {"inbounds": {"1": "Reality"},
                                           "written": {"1": "KERBEROS основной"}}  # fmt: skip


def test_rollback_of_a_new_reserve_puts_the_old_name_back():
    app, _term = first_run()
    app.env.terminal.feed(*ROLLBACK)
    app.run("rollback")
    assert main_inbound(app)["remark"] == "Reality"
    assert app.env.xui_transport.settings.get("remarkTemplate") in (
        None, xui_names.TEMPLATE_DEFAULT)  # fmt: skip


def test_check_finds_a_reserve_of_before_k47():
    app, _term = first_run()
    first = [f for f in last_run(app)["findingsAfter"] if f["checkId"] == xui_names.FIX]
    assert first and all(f["ok"] for f in first), "a new reserve is in order at once"
    as_before_k47(app)
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    [before] = [f for f in last_run(app)["findings"] if f["checkId"] == xui_names.FIX]
    assert not before["ok"] and before["evidence"] == {"off": ["template", "probe"], "renames": 1}


def test_a_reserve_of_before_k47_gets_the_names_and_the_probe():
    app, term = first_run()
    as_before_k47(app)
    assert happ_names(app) == ["conf-1-demo-user-1", "KERBEROS резерв-demo-user-1",
                               "KERBEROS авто"]  # fmt: skip
    term.frames.clear()
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    [row] = names_rows(app)
    assert row.selected, "marked by default, though its risk is low"
    assert happ_names(app) == NAMES
    probe = json.loads(app.env.xui_transport.settings["subJsonObservatory"])
    assert probe == {**OLD_PROBE, "sampling": 1, "timeout": "10s", "httpMethod": "HEAD"}
    [change] = names_changes(app)
    assert change["state"] == "applied" and change["details"]["inbounds"] == {"1": "conf-1"}
    after = [f for f in last_run(app)["findingsAfter"] if f["checkId"] == xui_names.FIX]
    assert after and all(f["ok"] for f in after)


def test_a_second_run_changes_nothing():
    app, _term = first_run()
    as_before_k47(app)
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    writes = len(app.env.xui_transport.mutations)
    again = {"params": {}, "details": {}}
    assert xui_names.write(app.session.panel, again, lambda: None, OLD_PROBE) is None
    assert again["details"]["settings"] == {} and again["details"]["written"] == {}
    assert len(app.env.xui_transport.mutations) == writes, "nothing written twice"


def test_rollback_puts_the_name_template_and_probe_back():
    app, _term = first_run()
    as_before_k47(app)
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*NEWER_RUN)
    app.run("rollback")
    panel = app.env.xui_transport
    assert main_inbound(app)["remark"] == "conf-1"
    assert panel.settings["remarkTemplate"] == xui_names.TEMPLATE_DEFAULT
    assert json.loads(panel.settings["subJsonObservatory"]) == OLD_PROBE


def test_what_the_person_chose_stays():
    app, _term = first_run()
    as_before_k47(app, remark="KERBEROS NL")
    panel = app.env.xui_transport
    panel.settings["remarkTemplate"] = "🌐 {{INBOUND}}"
    own = {"destination": "https://example.com/204", "interval": "30s"}
    panel.settings["subJsonObservatory"] = json.dumps(own)
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    assert not names_rows(app), "nothing of KERBEROS to put right"
    assert main_inbound(app)["remark"] == "KERBEROS NL"
    assert panel.settings["remarkTemplate"] == "🌐 {{INBOUND}}"
    assert json.loads(panel.settings["subJsonObservatory"]) == own


def test_a_name_edited_since_is_asked_about():
    app, _term = first_run()
    as_before_k47(app)
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    [change] = names_changes(app)
    main_inbound(app)["remark"] = "mine"
    asked = []
    refusal = xui_names.undo(app.session.panel, change, lambda diff: asked.append(diff) or False)
    assert refusal == "changed_in_panel" and asked
    assert main_inbound(app)["remark"] == "mine"


# -- pure parts -----------------------------------------------------------------------
def test_renames_keep_names_of_kerberos_and_number_the_rest():
    here = [{"id": 1, "remark": "conf-1"}, {"id": 3, "remark": "KERBEROS основной"},
            {"id": 5, "remark": "de"}]  # fmt: skip
    balancer = {"inboundIds": [5, 1, 3, 9]}
    assert xui_names.renames(here, balancer) == {5: "KERBEROS основной 2",
                                                 1: "KERBEROS основной 3"}  # fmt: skip


def test_probe_value():
    fresh = {"destination": subscription.PROBE_URLS[2], "interval": "70s"}
    assert json.loads(xui_names.probe_value("", fresh)) == {**fresh, **xui_names.PROBE}
    upgraded = xui_names.probe_value(json.dumps(OLD_PROBE), fresh)
    assert json.loads(upgraded) == {**OLD_PROBE, **xui_names.PROBE}
    assert xui_names.probe_value(upgraded, fresh) is None, "already the new one"
    assert xui_names.probe_value('{"interval": "2m"}', fresh) is None, "the person's own"
    assert xui_names.probe_value('{"destination": "https://example.com/", "interval": "60s"}',
                                 fresh) is None  # fmt: skip
    assert xui_names.probe_value("not json", fresh) is None


def test_the_fake_names_configs_as_3x_ui_does():
    assert config_name(xui_names.TEMPLATE_DEFAULT, "conf-1", "u1") == "conf-1-u1"
    assert config_name(xui_names.TEMPLATE, "conf-1", "u1") == "conf-1"
    assert config_name("", "conf-1", "u1") == "conf-1-u1"
    assert config_name(xui_names.TEMPLATE_DEFAULT, "", "u1") == "u1"


def test_the_fake_probe_fills_defaults_as_3x_ui_does():
    assert observatory("") == {"destination": "https://www.google.com/generate_204",
                               "connectivity": "", "interval": "1m", "sampling": 2,
                               "timeout": "5s", "httpMethod": "HEAD"}  # fmt: skip
    ping = observatory(json.dumps({**OLD_PROBE, **xui_names.PROBE}))
    assert (ping["interval"], ping["sampling"], ping["timeout"]) == ("85s", 1, "10s")


def test_remnawave_template_of_before_k47_is_kerberos_own():
    probe = {"interval": "75s", "destination": subscription.PROBE_URLS[3]}
    wanted = subscription.build("reserve", ["example.com"], probe)
    assert wanted["burstObservatory"]["pingConfig"]["timeout"] == "10s"
    old = subscription.before_k47(wanted)
    assert old["burstObservatory"]["pingConfig"]["timeout"] == "5s"
    assert subscription.own_write("reserve", old)
    assert subscription.own_write("reserve", subscription.before_k36(old))
    edited = subscription.before_k47(wanted)
    edited["burstObservatory"]["pingConfig"]["timeout"] = "3s"
    assert not subscription.own_write("reserve", edited), "a hand edit is asked about"


def test_new_reserve_server_flow_still_runs_in_one_go():
    app, _term = server_app(NEW + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    assert happ_names(app) == NAMES
