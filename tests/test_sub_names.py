"""K47, K48: names of the 3x-ui reserve in Happ and its probe (tech.md §7.6 «Имена в
подписке»).

Happ showed «conf-1-<email>», «KERBEROS резерв», «KERBEROS авто». K47 named the main
«KERBEROS основной»; the owner then wanted the country of each server with its flag (K48):
«🇳🇱 Нидерланды (Основной)», «🇵🇱 Польша (Резерв)», «🔄 Авто». 3x-ui keeps no country, so it
comes from whois, with consent only. The probe is the one of his Remnawave template SE-auto:
one sample, 10 s to answer, HEAD."""

import json

from helpers import seen
from test_one_button import GO, OUT, PANEL
from test_reality_443 import AGAIN, SECOND, first_run
from test_reserve_domain import reserve_inbound
from test_reserve_server import FORM, NEW, NO_DOMAIN, server_app
from test_xui_flow import LOGIN, last_run
from test_xui_reserve import ASKED, HAPP, PICK, SKIP, reserve_app, signed_in

from kerberos.copy import country_name, t
from kerberos.demo.xui import RESERVE_IP, XUI_IP
from kerberos.fixes import subscription, xui_names
from kerberos.fixes.journal import RunStore
from kerberos.flow import EXIT_OK
from kerberos.panel.xui_fake import FakeXui, config_name, observatory
from kerberos.whois import AsInfo

NAMES = ["🇳🇱 Нидерланды (Основной)", "🇵🇱 Польша (Резерв)", "🔄 Авто"]
K47 = ["KERBEROS основной", "KERBEROS резерв", "KERBEROS авто"]
NEWER_RUN = ["down", "enter", "enter", "enter", *LOGIN, "x"]  # not «Откатить всё»
OLD_PROBE = {"destination": subscription.PROBE_URLS[1], "interval": "85s"}
NO_WHOIS = ["down", "enter"]  # «Нет, без страны в названиях»


def happ_names(app):
    return [d["remarks"] for d in app.env.xui_transport.json_sub("sub-1", HAPP)]


def happ_probe(app):
    docs = app.env.xui_transport.json_sub("sub-1", HAPP)
    return next(d for d in docs if "burstObservatory" in d)["burstObservatory"]["pingConfig"]


def main_inbound(app):
    return next(i for i in app.env.xui_transport.inbounds if i["id"] == 1)


def balancer(app):
    [row] = app.env.xui_transport.balancers
    return row


def reserve_change(store):
    return next(c for c in store.runs()[0]["changes"] if c["fixId"] == "xui.reserve")


def as_k47(app, main="KERBEROS основной", journal=True):
    """The reserve as K47 left it: «KERBEROS основной», «KERBEROS резерв», «KERBEROS авто»."""
    store = RunStore(app.env.state, app.env.clock)
    run = store.runs()[0]
    change = next(c for c in run["changes"] if c["fixId"] == "xui.reserve")
    change["details"]["names"] = (
        {"inbounds": {"1": "Reality"}, "written": {"1": "KERBEROS основной"}} if journal else {}
    )
    store.save(run)
    main_inbound(app)["remark"] = main
    reserve_inbound(app)[0]["remark"] = "KERBEROS резерв"
    balancer(app)["remark"] = "KERBEROS авто"


def as_before_k47(app, remark="conf-1"):
    """The reserve as a KERBEROS of before K47 left it: the main under its own name, the
    default template of names, the probe of two fields, no names in the journal."""
    as_k47(app, main=remark, journal=False)
    panel = app.env.xui_transport
    panel.settings.pop("remarkTemplate", None)
    panel.settings["subJsonObservatory"] = json.dumps(OLD_PROBE)
    panel.start_sub()


def names_rows(app):
    return [i for i in app.session.data["plan"] if i.fix_id == xui_names.FIX]


def names_changes(app):
    return [c for c in last_run(app)["changes"] if c["fixId"] == xui_names.FIX]


def names_finding(app, key="findings"):
    [found] = [f for f in last_run(app)[key] if f["checkId"] == xui_names.FIX]
    return found


# -- a new reserve ---------------------------------------------------------------------
def test_a_new_reserve_is_named_by_the_countries_of_its_servers():
    app, _term = first_run()
    assert happ_names(app) == NAMES
    ping = happ_probe(app)
    assert (ping["sampling"], ping["timeout"], ping["httpMethod"]) == (1, "10s", "HEAD")
    assert ping["destination"] in subscription.PROBE_URLS, "the address of this panel (K26)"
    rid = str(reserve_inbound(app)[0]["id"])
    names = reserve_change(RunStore(app.env.state, app.env.clock))["details"]["names"]
    assert names == {"inbounds": {"1": "Reality", rid: "Резерв"},
                     "written": {"1": NAMES[0], rid: NAMES[1]}}  # fmt: skip
    assert sorted(sum(app.env.whois.queries, [])) == [XUI_IP, RESERVE_IP]
    assert names_finding(app, "findingsAfter")["ok"], "the check sees the same names"


def test_without_whois_the_names_go_bare():
    app, term = server_app(FORM + NO_DOMAIN + NO_WHOIS + GO + PANEL + OUT)
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("s5.whois.question.xui")[:40])
    assert happ_names(app) == ["Основной", "Резерв", "🔄 Авто"]
    assert app.env.whois.queries == [], "no address left this server"
    assert app.env.state.answers()["whois"] is False


def test_whois_is_asked_at_s5_once_the_panel_has_a_node():
    app, term = first_run()
    app.env.state.remember(whois=None)
    term.frames.clear()
    app.env.terminal.feed(*(AGAIN + ["enter", "esc", "esc"] + GO + OUT))
    assert app.run("fix") == EXIT_OK
    assert seen(term, t("s5.whois.question.xui")[:40])
    term.frames.clear()
    app.env.terminal.feed(*(AGAIN + ["esc", "esc", "q", "enter"]))  # nothing left: leave
    assert app.run("fix") == EXIT_OK
    assert not seen(term, t("s5.whois.question.xui")[:40]), "asked once"
    assert seen(term, t("access.answer.whois.yes.xui")[:30]), "S4 tells the answer kept"


def test_a_3x_ui_server_without_a_reserve_is_not_asked_about_whois():
    app, term = server_app(ASKED + SKIP + GO + PANEL + OUT)  # without a reserve
    assert app.run("fix") == EXIT_OK
    assert not seen(term, t("s5.whois.question.xui")[:40])
    assert "whois" not in app.env.state.answers()


# -- a reserve set up before -----------------------------------------------------------
def test_k47_names_give_a_finding_and_get_the_countries():
    app, term = first_run()
    as_k47(app)
    assert happ_names(app) == K47
    weights = dict(balancer(app)["memberWeights"])
    term.frames.clear()
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    before = names_finding(app)
    assert not before["ok"] and before["evidence"] == {"off": ["names"], "renames": 3}
    [row] = names_rows(app)
    assert row.selected, "marked by default, though its risk is low"
    assert happ_names(app) == NAMES
    assert balancer(app)["memberWeights"] == weights, "the reserve keeps its weight"
    assert app.env.xui_transport.balancer_updates == [balancer(app)["id"]]
    [change] = names_changes(app)
    assert change["details"]["balancerName"] == {"id": balancer(app)["id"], "old": K47[2],
                                                 "written": NAMES[2]}  # fmt: skip
    assert names_finding(app, "findingsAfter")["ok"]


def test_a_reserve_of_before_k47_gets_the_names_and_the_probe():
    app, term = first_run()
    as_before_k47(app)
    assert happ_names(app) == ["conf-1-demo-user-1", "KERBEROS резерв-demo-user-1",
                               "KERBEROS авто"]  # fmt: skip
    term.frames.clear()
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    assert names_finding(app)["evidence"] == {"off": ["template", "probe", "names"],
                                              "renames": 3}  # fmt: skip
    assert happ_names(app) == NAMES
    probe = json.loads(app.env.xui_transport.settings["subJsonObservatory"])
    assert probe == {**OLD_PROBE, "sampling": 1, "timeout": "10s", "httpMethod": "HEAD"}
    [change] = names_changes(app)
    assert change["state"] == "applied" and change["details"]["inbounds"]["1"] == "conf-1"


def test_a_second_write_changes_nothing():
    app, _term = first_run()
    as_k47(app)
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    writes = len(app.env.xui_transport.mutations)
    again = {"params": {}, "details": {}}
    client = app.session.panel
    codes = {"": "NL", RESERVE_IP: "PL"}
    assert xui_names.write(client, again, lambda: None, OLD_PROBE, lambda _a: codes,
                           client.marks()) is None  # fmt: skip
    assert again["details"]["settings"] == {} and again["details"]["written"] == {}
    assert len(app.env.xui_transport.mutations) == writes, "nothing written twice"


def test_rollback_puts_the_k47_names_back():
    app, _term = first_run()
    as_k47(app)
    weights = dict(balancer(app)["memberWeights"])
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    app.env.terminal.feed(*NEWER_RUN)
    app.run("rollback")
    assert happ_names(app) == K47
    assert balancer(app)["memberWeights"] == weights


def test_a_name_the_person_changed_after_kerberos_stays():
    app, term = first_run()
    main_inbound(app)["remark"] = "🇩🇪 Германия (Основной)"  # whois was wrong: they put it right
    reserve_inbound(app)[0]["remark"] = "my reserve"
    term.frames.clear()
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    assert names_finding(app)["ok"] and not names_rows(app)
    assert happ_names(app) == ["🇩🇪 Германия (Основной)", "my reserve", "🔄 Авто"]


def test_what_the_person_chose_before_kerberos_stays():
    app, _term = first_run()
    as_before_k47(app, remark="KERBEROS NL")
    reserve_inbound(app)[0]["remark"] = NAMES[1]
    balancer(app)["remark"] = NAMES[2]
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


def test_the_persons_own_reserve_inbound_keeps_its_name():
    app, _term = reserve_app(ASKED + PICK + GO + PANEL + OUT)  # the node's own inbound
    app.env.xui_transport.start_sub()
    assert app.run("fix") == EXIT_OK
    names = happ_names(app)
    assert names[0] == "🇳🇱 Нидерланды (Основной)" and "fi-1 Reality" in names[1]
    assert names[-1] == "🔄 Авто"


def test_a_name_edited_since_is_asked_about():
    app, _term = first_run()
    as_k47(app)
    app.env.terminal.feed(*SECOND)
    assert app.run("fix") == EXIT_OK
    [change] = names_changes(app)
    main_inbound(app)["remark"] = "mine"
    asked = []
    refusal = xui_names.undo(app.session.panel, change, lambda diff: asked.append(diff) or False)
    assert refusal == "changed_in_panel" and asked
    assert main_inbound(app)["remark"] == "mine"


# -- pure parts -----------------------------------------------------------------------
def test_names_by_role_number_and_country():
    assert xui_names.role_name("main", 1, "nl") == "🇳🇱 Нидерланды (Основной)"
    assert xui_names.role_name("main", 2, "NL") == "🇳🇱 Нидерланды (Основной 2)"
    assert xui_names.role_name("reserve", 1, "") == "Резерв"
    assert xui_names.role_name("reserve", 1, "XY") == "🇽🇾 XY (Резерв)"
    assert country_name("pl") == "Польша"


def test_names_of_kerberos_are_known_in_every_version():
    for name in ["KERBEROS основной", "KERBEROS основной 2", "KERBEROS резерв", "Основной",
                 "Резерв 3", "🇳🇱 Нидерланды (Основной)", "🇰🇷 Южная Корея (Резерв 2)"]:  # fmt: skip
        assert xui_names.kerberos_name(name), name
    for name in ["Reality", "KERBEROS NL", "Основной)", "fi-1 Reality", "(Резерв)"]:
        assert not xui_names.kerberos_name(name), name
    assert xui_names.reserve_name("🇵🇱 Польша (Резерв)") and xui_names.reserve_name("Резерв")
    assert xui_names.reserve_name("KERBEROS резерв")
    assert not xui_names.reserve_name("KERBEROS основной")
    assert not xui_names.reserve_name("Основной")


def members(*rows):
    return [{"id": i, "remark": r, "role": role, "number": n, "address": a}
            for i, r, role, n, a in rows]  # fmt: skip


def test_renames_keep_what_the_person_gave():
    found = members((1, "conf-1", "main", 1, ""), (3, "KERBEROS основной", "main", 2, ""),
                    (5, "KERBEROS NL", "main", 3, ""), (7, "KERBEROS резерв", "reserve", 1,
                                                        "198.51.100.20"),
                    (9, "fi-1 Reality", "reserve", 2, "198.51.100.21"))  # fmt: skip
    codes = {"": "NL", "198.51.100.20": "DE"}
    assert xui_names.renames(found, codes, {}) == {1: "🇳🇱 Нидерланды (Основной)",
                                                   3: "🇳🇱 Нидерланды (Основной 2)",
                                                   7: "🇩🇪 Германия (Резерв)"}  # fmt: skip
    # KERBEROS named 1 before and the person changed it since: theirs
    assert 1 not in xui_names.renames(found, codes, {"1": "Основной"})


def test_a_country_whois_does_not_tell_this_time_stays():
    found = members((1, "🇳🇱 Нидерланды (Основной)", "main", 1, ""))
    assert xui_names.renames(found, {}, {"1": "🇳🇱 Нидерланды (Основной)"}) == {}
    assert xui_names.renames(found, {"": "DE"}, {"1": "🇳🇱 Нидерланды (Основной)"}) == {
        1: "🇩🇪 Германия (Основной)"}  # fmt: skip


def test_marks_come_from_the_journal_and_skip_what_went_back():
    runs = [  # newest first, as RunStore gives them
        {"changes": [{"fixId": "xui.sub_names", "state": "rolled_back",
                      "details": {"written": {"1": "gone"}}}]},
        {"changes": [{"fixId": "xui.sub_names", "state": "applied",
                      "details": {"written": {"1": "🇳🇱 Нидерланды (Основной)"}}}]},
        {"changes": [{"fixId": "xui.reserve", "state": "applied",
                      "details": {"balancer": 4, "names": {"written": {"1": "x", "9": "y"}}}},
                     {"fixId": "xui.reserve", "state": "failed", "details": {"balancer": 5}}]},
    ]  # fmt: skip
    assert xui_names.marks(runs) == {"balancers": [4], "named": {
        "1": "🇳🇱 Нидерланды (Основной)", "9": "y"}}  # fmt: skip


def test_countries_by_address_and_domain():
    asn = {"203.0.113.50": AsInfo("1", "A", "nl"), "198.51.100.20": AsInfo("2", "B", "PL")}
    dns = {"reserve.example.com": ["2001:db8::1", "198.51.100.20"]}
    codes = xui_names.countries(asn, dns, "203.0.113.50", ["reserve.example.com", "192.0.2.9"])
    assert codes == {"": "NL", "reserve.example.com": "PL"}
    assert xui_names.countries(None, dns, "203.0.113.50", []) == {}


def test_own_balancer_by_the_journal_or_a_name_of_kerberos():
    rows = [{"id": 2, "remark": "mine", "enabled": True, "inboundIds": [1, 10]},
            {"id": 3, "remark": "KERBEROS авто", "enabled": True, "inboundIds": [1]}]  # fmt: skip
    assert xui_names.own_balancer(rows, {1}, {10}) is None, "a person's, and one without reserve"
    assert xui_names.own_balancer(rows, {1}, {10}, [2])["id"] == 2
    rows[1]["inboundIds"] = [1, 10]
    assert xui_names.own_balancer(rows, {1}, {10})["id"] == 3


def test_the_fake_and_the_client_update_a_balancer_as_3x_ui_does():
    panel = FakeXui(release=(3, 12))
    client = signed_in(panel)
    made = client.create_balancer({"remark": "KERBEROS авто", "strategy": "leastLoad",
                                   "inboundIds": [1], "memberWeights": {"1": 100.0},
                                   "sortOrder": 1, "enabled": True})  # fmt: skip
    row = client.update_balancer(made["id"], {"remark": "🔄 Авто"})
    assert row["remark"] == "🔄 Авто" and row["memberWeights"] == {1: 100.0}
    form = {"remark": "x", "strategy": "leastLoad", "inboundIds": [1], "sortOrder": 1}
    client.request("POST", f"panel/api/sub-balancers/{made['id']}", form=form)
    assert panel.balancers[0]["memberWeights"] is None, "3x-ui drops weights left out"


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
