"""K50: no foreign SNI (tech.md v63, §7.6, §10.2, §10.4, §10.5).

Found on the owner's 3x-ui server: the main server did not ping in Happ. «Свой домен» kept
the old foreign name in serverNames for a day, and 3x-ui hands every link and every
document of the JSON subscription a random name of that list: part of the clients got the
foreign one, and a foreign SNI on the IP of a hoster is what the censor cuts. Since v63
«Свой домен» writes the own domain only; a foreign name left next to it (a run before v63,
a hand edit) is a finding, and `reality.own_names` takes it out.
"""

import json

from helpers import OLD_NAME, before_v63, seen
from hypothesis import given
from hypothesis import strategies as st
from test_own_profile import checked, move, profile_of, reality_of
from test_self_steal_flow import APPLY, NL1_SELF_STEAL, domain_keys, fleet, run_fix

from kerberos.copy import t
from kerberos.demo.xui import XUI_DOMAIN
from kerberos.fixes.journal import RunStore
from kerberos.fixes.own_names import strip_profile, strip_stream
from kerberos.flow import EXIT_OK, EXIT_ROLLBACK_FAILED
from kerberos.screens.fix import warning_of

DOMAIN = "nl-1.example.com"
# A later «Исправление» on the same server: S3, kz-1's port, the summary of S4, no domain
# for the other nodes on the start screen (K37), Enter fixes all (K32), S9.
AGAIN = ["enter", "esc", "enter", "esc", "enter", "enter"]
# The newest run, under «Откатить всё» (K42): all its changes, consent, the panel login.
LATEST = ["down", "enter", "enter", "enter"]
ROLLBACK = LATEST + list("admin") + ["enter"] + list("pw") + ["enter", "x"]


def store_of(app):
    return RunStore(app.env.state, app.env.clock)


def names_of(panel, name="nl-1"):
    return reality_of(profile_of(panel, name))["streamSettings"]["realitySettings"][
        "serverNames"]  # fmt: skip


def stolen(names=(OLD_NAME,)):
    """nl-1 on its own domain; then `names` next to it, as a run before v63 left them."""
    panel, nodes = fleet()
    app, _term, code = run_fix(domain_keys(NL1_SELF_STEAL, DOMAIN) + APPLY, panel, nodes)
    assert code == EXIT_OK
    for old in names:
        before_v63(app, panel, old)
    return app, panel, nodes


def sni_of(findings, name, names):
    uuid = next(u for u, n in names.items() if n == name)
    return next(f for f in findings if f["checkId"] == "reality.foreign_sni"
                and f["target"] == f"node:{uuid}")  # fmt: skip


def own_names_items(plan, names, name="nl-1"):
    return [i for i in plan if i.fix_id == "reality.own_names" and names.get(i.node_uuid,
            names.get(i.target.partition(":")[2])) == name]  # fmt: skip


# -- the check --------------------------------------------------------------------------------
def test_a_foreign_name_next_to_the_own_domain_is_a_finding():
    _app, panel, nodes = stolen()
    findings, plan, names = checked(panel, nodes)
    found = sni_of(findings, "nl-1", names)
    assert found["ok"] is False and found["risk"] == "high"
    assert found["evidence"]["foreign"] == [OLD_NAME]
    assert found["fixId"] == "reality.own_names", "not «Свой домен» again: the domain is there"
    [item] = own_names_items(plan, names)
    assert item.selected, "high risk: marked by default"
    assert item.params["foreign"] == [OLD_NAME]
    assert warning_of(item) == t("fix.own_names.warning", names=OLD_NAME), "before consent"
    assert not [i for i in plan if i.fix_id == "self_steal" and names.get(i.node_uuid) == "nl-1"]


def test_the_name_of_another_node_and_a_name_without_dns_are_not_foreign():
    _app, panel, nodes = stolen(names=("nl-2.example.com", "old.example.org"))
    findings, plan, names = checked(panel, nodes)
    assert sni_of(findings, "nl-1", names)["ok"] is True
    assert "foreign" not in sni_of(findings, "nl-1", names)["evidence"]
    assert not own_names_items(plan, names)


def test_the_own_domain_alone_is_no_finding():
    _app, panel, nodes = stolen(names=())
    findings, plan, names = checked(panel, nodes)
    assert sni_of(findings, "nl-1", names)["ok"] is True
    assert not [i for i in plan if i.fix_id == "reality.own_names"]


def test_a_profile_shared_with_other_nodes_is_left_to_the_person():
    """A foreign name on a shared profile may still be the name another node needs."""
    _app, panel, nodes = stolen()
    move(panel, "kz-1", "nl-1", tags=[reality_of(profile_of(panel, "nl-1"))["tag"]])
    findings, plan, names = checked(panel, nodes)
    found = sni_of(findings, "nl-1", names)
    assert found["ok"] is False and found["fixId"] is None
    assert not own_names_items(plan, names)


def test_texts_of_a_foreign_name_name_it():
    _app, panel, nodes = stolen()
    findings, _plan, names = checked(panel, nodes)
    from kerberos.report.view import variant

    found = sni_of(findings, "nl-1", names)
    assert variant("check.reality.foreign_sni.title", found["evidence"]).endswith(".foreign")
    assert OLD_NAME in t("check.reality.foreign_sni.title.foreign", foreign=OLD_NAME)


# -- the fix on Remnawave ---------------------------------------------------------------------
def fix_again(app, keys=AGAIN):
    app.env.terminal.feed(*keys)
    return app.run("fix")


def test_own_names_leave_and_the_finalization_of_the_old_run_is_closed():
    app, panel, nodes = stolen()
    key = reality_of(profile_of(panel, "nl-1"))["streamSettings"]["realitySettings"]["privateKey"]
    hosts = json.dumps(panel.hosts)
    assert fix_again(app) == EXIT_OK
    assert names_of(panel) == [DOMAIN]
    settings = reality_of(profile_of(panel, "nl-1"))["streamSettings"]["realitySettings"]
    assert settings["privateKey"] == key and settings["dest"] == "127.0.0.1:8445"
    assert json.dumps(panel.hosts) == hosts, "only the profile changes"
    store = store_of(app)
    runs = store.runs()
    [change] = [c for c in runs[0]["changes"] if c["fixId"] == "reality.own_names"]
    assert change["state"] == "applied" and change["details"]["removed"] == [OLD_NAME]
    assert "DEMO_KEY" not in json.dumps(runs[0]), "the Reality key stays in 0600 snapshots"
    old = store.load(runs[1]["runId"])
    assert old["pending"] == [], "nothing left to finalize: S1 reminds of nothing"
    [closed] = old["finalized"]
    assert closed["by"] == change["changeId"]


def test_a_third_run_plans_nothing_for_the_names():
    app, panel, nodes = stolen()
    fix_again(app)
    _findings, plan, names = checked(panel, nodes)
    assert not [i for i in plan if i.fix_id in ("reality.own_names", "self_steal")
                and names.get(i.node_uuid) == "nl-1"]  # fmt: skip


def test_rollback_brings_the_names_back():
    app, panel, _nodes = stolen()
    fix_again(app)
    app.env.terminal.feed(*ROLLBACK)
    assert app.run("rollback") == EXIT_OK
    assert names_of(panel) == [DOMAIN, OLD_NAME]


def test_rollback_asks_when_the_profile_was_edited_after():
    app, panel, _nodes = stolen()
    fix_again(app)
    profile_of(panel, "nl-1")["config"]["log"] = {"loglevel": "debug"}
    keys = LATEST + list("admin") + ["enter"] + list("pw") + ["enter"]
    app.env.terminal.feed(*keys, "esc", "esc", "x")  # leave the diff, keep it, close
    assert app.run("rollback") == EXIT_ROLLBACK_FAILED
    assert names_of(panel) == [DOMAIN]
    assert seen(app.env.terminal, t("rb.diff.question"))


# -- the fix on 3x-ui -------------------------------------------------------------------------
def xui_stolen():
    from test_xui_flow import APPLY as XUI_APPLY
    from test_xui_flow import PANEL, TO_PLAN, steal, xui_app

    app, _term = xui_app(TO_PLAN + steal() + XUI_APPLY + PANEL + ["enter"])
    assert app.run("fix") == EXIT_OK
    before_v63(app)
    return app


def xui_names(app):
    return app.env.xui_transport.stream(1)["realitySettings"]["serverNames"]


def test_3xui_hands_out_a_random_name_of_server_names():
    """The fake does what v3.12 does (`json_service.go`): the found cause, kept by a test."""
    from test_xui_fake_json import HAPP, REALITY, panel_with

    panel = panel_with()
    stream = json.loads(json.dumps(REALITY))
    stream["realitySettings"]["serverNames"] = ["example.com", OLD_NAME]
    panel.inbounds[0]["streamSettings"] = json.dumps(stream)
    picked = set()
    for _ in range(20):
        [doc] = [d for d in panel.json_sub("sub-1", HAPP) if d["remarks"].startswith("main")]
        picked.add(doc["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"])
    assert picked == {"example.com", OLD_NAME}, "part of the documents get the foreign name"


def test_3xui_own_names_leave_the_inbound_and_rollback_returns_them():
    from test_xui_flow import CHOOSE, LOGIN

    app = xui_stolen()
    assert xui_names(app) == [XUI_DOMAIN, OLD_NAME]
    again = CHOOSE + LOGIN + ["enter", "esc", "enter", "enter"]  # S4, no reserve, fix, S9
    assert fix_again(app, again) == EXIT_OK
    assert xui_names(app) == [XUI_DOMAIN]
    store = store_of(app)
    [change] = [c for c in store.runs()[0]["changes"] if c["fixId"] == "reality.own_names"]
    assert change["details"]["panel"] == "3x-ui" and change["details"]["inbounds"] == ["1"]
    assert "DEMO_KEY_XUI" not in json.dumps(store.runs()[0])
    assert store.load(store.runs()[1]["runId"])["pending"] == []
    app.env.terminal.feed(*LATEST, *LOGIN, "x")
    assert app.run("rollback") == EXIT_OK
    assert xui_names(app) == [XUI_DOMAIN, OLD_NAME]


def test_3xui_a_foreign_name_on_the_main_server_is_planned():
    from test_xui_flow import CHOOSE, LOGIN

    app = xui_stolen()
    app.env.terminal.feed(*CHOOSE, *LOGIN, "enter", "esc", "esc", "q", "enter")  # S7, out
    app.run("fix")
    findings = [f for f in app.session.data["findings"] if f["checkId"] == "reality.foreign_sni"]
    assert [f["evidence"].get("foreign") for f in findings if not f["ok"]] == [[OLD_NAME]]
    [item] = [i for i in app.session.data["plan"] if i.fix_id == "reality.own_names"]
    assert item.selected and item.params["foreign"] == [OLD_NAME]


# -- pure functions ---------------------------------------------------------------------------
NAMES = st.lists(st.sampled_from(["a.example.com", "b.example.com", "www.example.net",
                                  "old.example.org", ""]), max_size=6)  # fmt: skip


@given(NAMES, NAMES)
def test_strip_keeps_every_other_name_in_order_and_twice_changes_nothing(names, foreign):
    stream = {"security": "reality", "realitySettings": {"serverNames": names, "target": "x"}}
    once = strip_stream(stream, foreign)
    assert once["realitySettings"]["serverNames"] == [n for n in names if n not in foreign]
    assert once["realitySettings"]["target"] == "x"
    assert strip_stream(once, foreign) == once
    assert stream["realitySettings"]["serverNames"] == names, "the input stays as it was"


@given(NAMES, NAMES)
def test_strip_profile_touches_only_reality(names, foreign):
    config = {"inbounds": [
        {"tag": "R", "protocol": "vless", "streamSettings": {
            "security": "reality", "realitySettings": {"serverNames": names}}},
        {"tag": "X", "protocol": "vless", "streamSettings": {
            "security": "tls", "tlsSettings": {"serverName": "www.example.net"}}},
    ]}  # fmt: skip
    once = strip_profile(config, foreign)
    assert once["inbounds"][1] == config["inbounds"][1]
    reality = once["inbounds"][0]["streamSettings"]["realitySettings"]
    assert reality["serverNames"] == [n for n in names if n not in foreign]
    assert strip_profile(once, foreign) == once
