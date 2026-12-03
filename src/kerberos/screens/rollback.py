"""Rollback of a past run, whole or change by change (tech.md §11.4, §5.3).

Changes go back in reverse order. A change on a node is rolled back by its
agent; the agent refuses when a file was changed after KERBEROS (a later
change touches it): then that later change has to go back first.

«Откатить всё» (K42) takes every run back, newest first, with one panel sign-in;
each run still gets its own rollback run and report.
"""

from __future__ import annotations

import copy
from datetime import datetime
from typing import TYPE_CHECKING, Any, Optional

from rich.console import Group
from rich.text import Text

from kerberos.copy import t
from kerberos.fixes.engine import ROLLBACKABLE
from kerberos.fixes.journal import RunStore, iso
from kerberos.fixes.panel_changes import PANEL_FIXES, undo
from kerberos.flow import EXIT_INTERRUPTED, EXIT_OK, EXIT_PANEL, EXIT_ROLLBACK_FAILED
from kerberos.nodes.transport import NodeAgentError, Target, TransportError
from kerberos.report.areas import label_key
from kerberos.report.markdown import kept_packages
from kerberos.report.view import change_target
from kerberos.screens.check import write_report
from kerberos.screens.fix import agree, error_text
from kerberos.ui.widgets import Checklist, Consent, Menu, Notice

if TYPE_CHECKING:
    from kerberos.app import App


def node_of(run: dict, target: str) -> Optional[dict]:
    ref = target.partition(":")[2]
    return next((n for n in run["nodes"] if n["uuid"] == ref), None)


def label(app: App, run: dict, change: dict) -> str:
    # Named the way S9 and report.md name it: two host changes are «хост NL Reality» and
    # «хост DE Reality», not two lines «панель: …» (K19).
    names = {n["uuid"]: n["name"] for n in run["nodes"]}
    name = change_target(change["target"], change["params"], names)
    ports = ", ".join(change["params"].get("ports", []))
    text = t(
        label_key(change["fixId"], change["params"]),
        ports=ports,
        port=change["params"].get("port", ""),
        domain=change["params"].get("domain", ""),
        # The 3x-ui reserve keeps the name of its node (K37); a Remnawave pair, the uuid.
        reserve=change["params"].get("reserveNode")
        or (node_of(run, f"node:{change['params'].get('reserve')}") or {}).get("name", ""),
        profile=change["params"].get("profile", ""),
    )
    return f"{app.mask(name)}: {app.mask(text)}"


def run_when(run: dict) -> str:
    """«16.11.2026 12:00 UTC»: when the run started; its id if the time is unreadable."""
    try:
        moment = datetime.strptime(run.get("startedAt") or "", "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return run.get("runId", "")
    return t("run.when", date=moment.strftime("%d.%m.%Y"), time=moment.strftime("%H:%M"))


def run_nodes(app: App, run: dict, limit: int = 3) -> str:
    names = [app.mask(n["name"]) for n in run.get("nodes", [])]
    return ", ".join(names[:limit]) + (", …" if len(names) > limit else "")


def run_label(app: App, run: dict, changes: Optional[int] = None) -> str:
    """How a person knows a run in a list: time, mode, changes (or the score), nodes."""
    parts = {"when": run_when(run), "mode": t(f"report.mode.{run['mode']}"),
             "nodes": run_nodes(app, run)}  # fmt: skip
    if changes is not None:
        return t("rb.item", n=changes, **parts)
    if run.get("changes"):
        return t("reports.item.changes", n=len(run["changes"]), **parts)
    after = run.get("scoreAfter")
    return t("reports.item", score=after if after is not None else run.get("scoreBefore", 0),
             **parts)  # fmt: skip


ALL = "all"  # the first row of the run list: every run at once (K42)


def to_roll_back(run: dict) -> list:
    return [c for c in run["changes"] if c["state"] in ROLLBACKABLE]


def choose_run(app: App, runs: list) -> Any:
    items = [
        (run["runId"],
         run_label(app, run, sum(1 for c in run["changes"] if c["state"] in ROLLBACKABLE)), "")
        for run in runs
    ]  # fmt: skip
    if len(runs) > 1:  # K42: every run at once, one panel sign-in
        total = sum(len(to_roll_back(run)) for run in runs)
        items.insert(0, (ALL, t("rb.all", runs=len(runs), n=total), ""))
    menu = Menu(items)

    def handle(key: str) -> Optional[str]:
        return "" if key == "esc" else menu.handle(key)

    keys = (("↑↓", t("keys.select")), ("Enter", t("keys.next")), ("Esc", t("keys.back")))
    body = Group(Text(t("rb.choose"), style="bold"), Text(""), menu)
    choice = app.interact(t("rb.title"), body, keys, handle)
    if choice == ALL:
        return ALL
    return next((r for r in runs if r["runId"] == choice), None)


def current_nodes(app: App, nodes: list) -> list:
    """The nodes of a run with the SSH port they answer on now (nodes.json): a rolled back
    ssh.port is on the old port again, and report.md says how to log in (K19)."""
    result = []
    for node in nodes:
        record = app.env.state.node(node.get("uuid", ""))
        result.append(dict(node, sshPort=record.ssh_port) if record is not None else dict(node))
    return result


def target_of(app: App, run: dict, change: dict) -> Target:
    target = (
        f"node:{change['params']['node']}" if change["params"].get("node") else change["target"]
    )
    node = node_of(run, target) or {}
    # K40: a reserve server of 3x-ui is not among the nodes of the run; nodes.json has it.
    record = app.env.state.node(node.get("uuid") or target.partition(":")[2])
    if record is not None:
        return record.target(record.address)
    return Target(node.get("uuid", ""), node.get("name", ""), node.get("address", ""),
                  node.get("sshPort", 22))  # fmt: skip


def ask_diff(app: App, diff: str) -> bool:
    """§11.4: the panel object changed after KERBEROS: show how, ask before undoing."""
    from kerberos.screens.check import show_pager

    show_pager(app, t("rb.diff.intro") + "\n\n" + app.mask(diff), t("rb.title"))
    body = Group(Notice("warning", t("rb.diff.question")),
                 Text(f"{t('rb.diff.yes')}    {t('rb.diff.no')}", style="muted"))  # fmt: skip
    app.draw(t("rb.title"), body)
    return app.term.read_key() == "enter"


def nodes_of(change: dict) -> set:
    """The nodes a change belongs to: its target node and the nodes in its parameters."""
    kind, _, ref = change["target"].partition(":")
    refs = {ref} if kind == "node" else set()
    return refs | {change["params"][k] for k in ("node", "reserve") if change["params"].get(k)}


def agent_rollback(app: App, target: Target, change: dict) -> tuple:
    """(error, back): back when the node's files are as before the change."""
    try:
        answer = app.env.transport.agent(target, f"rollback {change['changeId']}")
    except TransportError as exc:
        return exc.kind, False
    except NodeAgentError as exc:
        # command_failed: the files are back, an undo command failed: a look by hand.
        return exc.code, exc.code == "command_failed"
    kept = ((answer or {}).get("details") or {}).get("packagesKept")
    if kept:
        # Packages the change installed that stay (§9.3, K43): the summary and report say so.
        change["details"] = {**(change.get("details") or {}), "packagesKept": kept}
    return None, True


def port_rollback(app: App, run: dict, target: Target, change: dict) -> tuple:
    """§9.3 (K13): a confirmed SSH port goes back the way it came (nodes/ssh_port.py)."""
    from kerberos.nodes.ssh_port import roll_back_port

    address = (node_of(run, f"node:{target.uuid}") or {}).get("address", "")

    def ask(port: int) -> bool:
        return ask_old_port(app, port, f"ssh -p {port} root@{address}")

    return roll_back_port(app.env, target, change, ask)


def ask_old_port(app: App, port: int, command: str) -> bool:
    """3x-ui (§7.6): the old SSH port is tried by the person from their computer."""
    body = Group(Notice("warning", t("rb.outside", port=port, command=app.mask(command))),
                 Text(t("rb.outside.keys"), style="muted"))  # fmt: skip
    app.draw(t("rb.title"), body)
    return app.term.read_key() == "enter"


def note_failure(change: dict, error: str) -> None:
    """This rollback did not take the change back. A change whose automatic rollback
    already failed keeps that mark (it may still be in place); the new reason goes to
    its details."""
    if change.get("error") == "rollback_failed":
        change["details"] = {**(change.get("details") or {}), "rollbackError": error}
    else:
        change["error"] = error


def note_back(change: dict) -> None:
    """The change went back now: a failed automatic rollback of it is settled, and the
    reason it failed at apply stays."""
    if change.get("error") == "rollback_failed":
        details = dict(change.get("details") or {})
        details.pop("rollbackError", None)
        change["details"] = details
        change["error"] = details.get("failure")


def failure_text(change: dict) -> str:
    """Why this rollback did not take the change back, in the words of a rollback."""
    code = change.get("error")
    if code == "rollback_failed":
        code = (change.get("details") or {}).get("rollbackError") or code
    return t("rb.port_closed") if code == "port_closed" else error_text(code)


def in_order(run: dict, changes: list) -> list:
    """The order changes go back in: reverse journal order (changes of one second share a
    timestamp), the way into the panel last: the client of this rollback signed in where
    the panel is now, and the panel's other changes still need it there (§10.10)."""
    from kerberos.fixes.portal import PORTAL_FIXES

    position = {id(c): i for i, c in enumerate(run["changes"])}
    ordered = sorted(changes, key=lambda c: position.get(id(c), -1), reverse=True)
    return ([c for c in ordered if c["fixId"] not in PORTAL_FIXES]
            + [c for c in ordered if c["fixId"] in PORTAL_FIXES])  # fmt: skip


def roll_back(app: App, run: dict, changes: list, client=None,
              blocked: Optional[set] = None) -> list:  # fmt: skip
    """Reverse order; returns the changes that did not go back.

    A change that does not go back stops its node: the node's earlier changes stay, as
    a later change may need them (ssh.key_only needs the administrator key). `blocked`
    carries such nodes from a newer run to the older ones (K42)."""
    failed = []
    blocked = set() if blocked is None else blocked
    store = RunStore(app.env.state, app.env.clock)
    for change in in_order(run, changes):
        nodes = nodes_of(change)
        if nodes & blocked:
            note_failure(change, "rollback_skipped")
            failed.append(change)
            store.save(run)
            continue
        from kerberos.fixes.portal import PORTAL_FIXES, undo_change

        if change["fixId"] in PORTAL_FIXES:
            # Files and commands of this server (§10.10): no panel sign-in needed.
            # The panel's own settings (K31) go back through the client signed in now.
            reason = undo_change(app.env.host, change, ask=lambda diff: ask_diff(app, diff),
                                 client=client)  # fmt: skip
            if reason:
                note_failure(change, reason)
                failed.append(change)
            else:
                note_back(change)
                change["state"] = "rolled_back"
                change["finishedAt"] = iso(app.env.clock)
            store.save(run)
            continue
        if change["fixId"] in PANEL_FIXES:
            reason = (
                undo(client, change, ask=lambda diff: ask_diff(app, diff))
                if client
                else ("no_panel")
            )
            if reason:
                note_failure(change, reason)
                failed.append(change)
                blocked |= nodes
                store.save(run)
                continue
            run["pending"] = [p for p in run.get("pending", [])
                              if p.get("changeId") != change["changeId"]]  # fmt: skip
            note_back(change)
            change["state"] = "rolled_back"
            change["finishedAt"] = iso(app.env.clock)
            store.save(run)
            continue
        target = target_of(app, run, change)
        if change["fixId"] == "ssh.port" and change["state"] == "confirmed":
            error, back = port_rollback(app, run, target, change)
        else:
            error, back = agent_rollback(app, target, change)
            if error == "no_backup" and change["state"] == "applying":
                error, back = None, True  # cut short before the agent changed anything
        if back:
            note_back(change)
            previous = change["details"].get("previousKey")
            if change["fixId"] == "hostkeys.regenerate" and previous:
                app.env.state.pin(target.address, target.port, "ssh-ed25519", previous)
            if change["fixId"] == "ssh.port" and change["details"].get("oldPorts"):
                record = app.env.state.node(target.uuid)
                if record is not None:
                    record.ssh_port = change["details"]["oldPorts"][0]
                    app.env.state.save_node(record)
            change["state"] = "rolled_back"
            change["finishedAt"] = iso(app.env.clock)
        if error:
            note_failure(change, error)
            failed.append(change)
            blocked |= nodes
        store.save(run)
    return failed


def rollback_runs(store: RunStore) -> list[dict]:
    """Runs with something to take back. A rollback run keeps copies of the changes it
    took back: what did not go back is listed by the run that made it, never a second
    time by the rollback (K33 lab)."""
    return [r for r in store.runs() if r.get("mode") != "rollback"
            and any(c["state"] in ROLLBACKABLE for c in r["changes"])]  # fmt: skip


def needs_panel(changes: list) -> bool:
    # K31: the 3x-ui panel's own settings (its domain) go back through the panel too.
    return any(c["fixId"] in PANEL_FIXES or (c["details"] or {}).get("web") is not None
               for c in changes)  # fmt: skip


def panel_kind(run: dict) -> str:
    return run["panel"].get("kind", "remnawave")


def rollback_flow(app: App, run_id: Optional[str] = None) -> int:
    store = RunStore(app.env.state, app.env.clock)
    runs = rollback_runs(store)
    if run_id is not None:
        runs = [r for r in runs if r["runId"] == run_id]
    if not runs:
        app.notice("info", t("rb.empty"), t("rb.title"))
        return EXIT_OK
    while True:
        run = runs[0] if run_id is not None else choose_run(app, runs)
        if run is None:
            return EXIT_OK
        if run is not ALL:
            return rollback_one(app, store, run)
        if agree(app, t("rb.title"), Consent(all_summary(app, runs), t("rb.accept"),
                                             t("rb.keys.all"))):  # fmt: skip
            return rollback_all(app, store, runs)


def rollback_one(app: App, store: RunStore, run: dict) -> int:
    changes = to_roll_back(run)
    rows = [[label(app, run, c), t(f"state.{c['state']}")] for c in changes]
    checklist = Checklist(rows, [t("rb.col.change"), t("rb.col.state")],
                          selected=set(range(len(changes))))  # fmt: skip

    def handle(key: str) -> Optional[str]:
        if key == "esc":
            return "back"
        result = checklist.handle(key)
        return "done" if result == "done" and checklist.selected else None

    keys = ((t("keys.space"), t("keys.toggle")), ("Enter", t("keys.next")), ("Esc", t("keys.back")))
    while True:
        body = Group(Text(t("rb.changes"), style="bold"), checklist)
        if app.interact(t("rb.title"), body, keys, handle) == "back":
            return EXIT_OK
        chosen = [changes[i] for i in sorted(checklist.selected)]
        summary = Group(Text(t("rb.consent", n=len(chosen))),
                        *[Text("  " + label(app, run, c)) for c in chosen])  # fmt: skip
        if agree(app, t("rb.title"), Consent(summary, t("rb.accept"), t("rb.keys"))):
            break
    client = None
    if needs_panel(chosen):
        from kerberos.screens.panel import open_panel

        opened = open_panel(app, kind=panel_kind(run))
        if not isinstance(opened, tuple):
            return EXIT_PANEL if opened == EXIT_PANEL else EXIT_OK
        client = opened[1]
    failed = roll_back(app, run, chosen, client)
    if client is not None:
        from kerberos.screens.panel import settle_token

        settle_token(app, client)
    path = record_rollback(app, store, run, chosen)
    lines = [t("rb.done", ok=len(chosen) - len(failed), total=len(chosen))]
    kept = kept_packages(chosen)
    if kept:
        lines.append(t("rb.packages_kept", list=kept))
    for change in failed:
        lines.append(f"✗ {label(app, run, change)}: {failure_text(change)}")
    if failed:
        lines.append(t("rb.failed"))
    lines += ["", t("report.saved", path=app.mask(path))]
    app.notice("info" if not failed else "error", "\n".join(lines), t("rb.title"))
    return EXIT_ROLLBACK_FAILED if failed else EXIT_OK


def record_rollback(app: App, store: RunStore, run: dict, chosen: list) -> str:
    """The rollback run of one run taken back (§11.4) and its report; the report's path."""
    record = store.new_run("rollback", run["panel"], current_nodes(app, run["nodes"]))
    record["changes"] = copy.deepcopy(chosen)
    record["findings"] = run.get("findings", [])
    # The rollback goes from the protection after the fix back to the one before it;
    # a partial rollback is counted the same way, as the lower bound.
    after = run.get("scoreAfter")
    record["scoreBefore"] = after if after is not None else run.get("scoreBefore", 0)
    record["scoreAfter"] = run.get("scoreBefore", 0)
    record["rolledBackRun"] = run["runId"]
    record["finishedAt"] = iso(app.env.clock)
    store.save(record)
    return write_report(app, record)


# -- K42: every run at once ----------------------------------------------------------
def all_summary(app: App, runs: list) -> Group:
    """The runs newest first, each with its changes in the order they go back."""
    lines = [Text(t("rb.all.consent", runs=len(runs)))]
    for run in runs:
        changes = to_roll_back(run)
        lines += [Text(""), Text(run_label(app, run, len(changes)), style="bold")]
        lines += [Text("  " + label(app, run, c)) for c in in_order(run, changes)]
    return Group(*lines)


def interrupted(app: App) -> bool:
    """Ctrl+C typed while a run went back: the older runs do not start (§11.4)."""
    while True:
        key = app.term.read_key(0)
        if key is None:
            return False
        if key == "ctrl-c":
            return True


def follow_panel(app: App, client: Any) -> Any:
    """After xui.panel_hide went back the 3x-ui panel is at its old port and path: the
    client moves there with its session. None: the panel does not answer there, and the
    next change of the panel signs in again."""
    from kerberos.panel.discover import discover_xui
    from kerberos.panel.errors import PanelError

    found = discover_xui(app.env.host) if app.env.host is not None else None
    if found is None:
        return None
    client.base = found.api if found.api.endswith("/") else found.api + "/"
    client.domain = found.panel_domain
    try:
        client.inbounds()
    except PanelError:
        return None
    return client


def rollback_all(app: App, store: RunStore, runs: list) -> int:
    from kerberos.screens.panel import open_panel, settle_token

    clients: dict = {}
    # One sign-in per panel before the first run, in the order the runs need them.
    for run in runs:
        kind = panel_kind(run)
        if kind in clients or not needs_panel(to_roll_back(run)):
            continue
        opened = open_panel(app, kind=kind)
        if not isinstance(opened, tuple):
            return EXIT_PANEL if opened == EXIT_PANEL else EXIT_OK
        clients[kind] = opened[1]
    blocked: set = set()
    lines: list = []
    paths: list = []
    any_failed = False
    stopped = 0
    for number, run in enumerate(runs):
        if number and interrupted(app):
            stopped = len(runs) - number
            break
        chosen = to_roll_back(run)
        kind = panel_kind(run)
        client = clients.get(kind)
        if needs_panel(chosen) and client is None:
            opened = open_panel(app, kind=kind)  # the panel moved and did not answer there
            client = opened[1] if isinstance(opened, tuple) else None
            clients[kind] = client
        failed = roll_back(app, run, chosen, client, blocked)
        moved = [c for c in chosen if c["fixId"] == "xui.panel_hide"]
        if (
            client is not None
            and kind == "3x-ui"
            and any(c["state"] == "rolled_back" for c in moved)
        ):
            clients[kind] = follow_panel(app, client)
        paths.append(record_rollback(app, store, run, chosen))
        parts = {"when": run_when(run), "mode": t(f"report.mode.{run['mode']}")}
        lines.append(t("rb.all.done", ok=len(chosen) - len(failed), total=len(chosen), **parts))
        lines += [f"  ✗ {label(app, run, c)}: {failure_text(c)}" for c in failed]
        kept = kept_packages(chosen)
        if kept:
            lines.append("  " + t("rb.packages_kept", list=kept))
        any_failed = any_failed or bool(failed)
    for client in clients.values():
        if client is not None:
            settle_token(app, client)
    if stopped:
        lines.append(t("rb.all.stopped", n=stopped))
    if any_failed:
        lines.append(t("rb.failed"))
    lines.append("")
    lines += [t("report.saved", path=app.mask(path)) for path in paths]
    app.notice("info" if not any_failed and not stopped else "error", "\n".join(lines),
               t("rb.title"))  # fmt: skip
    if any_failed:
        return EXIT_ROLLBACK_FAILED
    return EXIT_INTERRUPTED if stopped else EXIT_OK
