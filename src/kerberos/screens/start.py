"""«Одна кнопка» (tech.md §6, K32): the start of «Исправление», its tasks with their
times, and the end with what the person does next.

The start screen takes the place of S6 in «Исправление»: what KERBEROS will do, a task a
group of the plan, and one button. Enter agrees to everything the plan marks by default;
Esc opens the detailed plan S7, which keeps its own consent, board and S9.
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING, Any, Optional

from rich import box
from rich.console import Group, RenderableType
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from kerberos.copy import TEXT, t
from kerberos.flow import EXIT_OK, NEXT
from kerberos.report.areas import PLAN_GROUPS, plan_group
from kerberos.report.view import counts, projected, rows, todo
from kerberos.ui.keys import hotkey
from kerberos.ui.palette import SYMBOL_FAIL, SYMBOL_OK
from kerberos.ui.widgets import Block, BlockList, BlockRow, Column, Hanging, Stack, bold

if TYPE_CHECKING:
    from kerberos.app import App, Session
    from kerberos.fixes.plan import PlanItem

TASKS = ("domain", *PLAN_GROUPS)
# What a fix usually takes, in seconds: the start screen's «~ 3 мин». Packages and
# certificates take the most; the rest are a file and a reload.
SECONDS = {
    "self_steal": 180, "reserve": 10, "access.admin_keys": 10, "ssh.key_only": 30,
    "fail2ban.sshd": 60, "hostkeys.regenerate": 20, "ssh.port": 45, "ssh.panel_only": 30,
    "mptcp.guard": 10, "node_api.panel_only": 40, "ports.drop": 10, "cdn.edge_only": 20,
    "watch.install": 40, "panel.portal": 120, "xui.panel_hide": 60, "xui.xray_template": 20,
    "xui.reserve": 30,
}  # fmt: skip
OTHER_SECONDS = 10  # changes in the panel: a request or two
INSTALL_SECONDS = 90  # K39: 3x-ui from the release archive on a server that has none


# -- tasks ----------------------------------------------------------------------
def task_of(item: PlanItem) -> str:
    return plan_group(item.fix_id)


def tasks_of(items: list[PlanItem]) -> list[tuple[str, list[PlanItem]]]:
    """The marked items a task a group of the plan, in the order of the start screen."""
    groups: dict[str, list[PlanItem]] = {}
    for item in items:
        if item.selected and item.blocked is None:
            groups.setdefault(task_of(item), []).append(item)
    order = [g for g in TASKS if g in groups] + [g for g in groups if g not in TASKS]
    return [(group, groups[group]) for group in order]


def task_title(group: str) -> str:
    key = f"task.{group}"
    return t(key) if key in TEXT else t("task.other")


def estimate(members: list[PlanItem]) -> str:
    seconds = sum(SECONDS.get(i.fix_id, OTHER_SECONDS)
                  + (INSTALL_SECONDS if i.params.get("reserveInstall") else 0)
                  + (SECONDS["hostkeys.regenerate"]
                     if (i.params.get("newServer") or {}).get("regenerateKeys") else 0)
                  for i in members)  # fmt: skip
    return t("start.under_minute") if seconds < 60 else t("start.minutes",
                                                          n=math.ceil(seconds / 60))  # fmt: skip


def took(seconds: float) -> str:
    """«2 мин 41 с», «38 с»: how long a task took by KERBEROS's clock."""
    whole = max(1, round(seconds))
    if whole < 60:
        return t("time.seconds", s=whole)
    return t("time.minutes", m=whole // 60, s=whole % 60)


def nodes_note(members: list[PlanItem]) -> str:
    nodes = {i.node_uuid for i in members if i.node_uuid}
    return t("start.nodes", n=len(nodes)) if len(nodes) > 1 else ""


# -- the start screen -------------------------------------------------------------
def domain_lines(app: App, session: Session, items: list[PlanItem]) -> list[Text]:
    """A line a node of «Свой домен»: ready, waiting for DNS, or without a domain."""
    lines = []
    for item in items:
        if item.fix_id != "self_steal":
            continue
        name = app.mask(app.session_name(item.node_uuid))
        domain = item.params.get("domain")
        if item.blocked:
            from kerberos.screens.fix import blocked_text

            lines.append(Text(t("start.domain.blocked", node=name, why=blocked_text(item)),
                              style="muted"))  # fmt: skip
        elif domain and item.params.get("dns") == "ok":
            lines.append(Text(t("start.domain.ok", node=name, domain=app.mask(domain)),
                              style="ok"))  # fmt: skip
        elif domain:
            record = app.mask(item.params.get("record") or "")
            lines.append(Text(t("start.domain.wait", node=name, record=record),
                              style="risk.medium"))  # fmt: skip
        else:
            lines.append(Text(t("start.domain.none", node=name), style="risk.medium"))
    return lines


def button(label: str) -> RenderableType:
    return Panel(Text(f"{SYMBOL_OK} {label}", style="ok"), box=box.HEAVY, expand=False,
                 border_style="ok")  # fmt: skip


def start_body(app: App, session: Session, items: list[PlanItem], state: dict) -> Any:
    from kerberos.screens.fix import consent_warnings, follow_admin_key, framed

    findings = session.data["findings"]
    names = {n.uuid: n.name for n in session.snapshot.nodes}
    numbers = counts(findings, names)
    follow_admin_key(items)
    from kerberos.fixes.plan import follow_xui_domain, follow_xui_reserve
    from kerberos.fixes.xui_subscription import follow as follow_xui_routing

    follow_xui_domain(items)
    follow_xui_reserve(items)
    follow_xui_routing(items)
    tasks = tasks_of(items)
    head = [Text(t("start.score", score=session.data["score"], after=projected(findings)),
                 style="bold"),
            Text(t("start.found", n=numbers["problems"], auto=numbers["auto"],
                   manual=numbers["manual"]))]  # fmt: skip
    if tasks:
        grid = Table.grid(padding=(0, 3))
        grid.add_column(ratio=1)
        grid.add_column(justify="right", style="muted", no_wrap=True)
        for number, (group, members) in enumerate(tasks, 1):
            line = Text(f"{number}. {task_title(group)}")
            note = nodes_note(members)
            if note:
                line.append(f" · {note}", style="muted")
            grid.add_row(line, estimate(members))
        todo_block = framed(t("start.block.do"), [grid], "ok")
    else:
        todo_block = Text(t("start.nothing"), style="muted")
    parts: list[RenderableType] = [*head, Text(""), todo_block, *domain_lines(app, session, items)]
    chosen = [i for _g, members in tasks for i in members]
    warnings = consent_warnings(app, session, chosen)
    if warnings and state["open"]:
        bullets = [Hanging(f"• {text}", indent=2) for text in warnings]
        title = bold(f" {t('consent.block.warnings')} ", "risk.medium")
        parts.append(Panel(Group(*bullets), title=title, title_align="left", box=box.ROUNDED,
                           border_style="risk.medium"))  # fmt: skip
    elif warnings:
        parts.append(Text(t("start.warnings", n=len(warnings)), style="risk.medium"))
    parts.append(Text(t("consent.backup"), style="muted"))
    if state["error"]:
        parts.append(Text(state["error"], style="risk.medium"))
    if tasks:
        parts.append(button(t("start.button")))
    return Stack(*parts, flex=0, fill=False)


def ask_missing_domains(app: App, session: Session, items: list[PlanItem]) -> None:
    """K37: the first time the start screen opens, it asks the domain of «Свой домен» by
    itself, node by node, where KERBEROS had nothing to put in (K25); Esc leaves this
    node and the rest without one, and `d` asks again later."""
    from kerberos.screens import fix

    missing = [i for i in items if i.fix_id == "self_steal" and not i.blocked
               and not i.params.get("domain")]  # fmt: skip
    for item in missing:
        if item.params.get("address"):
            continue  # a reserve server of 3x-ui is asked on its own, below (K44)
        if not fix.ask_domain(app, session, item, asked=True):
            break
    for item in missing:
        if item.params.get("address"):
            fix.ask_domain(app, session, item, asked=True)


def reserve_row(items: list[PlanItem]) -> Optional[PlanItem]:
    """K37: the row of the 3x-ui reserve: a node of the panel, or a server added as one."""
    return next((i for i in items if i.fix_id == "xui.reserve" and not i.blocked), None)


def ask_reserve(app: App, session: Session, items: list[PlanItem]) -> None:
    """K37: after the domain, the start screen asks the reserve server by itself, once;
    Esc goes on without one, and `r` asks again later."""
    from kerberos.screens import fix

    item = reserve_row(items)
    if item is not None and item.params.get("reserve") is None and not item.params.get("newNode"):
        fix.choose_xui_reserve(app, session, item, asked=True)


def step_start(app: App, session: Session) -> Any:
    """§6 S6 in «Исправление» (K32): one button for everything marked by default."""
    from kerberos.screens import fix
    from kerberos.screens.check import show_full_report

    items = fix.ensure_plan(app, session)
    if not items:
        app.notice("info", t("plan.empty"), t("plan.title"))
        session.data["one_button"] = True
        return NEXT
    state: dict = {"open": False, "error": None, "next_dns": app.env.clock.monotonic() + 10}

    def body(_w: int, _h: int) -> RenderableType:
        return start_body(app, session, items, state)

    def handle(key: str) -> Optional[str]:
        state["error"] = None
        if key == "enter":
            if not tasks_of(items):
                state["error"] = t("start.nothing")
                return None
            return "go"
        if key == "esc":
            return "detail"
        if key == "space":
            state["open"] = not state["open"]
            return None
        if hotkey(key) == "d":
            return "domain"
        if hotkey(key) == "r" and reserve_row(items) is not None:
            return "reserve"
        if hotkey(key) == "s":
            show_full_report(app, session.data["run"]["runId"], t("start.title"))
        return None

    def tick() -> Optional[str]:
        # A domain waiting for DNS is resolved again every 10 seconds (§10.4).
        if app.env.clock.monotonic() >= state["next_dns"]:
            state["next_dns"] = app.env.clock.monotonic() + 10
            for item in items:
                if item.fix_id == "self_steal" and item.params.get("dns") == "wait":
                    fix.dns_state(app, session, item)
        return None

    if not session.data.get("domains_asked"):
        session.data["domains_asked"] = True
        ask_missing_domains(app, session, items)
        ask_reserve(app, session, items)
    keys: tuple = (("Enter", t("start.keys.go")), ("Esc", t("start.keys.detail")),
                   ("d", t("start.keys.domain")))  # fmt: skip
    if reserve_row(items) is not None:
        keys += (("r", t("keys.reserve")),)
    keys += ((t("keys.space"), t("start.keys.warnings")), ("s", t("keys.full_report")),
             ("?", t("keys.help")))  # fmt: skip
    while True:
        app.screen_help = t("help.start")
        try:
            result = app.interact(t("start.title"), body, keys, handle, timeout=1, tick=tick)
        finally:
            app.screen_help = ""
        if result == "go":
            fix.follow_admin_key(items)
            fix.follow_xui_reserve(items)
            fix.follow_xui_routing(items)
            session.data["one_button"] = True
            return NEXT
        if result == "reserve":
            from kerberos.screens import fix as fix_screen

            item = reserve_row(items)
            if item is not None:
                fix_screen.choose_xui_reserve(app, session, item)
            continue
        if result == "domain":
            for item in items:
                if (item.fix_id == "self_steal" and not item.blocked
                        and item.params.get("dns") != "ok"):  # fmt: skip
                    fix.ask_domain(app, session, item)
            continue
        if result == "detail":
            if fix.step_plan(app, session) == NEXT:
                session.data["one_button"] = False
                return NEXT


# -- S8: the tasks with their times ---------------------------------------------
class TaskProgress:
    """S8 after the start screen: the tasks in the same order, each with its time."""

    def __init__(self, app: App, session: Session, items: list[PlanItem]) -> None:
        self.app = app
        self.session = session
        self.clock = app.env.clock
        self.tasks = tasks_of(items)
        self.started: dict[int, float] = {}
        self.took: dict[int, float] = {}
        self.failed: dict[int, str] = {}
        self.reasons: list[Text] = []

    def begin(self, item: PlanItem) -> None:
        self.started.setdefault(id(item), self.clock.monotonic())

    def event(self, item: PlanItem, state: str, note: str) -> None:
        self.begin(item)
        if state in ("failed", "rolled_back") and id(item) not in self.failed:
            from kerberos.screens.fix import error_text, fix_label

            text = (error_text(note) if note == "rollback_failed"
                    else t("apply.rolled_back", reason=error_text(note) or note))  # fmt: skip
            self.failed[id(item)] = text
            self.reasons.append(Text(f"{SYMBOL_FAIL} {fix_label(self.app, item)}: {text}",
                                     style="risk.high"))  # fmt: skip

    def finish(self, item: Optional[PlanItem]) -> None:
        if item is not None and id(item) in self.started and id(item) not in self.took:
            self.took[id(item)] = self.clock.monotonic() - self.started[id(item)]

    def seconds(self, members: list[PlanItem]) -> float:
        now = self.clock.monotonic()
        total = 0.0
        for item in members:
            if id(item) in self.took:
                total += self.took[id(item)]
            elif id(item) in self.started:
                total += now - self.started[id(item)]
        return total

    def state(self, members: list[PlanItem]) -> str:
        if all(id(i) in self.took for i in members):
            return "failed" if any(id(i) in self.failed for i in members) else "done"
        return "running" if any(id(i) in self.started for i in members) else "waiting"

    def lines(self, done_only: bool = False) -> list[tuple[Text, Text]]:
        """(the task, its time) a task: ✓ done, ✗ failed, … running, blank waiting."""
        lines = []
        for number, (group, members) in enumerate(self.tasks, 1):
            state = self.state(members)
            if done_only and state in ("waiting", "running"):
                continue
            mark = {"done": SYMBOL_OK, "failed": SYMBOL_FAIL, "running": "…"}.get(state, " ")
            style = {"done": "ok", "failed": "risk.high", "running": "accent"}.get(state, "")
            time = ""
            if state == "running":
                time = t("time.running", time=took(self.seconds(members)))
            elif state in ("done", "failed"):
                time = took(self.seconds(members))
            lines.append((Text(f"{mark} {number}. {task_title(group)}", style=style),
                          Text(time, style="muted")))  # fmt: skip
        return lines

    def total(self) -> str:
        return took(sum(self.seconds(m) for _g, m in self.tasks))

    def __rich__(self) -> RenderableType:
        grid = Table.grid(padding=(0, 3))
        grid.add_column()
        grid.add_column(justify="right", no_wrap=True)
        for task, time in self.lines():
            grid.add_row(task, time)
        parts: list[RenderableType] = [grid]
        if self.reasons:
            parts += [Text(""), *self.reasons]
        return Group(*parts)


# -- S9: what was done and what the person does -----------------------------------
def todos(app: App, session: Session, run: dict, after: list) -> list[tuple[str, list[str]]]:
    """«Сделайте вы»: (what to do, lines to copy). The own domain first, then what the plan
    could not do here, then what KERBEROS never does itself."""
    from kerberos.report.view import _title, auto_fixable
    from kerberos.screens.fix import blocked_text, fix_label, launcher

    again = f"sudo {launcher()} fix"
    items: list[PlanItem] = session.data.get("plan") or []
    data = session.data["input"]
    found: list[tuple[str, list[str]]] = []
    for item in items:
        if (
            item.fix_id != "self_steal"
            or item.blocked
            or (item.selected and item.params.get("dns") == "ok")
        ):
            continue  # fmt: skip
        node = data.node_data(item.node_uuid or "")
        ip = (node.ipv4 if node else "") or ""
        if node is None and item.params.get("address"):
            from kerberos.fixes.reserve_steal import reserve_ipv4

            ip = reserve_ipv4(app.env.prober, item.params["address"]) or ""  # K44: the reserve
        ip = app.mask(ip)
        name = app.mask(app.session_name(item.node_uuid))
        domain = app.mask(item.params.get("domain") or t("todo.your_domain"))
        found.append((t("todo.domain", node=name), [f"A {domain} → {ip}", again]))
    domain_asked = bool(found)
    for item in items:
        if item.blocked == "need_domain":
            # The panel and the links wait for the server's domain: one step says how.
            if not domain_asked:
                node = data.nodes[0] if data.nodes else None
                ip = app.mask((node.ipv4 if node else "") or "")
                found.append((t("todo.need_domain"), [f"A {t('todo.your_domain')} → {ip}", again]))
                domain_asked = True
            continue
        if item.blocked == "no_admin_key":
            node = data.node_data(item.node_uuid or "")
            ip = app.mask((node.ipv4 if node else "") or "")
            found.append((t("todo.admin_key", node=app.mask(app.session_name(item.node_uuid))),
                          [f"ssh-copy-id root@{ip}", again]))  # fmt: skip
        elif item.blocked and item.fix_id != "self_steal":
            found.append((f"{fix_label(app, item)}: {blocked_text(item)}", []))
        elif item.fix_id == "xui.reserve" and not (item.selected or item.params.get("newServer")):
            # K37: the reserve was skipped; the next run asks it again. A new server
            # waiting for its domain's DNS (K50) has the step of that domain above.
            found.append((t("todo.xui_reserve"), [again]))
    names = {n.uuid: n.name for n in session.snapshot.nodes}
    for members in rows(after, names):
        first = members[0]
        if first["ok"] or first["risk"] == "info" or auto_fixable(first):
            continue
        if first["checkId"] in ROUTING_LINE and first["evidence"].get("routing"):
            # The line is long: a command that prints it whole copies better than a folded one.
            # K36: the same line answers both checks, and is given once.
            path = session.data.get("report_path", "")
            step = (t("todo.xui_routing"), [f"grep -o 'happ://[^ ]*' {app.mask(path)}"])
            if step not in found:
                found.append(step)
            continue
        found.append((f"{_title(members, app.mask)}. {app.mask(todo(first))}", []))
    return found


# Checks whose manual step is the routing line of 3x-ui to paste (K29, K36).
ROUTING_LINE = ("xui.sub_ru_direct", "xui.sub_ipcheck")
TODO_COLUMNS = [Column(most=3), Column(flex=1, least=20)]
DONE_COLUMNS = [Column(most=48, least=20), Column(most=14, least=4)]
REASON_COLUMNS = [Column(flex=1, least=20)]


def final_blocks(app: App, session: Session, run: dict, after: list,
                 progress: TaskProgress) -> list[Block]:  # fmt: skip
    blocks = []
    done = [BlockRow([task, time]) for task, time in progress.lines(done_only=True)]
    if done:
        blocks.append(Block(t("final.block.done"), done, DONE_COLUMNS, "ok"))
    if progress.reasons:
        blocks.append(Block(t("s9.block.failed"), [BlockRow([r]) for r in progress.reasons],
                            REASON_COLUMNS, "risk.high"))  # fmt: skip
    steps = todos(app, session, run, after)
    if steps:
        todo_rows = []
        for number, (what, lines) in enumerate(steps, 1):
            text = Text(what)
            for line in lines:
                text.append("\n")
                text.append(line, style="accent")
            todo_rows.append(BlockRow([Text(f"{number}."), text]))
        blocks.append(Block(t("final.block.todo", n=len(steps)), todo_rows, TODO_COLUMNS,
                            "risk.medium"))  # fmt: skip
    return blocks


def step_final(app: App, session: Session) -> Any:
    """§6 S9 after the start screen (K32)."""
    from kerberos.fixes.journal import RunStore
    from kerberos.screens.check import show_full_report
    from kerberos.screens.fix import framed, next_lines, save_lines

    run = session.data["run"]
    engine = session.data.get("engine")
    progress: TaskProgress = session.data["progress"]
    path = str(RunStore(app.env.state, app.env.clock).path(run["runId"]) / "report.md")
    session.data["report_path"] = path
    after = session.data.get("findings_after", session.data["findings"])
    cancelled = engine is not None and engine.cancelled
    title = t("apply.interrupted.title") if cancelled else t("done.title")
    listing = BlockList(final_blocks(app, session, run, after, progress))

    def body(_w: int, _h: int) -> RenderableType:
        value = run.get("scoreAfter") or run["scoreBefore"]
        head = Text(t("final.score", before=run["scoreBefore"], after=value), style="bold")
        head.append("   " + t("final.took", time=progress.total()), style="muted")
        top: list[RenderableType] = [head]
        if cancelled:
            top.append(Text(t("apply.interrupted"), style="risk.medium"))
        saves = save_lines(app, session, run)
        if saves:
            top.append(framed(t("s9.block.save"), saves, "accent"))
        bottom = [framed(t("s9.block.next"), next_lines(app, run, path), "muted")]
        return Stack(*top, listing, *bottom, flex=len(top))

    def handle(key: str) -> Optional[str]:
        if key in ("enter", "esc"):
            return "done"
        if hotkey(key) == "s":
            show_full_report(app, run["runId"], title)
            return None
        listing.handle(key)
        return None

    keys = (("↑↓ PgDn", t("keys.scroll")), ("s", t("keys.full_report")),
            ("Enter", app.end_key()), ("?", t("keys.help")))  # fmt: skip
    app.screen_help = t("help.final")
    try:
        app.interact(title, body, keys, handle)
    finally:
        app.screen_help = ""
    return engine.exit_code if engine is not None else EXIT_OK
