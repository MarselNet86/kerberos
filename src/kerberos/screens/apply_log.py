"""The log under the tasks of S8 (K38): what KERBEROS is doing right now.

The owner, after the first run on a real 3x-ui server: a task took minutes with
nothing moving on the screen, and when «Свой домен» failed nobody could say why.
Every step of a change and what its checks saw goes here as one line, with the
time since S8 began; the same lines go to kerberos.log (the engine writes them).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rich.text import Text

from kerberos.copy import TEXT, t
from kerberos.ui.palette import SYMBOL_FAIL
from kerberos.ui.widgets import LogTail

if TYPE_CHECKING:
    from kerberos.app import App, Session
    from kerberos.fixes.plan import PlanItem

# (step, state) of the engine -> the key of its line; other events add none. Two lines
# a change and what waits; the steps of a long one come as notes.
EVENTS = {
    ("backup", "running"): "log.begin",
    ("confirm", "running"): "log.confirm",
}
KEEP = 200  # lines in memory; the screen shows the newest that fit


def seen(values: dict) -> str:
    """What the outside check of «Свой домен» saw (§10.4 step 5)."""
    if values.get("tls"):
        return t("log.seen.no_tls", error=values["tls"])
    status = values.get("status")
    if status == "":  # the page was not asked: the certificate is not the domain's
        names = values.get("names") or ""
        return t("log.seen.other_cert", names=names) if names else t("log.seen.no_names")
    if status is None:
        return t("log.seen.no_page")
    if status == 200:
        return t("log.seen.ok")
    return t("log.seen.page", status=status)


def note_text(key: str, values: dict) -> str:
    if key == "log.check_site":
        return t(key, ip=values.get("ip", ""), port=values.get("port", ""),
                 attempt=values.get("attempt", ""), total=values.get("total", ""),
                 seen=seen(values))  # fmt: skip
    if key == "log.check_port":  # K46: Reality on 443 answers TLS from outside
        error = values.get("tls")
        saw = t("log.seen.no_tls", error=error) if error else t("log.seen.tls")
        return t(
            key,
            ip=values.get("ip", ""),
            port=values.get("port", ""),
            attempt=values.get("attempt", ""),
            total=values.get("total", ""),
            seen=saw,
        )
    if key == "log.hostkeys_failed":
        reason = str(values.get("reason", ""))
        return t(key, reason=TEXT.get(f"error.{reason}", reason))
    return t(key, **values) if key in TEXT else key


class ApplyLog:
    def __init__(self, app: App, session: Session) -> None:
        self.app = app
        self.session = session
        self.begun = app.env.clock.monotonic()
        self.lines: list[Text] = []

    def who(self, item: PlanItem) -> str:
        """The change the line is about: its label, with the node when there are several."""
        from kerberos.screens.fix import fix_label, node_name

        label = fix_label(self.app, item)
        if self.session.snapshot is None or len(self.session.snapshot.nodes) < 2:
            return label
        name = self.app.mask(node_name(self.session, item.target, item.params))
        return f"{name} · {label}"

    def add(self, item: PlanItem, text: str, style: str = "") -> None:
        elapsed = max(0, int(self.app.env.clock.monotonic() - self.begun))
        line = Text(f"{elapsed // 60}:{elapsed % 60:02d}  ", style="muted")
        line.append(f"{self.who(item)}: {self.app.mask(text)}", style=style)
        self.lines.append(line)
        del self.lines[:-KEEP]

    def event(self, step: str, item: PlanItem, state: str, note: str) -> None:
        if state in ("failed", "rolled_back"):
            from kerberos.screens.fix import error_text

            text = (error_text(note) if note == "rollback_failed"
                    else t("apply.rolled_back", reason=error_text(note) or note))  # fmt: skip
            self.add(item, f"{SYMBOL_FAIL} {text}", "risk.high")
            return
        if (step, state) == self.last_step(item):
            self.add(item, t("log.done"), "ok")
            return
        key = EVENTS.get((step, state))
        if key is not None:
            self.add(item, t(key))

    @staticmethod
    def last_step(item: PlanItem) -> tuple[str, str]:
        """The event that ends a change: its check, or for a portal the person's login at
        the new link, which comes after the check (§10.10)."""
        from kerberos.fixes.portal import PORTAL_FIXES

        return ("confirm", "ok") if item.fix_id in PORTAL_FIXES else ("check", "ok")

    def note(self, item: PlanItem, key: str, values: dict) -> None:
        self.add(item, note_text(key, values))

    def view(self) -> Any:
        return LogTail(self.lines, t("log.title"), indent=6)  # under the text, past "0:00  "
