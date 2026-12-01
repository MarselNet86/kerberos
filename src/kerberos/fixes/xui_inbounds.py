"""Client fingerprint and XHTTP padding of 3x-ui inbounds (tech.md §7.6 «Отпечаток и
паддинг», K34).

3x-ui builds a client's link from the inbound itself: the uTLS fingerprint from
`settings.fingerprint` of its Reality or TLS block (v2.4+), the XHTTP padding from the top
of `xhttpSettings`, which it copies into the link's `extra` from v3.0 and which the server
reads as well. One field of the inbound so changes the server and every client at once,
as a profile and its hosts do in Remnawave (§10.5, §10.6).

One change a fix for all its inbounds. The streams as they were hold the Reality private
key and the written padding is no business of run.json: both are 0600 snapshots. Rollback
takes back only what KERBEROS wrote; a value edited since is shown and asked about.
"""

from __future__ import annotations

import copy
import random
from typing import Any, Callable, Optional

from kerberos.fixes import xhttp
from kerberos.fixes.hosts import fingerprint_of
from kerberos.fixes.panel_changes import diff_text, load_snapshot, save_snapshot
from kerberos.panel.xui_model import (
    PADDING_FIELDS,
    SECURITY_BLOCKS,
    needs_fingerprint,
    padding_state,
)

FINGERPRINT = "xui.fingerprint"
PADDING = "xui.padding"
FIXES = (FINGERPRINT, PADDING)


def fingerprint_for(address: str, tag: str) -> str:
    """chrome or firefox, the same for an inbound every time. The tag alone would not do:
    3x-ui makes it of the port (`inbound-443`), so every server would get one fingerprint."""
    return fingerprint_of(f"{address}/{tag}")


def padding_fields(rng: random.Random) -> dict:
    """The six padding fields of §10.6, random per inbound (K26)."""
    return xhttp.padding_fields(rng)


def needs(fix_id: str, item: dict) -> bool:
    """A running inbound the fix still has work on, as `XuiClient.inbound()` reads it."""
    if not item["enable"]:
        return False
    stream = item["streamSettings"]
    if fix_id == FINGERPRINT:
        return needs_fingerprint(item["protocol"], item["listen"], stream)
    return padding_state(stream) == "none"


# -- the one field of a stream each fix owns --------------------------------------------
def block_of(stream: dict) -> Optional[str]:
    block = SECURITY_BLOCKS.get(str(stream.get("security") or ""))
    return block if block and isinstance(stream.get(block), dict) else None


def part(fix_id: str, stream: dict, like: Optional[dict] = None) -> Any:
    """What the fix owns in a stream: the fingerprint (None: there is none), or the padding
    fields that are there. `like`: the stream that says which block holds the fingerprint."""
    if fix_id == FINGERPRINT:
        block = block_of(like if like is not None else stream)
        settings = (stream.get(block) or {}).get("settings") if block else None
        return settings.get("fingerprint") if isinstance(settings, dict) else None
    settings = stream.get("xhttpSettings")
    return xhttp.padding_of(settings if isinstance(settings, dict) else None)


def has_place(fix_id: str, stream: dict, like: dict) -> bool:
    """The stream still has the block the fix wrote to."""
    if fix_id == FINGERPRINT:
        block = block_of(like)
        return bool(block) and isinstance(stream.get(block), dict)
    return isinstance(stream.get("xhttpSettings"), dict)


def with_value(fix_id: str, stream: dict, value: Any) -> dict:
    """The stream with what KERBEROS writes; every other field as it is."""
    stream = copy.deepcopy(stream)
    if fix_id == FINGERPRINT:
        block = stream[str(block_of(stream))]
        if not isinstance(block.get("settings"), dict):
            block["settings"] = {}
        block["settings"]["fingerprint"] = value
        return stream
    if not isinstance(stream.get("xhttpSettings"), dict):
        stream["xhttpSettings"] = {}
    stream["xhttpSettings"].update(copy.deepcopy(value))
    return stream


def restored(fix_id: str, stream: dict, before: dict) -> dict:
    """The stream with the field back as it was before KERBEROS: the rest stays as it is now."""
    stream = copy.deepcopy(stream)
    if fix_id == FINGERPRINT:
        name = str(block_of(before))
        block, old = stream[name], before[name].get("settings")
        settings = block.get("settings")
        if not isinstance(old, dict):  # there was no settings at all
            if isinstance(settings, dict):
                settings.pop("fingerprint", None)
                if not settings:
                    del block["settings"]
            return stream
        if not isinstance(settings, dict):
            settings = block["settings"] = {}
        if "fingerprint" in old:
            settings["fingerprint"] = old["fingerprint"]
        else:
            settings.pop("fingerprint", None)
        return stream
    settings = stream["xhttpSettings"]
    for key in PADDING_FIELDS:
        settings.pop(key, None)
    settings.update(part(PADDING, before))
    return stream


# -- the change ---------------------------------------------------------------------------
def write(client: Any, change: dict, store: Any, run_id: str, save: Callable[[], None], *,
          address: str, rng: random.Random) -> None:  # fmt: skip
    """The inbounds of the plan that still need it, read fresh. The streams as they were and
    the values go to their snapshots before the first write: a write cut short is undone
    from there."""
    fix_id = change["fixId"]
    wanted = set(change["params"].get("inbounds") or [])
    targets = [i for i in client.inbounds() if i["tag"] in wanted and needs(fix_id, i)]
    change["details"] = {"inbounds": {str(i["id"]): i["tag"] for i in targets}}
    if not targets:
        save()  # done meanwhile, by someone else: nothing to write
        return
    name = f"{fix_id.replace('.', '-')}-{change['changeId'][:8]}"
    before = {str(i["id"]): i["streamSettings"] for i in targets}
    change["before"] = save_snapshot(store, run_id, name, before)
    if fix_id == FINGERPRINT:
        values = {str(i["id"]): fingerprint_for(address, i["tag"]) for i in targets}
        change["details"]["written"] = values
    else:
        values = {str(i["id"]): padding_fields(rng) for i in targets}
        change["details"]["writtenPath"] = save_snapshot(store, run_id, f"{name}-written",
                                                         values)  # fmt: skip
    save()
    for item in targets:
        ident = str(item["id"])
        client.update_inbound(item["id"], with_value(fix_id, before[ident], values[ident]))


def written(change: dict) -> Optional[dict]:
    details = change["details"]
    if change["fixId"] == FINGERPRINT:
        return details.get("written")
    return load_snapshot(details.get("writtenPath"))


def matches(client: Any, change: dict) -> bool:
    """Read back: every inbound written holds what KERBEROS wrote."""
    values = written(change) or {}
    if (change["details"].get("inbounds") or {}) and not values:
        return False
    current = {str(i["id"]): i for i in client.inbounds()}
    for ident, value in values.items():
        item = current.get(ident)
        if item is None or part(change["fixId"], item["streamSettings"]) != value:
            return False
    return True


def undo(client: Any, change: dict,
         ask: Optional[Callable[[str], bool]] = None) -> Optional[str]:  # fmt: skip
    """The field back as it was, where KERBEROS's value is still there; one edited since is
    asked about and, with a yes, goes back too."""
    fix_id, details = change["fixId"], change["details"]
    if not details.get("inbounds"):
        return None  # nothing was written
    before, values = load_snapshot(change.get("before")), written(change)
    if not isinstance(before, dict) or values is None:
        return "no_snapshot"
    current = {str(i["id"]): i for i in client.inbounds()}
    todo, mine, now = {}, {}, {}
    for ident, old_stream in before.items():
        item = current.get(ident)
        if item is None or not has_place(fix_id, item["streamSettings"], old_stream):
            continue  # deleted since, or the block is gone: nothing of KERBEROS is there
        stream = item["streamSettings"]
        old, value = part(fix_id, old_stream), part(fix_id, stream, old_stream)
        if value == old:
            continue  # never written (a change cut short), or back already
        if value != values.get(ident):
            name = item["remark"] or item["tag"]
            mine[name], now[name] = values.get(ident), value
        todo[ident] = restored(fix_id, stream, old_stream)
    if now and (ask is None or not ask(diff_text(mine, now))):
        return "changed_in_panel"
    for ident, stream in todo.items():
        client.update_inbound(int(ident), stream)
    return None


def comparable(stream: Any) -> Any:
    """A stream without the fields K34 owns: the rollback of `xui.reality` does not take
    KERBEROS's own fingerprint or padding for an edit of Reality."""
    if not isinstance(stream, dict):
        return stream
    stream = copy.deepcopy(stream)
    for block in SECURITY_BLOCKS.values():
        holder = stream.get(block)
        settings = holder.get("settings") if isinstance(holder, dict) else None
        if isinstance(settings, dict):
            settings.pop("fingerprint", None)
            if not settings:
                del holder["settings"]  # one KERBEROS made for the fingerprint alone
    if isinstance(stream.get("xhttpSettings"), dict):
        for key in PADDING_FIELDS:
            stream["xhttpSettings"].pop(key, None)
    return stream
