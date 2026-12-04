"""Only the own names in Reality (tech.md §10.5 `reality.own_names`, K50).

A foreign name next to the own domain in serverNames is a foreign SNI waiting to happen:
a client with an old link sends it to the IP of a hoster, and 3x-ui puts a random name of
serverNames into every link and every document of the JSON subscription. The own domain
is already there (else the fix is «Свой домен»): only the foreign names leave.

On Remnawave the node's profile changes (a profile shared with other nodes stays the
person's: a foreign name there may still serve another node); on 3x-ui the Reality
inbounds of this server, or the inbound of a reserve through this panel. The snapshots
hold the Reality private key: 0600 files, never run.json. Rollback is the one of
`self_steal.profile` and of `xui.reality`.
"""

from __future__ import annotations

import copy
from typing import Any, Callable

from kerberos.fixes.panel_changes import digest, save_snapshot


def without(names: Any, foreign: list[str]) -> list:
    return [n for n in names or [] if n not in foreign]


def strip_stream(stream: dict, foreign: list[str]) -> dict:
    stream = copy.deepcopy(stream)
    reality = stream.get("realitySettings")
    if isinstance(reality, dict):
        reality["serverNames"] = without(reality.get("serverNames"), foreign)
    return stream


def strip_profile(config: dict, foreign: list[str]) -> dict:
    from kerberos.fixes.profile import is_reality, reality_settings

    config = copy.deepcopy(config)
    for inbound in config.get("inbounds") or []:
        if isinstance(inbound, dict) and is_reality(inbound):
            settings = reality_settings(inbound)
            settings["serverNames"] = without(settings.get("serverNames"), foreign)
    return config


def write_profile(client: Any, store: Any, run_id: str, change: dict,
                  save: Callable[[], None]) -> None:  # fmt: skip
    """Remnawave: the node's profile without the foreign names."""
    uuid, foreign = change["params"]["profile"], change["params"]["foreign"]
    current = next(p for p in client.profiles() if p.uuid == uuid)
    change["before"] = save_snapshot(store, run_id, f"profile-{uuid}",
                                     {"uuid": uuid, "config": current.config})  # fmt: skip
    new = strip_profile(current.config, foreign)
    change["details"] = {"panel": "remnawave", "profileUuid": uuid, "removed": foreign,
                         "written": digest(new),
                         "writtenPath": save_snapshot(store, run_id, f"profile-{uuid}-own",
                                                      new)}  # fmt: skip
    save()
    patched = client.patch_profile(uuid, new)
    # The panel stores the config normalized: a rollback compares with what it holds.
    change["details"]["written"] = digest(patched.config)
    change["details"]["writtenPath"] = save_snapshot(store, run_id, f"profile-{uuid}-own",
                                                     patched.config)  # fmt: skip
    save()


def write_inbounds(client: Any, store: Any, run_id: str, change: dict,
                   save: Callable[[], None]) -> None:  # fmt: skip
    """3x-ui: the Reality of these inbounds without the foreign names; an inbound of a
    reserve is changed through this panel, which pushes it to its node."""
    foreign = change["params"]["foreign"]
    ids = [int(i) for i in change["params"]["inbounds"]]
    before = {str(i): client.inbound(i)["streamSettings"] for i in ids}
    written = {k: strip_stream(v, foreign) for k, v in before.items()}
    name = f"xui-reality-{change['changeId'][:8]}"
    change["before"] = save_snapshot(store, run_id, name, before)
    change["details"] = {"panel": "3x-ui", "inbounds": sorted(written, key=int),
                         "removed": foreign,
                         "written": {k: digest(v) for k, v in written.items()},
                         "writtenPath": save_snapshot(store, run_id, f"{name}-written",
                                                      written)}  # fmt: skip
    save()
    for ident, stream in written.items():
        if stream != before[ident]:
            client.update_inbound(int(ident), stream)


def matches(client: Any, change: dict) -> bool:
    """No foreign name is left where KERBEROS removed it."""
    from kerberos.fixes.profile import server_names

    foreign = set(change["params"]["foreign"])
    details = change["details"]
    if details.get("panel") == "3x-ui":
        for ident in details["inbounds"]:
            reality = client.inbound(int(ident))["streamSettings"].get("realitySettings") or {}
            if foreign & set(reality.get("serverNames") or []):
                return False
        return True
    profile = next((p for p in client.profiles() if p.uuid == details["profileUuid"]), None)
    return profile is not None and not foreign & set(server_names(profile.config))


def close_pending(store: Any, node_uuid: str, change_id: str, at: str) -> int:
    """Finalization of runs before v63 for this node has nothing left to do: it is closed,
    so S1 does not remind of it. Returns how many were closed."""
    closed = 0
    for run in store.runs():
        due = [p for p in run.get("pending") or []
               if p.get("action") == "finalize" and p.get("nodeUuid") == node_uuid]  # fmt: skip
        if not due:
            continue
        run["pending"] = [p for p in run["pending"] if p not in due]
        run.setdefault("finalized", []).extend({**p, "at": at, "by": change_id} for p in due)
        store.save(run)
        closed += len(due)
    return closed
