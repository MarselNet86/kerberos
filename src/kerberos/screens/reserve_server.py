"""K39: access to a reserve server of 3x-ui by its address (tech.md §7.6 «Новый сервер»).

The person names the server and its SSH port; KERBEROS gets to it as S4 gets to a node
(§8.2): the host key is shown and pinned once the person confirms it, the login goes with the
keys of this server or a key forwarded with `ssh -A`, else `ssh` asks the root password in this
window (KERBEROS never sees it). The agent and the restricted KERBEROS key go there, a new
connection proves them, and the agent says what 3x-ui the server has (`xui-node`).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Optional

from rich.console import Group
from rich.text import Text

from kerberos.copy import t
from kerberos.nodes.transport import NodeAgentError, Target, TransportError, ssh_host
from kerberos.panel.model import Node
from kerberos.screens.access import OK, AccessFailed, AccessScreen, ensure_key, reason_of
from kerberos.state import RESERVE_PREFIX

if TYPE_CHECKING:
    from kerberos.app import App, Session

PREFIX = RESERVE_PREFIX  # the uuid of the reserve server in nodes.json


def record_uuid(address: str) -> str:
    return PREFIX + address


class ReserveAccess(AccessScreen):
    """S4 for one server that is not a node of any panel yet."""

    def __init__(self, app: App, session: Session, address: str, port: int) -> None:
        super().__init__(app, session)
        self.node = Node(uuid=record_uuid(address), name=address, address=address, port=0,
                         is_connected=False, is_disabled=False, country="",
                         users_online=0)  # fmt: skip
        self.nodes = [self.node]
        self.status, self.reasons = {}, {}  # not the nodes of the panel in S6 and S9
        self.local = False
        self.title = t("xui_reserve.server.title")
        self.port = port

    def target(self) -> Target:
        prober = self.app.env.prober
        address = ssh_host(self.node.address, prober.resolve if prober is not None else None)
        return Target(self.node.uuid, self.node.name, address, self.port)

    def shared_with(self, blob: Optional[str]) -> list[str]:
        """K40: the servers KERBEROS knows (nodes.json) that show this host key; this server
        first. One image of the hoster gives its servers one key, and scanners link them."""
        if not blob:
            return []
        state = self.app.env.state
        names = []
        for uuid, record in sorted(state.nodes().items(), key=lambda kv: kv[0] != "local"):
            if uuid == self.node.uuid:
                continue
            target = record.target(record.address)
            if state.pinned(target.address, target.port) == blob:
                names.append(t("xui_reserve.server.this") if uuid == "local"
                             else self.app.mask(record.name))  # fmt: skip
        return names

    def confirm_key(self, target: Target, key: Any) -> bool:
        """A new key: its fingerprint and where to check it; a changed one: as §8.1."""
        state = self.app.env.state
        pinned = state.pinned(target.address, target.port)
        if pinned == key.blob:
            return True
        if pinned is not None:
            return self.confirm_changed(self.node, target, key)
        lines = [Text(t("xui_reserve.server.key", address=self.app.mask(self.node.name),
                        fingerprint=key.fingerprint)),
                 Text(t("access.hostkey_hint"), style="muted")]  # fmt: skip
        same = self.shared_with(key.blob)
        if same:
            lines.append(Text(t("xui_reserve.server.key_same", servers=", ".join(same),
                                address=self.app.mask(self.node.name)),
                              style="risk.medium"))  # fmt: skip
        prompt = Group(*lines)
        items = [("yes", t("xui_reserve.server.key_ok"), ""), ("no", t("keys.back"), "")]
        return self.ask_menu(prompt, items, skip=t("keys.back")) == "yes"

    def connect(self) -> tuple[Optional[dict], Optional[str]]:
        """What the agent says of 3x-ui there ({..., address}), or why not (a text for the
        form). (None, None): the person did not confirm the key."""
        try:
            public_key = ensure_key(self.app)
        except AccessFailed as exc:
            return None, exc.reason
        state, transport = self.app.env.state, self.app.env.transport
        target = self.target()
        record = state.node(self.node.uuid)
        try:
            ready = (record is not None and record.access == OK
                     and record.ssh_port == self.port
                     and self.refresh(self.node, record))  # fmt: skip
            if not ready:
                self.show(t("access.checking_key", node=self.app.mask(self.node.name)))
                key = transport.keyscan(target.address, target.port)
                if key is None:
                    return None, t(
                        "xui_reserve.server.unreachable",
                        address=self.app.mask(self.node.name),
                        port=self.port,
                    )
                if not self.confirm_key(target, key):
                    return None, None
                state.pin(target.address, target.port, key.type, key.blob)
                self.setup(self.node, target, public_key)
            self.show(t("xui_reserve.server.checking"))
            record = state.node(self.node.uuid)
            info = transport.agent(record.target(self.node.address) if record else target,
                                   "xui-node")  # fmt: skip
        except AccessFailed as exc:
            return None, t("xui_reserve.server.failed", address=self.app.mask(self.node.name),
                           reason=exc.reason)  # fmt: skip
        except TransportError as exc:
            return None, t("xui_reserve.server.failed", address=self.app.mask(self.node.name),
                           reason=reason_of(exc))  # fmt: skip
        except NodeAgentError as exc:
            return None, t("xui_reserve.server.failed", address=self.app.mask(self.node.name),
                           reason=t("access.reason.failed", detail=exc.code))  # fmt: skip
        finally:
            self.action = ""
        shared = self.shared_with(state.pinned(target.address, target.port))
        return {**info, "address": self.node.address, "sharedKey": shared}, None
