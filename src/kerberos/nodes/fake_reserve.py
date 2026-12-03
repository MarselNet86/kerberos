"""A fake reserve server of 3x-ui (tests and --demo, K39).

A FakeNode whose agent answers `xui-node` and `xui-token` and installs 3x-ui (`xui.install`)
as the real agent does (tests/agent covers that one): once 3x-ui runs there, the main panel
(FakeXui) reaches it through its `remotes`, by the address, port and path of the panel, with
the self-signed certificate pinned and the node-sync token the agent minted last.
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable, Optional

from kerberos.nodes.fake import FakeNode
from kerberos.nodes.fake_fixes import apply_hostkeys, apply_site, give_fixes
from kerberos.nodes.keys import PublicKey, demo_blob
from kerberos.nodes.transport import NodeAgentError


def panel_url(address: str, port: int, base: str) -> str:
    return f"https://{address}:{port}{base}"


def _version(text: str) -> tuple:
    parts = (str(text).split(".") + ["0", "0"])[:3]
    return tuple(int(p) if p.isdigit() else 0 for p in parts)


def register(node: FakeNode) -> None:
    """3x-ui on the server answers the main panel: an entry of its `remotes`."""
    xui = node.state["xui"]
    remote = {"tokens": list(xui.get("tokens") or []), "inbounds": xui.get("inbounds") or [],
              "pin": xui.get("pin") if xui.get("tls") else None,
              "starting": node.state.get("starting", 0),
              "busy": [22, xui["port"], 2096]}  # fmt: skip
    node.state["remotes"][panel_url(node.address, xui["port"], xui["basePath"])] = remote


def unregister(node: FakeNode) -> None:
    xui = node.state["xui"]
    node.state["remotes"].pop(panel_url(node.address, xui["port"], xui["basePath"]), None)


def remote_of(node: FakeNode) -> Optional[dict]:
    xui = node.state["xui"]
    if not xui.get("present"):
        return None
    return node.state["remotes"].get(panel_url(node.address, xui["port"], xui["basePath"]))


def xui_node(node: FakeNode, _args: list, _data: Any) -> dict:
    xui = node.state["xui"]
    remote = remote_of(node)
    ports = [22] + ([xui["port"], 2096] if xui.get("present") else [])
    ports += [i["port"] for i in (remote or {}).get("inbounds") or []]
    return {"present": bool(xui.get("present")), "version": xui.get("version", ""),
            "port": xui.get("port"), "basePath": xui.get("basePath"),
            "tls": bool(xui.get("tls")), "pin": xui.get("pin") if xui.get("tls") else None,
            "arch": node.state["arch"], "listening": sorted(set(ports))}  # fmt: skip


def xui_token(node: FakeNode, _args: list, _data: Any) -> dict:
    """A token of the name `kerberos-node`: the one minted before stops working."""
    xui = node.state["xui"]
    remote = remote_of(node)
    if remote is None:
        raise NodeAgentError("command_failed", "x-ui is not installed")
    if _version(xui.get("version", "")) < (3, 9):
        raise NodeAgentError("xui_old", f"3x-ui {xui.get('version')} has no -tokenScope")
    node.state["minted"] = node.state.get("minted", 0) + 1
    token = f"node-sync-{node.name}-{node.state['minted']:02d}"
    remote["tokens"] = [t for t in remote["tokens"] if not t.startswith("node-sync-")] + [token]
    return {"token": token}


def apply_xui_install(node: FakeNode, params: dict, change_id: str) -> tuple[dict, Callable]:
    xui = node.state["xui"]
    if xui.get("present"):
        raise NodeAgentError("xui_present", "/usr/local/x-ui exists")
    arch = node.state["arch"]
    if arch not in (params.get("sha256") or {}):
        raise NodeAgentError("xui_arch", arch)
    seed = hashlib.sha256(f"{node.address}/{change_id}".encode()).hexdigest()
    port = 20000 + int(seed[:4], 16) % 12768
    base = "/" + "".join(c for c in seed if c.isalpha())[:6] + seed[-12:] + "/"
    pin = hashlib.sha256(f"cert-{node.address}".encode()).hexdigest()
    node.state["xui"] = {"present": True, "version": params["version"], "port": port,
                         "basePath": base, "tls": True, "pin": pin, "inbounds": []}  # fmt: skip
    register(node)

    def undo() -> None:
        unregister(node)
        node.state["xui"] = {"present": False}

    return {"version": params["version"], "arch": arch, "port": port, "basePath": base,
            "pin": pin}, undo  # fmt: skip


def reserve_server(name: str, address: str, remotes: dict, *, present: Optional[dict] = None,
                   arch: str = "amd64", panel_ip: str = "198.51.100.5") -> FakeNode:  # fmt: skip
    """A server that lets root in by password; with `present` ({version, port, basePath,
    tls, pin, inbounds}) 3x-ui runs there already."""
    node = FakeNode(name, address, PublicKey("ssh-ed25519", demo_blob(name)),
                    panel_ip=panel_ip)  # fmt: skip
    xui = {"present": True, **present} if present else {"present": False}
    node.state.update(remotes=remotes, arch=arch, xui=xui)
    # K40: the keys of a server from the image of another are made anew, as on a node.
    node.state["facts"] = {
        "hostKeys": [{"type": "ED25519", "fingerprint": node.host_key.fingerprint}],
        # K44: what «Свой домен» of the reserve reads and writes there
        "listening": [], "nginx": {"installed": False, "realip": False, "sites": []},
        "certbot": {"installed": False, "certs": []}, "acme": [],
    }  # fmt: skip
    if present:
        register(node)
    give_fixes(node, {"xui.install": apply_xui_install, "hostkeys.regenerate": apply_hostkeys,
                      "self_steal.site": apply_site})  # fmt: skip
    node.handlers.update({"xui-node": xui_node, "xui-token": xui_token})
    return node
