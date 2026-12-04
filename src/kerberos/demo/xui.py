"""A demo 3x-ui server (tech.md §7.6): the panel and the node on one machine.

Only documentation addresses. The server runs Reality with a foreign SNI,
lets SSH in by password, keeps MPTCP on and shows the 3x-ui panel to the
world on its default port without a secret path or TLS; its XHTTP inbound
has neither a browser's fingerprint nor padding of its own (K34): every
3x-ui check finds something, and «Исправление» has work to do.
"""

from __future__ import annotations

import json

from kerberos.demo.nodes import auth_methods_of, base_facts, give_agent, listening
from kerberos.host import CommandResult
from kerberos.nodes.fake import FakeNode
from kerberos.nodes.fake_reserve import reserve_server
from kerberos.nodes.keys import PublicKey, demo_blob
from kerberos.panel.discover import XUI_BIN, XUI_DB
from kerberos.panel.xui_fake import FakeXui, raw_inbound

XUI_IP = "203.0.113.50"
RESERVE_IP = "203.0.113.60"  # K39: a clean server «Добавить резервный сервер…» can take
XUI_NAME = "vpn-1"
XUI_VERSION = "3.11.0"
# Free for self-steal in the demo: A points to XUI_IP; no telling word in it (K53).
XUI_DOMAIN = "home.example.com"
FOREIGN_SNI = "www.example.net"
SETTINGS = {
    "webListen": "",
    "webPort": "2053",
    "webBasePath": "/",
    "webCertFile": "",
    "webKeyFile": "",
    "webDomain": "",
    "subDomain": "",
    "subEnable": "true",
    "subListen": "",
    "subPort": "2096",
    "subPath": "/sub/",
    "twoFactorEnable": "false",
    "twoFactorToken": "",
    "tgBotToken": "",
}


def reality_stream() -> dict:
    return {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
            "show": False,
            "xver": 0,
            "target": f"{FOREIGN_SNI}:443",
            "serverNames": [FOREIGN_SNI],
            "privateKey": "DEMO_KEY_XUI",
            "shortIds": ["", "a1b2c3d4"],
            "settings": {
                "publicKey": "DEMO_PUBLIC_XUI",
                "fingerprint": "firefox",
                "serverName": "",
                "spiderX": "/",
            },  # fmt: skip
        },
        "tcpSettings": {"header": {"type": "none"}},
    }


def xhttp_stream() -> dict:
    """XHTTP over TLS as the form of 3x-ui saves it (K34): the padding range Xray takes
    anyway, no obfuscation, and no fingerprint for the clients' links."""
    return {
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
            "serverName": "",
            "alpn": ["h2", "http/1.1"],
            "certificates": [
                {"certificateFile": "/root/cert/fullchain.pem", "keyFile": "/root/cert/privkey.pem"}
            ],  # fmt: skip
            "settings": {"fingerprint": "", "echConfigList": ""},
        },
        "xhttpSettings": {
            "path": "/xh",
            "host": "",
            "mode": "auto",
            "xPaddingBytes": "100-1000",
            "xPaddingObfsMode": False,
            "xPaddingKey": "",
            "xPaddingHeader": "",
            "xPaddingPlacement": "",
            "xPaddingMethod": "",
        },
    }


def build_xui() -> FakeXui:
    panel = FakeXui(version=3, accept_any_login=True, release=(3, 11))
    clients = [{"id": f"00000000-0000-4000-8000-00000000000{i}", "email": f"demo-user-{i}",
                "flow": "xtls-rprx-vision", "enable": True} for i in (1, 2, 3)]  # fmt: skip
    xhttp_client = [{"id": "00000000-0000-4000-8000-000000000004", "email": "demo-user-4",
                     "flow": "", "enable": True}]  # fmt: skip
    panel.inbounds = [
        raw_inbound(1, 443, "vless", reality_stream(), remark="Reality", clients=clients),
        raw_inbound(
            2,
            8880,
            "vless",
            {"network": "tcp", "security": "none"},
            remark="old test",
            enable=False,
        ),  # fmt: skip
        raw_inbound(4, 2083, "vless", xhttp_stream(), remark="XHTTP", clients=xhttp_client),
    ]
    panel.online_emails = ["demo-user-1", "demo-user-2"]
    return panel


def xui_node() -> FakeNode:
    node = FakeNode(XUI_NAME, "127.0.0.1", PublicKey("ssh-ed25519", demo_blob("xui-1")),
                    panel_ip="127.0.0.1")  # fmt: skip
    facts = base_facts(XUI_IP)
    facts["ssh"].update(passwordAuthentication=True, permitRootLogin="yes", adminKeys=1,
                        socketActivated=False)  # fmt: skip
    facts["listening"] = listening(
        ("tcp", "0.0.0.0", 2053, "x-ui"), ("tcp", "0.0.0.0", 2096, "x-ui"),
        ("tcp", "0.0.0.0", 3306, "mysqld"), ("tcp", "127.0.0.1", 62789, "xray"),
    )  # fmt: skip
    facts["listening"] = [s for s in facts["listening"] if s["port"] != 2222]
    facts["nodeApi"] = {"port": None, "panelOnly": False, "otherPeers": 0, "panelPeer": False}
    facts["remnanode"] = {"present": False, "network": None, "xrayVersion": None,
                          "nodePort": None, "letsencryptMounted": True}  # fmt: skip
    # The installer of 3x-ui issues the panel a 6-day certificate on the IP through
    # acme.sh --standalone on :80: self-steal moves its renewal to nginx (§10.4, K16).
    facts["acme"] = [{"tool": "acme.sh", "name": XUI_IP, "names": [XUI_IP],
                      "notAfter": "2026-11-22T12:00:00Z", "freesPort": False}]  # fmt: skip
    node.state["facts"] = facts
    node.state["sites"] = {}
    node.state["edges"] = []
    node.state["site"] = None
    give_agent(node)
    return node


def has_certificate(node, path: str) -> bool:
    """A file of a certbot certificate the server has: self-steal issues one (§10.4)."""
    certs = ((node.state.get("facts") or {}).get("certbot") or {}).get("certs") or []
    return any(path.startswith(f"/etc/letsencrypt/live/{c['domain']}/") for c in certs)


def ip_addr() -> str:
    return json.dumps([
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "scope": "host"}]},
        {"ifname": "eth0", "addr_info": [{"family": "inet", "local": XUI_IP, "scope": "global"}]},
    ])  # fmt: skip


XUI_MAIN_PID = "4242"


def attach_xui_cli(host, panel) -> None:
    """`x-ui setting -port -webBasePath` writes the settings; SIGHUP to the main process
    makes the web server serve them, as the real 3x-ui does (§10.10)."""
    from kerberos.panel.discover import base_path

    def setting(argv, _stdin):
        args = list(argv[argv.index("setting") + 1 :])
        table = host.databases[XUI_DB]
        for flag, key in (("-port", "webPort"), ("-webBasePath", "webBasePath")):
            if flag in args:
                table[key] = args[args.index(flag) + 1]
        return CommandResult(0, "settings updated\n")

    def hup(_argv, _stdin):
        table = host.databases[XUI_DB]
        panel.base = base_path(table.get("webBasePath", "/"))
        panel.port = int(table.get("webPort") or 2053)
        # The web server reads its domain at start: with one, any other Host gets 403.
        panel.domain = (table.get("webDomain") or "").strip() or None
        return CommandResult(0)

    host.on([XUI_BIN, "setting"], setting)
    host.on(["systemctl", "show", "-p", "MainPID", "--value", "x-ui"],
            CommandResult(0, XUI_MAIN_PID + "\n"))  # fmt: skip
    host.on(["kill", "-HUP", XUI_MAIN_PID], hup)
    host.on(["ufw"], CommandResult(0))


def move_listening(node: FakeNode, old: int, new: int) -> None:
    """K55: an inbound of this server moved in the panel, and its Xray listens on the new
    port: the agent's facts show it there, as `ss` would."""
    for sock in node.state["facts"]["listening"]:
        if sock["port"] == old and sock["proto"] == "tcp" and sock["address"] != "127.0.0.1":
            sock["port"] = new


def attach_xui(env) -> None:
    """Add the 3x-ui server to a demo environment: its panel, its node, its files."""
    node = xui_node()
    env.xui_transport = build_xui()
    env.transport.nodes[node.address] = node
    host = env.host
    host.databases[XUI_DB] = dict(SETTINGS)
    # The settings API writes the same table the SQLite read sees (§7.6, K31).
    env.xui_transport.settings = host.databases[XUI_DB]
    env.xui_transport.exists = lambda path: has_certificate(node, path)
    env.xui_transport.on_port_move = lambda old, new: move_listening(node, old, new)
    host.on([XUI_BIN, "-v"], CommandResult(0, f"{XUI_VERSION}\n"))
    attach_xui_cli(host, env.xui_transport)
    host.on(["ip", "-j", "addr", "show"], CommandResult(0, ip_addr()))
    host.on(["python3", "-"], lambda _argv, stdin: env.transport.local_bootstrap(stdin))
    host.files["/etc/ssh/ssh_host_ed25519_key.pub"] = (
        f"ssh-ed25519 {node.host_key.blob} root@{XUI_NAME}\n"
    )
    prober = env.prober
    prober.auth = auth_methods_of(list(env.transport.nodes.values()), {XUI_IP: node.address})
    prober.by_address[node.address] = node
    prober.aliases[XUI_IP] = node.address
    prober.xui = env.xui_transport
    # K39: a fresh server for the reserve, root by password; KERBEROS installs 3x-ui there.
    reserve = reserve_server("reserve-1", RESERVE_IP, env.xui_transport.remotes,
                             panel_ip=XUI_IP)  # fmt: skip
    env.transport.nodes[reserve.address] = reserve
    prober.by_address[reserve.address] = reserve  # K44: its own site, once it has one
    prober.dns[XUI_DOMAIN] = [XUI_IP]
    prober.pings[XUI_IP] = True
