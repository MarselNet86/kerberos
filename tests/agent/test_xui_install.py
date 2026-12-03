"""K39: 3x-ui on a reserve server through the agent (tech.md §7.6 «Новый сервер», §10.3).

The agent downloads the release archive KERBEROS names, checks its sha256, unpacks only
x-ui/…, sets a random login, port and path, opens the panel to the main server alone and
says the sha256 of the panel's certificate. The password reaches no answer and no message.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import tarfile
import uuid

import pytest
from agent_helpers import call

from kerberos import agent

MAIN = "198.51.100.5"  # the main server: the session of KERBEROS comes from it
HERE = "203.0.113.10"
VERSION = "3.12.0"
CERT = """-----BEGIN CERTIFICATE-----
MIIBajCCARCgAwIBAgIUYrnkHR3udgMi60bBmZ8yS+d7xkUwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQa2VyYmVyb3MtcmVzZXJ2ZTAeFw0yNjEyMDMwOTI4MThaFw0z
NjExMzAwOTI4MThaMBsxGTAXBgNVBAMMEGtlcmJlcm9zLXJlc2VydmUwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAQuaj3TK24/7LdreOCELsmOIJzLJAS323Y6scbb
KkMXEi807lMMNur9Yvb/z/AMMbbfXasrCjSVy9TyRud5PcolozIwMDAdBgNVHQ4E
FgQU7V1mOUOdTb+J24a6XyumLaNtUikwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO
PQQDAgNIADBFAiBdAK90XfDUKxJQq+YulIwSAs8bqULZ3q6IuHYJUPFX5gIhAOjH
BTl3FLa5NyLf2/F9G/8ylrP9t65fWX0NkVmlbImm
-----END CERTIFICATE-----
"""
IP_ADDR = json.dumps([{"ifname": "eth0", "addr_info": [
    {"family": "inet", "local": HERE, "scope": "global", "prefixlen": 24}]}])  # fmt: skip


def archive(extra=()) -> bytes:
    """A release archive laid out as 3x-ui packs it (release.yml)."""
    files = {
        "x-ui/x-ui": b"#!/bin/sh\necho panel\n",
        "x-ui/x-ui.sh": b"#!/bin/bash\necho menu\n",
        "x-ui/x-ui.service.debian": b"[Service]\nExecStart=/usr/local/x-ui/x-ui\n",
        "x-ui/x-ui.service.arch": b"[Service]\n",
        "x-ui/bin/xray-linux-amd64": b"\x7fELF",
        "x-ui/bin/geoip.dat": b"geo",
    }
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
        for info, data in extra:
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return out.getvalue()


class Reserve:
    """A fresh server: no 3x-ui; the panel's CLI and port behave as the real ones."""

    def __init__(self, system, recorder, data: bytes) -> None:
        self.system, self.recorder, self.data = system, recorder, data
        self.settings = {"port": 2053, "path": "/"}
        self.started = False
        self.urls: list[str] = []
        self.machine = "x86_64"
        system.download = self.download
        system.sleep = lambda _s: None
        system.environ["SSH_CONNECTION"] = f"{MAIN} 41022 {HERE} 22"
        for prefix in (["systemctl"], ["apt-get"], ["sh", "-c"], ["ufw"]):
            recorder.on(prefix, agent.Result(0))
        recorder.on(["systemctl", "enable", "--now", "x-ui"], self.start)
        recorder.on(["uname", "-m"], lambda *_a: agent.Result(0, self.machine + "\n"))
        recorder.on(["ip", "-j", "addr", "show"], agent.Result(0, IP_ADDR))
        recorder.on(["ss", "-Hlntup"], self.ss)
        recorder.on(["openssl", "req"], self.openssl)
        recorder.on([agent.XUI_BIN, "setting"], self.setting)
        recorder.on([agent.XUI_BIN, "-v"], agent.Result(0, f"{VERSION}\n"))
        os.makedirs(system.path("/usr/bin"), exist_ok=True)
        open(system.path("/usr/bin/openssl"), "w").close()  # openssl is there

    def download(self, url: str, path: str, timeout: float) -> None:
        self.urls.append(url)
        with open(path, "wb") as fh:
            fh.write(self.data)

    def start(self, argv, _input):
        self.started = True
        return agent.Result(0)

    def ss(self, argv, _input):
        line = 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
        if self.started:
            port = self.settings["port"]
            line += f'tcp LISTEN 0 4096 *:{port} *:* users:(("x-ui",pid=9,fd=10))\n'
        return agent.Result(0, line)

    def openssl(self, argv, _input):
        key, cert = argv[argv.index("-keyout") + 1], argv[argv.index("-out") + 1]
        with open(self.system.path(key), "w") as fh:
            fh.write("key\n")
        with open(self.system.path(cert), "w") as fh:
            fh.write(CERT)
        return agent.Result(0)

    def setting(self, argv, _input):
        if "-port" in argv:
            self.settings["port"] = int(argv[argv.index("-port") + 1])
            self.settings["path"] = "/" + argv[argv.index("-webBasePath") + 1].strip("/") + "/"
            self.login = (argv[argv.index("-username") + 1], argv[argv.index("-password") + 1])
            return agent.Result(0, "set\n")
        if "-show" in argv:
            return agent.Result(0, f"hasDefaultCredential: false\nport: {self.settings['port']}\n"
                                   f"webBasePath: {self.settings['path']}\n")  # fmt: skip
        if "-getCert" in argv:
            return agent.Result(0, f"cert: {agent.XUI_CERT}\nkey: {agent.XUI_KEY}\n")
        if "-getApiToken" in argv:
            return agent.Result(0, "apiToken: node-sync-token-0123\n")
        return agent.Result(1, "")


@pytest.fixture
def reserve(system, recorder):
    return Reserve(system, recorder, archive())


def params(data: bytes = b"") -> dict:
    sha = hashlib.sha256(data or archive()).hexdigest()
    return {"version": VERSION, "sha256": {"amd64": sha, "arm64": "0" * 64}}


def install(reserve, data: bytes = b""):
    change = str(uuid.uuid4())
    payload = json.dumps(params(data or reserve.data)).encode()
    code, answer = call(reserve.system, ["apply", "xui.install", change], payload)
    return change, code, answer


def read(system, path):
    full = system.path(path)
    return open(full).read() if os.path.exists(full) else None


def test_installs_the_pinned_release_open_to_the_main_server_only(reserve, recorder):
    change, code, answer = install(reserve)
    assert code == 0 and answer["state"] == "applied"
    assert reserve.urls == ["https://github.com/MHSanaei/3x-ui/releases/download/v3.12.0/"
                            "x-ui-linux-amd64.tar.gz"]  # fmt: skip
    system = reserve.system
    assert read(system, "/usr/local/x-ui/x-ui").startswith("#!/bin/sh")
    assert read(system, "/usr/bin/x-ui").startswith("#!/bin/bash")
    assert "ExecStart=/usr/local/x-ui/x-ui" in read(system, "/etc/systemd/system/x-ui.service")
    assert os.stat(system.path("/usr/local/x-ui/x-ui")).st_mode & stat.S_IXUSR
    assert os.stat(system.path("/etc/x-ui")).st_mode & 0o777 == 0o700
    assert os.stat(system.path(agent.XUI_KEY)).st_mode & 0o777 == 0o600
    details = answer["details"]
    port, path = details["port"], details["basePath"]
    assert 20000 <= port <= 32767 and re.fullmatch(r"/[a-z0-9]{18}/", path)
    der = __import__("ssl").PEM_cert_to_DER_cert(CERT)
    assert details["pin"] == hashlib.sha256(der).hexdigest()
    assert (details["version"], details["arch"]) == (VERSION, "amd64")
    nft = read(system, "/etc/kerberos/xui-panel.nft")
    assert f"tcp dport {{ {port}, 2096 }} ip saddr {MAIN} counter accept" in nft
    assert f"tcp dport {{ {port}, 2096 }} counter drop" in nft
    assert ["systemctl", "enable", "--now", "x-ui"] in recorder.calls
    assert not os.path.exists(system.path(agent.XUI_ARCHIVE)), "the archive does not stay"


def test_the_login_is_in_the_install_result_and_nowhere_in_the_answer(reserve):
    change, _code, answer = install(reserve)
    username, password = reserve.login
    result = read(reserve.system, "/etc/x-ui/install-result.env")
    assert f"XUI_USERNAME={username}\n" in result and f"XUI_PASSWORD={password}\n" in result
    assert os.stat(reserve.system.path("/etc/x-ui/install-result.env")).st_mode & 0o777 == 0o600
    assert f"XUI_ACCESS_URL=https://{HERE}:{answer['details']['port']}/" in result
    assert len(username) == 12 and len(password) == 20
    record = read(reserve.system, f"/var/lib/kerberos/changes/{change}/rollback.json")
    for text in (json.dumps(answer), record):
        assert password not in text and username not in text


def test_rollback_takes_3x_ui_away(reserve, recorder):
    change, _code, _answer = install(reserve)
    code, answer = call(reserve.system, ["rollback", change])
    assert code == 0 and answer["state"] == "rolled_back"
    assert ["sh", "-c", agent.XUI_UNDO] in recorder.calls
    for gone in (
        "/usr/local/x-ui",
        "/etc/x-ui",
        "/usr/bin/x-ui",
        "/etc/systemd/system/x-ui.service",
    ):
        assert gone in agent.XUI_UNDO
    assert read(reserve.system, "/etc/kerberos/xui-panel.nft") is None
    assert ["systemctl", "disable", "--now", "kerberos-xui-panel.service"] in recorder.calls


def test_an_archive_with_another_sha256_installs_nothing(reserve, recorder):
    reserve.data = archive() + b"tampered"
    change = str(uuid.uuid4())
    code, answer = call(reserve.system, ["apply", "xui.install", change],
                        json.dumps(params(archive())).encode())  # fmt: skip
    assert code != 0 and answer["error"]["code"] == "sha_mismatch"
    assert read(reserve.system, "/usr/local/x-ui/x-ui") is None
    assert not os.path.exists(reserve.system.path(agent.XUI_ARCHIVE))
    assert ["systemctl", "enable", "--now", "x-ui"] not in recorder.calls


def test_a_download_that_fails_is_named(reserve):
    def broken(url, path, timeout):
        raise OSError("connection reset")

    reserve.system.download = broken
    _change, code, answer = install(reserve)
    assert code != 0 and answer["error"]["code"] == "download_failed"
    assert read(reserve.system, "/usr/local/x-ui/x-ui") is None


def links_out(kind):
    info = tarfile.TarInfo("x-ui/bin/evil")
    if kind == "dotdot":
        info = tarfile.TarInfo("x-ui/../../etc/cron.d/evil")
        info.size = 1
        return [(info, b"x")]
    if kind == "absolute":
        info = tarfile.TarInfo("/etc/cron.d/evil")
        info.size = 1
        return [(info, b"x")]
    if kind == "symlink":
        info.type, info.linkname = tarfile.SYMTYPE, "../../../etc/shadow"
        return [(info, None)]
    info.type = tarfile.FIFOTYPE
    return [(info, None)]


@pytest.mark.parametrize("kind", ["dotdot", "absolute", "symlink", "fifo"])
def test_an_archive_that_leaves_its_folder_is_refused(system, recorder, kind):
    data = archive(links_out(kind))
    reserve = Reserve(system, recorder, data)
    _change, code, answer = install(reserve, data)
    assert code != 0 and answer["error"]["code"] == "xui_failed"
    assert read(system, "/usr/local/x-ui/x-ui") is None
    assert read(system, "/etc/cron.d/evil") is None
    assert not os.path.exists(system.path(agent.XUI_STAGING))


def test_3x_ui_already_there_is_not_touched(reserve):
    os.makedirs(reserve.system.path("/usr/local/x-ui"))
    _change, code, answer = install(reserve)
    assert code != 0 and answer["error"]["code"] == "xui_present"
    assert reserve.urls == []


def test_a_processor_without_a_pinned_build(reserve):
    reserve.machine = "riscv64"
    _change, code, answer = install(reserve)
    assert code != 0 and answer["error"]["code"] == "xui_arch"


def test_the_main_server_is_not_this_server(reserve):
    reserve.system.environ["SSH_CONNECTION"] = f"{HERE} 41022 {HERE} 22"
    _change, code, answer = install(reserve)
    assert code != 0 and answer["error"]["code"] == "panel_local"


def test_a_panel_that_does_not_open_its_port_goes_back(reserve, recorder):
    reserve.start = lambda argv, _input: agent.Result(0)  # started, but never listens
    recorder.on(["systemctl", "enable", "--now", "x-ui"], reserve.start)
    ticks = iter(range(0, 10_000, 30))
    reserve.system.now = lambda: float(next(ticks))
    _change, code, answer = install(reserve)
    assert code != 0 and answer["error"]["code"] == "xui_failed"
    assert ["sh", "-c", agent.XUI_UNDO] in recorder.calls, "the install goes back"
    assert reserve.login[1] not in json.dumps(answer), "no password in the message"


def test_a_panel_that_ignores_its_settings_goes_back_without_the_password(reserve, recorder):
    original = reserve.setting

    def ignoring(argv, _input):
        if "-port" in argv:
            reserve.login = (argv[argv.index("-username") + 1], argv[argv.index("-password") + 1])
            return agent.Result(0, "set port failed\n")  # 3x-ui exits with 0 on errors
        return original(argv, _input)

    recorder.on([agent.XUI_BIN, "setting"], ignoring)
    _change, code, answer = install(reserve)
    assert code != 0 and answer["error"]["code"] == "xui_failed"
    assert reserve.login[1] not in json.dumps(answer)


def test_ufw_lets_the_main_server_reach_the_panel(reserve, recorder):
    recorder.on(["ufw", "status", "verbose"], agent.Result(0, "Status: active\n"))
    _change, code, answer = install(reserve)
    assert code == 0
    port = str(answer["details"]["port"])
    allow = ["ufw", "allow", "from", MAIN, "to", "any", "port", port, "proto", "tcp"]
    assert allow in recorder.calls


def test_xui_node_on_a_fresh_server(reserve):
    code, answer = call(reserve.system, ["xui-node"])
    assert code == 0
    assert answer["present"] is False and answer["arch"] == "amd64" and 22 in answer["listening"]


def test_xui_node_on_a_server_with_3x_ui(reserve):
    install(reserve)
    code, answer = call(reserve.system, ["xui-node"])
    assert code == 0 and answer["present"] and answer["version"] == VERSION
    assert answer["tls"] and len(answer["pin"]) == 64
    assert answer["port"] == reserve.settings["port"]
    assert answer["basePath"] == reserve.settings["path"]
    assert "password" not in json.dumps(answer).lower()


def test_xui_token_mints_the_node_sync_token(reserve, recorder):
    install(reserve)
    code, answer = call(reserve.system, ["xui-token"])
    assert code == 0 and answer == {"token": "node-sync-token-0123"}
    asked = next(c for c in recorder.calls if "-getApiToken" in c)
    assert asked[-4:] == ["-tokenName", "kerberos-node", "-tokenScope", "node-sync"]


def test_xui_token_needs_3_9(reserve, recorder):
    install(reserve)
    recorder.on([agent.XUI_BIN, "-v"], agent.Result(0, "3.8.2\n"))
    code, answer = call(reserve.system, ["xui-token"])
    assert code != 0 and answer["error"]["code"] == "xui_old"


def test_xui_token_without_3x_ui(reserve):
    code, answer = call(reserve.system, ["xui-token"])
    assert code != 0 and answer["error"]["code"] == "xui_failed"


def test_the_db_folder_of_the_unit_is_used(reserve, recorder):
    install(reserve)
    os.makedirs(reserve.system.path("/etc/default"), exist_ok=True)
    with open(reserve.system.path("/etc/default/x-ui"), "w") as fh:
        fh.write("XUI_DB_FOLDER=/opt/xui-db\n")
    recorder.on(["env", "XUI_DB_FOLDER=/opt/xui-db", agent.XUI_BIN, "setting"],
                lambda argv, i: reserve.setting(argv[2:], i))  # fmt: skip
    code, answer = call(reserve.system, ["xui-token"])
    assert code == 0 and answer["token"]
    assert any(c[:2] == ["env", "XUI_DB_FOLDER=/opt/xui-db"] for c in recorder.calls)
