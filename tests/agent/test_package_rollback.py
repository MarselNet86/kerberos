"""Packages a change installed go with its rollback (tech.md §9.3, K43).

Found on 2026-12-03 on an Ubuntu 24.04 server of 3x-ui: rolling back fail2ban.sshd ran
`apt-get remove fail2ban` and left its config and dependencies, rolling back
self_steal.site left nginx, certbot and their dependencies and the site's folders.
"""

import json
import os
import uuid

import pytest
from agent_helpers import call

from kerberos import agent

DOMAIN = "de-1.example.com"
FAIL2BAN = {"sshPorts": [22], "panelIp": "198.51.100.5"}
ANSWERED = ("nginx", "systemctl", "certbot", "dpkg", "docker", "sysctl", "nft")
# What apt-get installs along with a named package on a bare server.
DEPENDS = {
    "fail2ban": ["python3-pyinotify", "python3-pyasyncore", "whois"],
    "nginx": ["nginx-common"],
    "certbot": ["python3-certbot", "python3-acme"],
}
# Packages that need another one (apt-get -s purge takes them along).
NEEDS = {"nginx": ["nginx-common"], "certbot": ["python3-certbot"],
         "python3-certbot": ["python3-acme"]}  # fmt: skip


class Dpkg:
    """/var/lib/dpkg/status, apt-get install, apt-get -s purge and apt-get purge."""

    def __init__(self, system, recorder, installed=()):
        self.system = system
        self.installed = set(installed)
        self.extra_needs: dict = {}  # package of the person -> packages it needs
        self.conffiles: dict = {}  # package -> [paths]
        self.save()
        recorder.on(["apt-get", "install"], self.install)
        recorder.on(["apt-get", "-s", "purge"], self.simulate)
        recorder.on(["apt-get", "purge"], self.purge)

    def save(self):
        text = "\n".join(
            f"Package: {name}\nStatus: install ok installed\nArchitecture: amd64\n"
            for name in sorted(self.installed)
        )
        write(self.system, agent.DPKG_STATUS, text)

    def install(self, argv, _input):
        for name in [a for a in argv[2:] if not a.startswith("-") and "::" not in a]:
            for package in [name, *DEPENDS.get(name, [])]:
                self.installed.add(package)
                for path in self.conffiles.get(package, []):
                    if os.path.exists(self.system.path(path)):
                        write(self.system, path + ".dpkg-dist", "packaged\n")
                    else:
                        write(self.system, path, "packaged\n")
                if self.conffiles.get(package):
                    write(self.system, f"{agent.DPKG_INFO}/{package}.conffiles",
                          "\n".join(self.conffiles[package]) + "\n")  # fmt: skip
        self.save()
        return agent.Result(0)

    def taken(self, names):
        gone = set(names)
        while True:
            more = {p for p in self.installed if p not in gone
                    and set(NEEDS.get(p, []) + self.extra_needs.get(p, [])) & gone}  # fmt: skip
            if not more:
                return gone
            gone |= more

    def simulate(self, argv, _input):
        gone = self.taken([a for a in argv[3:] if a in self.installed])
        return agent.Result(0, "".join(f"Purg {p} [1.0]\n" for p in sorted(gone)))

    def purge(self, argv, _input):
        names = [a for a in argv[2:] if not a.startswith("-")]
        for package in self.taken(names):
            self.installed.discard(package)
            for path in self.conffiles.get(package, []):
                for name in (path, path + ".dpkg-dist"):
                    if os.path.exists(self.system.path(name)):
                        os.remove(self.system.path(name))
        self.save()
        return agent.Result(0)


def write(system, path, text, mode=0o644):
    full = system.path(path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as fh:
        fh.write(text)
    os.chmod(full, mode)


@pytest.fixture
def node(system, recorder):
    for prefix in ANSWERED:
        recorder.on([prefix], agent.Result(0))
    recorder.on(["apt-get", "update"], agent.Result(0))
    recorder.on(
        ["ss"], agent.Result(0, 'tcp LISTEN 0 4096 *:443 *:* users:(("xray",pid=1,fd=7))\n')
    )
    write(system, "/proc/sys/net/mptcp/enabled", "1\n")
    return system


def apply(system, fix_id, params):
    change = str(uuid.uuid4())
    code, answer = call(system, ["apply", fix_id, change], json.dumps(params).encode())
    assert code == 0, answer
    return change


def rollback(system, change):
    code, answer = call(system, ["rollback", change])
    assert code == 0, answer
    return answer


def purges(recorder):
    return [c for c in recorder.calls if c[:2] == ["apt-get", "purge"]]


def test_fail2ban_rollback_purges_it_with_its_dependencies(node, recorder):
    dpkg = Dpkg(node, recorder, installed={"openssh-server"})
    change = apply(node, "fail2ban.sshd", FAIL2BAN)
    assert {"fail2ban", "python3-systemd", "whois"} <= dpkg.installed
    answer = rollback(node, change)
    assert purges(recorder) == [["apt-get", "purge", "-y", "-q", "fail2ban", "python3-pyasyncore",
                                 "python3-pyinotify", "python3-systemd", "whois"]]  # fmt: skip
    assert dpkg.installed == {"openssh-server"}
    assert answer["details"]["packagesRemoved"][0] == "fail2ban"
    assert answer["details"]["packagesKept"] == []
    flat = [" ".join(c) for c in recorder.calls]
    assert not any("autoremove" in c or "apt-get remove" in c for c in flat)


def test_packages_that_were_there_stay(node, recorder):
    write(node, "/usr/lib/python3/dist-packages/systemd/__init__.py", "")
    dpkg = Dpkg(node, recorder, installed={"python3-systemd", "whois"})
    change = apply(node, "fail2ban.sshd", FAIL2BAN)
    rollback(node, change)
    assert dpkg.installed == {"python3-systemd", "whois"}
    assert purges(recorder) == [["apt-get", "purge", "-y", "-q", "fail2ban",
                                 "python3-pyasyncore", "python3-pyinotify"]]  # fmt: skip


def test_nothing_installed_nothing_purged(node, recorder):
    for path in ("/usr/bin/fail2ban-client", "/usr/lib/python3/dist-packages/systemd/x"):
        write(node, path, "")
    Dpkg(node, recorder, installed={"fail2ban", "python3-systemd"})
    change = apply(node, "fail2ban.sshd", FAIL2BAN)
    answer = rollback(node, change)
    assert purges(recorder) == []
    assert "packagesKept" not in answer["details"]


def test_a_package_another_change_needs_stays_and_goes_with_it(node, recorder):
    """nftables came with mptcp.guard; node_api.panel_only still needs it."""
    dpkg = Dpkg(node, recorder)
    recorder.on(["ss", "-Htn"], agent.Result(0, "0 0 203.0.113.10:2222 198.51.100.5:41022\n"))
    first = apply(node, "mptcp.guard", {})
    write(node, "/usr/sbin/nft", "")
    second = apply(node, "node_api.panel_only", {"port": 2222, "panelIp": "198.51.100.5"})
    answer = rollback(node, first)
    assert answer["details"]["packagesKept"] == [{"name": "nftables", "reason": "needed"}]
    assert "nftables" in dpkg.installed and purges(recorder) == []
    rollback(node, second)
    assert purges(recorder) == [["apt-get", "purge", "-y", "-q", "nftables"]]
    assert "nftables" not in dpkg.installed


def test_a_package_the_person_built_on_stays(node, recorder):
    dpkg = Dpkg(node, recorder)
    change = apply(node, "fail2ban.sshd", FAIL2BAN)
    dpkg.installed.add("my-tool")
    dpkg.extra_needs["my-tool"] = ["whois"]
    dpkg.save()
    answer = rollback(node, change)
    assert answer["details"]["packagesKept"] == [{"name": "whois", "reason": "depends"}]
    assert {"whois", "my-tool"} <= dpkg.installed and "fail2ban" not in dpkg.installed


def test_the_persons_config_file_survives_the_purge(node, recorder):
    write(node, "/etc/letsencrypt/cli.ini", "# mine\nrsa-key-size = 4096\n")
    dpkg = Dpkg(node, recorder)
    dpkg.conffiles["certbot"] = ["/etc/letsencrypt/cli.ini"]
    change = apply(node, "self_steal.site", {"domain": DOMAIN, "siteSeed": 2})
    assert node.exists("/etc/letsencrypt/cli.ini.dpkg-dist")
    rollback(node, change)
    assert "certbot" not in dpkg.installed
    assert open(node.path("/etc/letsencrypt/cli.ini")).read() == "# mine\nrsa-key-size = 4096\n"


def test_self_steal_rollback_leaves_no_package_and_no_folder(node, recorder):
    dpkg = Dpkg(node, recorder)
    change = apply(node, "self_steal.site", {"domain": DOMAIN, "siteSeed": 2})
    assert node.exists(f"{agent.SITE_ROOT}/index.html")
    rollback(node, change)
    assert dpkg.installed == set()
    for folder in (agent.SITE_ROOT, agent.ACME_ROOT, "/var/www"):
        assert not os.path.exists(node.path(folder)), folder


def test_a_folder_of_the_person_stays(node, recorder):
    Dpkg(node, recorder)
    write(node, "/var/www/mine/index.html", "mine\n")
    change = apply(node, "self_steal.site", {"domain": DOMAIN, "siteSeed": 2})
    rollback(node, change)
    assert os.path.exists(node.path("/var/www/mine/index.html"))
    assert not os.path.exists(node.path(agent.SITE_ROOT))


def test_failed_apply_purges_what_it_installed(node, recorder):
    dpkg = Dpkg(node, recorder)
    recorder.on(["nginx", "-t"], agent.Result(1, "", "nginx: configuration file test failed"))
    code, answer = call(node, ["apply", "self_steal.site", str(uuid.uuid4())],
                        json.dumps({"domain": DOMAIN, "siteSeed": 2}).encode())  # fmt: skip
    assert code == 1 and answer["error"]["code"] == "nginx_test_failed"
    assert dpkg.installed == set()


def test_half_an_install_is_purged(node, recorder):
    dpkg = Dpkg(node, recorder)

    def half(argv, _input):
        dpkg.installed.add("python3-systemd")
        dpkg.save()
        return agent.Result(100, "", "E: Sub-process /usr/bin/dpkg returned an error code (1)")

    recorder.on(["apt-get", "install"], half)
    code, answer = call(node, ["apply", "fail2ban.sshd", str(uuid.uuid4())],
                        json.dumps(FAIL2BAN).encode())  # fmt: skip
    assert code == 1 and answer["error"]["code"] == "apt_failed"
    assert dpkg.installed == set()


def test_second_rollback_purges_nothing_more(node, recorder):
    Dpkg(node, recorder)
    change = apply(node, "fail2ban.sshd", FAIL2BAN)
    rollback(node, change)
    count = len(purges(recorder))
    code, answer = call(node, ["rollback", change])
    assert code == 0 and answer["state"] == "noop"
    assert len(purges(recorder)) == count


def test_change_recorded_before_014_keeps_its_old_undo(node, recorder):
    """Agents before 0.14 did not record packages: their changes purge nothing."""
    dpkg = Dpkg(node, recorder)
    change = apply(node, "fail2ban.sshd", FAIL2BAN)
    record = agent.load_record(node, change)
    del record["packages"]
    record["undoAfter"].append(["apt-get", "remove", "-y", "-q", "fail2ban"])
    agent.save_record(node, record)
    recorder.on(["apt-get", "remove"], agent.Result(0))
    rollback(node, change)
    assert purges(recorder) == [] and "fail2ban" in dpkg.installed
    assert ["apt-get", "remove", "-y", "-q", "fail2ban"] in recorder.calls


def test_failed_purge_is_an_undo_problem(node, recorder):
    Dpkg(node, recorder)
    change = apply(node, "fail2ban.sshd", FAIL2BAN)
    recorder.on(["apt-get", "purge"], agent.Result(100, "", "E: dpkg was interrupted"))
    code, answer = call(node, ["rollback", change])
    assert code == 1 and answer["error"]["code"] == "command_failed"
    assert agent.load_record(node, change)["state"] == "rolled_back"


def test_every_package_a_fix_installs_is_in_its_map():
    """FIX_PACKAGES keeps a package another change needs: every install is listed there."""
    import inspect
    import re

    source = inspect.getsource(agent)
    for name, builder in agent.FIXES.items():
        text = inspect.getsource(builder)
        installed = set(re.findall(r'needs_package\(system, "([a-z0-9.-]+)"', text))
        installed |= set(re.findall(r'plan\.packages\.append\("([a-z0-9.-]+)"\)', text))
        if "nft_service(" in text:
            installed.add("nftables")
        assert installed <= set(agent.FIX_PACKAGES.get(name, ())), name
    assert 'plan.packages.append("nftables")' in source
