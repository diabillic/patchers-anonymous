import subprocess

import pytest

from patchers_anonymous.config import SshHost
from patchers_anonymous.pve import RemoteError
from patchers_anonymous.sshhost import Hosts

CHECK_OUT = "\n".join([
    "@@UPDATE_RC 0",
    "Inst libc6 [2.41-1] (2.41-2 Debian-Security:13/stable-security [arm64])",
    "Inst curl [8.14.1-1] (8.14.1-2 Debian:13.2/stable [arm64])",
    "@@REBOOT_FILE",
    "@@KERNEL 6.12.47+rpt-rpi-v8 6.12.47+rpt-rpi-v8",
    "@@HOSTNAME raspberrypi",
    "@@UPTIME 1234.5",
])


class Runner:
    def __init__(self, out=CHECK_OUT, rc=0, err=""):
        self.out, self.rc, self.err, self.calls = out, rc, err, []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))
        return subprocess.CompletedProcess(cmd, self.rc, self.out, self.err)


def hosts(runner, **kw):
    h = SshHost("raspberrypi", "192.0.2.50", "pi", **({"key_path": "/k"} | kw))
    return Hosts({"raspberrypi": h}, "/kh", runner=runner)


def test_check_parses_updates_and_reboot_file():
    r = Runner()
    facts = hosts(r).check("raspberrypi")
    assert [u["pkg"] for u in facts["updates"]] == ["libc6", "curl"]
    assert sum(u["security"] for u in facts["updates"]) == 1
    assert facts["reasons"] == ["/run/reboot-required is set"] and facts["restart_needed"]
    assert facts["hostname"] == "raspberrypi"


def test_ssh_pins_the_host_key_and_uses_the_key_file():
    r = Runner()
    hosts(r).check("raspberrypi")
    cmd = r.calls[0][0]
    assert cmd[0] == "ssh" and "StrictHostKeyChecking=yes" in cmd and "UserKnownHostsFile=/kh" in cmd
    assert cmd[cmd.index("-i") + 1] == "/k" and "BatchMode=yes" in cmd and cmd[-2] == "pi@192.0.2.50"


def test_sudo_n_without_password():
    r = Runner()
    hosts(r).check("raspberrypi")
    cmd, kw = r.calls[0]
    from patchers_anonymous.apt import CHECK_SH
    assert cmd[-1] == "sudo -n sh -s" and kw["input"].startswith(CHECK_SH)  # no password line first


def test_sudo_password_goes_on_stdin_not_argv():
    r = Runner()
    hosts(r, sudo_password="s3cret").check("raspberrypi")
    cmd, kw = r.calls[0]
    assert not any("s3cret" in a for a in cmd)
    assert cmd[-1] == "sudo -S -p '' sh -s" and kw["input"].startswith("s3cret\n")


def test_password_auth_uses_sshpass_env():
    r = Runner()
    h = SshHost("raspberrypi", "192.0.2.50", "pi", password="pw")
    Hosts({"raspberrypi": h}, "/kh", runner=r).check("raspberrypi")
    cmd, kw = r.calls[0]
    assert cmd[:2] == ["sshpass", "-e"] and kw["env"]["SSHPASS"] == "pw"
    assert "pw" not in cmd and "BatchMode=yes" not in cmd and "-i" not in cmd


def test_sudo_needs_password_error_names_secret():
    r = Runner(out="", rc=1, err="sudo: a password is required")
    with pytest.raises(RemoteError, match="PI_SUDO_PASSWORD"):
        hosts(r).check("raspberrypi")


def test_unreachable_host_raises():
    r = Runner(out="", rc=255, err="ssh: connect to host 192.0.2.50 port 22: Connection timed out")
    with pytest.raises(RemoteError, match="timed out"):
        hosts(r).check("raspberrypi")


def test_patch_reports_rc_and_reboot_reasons():
    r = Runner(out="Setting up libc6 ...\n@@RC 0\n@@REBOOT_FILE\n")
    res = hosts(r).patch("raspberrypi")
    assert res["ok"] and res["rc"] == 0 and res["reasons"] == ["/run/reboot-required is set"]
    r.out = "E: dpkg was interrupted\n@@RC 100\n"
    res = hosts(r).patch("raspberrypi")
    assert not res["ok"] and res["rc"] == 100 and "dpkg was interrupted" in res["log"]


def test_uptime_is_none_when_unreachable():
    assert hosts(Runner(out="@@UPTIME 42.0\n")).uptime("raspberrypi") == 42.0
    assert hosts(Runner(out="", rc=255, err="No route to host")).uptime("raspberrypi") is None


def test_apt_scripts_match_the_node_script():
    from patchers_anonymous import apt
    from tests.test_agent import node_cmd
    m = node_cmd()
    assert (apt.CHECK_SH, apt.PATCH_SH, apt.APT_UPGRADE) == (m.CHECK_SH, m.PATCH_SH, m.APT_UPGRADE)


def test_only_reboot_required_counts_on_a_host():
    r = Runner(out="@@UPDATE_RC 0\n@@STALE nginx\n@@HOSTNAME raspberrypi\n")
    facts = hosts(r).check("raspberrypi")
    assert facts["reasons"] == [] and not facts["restart_needed"]  # stale libraries alone don't reboot the Pi


def test_patch_sends_nothing_on_stdin_but_the_sudo_password():
    """systemd-run --pipe would forward stdin into the upgrade unit, so the reboot-required check
    can't come over stdin: everything is in the command, and stdin holds at most the password."""
    r = Runner(out="@@RC 0\n")
    hosts(r).patch("raspberrypi")
    cmd, kw = r.calls[0]
    assert kw["input"] == "" and "/run/reboot-required" in cmd[-1] and "</dev/null" in cmd[-1]
    assert cmd[-1].startswith("sudo -n sh -c ")
    r2 = Runner(out="@@RC 0\n")
    hosts(r2, sudo_password="s3cret").patch("raspberrypi")
    assert r2.calls[0][1]["input"] == "s3cret\n"
