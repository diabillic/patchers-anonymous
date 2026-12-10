"""Plain Linux hosts outside Proxmox (a Raspberry Pi), patched over SSH with sudo.

The same apt scripts as the Proxmox guests (apt.py). The host key is pinned (no trust on first use),
a password never goes on a command line (sshpass reads SSHPASS; sudo reads its password from stdin),
and the upgrade runs in its own systemd unit on the host so a dropped connection doesn't kill dpkg.
"""

from __future__ import annotations

import base64
import os
import re
import shlex
import subprocess
from typing import Callable

from .apt import CHECK_SH, PATCH_SH, parse_check
from .config import PI_KEY_PATH, Config, SshHost
from .pve import RemoteError

EXTRA_SH = r"""
echo "@@HOSTNAME $(hostname)"
echo "@@UPTIME $(cut -d' ' -f1 /proc/uptime)"
"""
REBOOT_FILE_SH = '[ -e /run/reboot-required ] && echo "@@REBOOT_FILE"\n'


class Hosts:
    def __init__(self, hosts: dict[str, SshHost], known_hosts: str, runner: Callable = subprocess.run):
        self.hosts, self.known_hosts, self.runner = hosts, known_hosts, runner

    def _ssh(self, name: str, remote: str, script: str = "", timeout: int = 900) -> str:
        """Run `remote` as root through sudo; `script` goes on stdin. Returns stdout."""
        h = self.hosts.get(name)
        if h is None:
            raise RemoteError(f"{name} isn't configured")
        cmd = ["ssh", "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "StrictHostKeyChecking=yes",
               "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=30"]
        env = None
        if h.key_path:
            cmd[1:1] = ["-i", h.key_path, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
        else:
            cmd = ["sshpass", "-e"] + cmd + ["-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1"]
            env = {**os.environ, "SSHPASS": h.password}
        sudo = "sudo -S -p '' " if h.sudo_password else "sudo -n "
        stdin = (h.sudo_password + "\n" if h.sudo_password else "") + script
        cmd += [f"{h.user}@{h.address}", sudo + remote]
        try:
            p = self.runner(cmd, input=stdin, capture_output=True, text=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            raise RemoteError(f"{name}: timed out after {timeout}s") from None
        if p.returncode != 0:
            err = (p.stderr or p.stdout or "").strip()
            if "password is required" in err or "incorrect password" in err:
                raise RemoteError(f"{name}: sudo wants a password for {h.user}; set the PI_SUDO_PASSWORD secret "
                                  "(or let that user run sudo without one)")
            if p.returncode == 255 or not p.stdout:
                raise RemoteError(f"{name}: {err[-300:] or f'ssh exited {p.returncode}'}")
        return p.stdout or ""

    def check(self, name: str) -> dict:
        out = self._ssh(name, "sh -s", CHECK_SH + EXTRA_SH)
        facts = parse_check(out, is_vm=True)
        # A host is rebooted only when its packages ask for it, not for stale libraries or kernels
        facts["reasons"] = [r for r in facts["reasons"] if "reboot-required" in r]
        facts["restart_needed"] = bool(facts["reasons"])
        m = re.search(r"^@@HOSTNAME (\S+)", out, re.M)
        facts["hostname"] = m.group(1) if m else name
        return facts

    def patch(self, name: str) -> dict:
        # Its own unit: the upgrade finishes even if the SSH connection drops halfway.
        # stdin carries at most sudo's password; --pipe would forward anything else into the unit.
        unit = "systemd-run --unit=patchers-upgrade --collect --wait --pipe --quiet sh -c " + shlex.quote(PATCH_SH)
        out = self._ssh(name, "sh -c " + shlex.quote(unit + " </dev/null; " + REBOOT_FILE_SH.strip() + "; true"),
                        timeout=3700)
        m = re.search(r"^@@RC (\d+)", out, re.M)
        code = int(m.group(1)) if m else -1
        return {"ok": code == 0, "rc": code, "log": out.split("@@RC")[0].strip()[-3000:],
                "reasons": ["/run/reboot-required is set"] if "@@REBOOT_FILE" in out else []}

    def reboot(self, name: str) -> None:
        self._ssh(name, "systemd-run --on-active=5 --unit=patchers-reboot --collect --quiet systemctl reboot "
                        "&& echo scheduled", timeout=60)

    def uptime(self, name: str) -> float | None:
        """Seconds since boot, or None while it doesn't answer."""
        try:
            out = self._ssh(name, "sh -s", EXTRA_SH, timeout=60)
        except RemoteError:
            return None
        m = re.search(r"^@@UPTIME ([\d.]+)", out, re.M)
        return float(m.group(1)) if m else None


def prepare_hosts(cfg: Config) -> None:
    """Write the Pi's key (from PI_SSH_KEY_B64) and pinned host key where ssh reads them."""
    if not cfg.hosts:
        return
    key = os.environ.get("PI_SSH_KEY_B64", "").strip()
    if key:
        os.makedirs(os.path.dirname(PI_KEY_PATH), mode=0o700, exist_ok=True)
        fd = os.open(PI_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(base64.b64decode(key).replace(b"\r\n", b"\n").rstrip(b"\n") + b"\n")
    host_key = os.environ.get("PI_HOST_KEY", "").strip()
    with open(cfg.host_known_hosts, "w", encoding="ascii") as fh:
        for h in cfg.hosts.values():
            fh.write(f"{h.address} {host_key}\n")
