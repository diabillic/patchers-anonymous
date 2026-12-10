"""The apt check and patch scripts and their parser: the same text as node/patch-cmd (a test keeps them
identical), here to run them on hosts outside Proxmox over SSH."""

from __future__ import annotations

import re

APT_UPGRADE = ("apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
               "-o DPkg::Lock::Timeout=300 full-upgrade")

# Runs inside a guest (POSIX sh). Markers start with @@ so they can't be confused with apt output.
CHECK_SH = r"""
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
command -v apt-get >/dev/null 2>&1 || { echo "@@UNSUPPORTED"; exit 0; }
tmp=$(mktemp) || { echo "@@UPDATE_ERR mktemp failed"; echo "@@UPDATE_RC 1"; exit 0; }
trap 'rm -f "$tmp"' EXIT
apt-get update -q >"$tmp" 2>&1; echo "@@UPDATE_RC $?"
grep -E '^(E|Err):' "$tmp" | head -5 | sed 's/^/@@UPDATE_ERR /'
apt-get -s -o Debug::NoLocking=1 full-upgrade 2>/dev/null | grep -E '^(Inst|Remv) '
[ -e /run/reboot-required ] && echo "@@REBOOT_FILE"
# Named by executable, not comm: comm is often a thread name such as MainThread or (sd-pam)
for d in /proc/[0-9]*; do
  grep -E ' \(deleted\)$' "$d/maps" 2>/dev/null | grep -qE '\.so|/usr/(lib|bin|sbin|libexec)/' || continue
  exe=$(readlink "$d/exe" 2>/dev/null); exe=${exe%% (deleted)}
  echo "@@STALE ${exe##*/}"
done | sort -u | head -20
echo "@@KERNEL $(uname -r) $(ls /boot/vmlinuz-* 2>/dev/null | sed 's|^/boot/vmlinuz-||' | sort -V | tail -1)"
"""

PATCH_SH = r"""
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
tmp=$(mktemp) || { echo "mktemp failed"; echo "@@RC 1"; exit 0; }
trap 'rm -f "$tmp"' EXIT
dpkg --configure -a --force-confdef --force-confold >"$tmp" 2>&1  # repair a patch killed mid-dpkg
apt-get update -q >/dev/null 2>&1
%s >"$tmp" 2>&1; rc=$?
tail -40 "$tmp"
echo "@@RC $rc"
""" % APT_UPGRADE


def parse_check(out: str, is_vm: bool) -> dict:
    """Turn CHECK_SH output into updates and restart facts."""
    if "@@UNSUPPORTED" in out:
        return {"supported": False, "updates": [], "removals": [], "restart_needed": False, "reasons": []}
    updates, removals, reasons, stale, errors = [], [], [], [], []
    update_rc = 0
    for line in out.splitlines():
        m = re.match(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.*?)\)", line)
        if m:
            updates.append({"pkg": m.group(1), "from": m.group(2), "to": m.group(3),
                            "security": "-security" in m.group(4) or "Debian-Security" in m.group(4)})
        elif line.startswith("Remv "):
            removals.append(line.split()[1])
        elif line.startswith("@@UPDATE_RC "):
            update_rc = int(line.split()[1])
        elif line.startswith("@@UPDATE_ERR "):
            errors.append(line[len("@@UPDATE_ERR "):].strip())
        elif line == "@@REBOOT_FILE":
            reasons.append("/run/reboot-required is set")
        elif line.startswith("@@STALE "):
            stale.append(line[len("@@STALE "):].strip())
        elif line.startswith("@@KERNEL "):
            parts = line.split()[1:]
            running, newest = (parts + ["", ""])[:2]
            if is_vm and newest and running and newest != running:
                reasons.append(f"running kernel {running}, newest installed {newest}")
    if stale:
        reasons.append("processes still use replaced libraries: " + ", ".join(stale[:8]))
    return {"supported": True, "updates": updates, "removals": removals, "restart_needed": bool(reasons),
            "reasons": reasons,
            "update_error": "; ".join(errors) or (f"apt-get update exited {update_rc}" if update_rc else "")}
