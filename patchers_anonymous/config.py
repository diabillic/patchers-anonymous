"""Settings from the environment (agent.env, rendered by the deploy workflow)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        raise SystemExit(f"{name} must be a whole number, got {raw!r}") from None


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    return default if not raw else raw in ("1", "true", "yes", "on")


def _list(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, "").replace("\n", ",").split(",") if x.strip()]


def _time(name: str, default: str) -> str:
    raw = os.environ.get(name, "").strip() or default
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", raw):
        raise SystemExit(f"{name} must be HH:MM (24h), got {raw!r}")
    return raw


def _pairs(name: str, example: str) -> dict[str, str]:
    out = {}
    for item in _list(name):
        key, sep, addr = item.partition("=")
        if not sep or not key.strip() or not addr.strip():
            raise SystemExit(f"{name} entries must be name=address (e.g. {example}), got {item!r}")
        out[key.strip()] = addr.strip()
    return out


@dataclass
class SshHost:
    """A Linux host outside Proxmox (a Raspberry Pi), patched over SSH with sudo."""
    name: str
    address: str
    user: str
    key_path: str = ""
    password: str = ""
    sudo_password: str = ""


PI_KEY_PATH = "/var/lib/patchers-anonymous/.ssh/pi_key"


def _pi() -> dict[str, SshHost]:
    """The Pi from PI_* settings ({} when PI_HOST is unset)."""
    address = os.environ.get("PI_HOST", "").strip()
    if not address:
        return {}
    user = os.environ.get("PI_SSH_USER", "").strip()
    key = os.environ.get("PI_SSH_KEY_B64", "").strip()
    password = os.environ.get("PI_SSH_PASSWORD", "")
    if not user or not (key or password):
        raise SystemExit("PI_HOST is set, so PI_SSH_USER and PI_SSH_KEY (or PI_SSH_PASSWORD) are required")
    if not os.environ.get("PI_HOST_KEY", "").strip():
        raise SystemExit("PI_HOST is set, so PI_HOST_KEY (its pinned SSH host key) is required")
    name = os.environ.get("PI_NAME", "").strip() or "raspberrypi"
    return {name: SshHost(name, address, user, PI_KEY_PATH if key else "", "" if key else password,
                          os.environ.get("PI_SUDO_PASSWORD", ""))}


@dataclass
class Config:
    nodes: dict[str, str]  # Proxmox node name -> SSH address
    docker_hosts: dict[str, str] = field(default_factory=dict)  # optional: guest name -> SSH address (agent-redeploy)
    self_guest: str = ""  # VMID of the guest this agent runs in: always handled last
    ssh_key: str = "/var/lib/patchers-anonymous/.ssh/id_ed25519"
    known_hosts: str = "/var/lib/patchers-anonymous/known_hosts"

    # Schedule (local time in `timezone`): a check every day, the maintenance window every week
    timezone: str = "UTC"
    check_time: str = "07:00"
    window_day: str = "sun"
    window_time: str = "03:00"
    window_hours: int = 3  # don't start a missed window later than this after window_time

    # Maintenance window: every guest, SSH hosts, optional Docker container rebuilds, node patches, then node reboots
    node_reboot_delay_minutes: int = 60  # node reboots start this long after the window starts (and never before
                                         # everything else is done)
    reboot_guests: bool = True  # restart guests whose patches need it (this agent's own guest last)
    reboot_nodes: bool = True  # reboot nodes one at a time, quorum checked (this agent's own node last)
    redeploy: bool = True  # rebuild every agent container on configured DOCKER_HOSTS (skipped when empty)
    keep_snapshots: bool = False  # true: keep the pre-patch snapshot after a successful patch too
    snapshot_keep: int = 2
    exclude: list[str] = field(default_factory=list)  # VMIDs or names never patched, restarted or resized



    hosts: dict[str, "SshHost"] = field(default_factory=dict)  # plain Linux hosts patched over SSH (the Pi)
    host_known_hosts: str = "/var/lib/patchers-anonymous/hosts_known_hosts"

    state_path: str = "/var/lib/patchers-anonymous/state.json"
    notify_urls: list[str] = field(default_factory=list)
    renotify_hours: int = 24

    # Agent bus: MCP endpoint for an assistant (Hermes), and where to hand it alerts
    bus_token: str = ""
    bus_port: int = 8765
    bot_alert_url: str = ""
    approval_urls: list[str] = field(default_factory=list)
    approval_mode: str = "code"  # "code" (agent-enforced) or "client" (assistant asks; audited)

    def excluded(self, vmid: str, name: str) -> bool:
        return vmid in self.exclude or name in self.exclude

    @classmethod
    def from_env(cls) -> "Config":
        nodes = _pairs("PVE_NODES", "pve1=192.0.2.11")
        if not nodes:
            raise SystemExit("PVE_NODES is required (e.g. pve1=192.0.2.11,pve2=192.0.2.12)")
        day = (os.environ.get("WINDOW_DAY") or "sun").strip().lower()[:3]
        if day not in DAYS:
            raise SystemExit(f"WINDOW_DAY must be a weekday name, got {day!r}")
        return cls(
            nodes=nodes,
            docker_hosts=_pairs("DOCKER_HOSTS", "docker1=192.0.2.21"),
            self_guest=os.environ.get("SELF_GUEST", "").strip(),
            ssh_key=os.environ.get("SSH_KEY", "").strip() or cls.ssh_key,
            known_hosts=os.environ.get("KNOWN_HOSTS", "").strip() or cls.known_hosts,
            timezone=os.environ.get("TIMEZONE", "").strip() or "UTC",
            check_time=_time("CHECK_TIME", "07:00"),
            window_day=day,
            window_time=_time("WINDOW_TIME", "03:00"),
            window_hours=max(1, _int("WINDOW_HOURS", 3)),
            reboot_guests=_bool("REBOOT_GUESTS", True),
            reboot_nodes=_bool("REBOOT_NODES", True),
            node_reboot_delay_minutes=min(600, max(0, _int("NODE_REBOOT_DELAY_MINUTES", 60))),
            hosts=_pi(),
            redeploy=_bool("REDEPLOY", True),
            keep_snapshots=_bool("KEEP_SNAPSHOTS", False),
            snapshot_keep=min(9, max(1, _int("SNAPSHOT_KEEP", 2))),
            exclude=_list("EXCLUDE_GUESTS"),
            state_path=os.environ.get("STATE_PATH", "/var/lib/patchers-anonymous/state.json"),
            notify_urls=_list("NOTIFY_URLS"),
            renotify_hours=_int("RENOTIFY_HOURS", 24),
            bus_token=os.environ.get("AGENT_BUS_TOKEN", "").strip(),
            bus_port=_int("AGENT_BUS_PORT", 8765),
            bot_alert_url=os.environ.get("BOT_ALERT_URL", "").strip(),
            approval_urls=_list("APPROVAL_NOTIFY_URLS"),
            approval_mode=os.environ.get("APPROVAL_MODE", "").strip().lower() or "code",
        )
