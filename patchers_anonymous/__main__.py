"""Entry point: python -m patchers_anonymous [--once]."""

from __future__ import annotations

import argparse
import logging
import os
import threading
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from . import health
from .bus import Approvals, BusTool, Runtime, schema, serve_mcp
from .config import Config
from .patcher import Patcher, schedule_due
from .notify import Notifier
from .pve import Cluster, Remote
from .sshhost import Hosts, prepare_hosts
from .state import State

log = logging.getLogger("patchers_anonymous")
STALE_WINDOW_HOURS = 24  # an unfinished window older than this isn't resumed


def bus_tools(patcher: Patcher, runtime: Runtime) -> list[BusTool]:
    """What the assistant may call. Changes are destructive, so the assistant must get the operator's
    approval for each call; the agent queues the work and reports results itself."""
    return runtime.common_tools(check_is_destructive=False) + [
        BusTool("patch_status", "Every node, guest and SSH host: priority, pending updates (and how many are security), "
                "whether it needs a restart/reboot, errors; the schedule, the maintenance window's progress and "
                "recent jobs.", schema(), patcher.status),
        BusTool("list_updates", "The pending package updates for one node, guest or SSH host (by node name, "
                "VMID, guest or host name).", schema({"target": {"type": "string"}}, ["target"]), patcher.list_updates),
        BusTool("job_status", "Recent jobs and their per-target results, or one job by id.",
                schema({"job_id": {"type": "integer"}}), patcher.job_status),
        BusTool("patch_guests", "Patch these guests now instead of waiting for the maintenance window: rollback "
                "snapshot, apt full-upgrade, restart if needed, snapshot deleted on success. Runs in the "
                "background; results are posted to the notification channel.",
                schema({"vmids": {"type": "array", "items": {"type": "integer"}}}, ["vmids"]),
                patcher.request_guests, read_only=False),
        BusTool("patch_node", "Patch one Proxmox node now (apt full-upgrade; refused if the cluster isn't "
                "quorate). A needed reboot waits for the maintenance window's reboot phase. Runs in the background.",
                schema({"node": {"type": "string"}}, ["node"]), patcher.request_node, read_only=False),
        BusTool("redeploy_containers", "Rebuild every agent container on a Docker host now (or 'all'): fresh "
                "base image and apt full-upgrade, rolling back any that fail to start.",
                schema({"host": {"type": "string"}}), patcher.request_redeploy, read_only=False),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Patchers Anonymous")
    parser.add_argument("--once", action="store_true", help="run one check, then exit (no changes)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = Config.from_env()
    try:
        tz = ZoneInfo(cfg.timezone)
    except Exception:
        raise SystemExit(f"Unknown TIMEZONE {cfg.timezone!r}")
    state = State(cfg.state_path)
    footer = (f"Daily check {cfg.check_time} · maintenance window {cfg.window_day.title()} {cfg.window_time}, "
              f"node reboots from +{cfg.node_reboot_delay_minutes} min · {cfg.timezone}")
    notifier = Notifier(cfg.notify_urls, cfg.renotify_hours, state, cfg.bot_alert_url, cfg.bus_token, footer)
    runtime = Runtime("patchers", revision=_revision())
    cluster = Cluster(cfg.nodes, cfg.ssh_key, cfg.known_hosts)
    docker = Remote(cfg.docker_hosts, cfg.ssh_key, cfg.known_hosts, user="deploy")
    hosts = Hosts(cfg.hosts, cfg.host_known_hosts)
    prepare_hosts(cfg)
    patcher = Patcher(cluster, docker, cfg, notifier, state, runtime, hosts=hosts)
    if args.once:
        patcher.check()
        return

    approvals = Approvals("patchers", cfg.approval_urls, mode=cfg.approval_mode)
    health.reset()
    if cfg.bus_token and cfg.bus_port:
        serve_mcp("0.0.0.0", cfg.bus_port, cfg.bus_token, bus_tools(patcher, runtime), "patchers-anonymous",
                  approvals)
        health.endpoint("agent bus", f"http://127.0.0.1:{cfg.bus_port}/health")
    log.info("Starting: nodes=%s hosts=%s docker_hosts=%s self=%s tz=%s check=%s window=%s %s reboot_guests=%s "
             "reboot_nodes=%s (from +%s min) redeploy=%s bus=%s approvals=%s/%s",
             ",".join(cfg.nodes), ",".join(cfg.hosts) or "-", ",".join(cfg.docker_hosts) or "-", cfg.self_guest or "-",
             cfg.timezone, cfg.check_time, cfg.window_day, cfg.window_time, cfg.reboot_guests, cfg.reboot_nodes,
             cfg.node_reboot_delay_minutes, cfg.redeploy, bool(cfg.bus_token), approvals.enabled, approvals.mode)

    threading.Thread(target=patcher.worker, name="patchers-worker", daemon=True).start()
    win = state["window"]
    if win.get("steps") and not win.get("finished"):
        if time.time() - (win.get("started") or 0) < STALE_WINDOW_HOURS * 3600:
            log.info("Resuming the unfinished maintenance window")
            patcher.submit("resume", [], "startup")
        else:
            win["finished"] = time.time()
            state.save()
            notifier.report("Maintenance window abandoned", ["⚠️ An unfinished window older than "
                                                             f"{STALE_WINDOW_HOURS}h was found at startup and not resumed."])
    else:
        patcher.submit("check", [], "startup")
    last = state["schedule"]
    while True:
        health.beat("scheduler", 120)
        if runtime.wake.wait(30):  # the assistant asked for a check now
            runtime.wake.clear()
            patcher.submit("check", [], "agent bus")
        now = datetime.now(tz)
        for kind in schedule_due(cfg, last, now):
            with state.lock:
                last[kind] = now.date().isoformat()
            state.save()
            log.info("Scheduled %s", kind)
            patcher.submit(kind, [], "schedule")


def _revision() -> str:
    try:
        with open(os.path.join(os.path.dirname(__file__), "..", "REVISION"), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "dev"


if __name__ == "__main__":
    main()
