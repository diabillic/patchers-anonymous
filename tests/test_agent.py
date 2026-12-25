import importlib.machinery
import importlib.util
import json
import pathlib
import re
import subprocess
from datetime import datetime

import pytest

from patchers_anonymous.config import Config, SshHost
from patchers_anonymous.findings import Finding
from patchers_anonymous.patcher import Patcher, Target, schedule_due
from patchers_anonymous.notify import PENDING, RESTART, Notifier
from patchers_anonymous.pve import Cluster, Remote, RemoteError
from patchers_anonymous.state import State

ROOT = pathlib.Path(__file__).resolve().parent.parent

UPD = [{"pkg": "libc6", "from": "2.41-12", "to": "2.41-12+deb13u1", "security": True},
       {"pkg": "curl", "from": "8.14.1-1", "to": "8.14.1-2", "security": False}]

GUESTS = [
    {"vmid": 101, "name": "web", "node": "pve2", "type": "lxc", "status": "running", "tags": "low-priority;web"},
    {"vmid": 102, "name": "dns", "node": "pve1", "type": "lxc", "status": "running", "tags": "high-priority"},
    {"vmid": 200, "name": "docker1", "node": "pve1", "type": "qemu", "status": "running", "tags": "high-priority"},
    {"vmid": 103, "name": "off", "node": "pve2", "type": "lxc", "status": "stopped", "tags": ""},
    {"vmid": 900, "name": "tmpl", "node": "pve1", "type": "lxc", "status": "stopped", "template": 1},
]


class Killed(BaseException):  # process death must get through the window's per-step catch-all
    """Stands in for the janitor's process dying when it restarts its own guest or node."""


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeCluster:
    """Stands in for Cluster: canned answers per request, a call log, and simple reboot physics."""

    def __init__(self, guests, clock, checks=None, fail=None, need_restart=(), node_reboot=()):
        self.guests = [dict(g) for g in guests]
        self.clock, self.checks, self.fail = clock, checks or {}, fail or {}
        self.need_restart, self.node_reboot = set(need_restart), set(node_reboot)
        self.calls, self.patched, self.rebooted_at = [], set(), {}

    def nodes(self):
        out = []
        for n in ("pve1", "pve2"):
            up = self.clock() - self.rebooted_at[n] if n in self.rebooted_at else 10 ** 6
            out.append({"node": n, "status": "online", "cpu": 0.1, "maxcpu": 8, "mem": 1, "maxmem": 4, "uptime": up})
        return out

    def inventory(self, prefer=()):
        return {"quorate": True, "guests": [dict(g) for g in self.guests], "nodes": self.nodes()}

    def call(self, node, request, *args, timeout=900):
        self.calls.append((node, request, *args))
        if (request, *args[:1]) in self.fail:
            raise RemoteError(f"{node}: {self.fail[(request, *args[:1])]}")
        vmid = args[0] if args else None
        if request == "node-check":
            done = node in self.patched
            return {"updates": [] if done else list(UPD), "restart_needed": done and node in self.node_reboot,
                    "reasons": ["running kernel a, newest installed b"] if done and node in self.node_reboot else []}
        if request == "node-patch":
            self.patched.add(node)
            return {"ok": True, "rc": 0, "log": "done",
                    "reasons": ["running kernel a, newest installed b"] if node in self.node_reboot else []}
        if request == "node-reboot":
            self.rebooted_at[node] = self.clock() + 20
            for g in self.guests:  # everything starts on boot except 102
                if g["node"] == node and g["vmid"] == 102:
                    g["status"] = "stopped"
            return {"rebooting": True}
        if request == "guest-check":
            facts = dict(self.checks.get(vmid, {"updates": list(UPD), "restart_needed": False, "reasons": []}))
            if vmid in self.patched:
                facts["updates"] = []
                facts["restart_needed"] = vmid in self.need_restart
                facts["reasons"] = ["processes still use replaced libraries: nginx"] if vmid in self.need_restart else []
            return facts
        if request == "guest-snapshot":
            return {"snapshot": "prepatch-20261025-030000", "deleted": []}
        if request == "guest-patch":
            self.patched.add(vmid)
            return {"ok": True, "rc": 0, "log": "done"}
        if request in ("guest-reboot", "guest-delsnapshot"):
            return {"ok": True}
        if request == "guest-status":
            return {"running": True, "agent": True, "uptime": 5}
        if request == "guest-start":
            g = next(g for g in self.guests if str(g["vmid"]) == vmid)
            started = g["status"] != "running"
            g["status"] = "running"
            return {"started": started}
        if request == "guest-shutdown":
            next(g for g in self.guests if str(g["vmid"]) == vmid)["status"] = "stopped"
            return {"stopped": True}
        return {"ok": True}

    def requests(self, vmid):
        return [c[1] for c in self.calls if len(c) > 2 and c[2] == vmid]


class FakeDocker:
    def __init__(self, clock, agents=("sonarr",)):
        self.clock, self.agents, self.calls, self.started = clock, list(agents), [], None

    def call(self, host, request, timeout=60):
        self.calls.append((host, request))
        if request == "redeploy-start":
            self.started = self.clock()
            return {"started": True}
        return {"started": self.started, "finished": self.started + 30,
                "results": {a: {"ok": True, "log": ""} for a in self.agents}}


class FakeNotifier:
    def __init__(self):
        self.sent, self.reports = [], []

    def send(self, findings, complete=True, in_scope=None, owns=None, waiting=frozenset()):
        self.sent.append((findings, complete))

    def report(self, title, lines):
        self.reports.append((title, lines))
        return True


def cfg(tmp_path, **kw):
    c = Config(nodes={"pve1": "192.0.2.11", "pve2": "192.0.2.12"}, docker_hosts={"docker1": "192.0.2.21"},
               self_guest="200", state_path=str(tmp_path / "s.json"))
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def janitor(tmp_path, clock, cluster=None, docker=None, hosts=None, **kw):
    cluster = cluster or FakeCluster(GUESTS, clock)
    n = FakeNotifier()
    if hosts is not None:
        kw.setdefault("hosts", {"raspberrypi": SshHost("raspberrypi", "192.0.2.50", "pi", password="x")})
    j = Patcher(cluster, docker or FakeDocker(clock), cfg(tmp_path, **kw), n, State(str(tmp_path / "s.json")),
                sleep=clock.sleep, clock=clock, hosts=hosts)
    return j, cluster, n


class UptimeCluster(FakeCluster):
    """guest-status like a node: still running (old uptime) until the guest has really restarted."""

    def __init__(self, *a, uptime=True, **kw):
        super().__init__(*a, **kw)
        self.asked, self.with_uptime, self.last_status = None, uptime, None

    def call(self, node, request, *args, timeout=900):
        if request == "guest-reboot":
            self.asked = self.clock()
        if request == "guest-status":
            self.calls.append((node, request, *args))
            self.last_status = self.clock()
            if not self.with_uptime:
                return {"running": True, "agent": True}
            back = self.asked + 100  # shutting down until then
            up = self.clock() - back if self.clock() >= back else self.clock() - self.asked + 5000
            return {"running": True, "agent": True, "uptime": up}
        return super().call(node, request, *args, timeout=timeout)


def test_guest_restart_waits_for_the_reboot_to_happen(tmp_path):
    clock = Clock()
    c = UptimeCluster(GUESTS, clock, need_restart={"101"})
    j, c, n = janitor(tmp_path, clock, cluster=c, self_guest="")
    lines = j.run_window()
    assert "then restarted" in next(l for l in lines if "**web**" in l)
    assert c.last_status - c.asked >= 100  # not fooled by the guest still shutting down


def test_guest_restart_without_uptime_waits_at_least_90s(tmp_path):
    clock = Clock()
    c = UptimeCluster(GUESTS, clock, uptime=False, need_restart={"101"})
    j, c, n = janitor(tmp_path, clock, cluster=c, self_guest="")
    j.run_window()
    assert c.last_status - c.asked >= 90


def test_window_carries_on_after_an_unexpected_error(tmp_path):
    clock = Clock()
    j, c, n = janitor(tmp_path, clock, self_guest="")
    real = j._run_step

    def boom(step):
        if step["kind"] == "guest" and step["id"] == "102":
            raise KeyError("oops")
        return real(step)

    j._run_step = boom
    lines = j.run_window()
    assert any("❌ guest 102: KeyError" in l for l in lines)
    assert any("**pve1**" in l for l in lines) and j.state["window"]["finished"]  # nodes still got patched


# --- checks ---

def test_check_files_updates_for_the_window(tmp_path):
    clock = Clock()
    j, c, n = janitor(tmp_path, clock)
    fs = {f.key: f for f in j.check()}
    assert fs["updates:guest:101"].section == PENDING and fs["updates:guest:101"].once
    assert "Sun 03:00 maintenance window" in fs["updates:guest:102"].summary  # every priority, no approval
    assert fs["updates:node:pve1"].severity == "info"
    assert fs["stopped:guest:103"].severity == "info" and not any("900" in k for k in fs)


def test_schedule(tmp_path):
    c = cfg(tmp_path)
    assert schedule_due(c, {}, datetime(2026, 10, 25, 3, 10)) == ["window"]  # a Sunday, before the daily check
    assert schedule_due(c, {"window": "2026-10-25"}, datetime(2026, 10, 25, 7, 5)) == ["check"]
    assert schedule_due(c, {}, datetime(2026, 10, 25, 6, 30)) == []  # window's 3 h are over, check not yet
    assert schedule_due(c, {}, datetime(2026, 10, 26, 3, 10)) == []  # Monday


# --- the maintenance window ---

def test_window_order_puts_everything_of_its_own_last(tmp_path):
    clock = Clock()
    j, c, n = janitor(tmp_path, clock, docker=FakeDocker(clock), docker_hosts={"docker1": "a", "docker2": "b"})
    j.check()
    steps = [(s["kind"], s["id"]) for s in j.plan_steps()]
    guests = [i for k, i in steps if k == "guest"]
    assert guests == ["102", "101", "200"]  # by node, the janitor's own VM (200) last
    assert [i for k, i in steps if k == "redeploy"] == ["docker2", "docker1"]  # its own host last
    assert [i for k, i in steps if k == "node"] == ["pve2", "pve1"]  # its own node last
    assert [i for k, i in steps if k == "node-reboot"] == ["pve2", "pve1"]
    assert [k for k, _ in steps] == ["guest"] * 3 + ["redeploy"] * 2 + ["node"] * 2 + ["node-reboot"] * 2


def test_plan_orders_guests_host_redeploy_nodes_then_reboots(tmp_path):
    clock = Clock()
    j, c, n = janitor(tmp_path, clock, hosts=FakeHosts(clock))
    j.check()
    kinds = [s["kind"] for s in j.plan_steps()]
    assert kinds == ["guest"] * 3 + ["host", "redeploy", "node", "node", "node-reboot", "node-reboot"]


def test_node_reboot_waits_for_gate(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, node_reboot={"pve2"})
    j, c, n = janitor(tmp_path, clock, cluster=c, self_guest="", redeploy=False)
    start = clock()
    seen = []
    patch = c.call

    def call(node, request, *args, timeout=900):
        if request in ("node-patch", "node-reboot"):
            seen.append((request, clock() - start))
        return patch(node, request, *args, timeout=timeout)
    c.call = call
    j.run_window()
    patches = [t for r, t in seen if r == "node-patch"]
    reboots = [t for r, t in seen if r == "node-reboot"]
    assert patches and max(patches) < 3600  # node patches go straight through
    assert reboots == [reboots[0]] and reboots[0] >= 3600  # one reboot (pve2), not before start + 60 min
    assert ("pve1", "node-reboot") not in [x[:2] for x in c.calls]


def test_node_reboot_no_wait_when_late(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, node_reboot={"pve2"})
    j, c, n = janitor(tmp_path, clock, cluster=c, self_guest="", redeploy=False, node_reboot_delay_minutes=60)
    slept = []
    j.sleep = lambda s: slept.append(s) or clock.sleep(s)
    j.check()
    c.patched.add("pve2")  # its patch step already ran: now it needs the reboot
    j.state["window"].update(started=clock() - 2 * 3600, steps=j.plan_steps(), finished=None)
    for step in j.state["window"]["steps"]:
        if step["kind"] != "node-reboot":
            step["status"] = "done"
    before = len(slept)
    j.run_window(resume=True)
    assert ("pve2", "node-reboot") in [x[:2] for x in c.calls]
    assert sum(slept[before:]) < 3600  # only the reboot's own waits, no gate


def test_resume_uses_stored_start(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, node_reboot={"pve1"})
    j, c, n = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_guests=False)
    j.check()
    j.state["window"].update(started=clock() - 70 * 60, steps=j.plan_steps(), finished=None)
    assert j.reboot_gate(j.state["window"]) == clock() - 10 * 60


class FakeHosts:
    """Stands in for sshhost.Hosts: the Pi, with updates until patched."""

    def __init__(self, clock, fail=None, reboot=True):
        self.clock, self.fail, self.needs_reboot = clock, fail, reboot
        self.calls, self.patched, self.rebooted_at = [], False, None

    def check(self, name):
        self.calls.append("check")
        if self.fail:
            from patchers_anonymous.pve import RemoteError
            raise RemoteError(f"{name}: {self.fail}")
        return {"supported": True, "hostname": "raspberrypi", "updates": [] if self.patched else list(UPD),
                "removals": [], "restart_needed": False, "reasons": [], "update_error": ""}

    def patch(self, name):
        self.calls.append("patch")
        self.patched = True
        return {"ok": True, "rc": 0, "log": "", "reasons": ["/run/reboot-required is set"] if self.needs_reboot else []}

    def reboot(self, name):
        self.calls.append("reboot")
        self.rebooted_at = self.clock() + 40  # down for 40 s

    def uptime(self, name):
        self.calls.append("uptime")
        if self.rebooted_at is None:
            return 10 ** 6
        return None if self.clock() < self.rebooted_at else self.clock() - self.rebooted_at


def test_host_is_patched_and_rebooted_and_waited_for(tmp_path):
    clock = Clock()
    h = FakeHosts(clock)
    j, c, n = janitor(tmp_path, clock, self_guest="", redeploy=False, reboot_nodes=False, hosts=h)
    lines = j.run_window()
    pi = next(l for l in lines if "**raspberrypi**" in l)
    assert pi.startswith("✅") and "2 updates applied, then rebooted" in pi
    assert h.calls.count("reboot") == 1 and h.calls.index("patch") < h.calls.index("reboot")


def test_host_offline_is_skipped(tmp_path):
    clock = Clock()
    h = FakeHosts(clock, fail="ssh: connect to host port 22: Connection timed out")
    j, c, n = janitor(tmp_path, clock, self_guest="", redeploy=False, reboot_nodes=False, hosts=h)
    lines = j.run_window()
    pi = next(l for l in lines if "raspberrypi" in l)
    assert pi.startswith("⏭️") and "timed out" in pi and "patch" not in h.calls
    assert any("**web**" in l and l.startswith("✅") for l in lines)  # the rest of the window still ran
    assert any("Couldn't check raspberrypi" in f.summary for f in n.sent[-1][0])


def test_host_that_never_comes_back_is_reported(tmp_path):
    clock = Clock()
    h = FakeHosts(clock)
    h.uptime = lambda name: None  # never answers again
    j, c, n = janitor(tmp_path, clock, self_guest="", redeploy=False, reboot_nodes=False, hosts=h)
    lines = j.run_window()
    pi = next(l for l in lines if "**raspberrypi**" in l)
    assert pi.startswith("❌") and "isn't answering" in pi


def test_window_patches_restarts_rebuilds_and_reboots(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, need_restart={"101"}, node_reboot={"pve2"})
    j, c, n = janitor(tmp_path, clock, cluster=c, self_guest="", docker=FakeDocker(clock, ["a", "b"]))
    lines = j.run_window()
    assert c.requests("101") == ["guest-check", "guest-snapshot", "guest-patch", "guest-check", "guest-reboot",
                                 "guest-status", "guest-delsnapshot", "guest-start", "guest-check"]  # pve2 rebooted
    assert "then restarted" in next(l for l in lines if "**web**" in l)
    assert "✅ **docker1**: rebuilt 2 agents fully patched (a, b)." in lines
    pve2 = next(l for l in lines if "**pve2**" in l and "reboot" in l and "Reboot due" not in l)
    assert "rebooted (running kernel a, newest installed b)" in pve2
    assert ("pve1", "node-reboot") not in [c_[:2] for c_ in c.calls]  # pve1 didn't need one
    assert n.reports[-1][0] == "Maintenance window" and j.state["window"]["finished"]


def test_node_reboot_restarts_guests_that_dont_start_on_boot(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, node_reboot={"pve1"})
    j, c, n = janitor(tmp_path, clock, cluster=c, self_guest="", redeploy=False)
    lines = j.run_window()
    assert ("pve1", "guest-start", "102") in c.calls and "Started 102 again" in next(l for l in lines if "**pve1**" in l and "reboot" in l and "Reboot due" not in l)


def test_janitor_restarting_its_own_guest_resumes_the_window(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, need_restart={"200"})
    j, c, n = janitor(tmp_path, clock, cluster=c, redeploy=False)

    def die(seconds):
        if seconds >= 600:
            raise Killed  # its own guest restarting takes the janitor down
        clock.sleep(seconds)
    j.sleep = die
    with pytest.raises(Killed):
        j.run_window()
    step = next(s for s in j.state["window"]["steps"] if s["id"] == "200")
    assert step["status"] == "rebooting" and "then restarted" in step["result"]
    assert step["snapshot"] == "prepatch-20261025-030000"
    assert c.requests("200")[-1] == "guest-reboot"
    assert "guest-delsnapshot" not in c.requests("200")  # kept until the guest comes back up

    j2, _, n2 = janitor(tmp_path, clock, cluster=c, redeploy=False)  # the restarted janitor, same state file
    lines = j2.run_window(resume=True)
    assert any("**docker1**" in l and "then restarted" in l for l in lines)
    assert ("pve1", "guest-delsnapshot", "200", "prepatch-20261025-030000") in c.calls
    assert c.requests("200").count("guest-patch") == 1  # not patched twice
    assert n2.reports[-1][0] == "Maintenance window"


def test_self_reboot_failure_keeps_the_snapshot(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, need_restart={"200"}, fail={("guest-reboot", "200"): "reboot timed out"})
    j, c, _ = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_nodes=False)
    lines = j.run_window()
    docker1 = next(l for l in lines if "**docker1**" in l)
    assert docker1.startswith("⚠️") and "kept for rollback" in docker1
    assert "guest-delsnapshot" not in c.requests("200")


def test_self_reboot_resume_drops_earlier_snapshot(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, need_restart={"200"})
    orig_call = c.call
    snaps = iter(["prepatch-20261025-030000", "prepatch-20261025-030500"])
    patch_calls = 0

    def call(node, request, *args, timeout=900):
        nonlocal patch_calls
        if request == "guest-snapshot" and args[0] == "200":
            c.calls.append((node, request, *args))
            return {"snapshot": next(snaps), "deleted": []}
        if request == "guest-patch" and args[0] == "200":
            patch_calls += 1
            if patch_calls == 1:
                c.calls.append((node, request, *args))
                raise Killed  # interrupted before patching finished
        return orig_call(node, request, *args, timeout=timeout)

    c.call = call
    j, _, _ = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_nodes=False)
    with pytest.raises(Killed):
        j.run_window()

    j2, _, _ = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_nodes=False)
    j2.sleep = lambda seconds: (_ for _ in ()).throw(Killed()) if seconds >= 600 else clock.sleep(seconds)
    with pytest.raises(Killed):
        j2.run_window(resume=True)
    step = next(s for s in j2.state["window"]["steps"] if s["id"] == "200")
    assert step["snapshot"] == "prepatch-20261025-030500"
    assert step["earlier_snapshot"] == "prepatch-20261025-030000"
    assert "guest-delsnapshot" not in c.requests("200")

    j3, _, _ = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_nodes=False)
    j3.run_window(resume=True)
    assert ("pve1", "guest-delsnapshot", "200", "prepatch-20261025-030500") in c.calls
    assert ("pve1", "guest-delsnapshot", "200", "prepatch-20261025-030000") in c.calls


def test_self_reboot_resume_appends_snapshot_delete_warning(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, need_restart={"200"})
    j, c, _ = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_nodes=False)
    j.sleep = lambda seconds: (_ for _ in ()).throw(Killed()) if seconds >= 600 else clock.sleep(seconds)
    with pytest.raises(Killed):
        j.run_window()

    c.fail[("guest-delsnapshot", "200")] = "snapshot busy"
    j2, _, _ = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_nodes=False)
    lines = j2.run_window(resume=True)
    docker1 = next(l for l in lines if "**docker1**" in l)
    assert "Couldn't delete snapshot prepatch-20261025-030000" in docker1


def test_janitor_rebooting_its_own_node_announces_and_resumes(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, node_reboot={"pve1"})
    j, c, n = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_guests=False)

    def die(seconds):
        if ("pve1", "node-reboot") in c.calls:
            raise Killed  # its VM went down with the node
        clock.sleep(seconds)
    j.sleep = die
    with pytest.raises(Killed):
        j.run_window()
    assert n.reports[-1][0] == "Maintenance window: rebooting pve1"
    j2, _, n2 = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_guests=False)
    lines = j2.run_window(resume=True)
    assert "rebooted" in next(l for l in lines if "**pve1**" in l and "reboot" in l and "Reboot due" not in l)
    assert c.calls.count(("pve1", "node-reboot")) == 1  # not rebooted again after resuming


def test_janitor_migrated_off_its_node_by_ha_carries_on(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, node_reboot={"pve1"})
    j, c, n = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_guests=False)
    lines = j.run_window()  # never killed: HA live-migrated its VM before the node went down
    pve1 = next(l for l in lines if "**pve1**" in l and "reboot" in l and "Reboot due" not in l)
    assert pve1.startswith("✅") and "rebooted" in pve1 and "never went down" not in pve1
    assert c.calls.count(("pve1", "node-reboot")) == 1


def test_node_reboot_leaves_ha_guests_to_ha(tmp_path):
    clock = Clock()
    guests = [dict(g, hastate="started") if g["vmid"] == 102 else g for g in GUESTS]
    c = FakeCluster(guests, clock, node_reboot={"pve1"})
    j, c, n = janitor(tmp_path, clock, cluster=c, self_guest="", redeploy=False, reboot_guests=False)
    j.run_window()
    assert ("pve1", "guest-start", "102") not in c.calls


def test_snapshot_from_an_interrupted_patch_is_dropped_on_resume(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    patch = c.call

    def call(node, request, *args, timeout=900):
        out = patch(node, request, *args, timeout=timeout)
        if request == "guest-patch" and args[0] == "200" and c.requests("200").count("guest-patch") == 1:
            raise Killed  # upgrading Docker restarted the janitor's container mid-step
        return out
    c.call = call
    j, _, n = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_nodes=False)
    with pytest.raises(Killed):
        j.run_window()
    j2, _, n2 = janitor(tmp_path, clock, cluster=c, redeploy=False, reboot_nodes=False)
    lines = j2.run_window(resume=True)
    assert "no updates" in next(l for l in lines if "**docker1**" in l)
    assert ("pve1", "guest-delsnapshot", "200", "prepatch-20261025-030000") in c.calls


def test_failed_patch_keeps_the_snapshot_and_skips_the_restart(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, need_restart={"101"}, fail={("guest-patch", "101"): "dpkg error"})
    j, c, n = janitor(tmp_path, clock, cluster=c, self_guest="", redeploy=False, reboot_nodes=False)
    lines = j.run_window()
    web = next(l for l in lines if "**web**" in l)
    assert web.startswith("❌") and "kept for rollback" in web
    assert "guest-reboot" not in c.requests("101") and "guest-delsnapshot" not in c.requests("101")


def test_requests_patch_now_but_leave_its_own_guest_to_the_window(tmp_path):
    clock = Clock()
    j, c, n = janitor(tmp_path, clock)
    j.check()
    j.request_guests([102, 200])
    j.run_job(j.queue.get())
    results = j.jobs[-1]["results"]
    assert results[0].startswith("✅ **dns**") and "only patched in the maintenance window" in results[1]
    with pytest.raises(ValueError):
        j.request_redeploy("nope")


def test_bus_marks_changes_destructive(tmp_path):
    from patchers_anonymous.__main__ import bus_tools
    from patchers_anonymous.bus import Runtime
    clock = Clock()
    j, c, n = janitor(tmp_path, clock)
    tools = {t.name: t for t in bus_tools(j, Runtime("patchers"))}
    assert not any(tools[t].read_only for t in ("patch_guests", "patch_node", "redeploy_containers"))
    assert all(tools[t].read_only for t in ("patch_status", "list_updates", "job_status"))
    assert "health" not in tools


# --- notifications ---

def test_long_digests_are_paged_at_line_breaks():
    from patchers_anonymous.notice import PAGE, Message, Section
    lines = [f"**guest{i}** · CT {i} on pve1 — 44 updates (21 security)" for i in range(150)]
    msg = Message("t", "warning", [Section("⚠️ Waiting", lines), Section("ℹ️ Later", ["one", "two"])])
    pages = msg.pages()
    assert len(pages) > 1 and all(len(p) <= PAGE for p in pages)
    assert "\n".join(pages).replace("\n\n", "\n") == msg.markdown().replace("\n\n", "\n")  # nothing lost


def test_discord_gets_an_embed_and_other_urls_get_markdown(monkeypatch):
    import patchers_anonymous.notice as notice
    posted, apprised = [], []

    class Resp:
        status_code, ok, text = 200, True, ""

    monkeypatch.setattr(notice.requests, "post", lambda url, json, params, timeout: posted.append((url, json)) or Resp())
    hook = "https://discord.com/api/webhooks/" + "123/fake-TOKEN"  # split so secret scanners don't flag it
    out = notice.Outbox([hook, "ntfy://ntfy.sh/topic"])
    out.apobj.notify = lambda title, body, body_format: apprised.append((title, body)) or True
    msg = notice.Message("⚠️ 2 need attention", "warning", [notice.Section("🔥 CPU", ["**a** — 95%"])],
                         "Proxmox janitor", "footer")
    assert out.send(msg)
    embed = posted[0][1]["embeds"][0]
    assert embed["color"] == notice.COLOR["warning"] and embed["author"] == {"name": "Proxmox janitor"}
    assert apprised == [("Proxmox janitor: ⚠️ 2 need attention", embed["description"])]


def test_undelivered_digest_is_retried(tmp_path):
    n = Notifier([], 24, State(str(tmp_path / "s.json")))
    sent = []
    n._deliver = lambda msg, due: sent.append(msg) and False  # target failed
    f = [Finding("updates:node:pve1", "pve1: 3 updates")]
    n.send(f)
    n.send(f)
    assert len(sent) == 2 and n.state["notified"] == {}
    n._deliver = lambda msg, due: sent.append(msg) or True
    n.send(f)
    n.send(f)
    assert len(sent) == 3 and "updates:node:pve1" in n.state["notified"]


# --- clients and config ---

def test_remote_client_parses_and_raises():
    def runner(cmd, **kw):
        if cmd[-1] == "inventory":
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"guests": []}) + "\n", "")
        return subprocess.CompletedProcess(cmd, 1, json.dumps({"error": "not quorate"}) + "\n", "")
    c = Cluster({"pve1": "192.0.2.11"}, "/k", "/kh", runner=runner)
    assert c.inventory() == {"guests": []}
    with pytest.raises(RemoteError, match="not quorate"):
        c.call("pve1", "node-patch")
    d = Remote({"docker1": "192.0.2.21"}, "/k", "/kh", user="deploy", runner=lambda cmd, **kw: (
        subprocess.CompletedProcess(cmd, 0, '{"started": true}\n', "")))
    assert d.call("docker1", "redeploy-start") == {"started": True}


def test_config(monkeypatch):
    monkeypatch.setenv("PVE_NODES", "pve1=192.0.2.11, pve2=192.0.2.12")
    monkeypatch.setenv("DOCKER_HOSTS", "docker1=192.0.2.21")
    c = Config.from_env()
    assert c.nodes == {"pve1": "192.0.2.11", "pve2": "192.0.2.12"} and c.docker_hosts == {"docker1": "192.0.2.21"}
    assert (c.window_day, c.window_time, c.reboot_guests, c.reboot_nodes, c.redeploy) == ("sun", "03:00", True, True, True)
    assert c.node_reboot_delay_minutes == 60 and c.hosts == {}
    monkeypatch.setenv("PI_HOST", "192.0.2.50")  # a Pi needs a login and a pinned host key
    with pytest.raises(SystemExit, match="PI_SSH_USER"):
        Config.from_env()
    monkeypatch.setenv("PI_SSH_USER", "pi")
    monkeypatch.setenv("PI_SSH_PASSWORD", "pw")
    with pytest.raises(SystemExit, match="PI_HOST_KEY"):
        Config.from_env()
    monkeypatch.setenv("PI_HOST_KEY", "ssh-ed25519 AAAA")
    pi = Config.from_env().hosts["raspberrypi"]
    assert (pi.address, pi.user, pi.password, pi.key_path) == ("192.0.2.50", "pi", "pw", "")
    monkeypatch.setenv("PI_SSH_KEY_B64", "a2V5")  # a key wins over a password
    pi = Config.from_env().hosts["raspberrypi"]
    assert pi.key_path.endswith("/.ssh/pi_key") and pi.password == ""


# --- node/patch-cmd (the forced command on the Proxmox nodes) ---

def node_cmd():
    path = str(ROOT / "node" / "patch-cmd")
    loader = importlib.machinery.SourceFileLoader("janitor_cmd", path)
    spec = importlib.util.spec_from_loader("janitor_cmd", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_node_cmd_parses_apt_simulation():
    m = node_cmd()
    out = "\n".join([
        "@@UPDATE_RC 0",
        "Inst libc6 [2.41-12] (2.41-12+deb13u1 Debian:13.2/stable, Debian-Security:13/stable-security [amd64])",
        "Remv oldpkg [0.9]",
        "@@STALE nginx",
        "@@KERNEL 6.1.0-25-amd64 6.1.0-26-amd64",
    ])
    lxc, vm = m.parse_check(out, is_vm=False), m.parse_check(out, is_vm=True)
    assert [u["pkg"] for u in lxc["updates"]] == ["libc6"] and lxc["updates"][0]["security"]
    assert lxc["removals"] == ["oldpkg"] and len(lxc["reasons"]) == 1 and len(vm["reasons"]) == 2


def test_node_cmd_refuses_anything_unexpected():
    m = node_cmd()
    for bad in ["", "reboot", "node-reboot now", "guest-check 102; rm -rf /", "guest-check abc", "guest-snapshot 102 0",
                "guest-delsnapshot 102 important-snap", "inventory now",
                # the janitor's commands are not this agent's
                "guest-grow 102 rootfs 5 90", "guest-disks 102", "guest-resize 102 cores 4 90"]:
        with pytest.raises(m.Refused):
            m.dispatch(bad)
    called = []
    m.COMMANDS["guest-check"] = (lambda *a: called.append(a) or {}, m.COMMANDS["guest-check"][1])
    m.dispatch("guest-check 102")
    assert called == [("102",)]


def test_node_cmd_check_asks_for_a_restart_when_a_resize_is_waiting(monkeypatch):
    m = node_cmd()
    monkeypatch.setattr(m, "guest_type", lambda vmid: "qemu")
    monkeypatch.setattr(m, "guest_running", lambda vmid, kind: True)
    monkeypatch.setattr(m, "in_guest", lambda vmid, kind, script, timeout: "@@UPDATE_RC 0\n@@KERNEL 6.1 6.1")
    monkeypatch.setattr(m, "pending", lambda vmid, kind: {"memory": ("8192", "12288"), "name": ("a", "b")})
    facts = m.guest_check("200")
    assert facts["restart_needed"] and facts["reasons"] == ["CPU/RAM change waits for a restart: memory 8192 -> 12288"]

    m = node_cmd()
    monkeypatch.setattr(m, "quorum", lambda: (True, ["pve2"]))
    ran = []
    monkeypatch.setattr(m, "run", lambda cmd, timeout=600: ran.append(cmd) or (0, ""))
    with pytest.raises(m.Refused, match="every node online"):
        m.node_reboot()
    assert not ran


def test_node_cmd_reboot_lock(tmp_path, monkeypatch):
    m = node_cmd()
    lock = tmp_path / "lock"
    monkeypatch.setattr(m, "REBOOT_LOCK", str(lock))
    monkeypatch.setattr(m, "quorum", lambda: (True, []))
    monkeypatch.setattr(m.socket, "gethostname", lambda: "pve1")
    nodes = [{"node": "pve2", "uptime": 10 ** 6}]
    monkeypatch.setattr(m, "_resources", lambda kind: nodes)
    pend, ran = [""], []

    def fake_run(cmd, timeout=600):
        ran.append(cmd)
        return 0, pend[0] if cmd[0] == "systemctl" else ""

    monkeypatch.setattr(m, "run", fake_run)
    pend[0] = "patchers-node-reboot.timer loaded active waiting"
    with pytest.raises(m.Refused, match="already scheduled"):
        m.node_reboot()
    pend[0] = ""
    lock.write_text(f"{int(m.time.time()) - 30} pve2\n")  # pve2 asked 30s ago and hasn't rebooted
    with pytest.raises(m.Refused, match="pve2"):
        m.node_reboot()
    assert not any(c[0] == "systemd-run" for c in ran)
    nodes[0]["uptime"] = 5  # pve2 is back
    assert m.node_reboot()["rebooting"] and lock.read_text().split()[1] == "pve1"
    with pytest.raises(m.Refused, match="pve1"):
        m.node_reboot()  # now it is this node's own fresh request
    lock.write_text(f"{int(m.time.time()) - 600} pve2\n")  # old marker
    assert m.node_reboot()["rebooting"]


def test_node_cmd_arguments_are_ascii_only():
    m = node_cmd()
    with pytest.raises(m.Refused):
        m.dispatch("guest-check 1\u0660\u0660")  # Arabic-Indic digits


def test_node_cmd_main_returns_json_on_unexpected_errors(monkeypatch, capsys):
    m = node_cmd()
    monkeypatch.setitem(m.COMMANDS, "inventory", (lambda: {}["x"], []))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "inventory")
    assert m.main() == 1
    assert "unexpected KeyError" in json.loads(capsys.readouterr().out)["error"]


def test_node_cmd_scripts_repair_dpkg_and_report_mktemp_failure():
    m = node_cmd()
    assert m.PATCH_SH.index("dpkg --configure -a") < m.PATCH_SH.index("full-upgrade")
    assert '@@RC 1' in m.PATCH_SH and '@@UPDATE_RC 1' in m.CHECK_SH


def test_node_cmd_guest_status_reports_uptime(monkeypatch):
    m = node_cmd()
    monkeypatch.setattr(m, "guest_type", lambda vmid: "lxc")
    monkeypatch.setattr(m, "guest_running", lambda vmid, kind: True)
    monkeypatch.setattr(m.socket, "gethostname", lambda: "pve1")
    monkeypatch.setattr(m, "pvesh", lambda path, timeout=60: {"uptime": 42})
    assert m.guest_status("101")["uptime"] == 42


def test_node_cmd_kernel_sort():
    m = node_cmd()
    assert sorted(["6.17.2-1-pve", "7.0.14-24-pve", "6.17.13-2-pve"], key=m.version_key)[-1] == "7.0.14-24-pve"


def test_scripts_avoid_hardcoded_tmp():
    m = node_cmd()
    for name, script in (("CHECK_SH", m.CHECK_SH), ("PATCH_SH", m.PATCH_SH)):
        assert "/tmp/" not in script, f"{name} must not hardcode /tmp/"
        assert "mktemp" in script and "trap 'rm -f \"$tmp\"' EXIT" in script


DEPLOY_WORKFLOWS = sorted(p for p in ROOT.rglob("deploy.yml")
                 if p.parent.name == "workflows" and not {".venv", ".git"} & set(p.parts))


@pytest.mark.parametrize("path", DEPLOY_WORKFLOWS, ids=lambda p: p.as_posix())
def test_deploy_renders_every_setting_it_is_given(path):
    wf = path.read_text(encoding="utf-8")
    step = wf.split("- name: Render agent.env", 1)[1].split("- name:", 1)[0]
    env_block, run_block = step.split("run: |", 1)
    given = set(re.findall(r"^\s+([A-Z_]+): \$\{\{ (?:vars|secrets)\.", env_block, re.M))
    written = set(re.findall(r"[A-Z_]+", re.search(r"for v in (.*?); do", run_block, re.S).group(1)))
    written |= set(re.findall(r'"\$([A-Z_]+)"', run_block))  # used directly (e.g. PI_SSH_KEY, written as base64)
    assert given - written == set(), f"passed to the step but never written to agent.env: {sorted(given - written)}"


def test_health_fails_when_a_loop_is_overdue_or_an_endpoint_is_down(tmp_path, monkeypatch):
    from patchers_anonymous import health

    monkeypatch.setenv("HEALTH_DIR", str(tmp_path / "health"))
    assert health.check()[0] == ["nothing has checked in yet"]
    health.beat("main", 60)
    problems, fine = health.check()
    assert not problems and fine[0].startswith("main ran")
    health.beat("slow", -5)
    assert health.check()[0][0].startswith("slow: overdue by 5s")
    health.reset()
    health.beat("main", 60)
    health.endpoint("bus", "http://127.0.0.1:9/health")  # nothing listens on the discard port
    problems, _ = health.check(timeout=2)
    assert len(problems) == 1 and problems[0].startswith("bus: ")


def test_discord_posts_are_sent_under_the_agents_own_name(monkeypatch):
    from patchers_anonymous import notice

    posted = []
    monkeypatch.setattr(notice, "_post_webhook", lambda url, payload: posted.append(payload) or True)
    url = "https://discord.com/api/webhooks/" + "1/fake-TOKEN"  # split so secret scanners don't flag it
    assert notice.Outbox([url]).send(notice.Message("hi"))
    notice.Outbox([url], username="Someone else").send(notice.Message("hi"))
    assert [p["username"] for p in posted] == ["patchers-anonymous", "Someone else"]


# --- LXC-only agent architecture ---

LXC_GUESTS = [
    {"vmid": 203, "name": "patchers-anonymous", "node": "pve1", "type": "lxc", "status": "running",
     "tags": "agent;high-priority"},
    {"vmid": 201, "name": "sonarr", "node": "pve2", "type": "lxc", "status": "running",
     "tags": "agent;high-priority"},
    {"vmid": 202, "name": "pihole", "node": "pve1", "type": "lxc", "status": "running",
     "tags": "agent;high-priority"},
    {"vmid": 250, "name": "web", "node": "pve2", "type": "lxc", "status": "running",
     "tags": "low-priority"},
]


def test_config_allows_empty_docker_hosts(monkeypatch):
    monkeypatch.setenv("PVE_NODES", "pve1=192.0.2.11, pve2=192.0.2.12")
    monkeypatch.delenv("DOCKER_HOSTS", raising=False)
    monkeypatch.setenv("SELF_GUEST", "203")
    c = Config.from_env()
    assert c.docker_hosts == {} and c.self_guest == "203" and c.redeploy is True
    monkeypatch.setenv("DOCKER_HOSTS", "   ")
    assert Config.from_env().docker_hosts == {}


def test_lxc_only_window_with_empty_docker_hosts(tmp_path):
    clock = Clock()
    c = FakeCluster(LXC_GUESTS, clock)
    d = FakeDocker(clock)
    j, c, n = janitor(tmp_path, clock, cluster=c, docker=d, docker_hosts={}, self_guest="203",
                      redeploy=True, reboot_nodes=False)
    j.check()
    steps = [(s["kind"], s["id"]) for s in j.plan_steps()]
    assert [i for k, i in steps if k == "guest"] == ["202", "201", "250", "203"]
    assert all(k != "redeploy" for k, _ in steps)
    assert "every agent container" not in j.status()["schedule"]
    lines = j.run_window()
    assert d.calls == []
    assert any("**sonarr**" in l and l.startswith("✅") for l in lines)
    assert any("**patchers-anonymous**" in l and l.startswith("✅") for l in lines)
    assert j.state["window"]["finished"]
    with pytest.raises(ValueError, match="DOCKER_HOSTS"):
        j.request_redeploy()


def test_failover_tagged_lxc_is_skipped(tmp_path):
    clock = Clock()
    guests = LXC_GUESTS + [
        {"vmid": 298, "name": "sonarr-failover", "node": "pve2", "type": "lxc", "status": "running",
         "tags": "agent;failover"},
        {"vmid": 299, "name": "pihole-failover", "node": "pve1", "type": "lxc", "status": "running",
         "tags": "FAILOVER"},
    ]
    c = FakeCluster(guests, clock)
    j, c, n = janitor(tmp_path, clock, cluster=c, docker_hosts={}, self_guest="203", reboot_nodes=False)
    findings = j.check()
    assert j.targets["guest:298"].status == "excluded"
    assert j.targets["guest:299"].status == "excluded"
    assert not any("298" in f.key or "299" in f.key for f in findings)
    assert c.requests("298") == [] and c.requests("299") == []
    assert all(s["id"] not in ("298", "299") for s in j.plan_steps() if s["kind"] == "guest")
    with pytest.raises(ValueError, match="excluded"):
        j.request_guests([298])
    j.run_window()
    assert c.requests("298") == [] and c.requests("299") == []


def test_lxc_self_guest_full_maintenance_window(tmp_path):
    clock = Clock()
    guests = LXC_GUESTS + [
        {"vmid": 299, "name": "temp-failover", "node": "pve1", "type": "lxc", "status": "running",
         "tags": "agent;failover"},
    ]
    c = FakeCluster(guests, clock, need_restart={"203"}, node_reboot={"pve2"})
    h = FakeHosts(clock)
    d = FakeDocker(clock)
    state_file = tmp_path / "s.json"

    persisted_before_reboot = {}
    orig_call = c.call

    def spy_call(node, request, *args, timeout=900):
        if request == "guest-reboot" and args and args[0] == "203":
            saved = json.loads(state_file.read_text(encoding="utf-8"))
            step = next(s for s in saved["window"]["steps"] if s["kind"] == "guest" and s["id"] == "203")
            persisted_before_reboot.update(step)
        return orig_call(node, request, *args, timeout=timeout)

    c.call = spy_call
    j, c, n = janitor(tmp_path, clock, cluster=c, docker=d, hosts=h, docker_hosts={}, self_guest="203")

    def die(seconds):
        if seconds >= 600:
            raise Killed  # detached pct reboot restarts the self LXC
        clock.sleep(seconds)

    j.sleep = die
    with pytest.raises(Killed):
        j.run_window()

    # Other LXC agents were patched before self-LXC (203); failover LXC (299) was untouched
    patch_order = [call[2] for call in c.calls if call[1] == "guest-patch"]
    assert patch_order == ["202", "201", "250", "203"]
    assert c.requests("299") == []
    assert d.calls == []
    # State persisted "rebooting" + snapshot BEFORE detached guest-reboot was called
    assert persisted_before_reboot["status"] == "rebooting"
    assert persisted_before_reboot["snapshot"] == "prepatch-20261025-030000"
    assert "guest-delsnapshot" not in c.requests("203")

    # Resumed process drops self-LXC snapshot and proceeds to SSH host and Proxmox nodes
    j2, _, n2 = janitor(tmp_path, clock, cluster=c, docker=d, hosts=h, docker_hosts={}, self_guest="203")
    lines = j2.run_window(resume=True)
    assert c.requests("203").count("guest-patch") == 1
    assert ("pve1", "guest-delsnapshot", "203", "prepatch-20261025-030000") in c.calls
    assert any("**patchers-anonymous**" in l and "then restarted" in l for l in lines)
    assert any("**raspberrypi**" in l and "then rebooted" in l for l in lines)
    assert any("**pve2**" in l and "rebooted" in l for l in lines)
    assert any("**pve1**" in l and "updates applied" in l for l in lines)
    assert d.calls == []
    assert n2.reports[-1][0] == "Maintenance window" and j2.state["window"]["finished"]


# --- guests that are only on for the window (tag patch-window) ---

SLEEPER = {"vmid": 120, "name": "docker-test", "node": "pve2", "type": "qemu", "status": "stopped",
           "tags": "docker-test;patch-window"}


def test_window_turns_a_sleeping_guest_on_patches_it_and_turns_it_off(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS + [SLEEPER], clock, need_restart={"120"})
    j, _, n = janitor(tmp_path, clock, c)
    lines = j.run_window()
    assert [r for r in c.requests("120") if r != "guest-status"] == [
        "guest-start", "guest-check", "guest-snapshot", "guest-patch", "guest-check", "guest-reboot",
        "guest-delsnapshot", "guest-shutdown"]
    assert "guest-start" not in c.requests("103")  # stopped without the tag: left alone
    assert next(g for g in c.guests if g["vmid"] == 120)["status"] == "stopped"
    assert any("docker-test" in x and "turned off again" in x for x in lines)
    first_node = next(i for i, x in enumerate(c.calls) if x[1] == "node-patch")
    assert c.calls.index(("pve2", "guest-shutdown", "120")) < first_node


def test_a_sleeping_guest_without_updates_is_turned_off_too(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS + [SLEEPER], clock, checks={"120": {"updates": [], "restart_needed": False, "reasons": []}})
    j, _, n = janitor(tmp_path, clock, c)
    j.run_window()
    assert c.requests("120")[-1] == "guest-shutdown" and "guest-patch" not in c.requests("120")


def test_a_guest_someone_is_using_stays_on(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS + [dict(SLEEPER, status="running")], clock)
    j, _, n = janitor(tmp_path, clock, c)
    j.run_window()
    assert "guest-patch" in c.requests("120") and "guest-shutdown" not in c.requests("120")


def test_operator_start_after_inventory_stays_on(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS + [SLEEPER], clock)
    j, _, _ = janitor(tmp_path, clock, c)
    call = c.call

    def concurrent_start(node, cmd, *args, **kwargs):
        if cmd == "guest-start":
            next(g for g in c.guests if g["vmid"] == 120)["status"] = "running"
        return call(node, cmd, *args, **kwargs)
    c.call = concurrent_start
    j.run_window()
    assert "guest-start" in c.requests("120") and "guest-shutdown" not in c.requests("120")


def test_a_failed_patch_still_turns_the_guest_off(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS + [SLEEPER], clock, fail={("guest-patch", "120"): "dpkg error"})
    j, _, n = janitor(tmp_path, clock, c)
    lines = j.run_window()
    assert c.requests("120")[-1] == "guest-shutdown" and any("patching failed" in x for x in lines)


def test_killed_after_turning_a_guest_on_it_is_turned_off_on_resume(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS + [SLEEPER], clock)
    j, _, _ = janitor(tmp_path, clock, c)

    def die(*a, **kw):
        raise Killed()
    j._wait_guest = die
    with pytest.raises(Killed):
        j.run_window()
    again, _, _ = janitor(tmp_path, clock, c)
    again.run_window(resume=True)
    assert c.requests("120")[-1] == "guest-shutdown"


def test_a_guest_that_wont_start_is_reported_and_the_window_goes_on(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS + [SLEEPER], clock, fail={("guest-start", "120"): "no memory"})
    j, _, n = janitor(tmp_path, clock, c)
    lines = j.run_window()
    assert any("docker-test" in x and "no memory" in x for x in lines) and "guest-patch" in c.requests("101")


def test_daily_check_leaves_a_sleeping_guest_alone_and_says_nothing(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS + [SLEEPER], clock)
    j, _, _ = janitor(tmp_path, clock, c)
    keys = [f.key for f in j.check()]
    assert "stopped:guest:103" in keys and "stopped:guest:120" not in keys and c.requests("120") == []


def test_node_cmd_only_shuts_down_guests_with_the_tag(monkeypatch):
    mod = node_cmd()
    asked = []
    monkeypatch.setattr(mod, "guest_type", lambda v: "qemu")
    monkeypatch.setattr(mod, "guest_running", lambda v, k: True)
    monkeypatch.setattr(mod, "run", lambda cmd, *a, **kw: (asked.append(cmd), (0, ""))[1])
    monkeypatch.setattr(mod, "pvesh", lambda path, *a: {"tags": "web"})
    with pytest.raises(mod.Refused):
        mod.dispatch("guest-shutdown 101")
    assert asked == []
    monkeypatch.setattr(mod, "pvesh", lambda path, *a: {"tags": "docker-test;patch-window"})
    assert mod.dispatch("guest-shutdown 120") == {"vmid": "120", "stopped": True}
    assert asked == [["qm", "shutdown", "120", "--timeout", "300"]]
