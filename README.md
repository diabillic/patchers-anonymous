# Patchers Anonymous

Keeps a Proxmox VE cluster (including LXC agent containers), optional Docker host agent
containers, and other Linux hosts (a Raspberry Pi) patched, on one weekly schedule:

- **Guests:** every running LXC container (including `agent`-tagged LXCs and this agent's own LXC)
  and VM with `apt`, with a rollback snapshot and a restart where updates need one. Ephemeral
  `failover`-tagged LXCs are automatically skipped.
- **SSH hosts:** a Linux host outside Proxmox (a Raspberry Pi), reached over SSH with `sudo`.
- **Container rebuilds (optional):** when `DOCKER_HOSTS` is configured, every agent container on
  those Docker hosts is rebuilt from a fresh base image with a full OS upgrade.
- **Nodes:** every Proxmox node, with reboots held back until the rest of the window is done.

CPU/RAM resizing, disk growth and Uptime Kuma monitors are another agent's job (the Proxmox janitor).

## What it does

| When | What |
|---|---|
| Daily at `CHECK_TIME` (07:00) | Checks every node, running guest and SSH host for updates and needed restarts, and reports anything new. |
| Weekly at `WINDOW_DAY` `WINDOW_TIME` (Sun 03:00) | The maintenance window, one step at a time: **1.** every guest gets a pre-patch snapshot, `apt full-upgrade`, a restart if it needs one, then the snapshot is deleted (`SELF_GUEST` last). **2.** Every SSH host gets `apt full-upgrade`, and a reboot if `/run/reboot-required` appears. **3.** Optional: every configured Docker host rebuilds its agent containers (skipped when `DOCKER_HOSTS` is unset). **4.** Every node gets `apt full-upgrade`, no reboot yet. **5.** Node reboots, from `NODE_REBOOT_DELAY_MINUTES` (60) after the window started. A summary is posted at the end. |

Guardrails:

- **Node reboots wait.** None starts before the window start plus `NODE_REBOOT_DELAY_MINUTES`, and
  none while an earlier step is still running (steps run one at a time, in order). If the window
  runs late, the reboots start as soon as everything before them is done. A resumed window counts
  from when it first started.
- **Node reboots, one at a time,** only while the cluster is quorate with every node online. Guests
  that were running and don't start on boot are started again afterwards.
- **Snapshots:** if the pre-patch snapshot fails, the guest isn't patched. A failed patch or restart
  keeps its snapshot for rollback (at most `SNAPSHOT_KEEP` per guest). SSH hosts have no snapshot.
- **Guests that are normally off:** a stopped guest with the Proxmox tag `patch-window` is turned on at
  the start of the window, patched like the others, and turned off again before any node is patched.
  If it was already on, it stays on. The daily check leaves it off. Only guests with that tag can be
  shut down; the node script refuses any other. An interrupted window still turns it off.
- **SSH hosts** are rebooted only when their packages ask for it (`/run/reboot-required`). After a
  reboot the agent waits up to 10 minutes for SSH to answer again and reports if it doesn't. A host
  it can't reach is skipped, and the rest of the window carries on. The upgrade runs in its own
  systemd unit on the host, so a dropped connection doesn't interrupt `dpkg`.
- **CPU/RAM changes** the janitor made to a VM wait for a restart; the guest check sees them and the
  window restarts the VM.
- **Rebuilds:** a rebuilt container that doesn't stay up is rolled back by `agent-deploy`.
- **Exclusions:** `EXCLUDE_GUESTS` (VMIDs or names) and any guest tagged `failover` (ephemeral
  failover containers) are never checked, snapshotted, patched, or restarted.
- **Restarting itself:** the agent runs inside one of the guests (typically an LXC), on one of the
  nodes. Whatever would restart it comes strictly last in its phase, and the step is recorded first.
  After the restart it finds the unfinished window, cleans up its snapshot, and finishes the rest of
  the window. Rebooting its own node is announced before it happens.

## How it reaches things

- **Proxmox nodes:** its own SSH key, pinned to `node/patch-cmd`:
  `command="/usr/local/sbin/patch-cmd",restrict,from="<agent address>"`. That script accepts a fixed
  set of requests (inventory, checks, patching, snapshots, guest restart/start/status, shutdown of guests tagged `patch-window`, node reboot)
  with validated arguments, and nothing else. There's no shell, and none of the janitor's disk or
  resize requests.
- **Docker hosts:** the same key, pinned to `agent-redeploy-ssh redeploy` on the `deploy` user: it can
  start a rebuild of every agent and read its status, nothing else.
- **SSH hosts:** the login in `PI_SSH_USER` with `PI_SSH_KEY` (or `PI_SSH_PASSWORD`). The host key is
  pinned (`PI_HOST_KEY`), never trusted on first use. Commands run through `sudo -n`; set
  `PI_SUDO_PASSWORD` if that user's `sudo` asks for a password. Passwords never appear on a command
  line.

## Agent bus (MCP for an assistant such as Hermes Agent)

Same as the other agents (see the sonarr-health README). Read-only tools: `patch_status`,
`list_updates`, `job_status`, plus the common `agent_*` tools. Tools that change things, and need
your approval: `patch_guests` (patch now instead of waiting for the window), `patch_node` (patches
only; a needed reboot waits for the window's reboot phase) and `redeploy_containers`.

## Deploy

Every push to `main` runs the tests. The deploy job then sends the staged app and rendered
`agent.env` to `AGENT_HOST`, defaulting to LXC deployment (`agent-lxc-deploy` when `DEPLOY_TARGET`
is unset or `lxc`). Set `DEPLOY_TARGET=docker` to deploy via `agent-deploy` onto a Docker host
instead. State lives in `/var/lib/patchers-anonymous`.

### One-time setup

Prepare the Docker hosts with the dockerfile repository's `deploy/docker-host.sh`. Then, from a
workstation with root SSH to every node:

```bash
NODES="pve1=pve1.lan pve2=pve2.lan pve3=pve3.lan" AGENT_VM=pve1:100 DOCKER_VMS="pve1:100 pve2:117" \
  ADMIN_KEY=~/.ssh/id_ed25519 deploy/provision.sh
```

It creates the agent's key inside its state volume, pins it to `patch-cmd` on every node and to
`agent-redeploy-ssh redeploy` on every Docker host (from the agent's address only), writes its
`known_hosts`, and prints the variables to set. Give the Docker hosts DHCP reservations, because the
node access is pinned to the agent's address.

For the Pi, read its host key on the Pi itself (`cat /etc/ssh/ssh_host_ed25519_key.pub`), check it,
and set `PI_HOST_KEY` to its first two fields.

## Secrets and variables

This repository contains **no secrets**. Set them under **Settings → Actions → Secrets / Variables**.

| Kind | Name | Expected value |
|---|---|---|
| secret | `NOTIFY_URLS` | Comma-separated Apprise URLs. A Discord webhook gets formatted embeds. |
| secret | `AGENT_BUS_TOKEN` | Long random bearer token for the agent bus (`openssl rand -hex 32`); the same value goes in your assistant's MCP config. |
| secret | `APPROVAL_NOTIFY_URLS` | Apprise URL(s) of an audit channel your assistant can't read. Required for any requested change to run. |
| variable | `AGENT_HOST`, `DEPLOY_TARGET`, `BUS_HOST_PORT` | The deploy host, optional deploy target (`lxc` default, or `docker`), and optional agent bus host port (Docker mode). |
| variable | `PVE_NODES` | `name=address,...` for every node. |
| variable | `DOCKER_HOSTS` | Optional: `name=address,...` of Docker hosts whose agent containers are rebuilt (omit for LXC-only setups). |
| variable | `SELF_GUEST` | VMID of the guest (LXC or VM) the agent runs in; patched and restarted last. |
| variable | `PI_HOST`, `PI_HOST_KEY` | The Pi's address, and its pinned host key (`ssh-ed25519 AAAA...`). Unset `PI_HOST` turns SSH hosts off. |
| variable | `PI_NAME` | Optional: the name it's shown under (default `raspberrypi`). |
| secret | `PI_SSH_USER` | The login on the Pi. Required with `PI_HOST`. |
| secret | `PI_SSH_KEY` | That user's private SSH key (preferred). |
| secret | `PI_SSH_PASSWORD` | Its password, only if you don't use a key. |
| secret | `PI_SUDO_PASSWORD` | Only if `sudo` asks that user for a password. |
| variable | `TIMEZONE` | IANA zone for the schedule, e.g. `America/New_York` (default `UTC`). |
| variable | `APPROVAL_MODE` | `client` (assistant buttons) or `code` (default `code`). |
| variables | `CHECK_TIME`, `WINDOW_DAY`, `WINDOW_TIME`, `WINDOW_HOURS`, `NODE_REBOOT_DELAY_MINUTES`, `REBOOT_GUESTS`, `REBOOT_NODES`, `REDEPLOY`, `KEEP_SNAPSHOTS`, `SNAPSHOT_KEEP`, `EXCLUDE_GUESTS`, `RENOTIFY_HOURS`, `AGENT_BUS_PORT`, `BOT_ALERT_URL` | Optional overrides; see `.env.example` for the defaults. |

## Local run

```bash
pip install -r requirements.txt pytest
pytest -q
python -m patchers_anonymous --once   # one check, changes nothing (needs the env above)
```
