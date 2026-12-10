#!/usr/bin/env bash
# One-time (re-runnable) provisioning of Patchers Anonymous as a container on a Docker host. Run from
# an admin workstation with root SSH to every Proxmox node. The Docker hosts must already be prepared
# with the dockerfile-agent repository's deploy/docker-host.sh (agent-deploy, agent-redeploy, the
# deploy user).
#
# It gives the agent its SSH key (created inside its state volume, it never leaves the host), pins
# that key to node/patch-cmd on every node and to agent-redeploy-ssh (role "redeploy") on every
# Docker host, writes the agent's known_hosts, and prints the repository variables to set.
#
# Env: NODES        "name=ssh-alias-or-address ..." for every Proxmox node (required)
#      AGENT_VM     "<node>:<vmid>" of the Docker VM the agent runs on (required)
#      DOCKER_VMS   "<node>:<vmid> ..." Docker VMs whose agent containers it rebuilds (default AGENT_VM)
#      ADMIN_KEY    SSH key the Docker VMs accept for root, e.g. ~/.ssh/id_ed25519 (cloud-init)
# Node names are SSH aliases or addresses for root on that node.
set -euo pipefail

: "${NODES:?set NODES='pve1=pve1.lan pve2=pve2.lan ...'}" "${AGENT_VM:?set AGENT_VM=<node>:<vmid>}"
HERE=$(cd "$(dirname "$0")" && pwd)
DOCKER_VMS=${DOCKER_VMS:-$AGENT_VM}
VOLUME=patchers-anonymous-data
read -r -a node_list <<<"$NODES"
declare -A ssh_of
for entry in "${node_list[@]}"; do ssh_of[${entry%%=*}]=${entry#*=}; done
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
: > "$tmp/vm_known_hosts"
opts=(-o UserKnownHostsFile="$tmp/vm_known_hosts" -o StrictHostKeyChecking=yes)
[[ -n "${ADMIN_KEY:-}" ]] && opts+=(-i "$ADMIN_KEY" -o IdentitiesOnly=yes)

# "<ip> <name> <ssh host key>" of a VM, read through the QEMU guest agent (nothing trusted on first use).
vm_info() {
  local node=${1%%:*} vmid=${1#*:}
  ssh "${ssh_of[$node]:-$node}" python3 - "$vmid" <<'EOF'
import json, subprocess, sys
vmid = sys.argv[1]
def run(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout
ip = next((a["ip-address"] for i in json.loads(run("qm", "guest", "cmd", vmid, "network-get-interfaces") or "[]")
           if i["name"] != "lo" and not i["name"].startswith(("docker", "br-", "veth"))
           for a in i.get("ip-addresses", []) if a["ip-address-type"] == "ipv4"), "")
name = next((l.split(": ", 1)[1] for l in run("qm", "config", vmid).splitlines() if l.startswith("name: ")), vmid)
out = json.loads(run("qm", "guest", "exec", vmid, "--", "cat", "/etc/ssh/ssh_host_ed25519_key.pub") or "{}")
print(ip, name, " ".join((out.get("out-data") or "").split()[:2]))
EOF
}

read -r JIP JNAME JKEY <<<"$(vm_info "$AGENT_VM")"
[[ -n "$JIP" && "$JKEY" == ssh-ed25519\ * ]] || { echo "couldn't read $AGENT_VM's address and host key" >&2; exit 1; }
echo "$JIP $JKEY" >> "$tmp/vm_known_hosts"
vm() { ssh "${opts[@]}" "root@$1" "${@:2}"; }

echo "==> Agent key in volume $VOLUME on $JNAME ($JIP)"
PUB=$(vm "$JIP" "set -e
docker volume create $VOLUME >/dev/null
if ! docker run --rm -v $VOLUME:/d busybox test -f /d/.ssh/id_ed25519; then
  t=\$(mktemp -d)
  ssh-keygen -q -t ed25519 -N '' -C 'patchers-anonymous@$JNAME' -f \$t/id_ed25519
  tar -C \$t -cf - id_ed25519 id_ed25519.pub | docker run --rm -i -v $VOLUME:/d busybox sh -c \
    'mkdir -p /d/.ssh && tar -C /d/.ssh -xf - && chmod 700 /d/.ssh && chmod 600 /d/.ssh/id_ed25519'
  rm -rf \$t
fi
docker run --rm -v $VOLUME:/d busybox cat /d/.ssh/id_ed25519.pub")
[[ "$PUB" == ssh-ed25519\ * ]] || { echo "no agent key" >&2; exit 1; }
echo "$PUB" > "$tmp/agent.pub"

echo "==> Node access (forced command + key pinned to $JIP) and the nodes' host keys"
: > "$tmp/known_hosts"
first=${node_list[0]#*=}
cluster_ips=$(ssh "$first" "pvesh get /cluster/status --output-format json | python3 -c 'import json,sys; [print(n[\"name\"]+\"=\"+n[\"ip\"]) for n in json.load(sys.stdin) if n[\"type\"]==\"node\"]'")
pve_nodes=""
for entry in "${node_list[@]}"; do
  name=${entry%%=*}; host=${entry#*=}
  addr=$(sed -n "s/^$name=//p" <<<"$cluster_ips")
  [[ -n "$addr" ]] || { echo "node $name is not in the cluster" >&2; exit 1; }
  scp -q "$HERE/../node/patch-cmd" "$HERE/proxmox/install-node-access.sh" "$tmp/agent.pub" "$host:/tmp/"
  ssh "$host" "bash /tmp/install-node-access.sh /tmp/patch-cmd /tmp/agent.pub $JIP && rm -f /tmp/patch-cmd /tmp/install-node-access.sh /tmp/agent.pub"
  echo "$addr $(ssh "$host" cat /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f1,2)" >> "$tmp/known_hosts"
  pve_nodes+="${pve_nodes:+,}$name=$addr"
done

echo "==> Docker hosts: the agent may start and watch agent rebuilds"
docker_hosts=""
for v in $DOCKER_VMS; do
  read -r ip name key <<<"$(vm_info "$v")"
  [[ -n "$ip" && "$key" == ssh-ed25519\ * ]] || { echo "couldn't read $v's address and host key" >&2; exit 1; }
  grep -q "^$ip " "$tmp/vm_known_hosts" || echo "$ip $key" >> "$tmp/vm_known_hosts"
  echo "$ip $key" >> "$tmp/known_hosts"
  from=$JIP
  [[ "$ip" == "$JIP" ]] && from="$JIP,172.16.0.0/12"  # from its own container, sshd sees the bridge address
  line="command=\"/usr/local/sbin/agent-redeploy-ssh redeploy\",restrict,from=\"$from\" $(cut -d' ' -f1-3 "$tmp/agent.pub")"
  comment=$(cut -d' ' -f3 "$tmp/agent.pub")
  vm "$ip" "set -e
test -x /usr/local/sbin/agent-redeploy-ssh || { echo 'agent-redeploy is missing: run docker-host.sh from the dockerfile-agent repo first' >&2; exit 1; }
f=/home/deploy/.ssh/authorized_keys; t=\$(mktemp)
grep -v -F ' $comment' \$f > \$t || true  # only this agent's old line
echo '$line' >> \$t
install -m 600 -o deploy -g deploy \$t \$f; rm -f \$t"
  echo "  $name ($ip)"
  docker_hosts+="${docker_hosts:+,}$name=$ip"
done

echo "==> known_hosts into $VOLUME"
vm "$JIP" "docker run --rm -i -v $VOLUME:/d busybox sh -c 'cat > /d/known_hosts'" < "$tmp/known_hosts"

cat <<EOF

Done. The agent deploys to $JNAME ($JIP); its key is pinned to that address on every node.
Set these repository variables (Gitea: Settings, Actions, Variables), then push to main:
  AGENT_HOST=$JIP
  PVE_NODES=$pve_nodes
  DOCKER_HOSTS=$docker_hosts
  SELF_GUEST=${AGENT_VM#*:}
EOF
