#!/usr/bin/env bash
set -euo pipefail

# Reproducible live Debian 13 KVM end-to-end verification suite for ThunderWall.
# Always boots VM_IMG with `-enable-kvm -snapshot` (never mutating the base image)
# and terminates QEMU cleanly via an EXIT trap.
#
# Environment overrides:
#   VM_IMG       Path to Debian 13 qcow2 image (default: /home/tritium/vm/tw-debian13.qcow2)
#   SSH_KEY      Path to guest root SSH private key (default: /home/tritium/vm/tw_ed25519)
#   SSH_PORT     Local forwarded SSH port (default: 22229)
#   LOADER_BIN   Path to release thunderwall-loader (--features rpc,wasm-aot)
#   L2_BIN       Path to release thunderwall-l2
#   PACK_BIN     Path to release tw-wasm-pack (--features pack)
#   EBPF_OBJ     Path to release thunderwall-ebpf ELF (bpfel-unknown-none)
#   PLUGINS_DIR  Path to plugins/tier-b directory

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'EOF'
Usage: ./scripts/kvm-e2e.sh

Runs all 6 live Debian 13 KVM verification scenarios against a snapshot boot:
  1. tw-wasm-pack build/verify + 0644 permissions across all 10 Tier B plugins
  2. Linux 6.12 BPF verifier + XDP_DRV attach + BPF_PROG_TYPE_SYSCALL + unpin
     + split IPv4 fragments across two queues with tc and check TX ownership
  3. SIGKILL Fail-Open survival + zero-detach hot-restart (reuse all maps and replace both links)
     + RPC snapshot, dataset publication and LKG recovery after restart
     + hyper /healthz & /metrics + thunderwall-l2 eager 413 & /v1/ban override
  4. Live TCP L0 ALLOW_FLOW_MAP offload + --watch-dir @evict_existing true
     atomic SyscallEvictProg eviction + --send-rst
  5. Live Tier B Wasm AOT plugin (socks5.cwasm) allow/block inspection
  6. --mode host/side-router loopback rejection + --print-nft + live NFQUEUE bind
     + managed table lifecycle and UDP revalidation when nft is installed
EOF
  exit 0
fi

if [[ $# -ne 0 ]]; then
  echo "error: unexpected arguments: $*" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VM_IMG="${VM_IMG:-/home/tritium/vm/tw-debian13.qcow2}"
SSH_KEY="${SSH_KEY:-/home/tritium/vm/tw_ed25519}"
SSH_PORT="${SSH_PORT:-22229}"
LOADER_BIN="${LOADER_BIN:-${ROOT_DIR}/target/release/thunderwall-loader}"
L2_BIN="${L2_BIN:-${ROOT_DIR}/target/release/thunderwall-l2}"
PACK_BIN="${PACK_BIN:-${ROOT_DIR}/target/release/tw-wasm-pack}"
EBPF_OBJ="${EBPF_OBJ:-${ROOT_DIR}/crates/thunderwall-ebpf/target/bpfel-unknown-none/release/thunderwall-ebpf}"
PLUGINS_DIR="${PLUGINS_DIR:-${ROOT_DIR}/plugins/tier-b}"

for path in "${VM_IMG}" "${SSH_KEY}" "${LOADER_BIN}" "${L2_BIN}" "${PACK_BIN}" "${EBPF_OBJ}"; do
  if [[ ! -f "${path}" ]]; then
    echo "error: missing required file: ${path}" >&2
    exit 1
  fi
done
if [[ ! -d "${PLUGINS_DIR}" ]]; then
  echo "error: missing plugins directory: ${PLUGINS_DIR}" >&2
  exit 1
fi

CONSOLE_LOG="$(mktemp /tmp/tw-kvm-e2e-console.XXXXXX.log)"
PID_FILE="$(mktemp -u /tmp/tw-kvm-e2e-vm.XXXXXX.pid)"
QEMU_PID=""

cleanup() {
  if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
    kill "${QEMU_PID}" 2>/dev/null || true
    for _ in $(seq 1 25); do
      kill -0 "${QEMU_PID}" 2>/dev/null || break
      sleep 0.2
    done
    kill -9 "${QEMU_PID}" 2>/dev/null || true
  fi
  rm -f "${CONSOLE_LOG}" "${PID_FILE}"
}
trap cleanup EXIT

qemu-system-x86_64 \
  -enable-kvm -cpu host -m 2048 -smp 2 \
  -drive "file=${VM_IMG},if=virtio,format=qcow2,snapshot=on" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
  -device virtio-net-pci,netdev=net0 \
  -display none -serial "file:${CONSOLE_LOG}" -daemonize -pidfile "${PID_FILE}"
QEMU_PID="$(cat "${PID_FILE}")"
rm -f "${PID_FILE}"

COMMON_SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=2 -i "${SSH_KEY}")
SSH_OPTS=("${COMMON_SSH_OPTS[@]}" -p "${SSH_PORT}")
SCP_OPTS=("${COMMON_SSH_OPTS[@]}" -P "${SSH_PORT}")

echo "=== Waiting for Debian 13 KVM SSH on port ${SSH_PORT} ==="
for i in $(seq 1 40); do
  if ssh "${SSH_OPTS[@]}" root@127.0.0.1 true 2>/dev/null; then
    echo "SSH ready after ${i} attempts"
    break
  fi
  if [[ "${i}" -eq 40 ]]; then
    echo "FAIL: SSH timed out" >&2
    tail -n 40 "${CONSOLE_LOG}" || true
    exit 1
  fi
  sleep 1
done

echo "=== Uploading release binaries & Tier B plugins ==="
ssh "${SSH_OPTS[@]}" root@127.0.0.1 "rm -rf /tmp/tw-e2e && mkdir -p /tmp/tw-e2e/plugins /tmp/tw-e2e/cwasm"
scp -q "${SCP_OPTS[@]}" \
  "${LOADER_BIN}" \
  "${L2_BIN}" \
  "${PACK_BIN}" \
  "${ROOT_DIR}/scripts/kvm/check_snapshot.py" \
  "${ROOT_DIR}/scripts/kvm/check_nfqueue.py" \
  "${EBPF_OBJ}" \
  root@127.0.0.1:/tmp/tw-e2e/
scp -q "${SCP_OPTS[@]}" "${PLUGINS_DIR}"/*.wat root@127.0.0.1:/tmp/tw-e2e/plugins/

echo "=== Running 6 live-kernel scenarios inside Debian 13 KVM ==="
ssh "${SSH_OPTS[@]}" root@127.0.0.1 bash -s <<'REMOTE'
set -euo pipefail
chmod +x /tmp/tw-e2e/thunderwall-loader /tmp/tw-e2e/thunderwall-l2 /tmp/tw-e2e/tw-wasm-pack
echo "KERNEL=$(uname -r)"

LOADER_PID=""
L2_PID=""
HOST_PID=""
SRV_PID=""
CLI_PID=""

wait_for_log() {
  local file="$1"
  local pattern="$2"
  local pid="$3"
  local tries="${4:-50}"
  for _ in $(seq 1 "${tries}"); do
    if grep -qE "${pattern}" "${file}" 2>/dev/null; then
      return 0
    fi
    if ! kill -0 "${pid}" 2>/dev/null; then
      echo "FAIL: process ${pid} exited before matching /${pattern}/" >&2
      cat "${file}" >&2 || true
      return 1
    fi
    sleep 0.2
  done
  echo "FAIL: timed out waiting for /${pattern}/ in ${file}" >&2
  cat "${file}" >&2 || true
  return 1
}

stop_bg() {
  local var_name="$1"
  local pid="${!var_name:-}"
  if [[ -n "${pid}" ]]; then
    kill -TERM "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
    printf -v "${var_name}" '%s' ""
  fi
}

check_failed_start() {
  local backend="$1"
  local log="/tmp/tw-e2e/start-$backend.log"
  shift
  # This VM has CPUs 0 and 1. Binding the second queue to CPU 7 fails in
  # the worker thread, after the parent's socket setup has succeeded.
  if /tmp/tw-e2e/thunderwall-loader "$@" --queues 2 --cpus 0,7 --max-seconds 1 >"$log" 2>&1 ||
    grep -q "^READY " "$log" || ! grep -qE "initialization: pin (nfq )?worker 1" "$log"; then
    cat "$log" >&2
    echo "FAIL: $backend did not reject partial worker startup" >&2
    return 1
  fi
  echo "START_REJECTED_OK backend=$backend failed_queue=1"
}

cleanup_veth() {
  ip netns del ns_a 2>/dev/null || true
  ip netns del ns_b 2>/dev/null || true
  ip link del tw_a 2>/dev/null || true
  ip link del tw_b 2>/dev/null || true
}

remote_cleanup() {
  stop_bg CLI_PID
  stop_bg SRV_PID
  stop_bg L2_PID
  stop_bg LOADER_PID
  stop_bg HOST_PID
  cleanup_veth
}
trap remote_cleanup EXIT

setup_veth_pair() {
  local queues="${1:-1}"
  cleanup_veth
  ip netns add ns_a
  ip netns add ns_b
  for side in a b; do
    ip link add "tw_$side" numtxqueues "$queues" numrxqueues "$queues" \
      type veth peer name "veth_$side" numtxqueues "$queues" numrxqueues "$queues"
  done
  ip link set veth_a netns ns_a
  ip link set veth_b netns ns_b
  ip netns exec ns_a sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  ip netns exec ns_b sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  sysctl -qw net.ipv6.conf.tw_a.disable_ipv6=1
  sysctl -qw net.ipv6.conf.tw_b.disable_ipv6=1
  ip netns exec ns_a ip addr add 10.222.0.1/24 dev veth_a
  ip netns exec ns_a ip addr add 10.222.0.11/24 dev veth_a
  ip netns exec ns_b ip addr add 10.222.0.2/24 dev veth_b
  ip netns exec ns_a ip link set lo up
  ip netns exec ns_b ip link set lo up
  ip netns exec ns_a ip link set veth_a up
  ip netns exec ns_b ip link set veth_b up
  ip link set tw_a up
  ip link set tw_b up
  for ns_cmd in "ip netns exec ns_a ethtool -K veth_a" "ip netns exec ns_b ethtool -K veth_b" "ethtool -K tw_a" "ethtool -K tw_b"; do
    ${ns_cmd} tx off rx off >/dev/null 2>&1 || true
  done
}

mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

echo "--- Scenario 1: tw-wasm-pack build + verify + 0644 perms ---"
/tmp/tw-e2e/tw-wasm-pack build --input-dir /tmp/tw-e2e/plugins --out-dir /tmp/tw-e2e/cwasm
/tmp/tw-e2e/tw-wasm-pack verify --dir /tmp/tw-e2e/cwasm | tee /tmp/tw-e2e/wasm-verify.log
grep -q "VERIFY_OK count=10" /tmp/tw-e2e/wasm-verify.log
for f in /tmp/tw-e2e/cwasm/*.cwasm /tmp/tw-e2e/cwasm/manifest.sha256; do
  mode="$(stat -c '%a' "${f}")"
  if [[ "${mode}" != "644" ]]; then
    echo "FAIL: bad mode ${mode} on ${f}" >&2
    exit 1
  fi
done
echo "SCENARIO1_WASM_PACK_OK"

setup_veth_pair 2

echo "--- Scenario 2: XDP_DRV verifier + BPF_PROG_TYPE_SYSCALL + cross-queue fragments + SIGTERM unpin ---"
check_failed_start xdp --mode inline --bpf-obj /tmp/tw-e2e/thunderwall-ebpf \
  --iface-a tw_a --iface-b tw_b --xdp-mode drv \
  --pin-dir /sys/fs/bpf/tw_w6_start --unpin-on-exit
# Avoid ARP forwarding through veth's native XDP peer. Queue 1 receives
# only the first fragment of each request (MF set, zero offset).
mac_a="$(ip netns exec ns_a cat /sys/class/net/veth_a/address)"
mac_b="$(ip netns exec ns_b cat /sys/class/net/veth_b/address)"
ip netns exec ns_a ip neigh replace 10.222.0.2 lladdr "$mac_b" nud permanent dev veth_a
ip netns exec ns_b ip neigh replace 10.222.0.1 lladdr "$mac_a" nud permanent dev veth_b
for side in a b; do
  ip netns exec "ns_$side" tc qdisc add dev "veth_$side" clsact
  ip netns exec "ns_$side" tc filter add dev "veth_$side" egress protocol ip pref 20 \
    matchall action skbedit queue_mapping 0
done
ip netns exec ns_a tc filter add dev veth_a egress protocol ip pref 10 \
  u32 match u16 0x2000 0x3fff at 6 action skbedit queue_mapping 1
rm -rf /sys/fs/bpf/tw_w6_drv /tmp/tw-e2e/s2.log
/tmp/tw-e2e/thunderwall-loader \
  --mode inline \
  --bpf-obj /tmp/tw-e2e/thunderwall-ebpf \
  --iface-a tw_a --iface-b tw_b \
  --xdp-mode drv \
  --pin-dir /sys/fs/bpf/tw_w6_drv --unpin-on-exit \
  --queues 2 --frag-worker \
  --rpc-uds /tmp/tw-e2e/tw.sock --token-admin test-rpc-token \
  >/tmp/tw-e2e/s2.log 2>&1 &
LOADER_PID=$!
wait_for_log /tmp/tw-e2e/s2.log "^READY " "${LOADER_PID}"
# Use the actual cold-start pins as the expected count for both startup modes.
map_pins=(/sys/fs/bpf/tw_w6_drv/maps/*)
[[ -e "${map_pins[0]}" ]]
map_count="${#map_pins[@]}"
grep -q "BPF_MAPS .*pinned=${map_count} reused=0 created=${map_count}$" /tmp/tw-e2e/s2.log
grep -q "EVICT_PROG mode=bpf_syscall" /tmp/tw-e2e/s2.log
grep -q "XDP_LINK iface=tw_a action=attached mode=Driver" /tmp/tw-e2e/s2.log
grep -q "XDP_LINK iface=tw_b action=attached mode=Driver" /tmp/tw-e2e/s2.log
ip netns exec ns_a ping -c 3 -i 0.2 -M dont -s 3000 -W 2 10.222.0.2
python3 /tmp/tw-e2e/check_snapshot.py fragments
stop_bg LOADER_PID
grep -q "STOP reason=signal" /tmp/tw-e2e/s2.log
[[ -z "$(ls -A /sys/fs/bpf/tw_w6_drv/maps 2>/dev/null || true)" ]]
[[ -z "$(ls -A /sys/fs/bpf/tw_w6_drv/links 2>/dev/null || true)" ]]
echo "SCENARIO2_XDP_DRV_OK"

setup_veth_pair
echo "--- Scenario 3: SIGKILL Fail-Open + hot-restart reused=${map_count}/replaced + hyper + L2 413/ban ---"
rm -rf /sys/fs/bpf/tw_w6_hot /tmp/tw-e2e/tw.sock /tmp/tw-e2e/s3a.log /tmp/tw-e2e/s3b.log /tmp/tw-e2e/l2.log
/tmp/tw-e2e/thunderwall-loader \
  --mode inline \
  --bpf-obj /tmp/tw-e2e/thunderwall-ebpf \
  --iface-a tw_a --iface-b tw_b \
  --xdp-mode skb \
  --pin-dir /sys/fs/bpf/tw_w6_hot \
  --lkg-dir /tmp/tw-e2e/lkg \
  --queues 1 \
  --rpc-uds /tmp/tw-e2e/tw.sock \
  --metrics-bind 127.0.0.1:19100 \
  --token-admin test-rpc-token \
  >/tmp/tw-e2e/s3a.log 2>&1 &
LOADER_PID=$!
wait_for_log /tmp/tw-e2e/s3a.log "^READY " "${LOADER_PID}"
grep -q "BPF_MAPS .*pinned=${map_count} reused=0 created=${map_count}$" /tmp/tw-e2e/s3a.log
grep -q "EVICT_PROG mode=bpf_syscall" /tmp/tw-e2e/s3a.log

python3 - <<'PY'
import urllib.request
with urllib.request.urlopen("http://127.0.0.1:19100/healthz", timeout=3) as r:
    assert r.status == 200, r.status
    print("HEALTHZ", r.status, r.read().decode().strip())
with urllib.request.urlopen("http://127.0.0.1:19100/metrics", timeout=3) as r:
    body = r.read().decode()
    assert r.status == 200, r.status
    assert "thunderwall_" in body, "missing thunderwall_ metrics"
    print("METRICS", r.status, "lines=" + str(len(body.splitlines())))
PY

python3 /tmp/tw-e2e/check_snapshot.py publish

ip netns exec ns_a ping -I 10.222.0.1 -c 3 -W 2 10.222.0.2 >/dev/null
ip netns exec ns_a ping -I 10.222.0.11 -c 2 -W 2 10.222.0.2 >/dev/null
echo "S3_BASELINE_DUAL_SRC_OK"

/tmp/tw-e2e/thunderwall-l2 \
  --rpc-uds /tmp/tw-e2e/tw.sock \
  --rpc-token test-rpc-token \
  --webhook-bind 127.0.0.1:18081 \
  --webhook-token test-secret \
  >/tmp/tw-e2e/l2.log 2>&1 &
L2_PID=$!
for i in $(seq 1 30); do
  if python3 -c 'import urllib.request; r=urllib.request.urlopen("http://127.0.0.1:18081/healthz", timeout=1); assert r.status==200' 2>/dev/null; then
    break
  fi
  if ! kill -0 "${L2_PID}" 2>/dev/null; then
    cat /tmp/tw-e2e/l2.log >&2
    exit 1
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "FAIL: l2 webhook healthz timed out" >&2
    exit 1
  fi
  sleep 0.2
done

python3 - <<'PY'
import json, socket, urllib.request
s = socket.create_connection(("127.0.0.1", 18081), timeout=3)
s.sendall(
    b"POST /v1/ban HTTP/1.1\r\nHost: 127.0.0.1:18081\r\n"
    b"Authorization: Bearer test-secret\r\nContent-Type: application/json\r\n"
    b"Content-Length: 20000\r\n\r\n"
)
resp = s.recv(4096).decode(errors="replace")
s.close()
status_line = resp.splitlines()[0] if resp else ""
print("OVERSIZED_CL_RESP", status_line)
assert "413" in status_line, repr(resp)

payload = json.dumps({"ip": "10.222.0.11", "ttl_sec": 120, "reason": "w6-kvm-e2e"}).encode()
req = urllib.request.Request(
    "http://127.0.0.1:18081/v1/ban",
    data=payload,
    headers={"Authorization": "Bearer test-secret", "Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=3) as r:
    body = r.read().decode()
    print("BAN_RESP", r.status, body)
    assert r.status == 200, r.status
PY

sleep 0.5
if ip netns exec ns_a ping -I 10.222.0.11 -c 2 -W 1 10.222.0.2 >/dev/null 2>&1; then
  echo "FAIL: banned IP 10.222.0.11 still pinged!" >&2
  exit 1
fi
ip netns exec ns_a ping -I 10.222.0.1 -c 2 -W 1 10.222.0.2 >/dev/null
echo "S3_SELECTIVE_BAN_OK"

stop_bg L2_PID
kill -9 "${LOADER_PID}"
wait "${LOADER_PID}" 2>/dev/null || true
LOADER_PID=""
sleep 0.6
ip netns exec ns_a ping -I 10.222.0.1 -c 2 -W 1 10.222.0.2 >/dev/null
if ip netns exec ns_a ping -I 10.222.0.11 -c 2 -W 1 10.222.0.2 >/dev/null 2>&1; then
  echo "FAIL: banned IP 10.222.0.11 escaped after SIGKILL!" >&2
  exit 1
fi
echo "S3_SIGKILL_FAIL_OPEN_AND_OVERRIDE_SURVIVAL_OK"

rm -f /tmp/tw-e2e/tw.sock
/tmp/tw-e2e/thunderwall-loader \
  --mode inline \
  --bpf-obj /tmp/tw-e2e/thunderwall-ebpf \
  --iface-a tw_a --iface-b tw_b \
  --xdp-mode skb \
  --pin-dir /sys/fs/bpf/tw_w6_hot \
  --lkg-dir /tmp/tw-e2e/lkg \
  --rpc-uds /tmp/tw-e2e/tw.sock \
  --token-admin test-rpc-token \
  --unpin-on-exit \
  --queues 1 \
  >/tmp/tw-e2e/s3b.log 2>&1 &
LOADER_PID=$!
wait_for_log /tmp/tw-e2e/s3b.log "^READY " "${LOADER_PID}"
grep -q "BPF_MAPS .*pinned=${map_count} reused=${map_count} created=0$" /tmp/tw-e2e/s3b.log
grep -q "XDP_LINK iface=tw_a action=replaced" /tmp/tw-e2e/s3b.log
grep -q "XDP_LINK iface=tw_b action=replaced" /tmp/tw-e2e/s3b.log
python3 /tmp/tw-e2e/check_snapshot.py restored
ip netns exec ns_a ping -I 10.222.0.1 -c 2 -W 1 10.222.0.2 >/dev/null
if ip netns exec ns_a ping -I 10.222.0.11 -c 2 -W 1 10.222.0.2 >/dev/null 2>&1; then
  echo "FAIL: banned IP 10.222.0.11 escaped after hot restart!" >&2
  exit 1
fi
stop_bg LOADER_PID
grep -q "STOP reason=signal" /tmp/tw-e2e/s3b.log
[[ -z "$(ls -A /sys/fs/bpf/tw_w6_hot/maps 2>/dev/null || true)" ]]
[[ -z "$(ls -A /sys/fs/bpf/tw_w6_hot/links 2>/dev/null || true)" ]]
echo "SCENARIO3_HOT_RESTART_OK"

echo "--- Scenario 4: TCP L0 ALLOW_FLOW_MAP offload + watch-dir @evict_existing true + SyscallEvictProg ---"
rm -rf /sys/fs/bpf/tw_w6_evict /tmp/tw-e2e/watch /tmp/tw-e2e/s4.log /tmp/tw-e2e/tcp_offloaded /tmp/tw-e2e/tcp_probe /tmp/tw-e2e/tcp_result /tmp/tw-e2e/srv4.ready
mkdir -p /tmp/tw-e2e/watch
printf '# empty permissive policy\n' >/tmp/tw-e2e/watch/rules.conf

/tmp/tw-e2e/thunderwall-loader \
  --mode inline \
  --bpf-obj /tmp/tw-e2e/thunderwall-ebpf \
  --iface-a tw_a --iface-b tw_b \
  --xdp-mode skb \
  --pin-dir /sys/fs/bpf/tw_w6_evict \
  --watch-dir /tmp/tw-e2e/watch \
  --send-rst \
  --unpin-on-exit \
  --queues 1 \
  >/tmp/tw-e2e/s4.log 2>&1 &
LOADER_PID=$!
wait_for_log /tmp/tw-e2e/s4.log "^READY " "${LOADER_PID}"
grep -q "EVICT_PROG mode=bpf_syscall" /tmp/tw-e2e/s4.log
ip netns exec ns_a ping -I 10.222.0.1 -c 2 -W 2 10.222.0.2 >/dev/null

ip netns exec ns_b python3 - <<'PY' &
import socket
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("10.222.0.2", 8080))
srv.listen(4)
open("/tmp/tw-e2e/srv4.ready", "w").close()
conn, _ = srv.accept()
conn.settimeout(10)
try:
    while True:
        data = conn.recv(4096)
        if not data:
            break
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
except OSError:
    pass
finally:
    conn.close()
    srv.close()
PY
SRV_PID=$!
for _ in $(seq 1 30); do
  [[ -f /tmp/tw-e2e/srv4.ready ]] && break
  sleep 0.1
done

ip netns exec ns_a python3 - <<'PY' &
import os, socket, time
c = socket.create_connection(("10.222.0.2", 8080), timeout=3)
c.settimeout(2)
req = b"GET / HTTP/1.1\r\nHost: ok.test\r\n\r\n"
for _ in range(2):
    c.sendall(req)
    resp = c.recv(4096)
    assert b"200 OK" in resp, repr(resp)
open("/tmp/tw-e2e/tcp_offloaded", "w").close()
for _ in range(100):
    if os.path.exists("/tmp/tw-e2e/tcp_probe"):
        break
    time.sleep(0.1)
try:
    c.sendall(b"GET /after HTTP/1.1\r\nHost: ok.test\r\n\r\n")
    resp = c.recv(4096)
    result = "ALLOWED:" + repr(resp) if resp else "BLOCKED:EOF"
except OSError as exc:
    result = f"BLOCKED:{type(exc).__name__}"
with open("/tmp/tw-e2e/tcp_result", "w") as f:
    f.write(result + "\n")
c.close()
PY
CLI_PID=$!

for _ in $(seq 1 50); do
  [[ -f /tmp/tw-e2e/tcp_offloaded ]] && break
  sleep 0.1
done
[[ -f /tmp/tw-e2e/tcp_offloaded ]]
if command -v bpftool >/dev/null 2>&1; then
  echo "ALLOW_FLOW_MAP_BEFORE_EVICT:"
  bpftool map dump pinned /sys/fs/bpf/tw_w6_evict/maps/ALLOW_FLOW_MAP || true
fi

printf '@evict_existing true\n10 block-8080 drop enforce tcp 8080\n' >/tmp/tw-e2e/watch/rules.conf.tmp
mv /tmp/tw-e2e/watch/rules.conf.tmp /tmp/tw-e2e/watch/rules.conf
wait_for_log /tmp/tw-e2e/s4.log "WATCH_POLICY rules=1 default=allow evict=true evicted=[1-9]" "${LOADER_PID}" 40
grep "WATCH_POLICY rules=1" /tmp/tw-e2e/s4.log

touch /tmp/tw-e2e/tcp_probe
wait "${CLI_PID}"
CLI_PID=""
stop_bg SRV_PID
result="$(cat /tmp/tw-e2e/tcp_result)"
echo "S4_POST_EVICT_TCP=${result}"
[[ "${result}" == BLOCKED:* ]]
stop_bg LOADER_PID
echo "SCENARIO4_ATOMIC_EVICT_OK"

echo "--- Scenario 5: Live Tier B Wasm AOT plugin (socks5.cwasm) ---"
rm -rf /sys/fs/bpf/tw_w6_wasm /tmp/tw-e2e/watch_wasm /tmp/tw-e2e/s5.log /tmp/tw-e2e/srv5.ready
mkdir -p /tmp/tw-e2e/watch_wasm
printf "10 block-socks5 drop enforce tcp 1080 plugin.matched == true && plugin.proto == 'socks5'\n" \
  >/tmp/tw-e2e/watch_wasm/rules.conf

/tmp/tw-e2e/thunderwall-loader \
  --mode inline \
  --bpf-obj /tmp/tw-e2e/thunderwall-ebpf \
  --iface-a tw_a --iface-b tw_b \
  --xdp-mode skb \
  --pin-dir /sys/fs/bpf/tw_w6_wasm \
  --wasm-plugin socks5:/tmp/tw-e2e/cwasm/socks5.cwasm:tcp:1080 \
  --watch-dir /tmp/tw-e2e/watch_wasm \
  --send-rst \
  --unpin-on-exit \
  --queues 1 \
  >/tmp/tw-e2e/s5.log 2>&1 &
LOADER_PID=$!
wait_for_log /tmp/tw-e2e/s5.log "^READY " "${LOADER_PID}"
wait_for_log /tmp/tw-e2e/s5.log "WATCH_POLICY rules=1" "${LOADER_PID}"
wait_for_log /tmp/tw-e2e/s5.log "WASM_PLUGINS loaded=1" "${LOADER_PID}"
ip netns exec ns_a ping -I 10.222.0.1 -c 2 -W 2 10.222.0.2 >/dev/null

ip netns exec ns_b python3 - <<'PY' &
import socket
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("10.222.0.2", 1080))
srv.listen(8)
open("/tmp/tw-e2e/srv5.ready", "w").close()
for _ in range(4):
    try:
        conn, _ = srv.accept()
        conn.settimeout(2)
        data = conn.recv(1024)
        if data:
            conn.sendall(data)
        conn.close()
    except OSError:
        pass
srv.close()
PY
SRV_PID=$!
for _ in $(seq 1 30); do
  [[ -f /tmp/tw-e2e/srv5.ready ]] && break
  sleep 0.1
done

ip netns exec ns_a python3 - <<'PY'
import socket
# 1) Benign non-SOCKS5 traffic must echo back cleanly.
c1 = socket.create_connection(("10.222.0.2", 1080), timeout=2)
c1.settimeout(2)
c1.sendall(b"HELLO\n")
echo = c1.recv(1024)
c1.close()
assert echo == b"HELLO\n", f"expected HELLO echo, got {echo!r}"
print("S5_BENIGN_ECHO_OK")

# 2) SOCKS5 greeting (VER=5, NMETHODS=1, METHOD=0x00) must be blocked.
try:
    c2 = socket.create_connection(("10.222.0.2", 1080), timeout=2)
    c2.settimeout(1.5)
    c2.sendall(b"\x05\x01\x00")
    resp = c2.recv(1024)
    c2.close()
    if resp == b"\x05\x01\x00":
        raise AssertionError("SOCKS5 greeting echoed back instead of being blocked!")
    print("S5_SOCKS5_BLOCKED", repr(resp))
except OSError as exc:
    print("S5_SOCKS5_BLOCKED", type(exc).__name__)
PY

stop_bg SRV_PID
stop_bg LOADER_PID
echo "SCENARIO5_WASM_SOCKS5_OK"

echo "--- Scenario 6: NFQUEUE loopback rejection + --print-nft + live host bind ---"
check_failed_start nfqueue --mode host
if /tmp/tw-e2e/thunderwall-loader --mode host --iface lo --print-nft >/dev/null 2>&1; then
  echo "FAIL: --mode host --iface lo was unexpectedly accepted!" >&2
  exit 1
fi
if /tmp/tw-e2e/thunderwall-loader --mode side-router --iface lo --print-nft >/dev/null 2>&1; then
  echo "FAIL: --mode side-router --iface lo was unexpectedly accepted!" >&2
  exit 1
fi
nft_out="$(/tmp/tw-e2e/thunderwall-loader --mode host --allow-mgmt-port 22 --print-nft)"
grep -q "tcp dport 22 accept" <<<"${nft_out}"
if grep -q 'iifname != "lo"' <<<"${nft_out}"; then
  echo "FAIL: unexpected iifname != \"lo\" rule in default host --print-nft!" >&2
  exit 1
fi

rm -f /tmp/tw-e2e/s6.log /tmp/tw-e2e/tw.sock
/tmp/tw-e2e/thunderwall-loader --mode host --allow-mgmt-port 22 \
  --rpc-uds /tmp/tw-e2e/tw.sock --token-admin test-rpc-token >/tmp/tw-e2e/s6.log 2>&1 &
HOST_PID=$!
wait_for_log /tmp/tw-e2e/s6.log "^READY mode=host " "${HOST_PID}"
python3 /tmp/tw-e2e/check_snapshot.py external-nft
stop_bg HOST_PID
grep -q "STOP reason=signal" /tmp/tw-e2e/s6.log

if command -v nft >/dev/null 2>&1; then
  # Each packet comes from a namespace isolated from the guest's SSH route.
  # Reuse the same UDP tuple across publication to exercise both conntrack
  # generation rollover and the worker's local allow cache.
  setup_veth_pair
  ip addr add 10.222.0.254/24 dev tw_a
  mkdir -p /tmp/tw-e2e/watch_nfq
  printf '# allow initially\n' >/tmp/tw-e2e/watch_nfq/rules.conf
  /tmp/tw-e2e/thunderwall-loader --mode host --iface tw_a --queues 2 \
    --allow-mgmt-port 22 --manage-nft --nft-table tw_w6_host \
    --watch-dir /tmp/tw-e2e/watch_nfq >/tmp/tw-e2e/s6-nft.log 2>&1 &
  HOST_PID=$!
  wait_for_log /tmp/tw-e2e/s6-nft.log "^READY mode=host " "${HOST_PID}"
  before="$(nft list table inet tw_w6_host)"
  python3 -u /tmp/tw-e2e/check_nfqueue.py serve >/tmp/tw-e2e/s6-server.log &
  SRV_PID=$!
  wait_for_log /tmp/tw-e2e/s6-server.log "^READY" "${SRV_PID}"
  ip netns exec ns_a python3 /tmp/tw-e2e/check_nfqueue.py check
  after="$(nft list table inet tw_w6_host)"
  [[ "$before" != "$after" ]]
  stop_bg SRV_PID
  # Timeout alone could be caused by a lost response after successful delivery.
  [[ "$(cat /tmp/tw-e2e/s6-server.log)" == $'READY\nbefore\ncontrol' ]]
  echo "S6_NFQUEUE_UDP_OK queues=2 reused_tuple=blocked control=allowed"
  stop_bg HOST_PID
  if nft list table inet tw_w6_host >/dev/null 2>&1; then
    echo "FAIL: nft table tw_w6_host persisted after SIGTERM!" >&2
    exit 1
  fi
else
  echo "NOTE: nft binary absent in image; skipped managed table and UDP verdict tests"
fi
echo "SCENARIO6_NFQUEUE_HOST_OK"
echo "KVM_E2E_ALL_PASS"
REMOTE
