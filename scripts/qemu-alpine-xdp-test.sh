#!/usr/bin/env bash
set -euo pipefail

SCRIPT_NAME="${0##*/}"
readonly SCRIPT_NAME
readonly BPF_PIN_ROOT="/sys/fs/bpf/thunderwall"
readonly DEFAULT_RAM_MB=2048
readonly DEFAULT_CPUS=4
readonly DEFAULT_SSH_PORT=2222
readonly DEFAULT_QUEUES=2
readonly DEFAULT_NET_MODE="socket"
readonly DEFAULT_TAP_A="tw-dp0"
readonly DEFAULT_TAP_B="tw-dp1"
readonly DEFAULT_DP_A_LOCAL="127.0.0.1:10100"
readonly DEFAULT_DP_A_PEER="127.0.0.1:10101"
readonly DEFAULT_DP_B_LOCAL="127.0.0.1:10200"
readonly DEFAULT_DP_B_PEER="127.0.0.1:10201"
readonly MAC_OOB="52:54:00:00:00:10"
readonly MAC_DP_A="52:54:00:00:01:01"
readonly MAC_DP_B="52:54:00:00:01:02"

usage() {
    cat <<EOF
Usage:
  ${SCRIPT_NAME} check
  ${SCRIPT_NAME} prepare-guest-cmds
  ${SCRIPT_NAME} boot <alpine-iso-or-qcow2> [options]
  ${SCRIPT_NAME} verify-fail-open

Subcommands:
  check               Verify host prerequisites for building eBPF and running QEMU/KVM.
  prepare-guest-cmds  Print in-guest Alpine setup and Tier 1B port-pair NIC prep commands.
  boot                Boot an Alpine VM with 1 OOB management NIC + 2 data-plane virtio-net NICs.
  verify-fail-open    Print the SIGKILL survival and pinned bpffs verification checklist.

Boot options:
  --dry-run           Print the exact qemu-system-x86_64 command without executing it.
  --ram <MB>          Guest RAM in MiB (default: ${DEFAULT_RAM_MB}).
  --cpus <N>          Guest vCPU count (default: ${DEFAULT_CPUS}).
  --ssh-port <PORT>   Host loopback port forwarded to guest TCP/22 (default: ${DEFAULT_SSH_PORT}).
  --queues <N>        virtio-net queue count per data-plane NIC in tap mode (default: ${DEFAULT_QUEUES}).
  --net-mode <MODE>   Data-plane backend: 'socket' (rootless UDP, default) or 'tap' (multi-queue).
  --tap-a <IFNAME>    Host tap interface for data-plane NIC A in tap mode (default: ${DEFAULT_TAP_A}).
  --tap-b <IFNAME>    Host tap interface for data-plane NIC B in tap mode (default: ${DEFAULT_TAP_B}).
  --disk <PATH>       Optional persistent qcow2 disk attached when booting an ISO.
  -h, --help          Show this help text.

Notes:
  - aya-ebpf 0.3 emits a legacy 'maps' ELF section rejected by 'bpftool prog load'
    (libbpf v1.0+); load/pin thunderwall_xdp with an aya Rust loader (e.g. aya 0.16).
  - For 'bpftool prog run' with ctx_in, write data.len() as u32 at offset 4 (data_end)
    and use a real netdev ingress_ifindex at offset 12 (e.g. lo=1, enp0s3=3).
EOF
}

is_pos_int() {
    [[ "${1:-}" =~ ^[1-9][0-9]*$ ]]
}

check_cmd() {
    local name="$1"
    local hint="$2"
    if command -v "$name" >/dev/null 2>&1; then
        printf '%-26s %-8s %s\n' "$name" "PASS" "$(command -v "$name")"
        return 0
    else
        printf '%-26s %-8s %s\n' "$name" "MISSING" "$hint"
        return 1
    fi
}

print_cmd() {
    local arg first=1
    for arg in "$@"; do
        if (( first == 0 )); then
            printf ' '
        fi
        first=0
        if [[ "$arg" =~ ^[A-Za-z0-9_./:=,@+-]+$ ]]; then
            printf '%s' "$arg"
        else
            printf '%q' "$arg"
        fi
    done
    printf '\n'
}

cmd_check() {
    local missing=0

    printf '%-26s %-8s %s\n' "CHECK" "STATUS" "DETAIL"
    printf '%-26s %-8s %s\n' "--------------------------" "--------" "----------------------------------------"

    check_cmd "qemu-system-x86_64" "Arch: qemu-base / qemu-full; Debian: qemu-system-x86" || missing=1
    check_cmd "qemu-img" "Arch: qemu-img; Debian: qemu-utils" || missing=1

    if [[ -e /dev/kvm ]]; then
        if [[ -r /dev/kvm && -w /dev/kvm ]]; then
            printf '%-26s %-8s %s\n' "/dev/kvm" "PASS" "readable and writable (KVM enabled)"
        else
            printf '%-26s %-8s %s\n' "/dev/kvm" "MISSING" "exists but not r/w by current user (add to 'kvm' group; TCG fallback only)"
            missing=1
        fi
    else
        printf '%-26s %-8s %s\n' "/dev/kvm" "MISSING" "not present (enable VT-x/AMD-V or nested KVM; TCG fallback only)"
        missing=1
    fi

    check_cmd "clang" "Arch: clang; Debian: clang" || missing=1

    if command -v lld >/dev/null 2>&1; then
        printf '%-26s %-8s %s\n' "lld" "PASS" "$(command -v lld)"
    elif command -v ld.lld >/dev/null 2>&1; then
        printf '%-26s %-8s %s\n' "lld" "PASS" "$(command -v ld.lld) (via ld.lld)"
    else
        printf '%-26s %-8s %s\n' "lld" "MISSING" "Arch: lld; Debian: lld"
        missing=1
    fi

    check_cmd "bpf-linker" "Install via: cargo install bpf-linker" || missing=1
    check_cmd "bpftool" "Arch: bpf; Debian: bpftool or linux-tools-\$(uname -r)" || missing=1
    check_cmd "ethtool" "Arch: ethtool; Debian: ethtool" || missing=1

    if [[ -r /sys/kernel/btf/vmlinux ]]; then
        printf '%-26s %-8s %s\n' "/sys/kernel/btf/vmlinux" "PASS" "BTF present (kernel $(uname -r))"
    else
        printf '%-26s %-8s %s\n' "/sys/kernel/btf/vmlinux" "MISSING" "kernel lacks readable BTF (CONFIG_DEBUG_INFO_BTF=y required)"
        missing=1
    fi

    if command -v rustup >/dev/null 2>&1; then
        if rustup target list --installed 2>/dev/null | grep -qx 'bpfel-unknown-none'; then
            printf '%-26s %-8s %s\n' "rustup:bpfel-unknown-none" "PASS" "target installed"
        else
            printf '%-26s %-8s %s\n' "rustup:bpfel-unknown-none" "MISSING" "run: rustup target add bpfel-unknown-none (Aya also needs nightly + rust-src)"
            missing=1
        fi
    else
        printf '%-26s %-8s %s\n' "rustup:bpfel-unknown-none" "MISSING" "rustup not found in PATH"
        missing=1
    fi

    printf '\n'
    if (( missing != 0 )); then
        printf 'Result: one or more prerequisites are missing (boot --dry-run still works).\n'
        return 1
    fi
    printf 'Result: all host prerequisites are satisfied.\n'
}

cmd_prepare_guest_cmds() {
    cat <<EOF
# === In-guest Alpine Linux setup & Tier 1B port-pair NIC preparation ===
# Interface layout created by '${SCRIPT_NAME} boot':
#   eth0 (${MAC_OOB})  -> OOB management NIC (SSH via 127.0.0.1:2222; DO NOT put in port pair)
#   eth1 (${MAC_DP_A}) -> Data-plane NIC A (Tier 1B)
#   eth2 (${MAC_DP_B}) -> Data-plane NIC B (Tier 1B)

# 1. Verify kernel version (Linux 6.6+ recommended for virtio-net XDP_DRV + XDP_COPY) and BTF/bpffs
uname -r
ls -l /sys/kernel/btf/vmlinux
grep -E 'CONFIG_(BPF_SYSCALL|DEBUG_INFO_BTF|XDP_SOCKETS)=' "/boot/config-\$(uname -r)" 2>/dev/null || zgrep -E 'CONFIG_(BPF_SYSCALL|DEBUG_INFO_BTF|XDP_SOCKETS)=' /proc/config.gz 2>/dev/null || true

# 2. Install guest tooling (ensure the Alpine community repository is enabled for bpftool)
apk update
apk add iproute2 ethtool iputils tcpdump iperf3 bpftool

# 3. Mount bpffs and create ThunderWall pin directories
if ! mountpoint -q /sys/fs/bpf; then
    mount -t bpf bpffs /sys/fs/bpf
fi
mkdir -p ${BPF_PIN_ROOT}/links ${BPF_PIN_ROOT}/maps
ls -ld /sys/fs/bpf ${BPF_PIN_ROOT}

# 4. Identify data-plane NICs by MAC so eth0 (OOB SSH) is never touched
DP_A="\$(grep -il '^${MAC_DP_A}\$' /sys/class/net/*/address | cut -d/ -f5)"
DP_B="\$(grep -il '^${MAC_DP_B}\$' /sys/class/net/*/address | cut -d/ -f5)"
test -n "\$DP_A" && test -n "\$DP_B" && test "\$DP_A" != "\$DP_B"
echo "Data-plane pair: DP_A=\$DP_A DP_B=\$DP_B"

# 5. Bring up port-pair NICs in promiscuous mode and disable incompatible hardware offloads
for iface in "\$DP_A" "\$DP_B"; do
    ip link set dev "\$iface" up promisc on
    # Strict requirement from docs/architecture.md §5.3:
    # Disable rxvlan, rx-vlan-stag-hw-parse, gro, lro, tso before attaching XDP/AF_XDP.
    # On virtio-net, some features may report 'Could not change any device features' if fixed;
    # inspect actual state with 'ethtool -k' immediately afterward.
    ethtool -K "\$iface" rxvlan off rx-vlan-stag-hw-parse off gro off lro off tso off
    ethtool -k "\$iface" | grep -E '^(rx-vlan-offload|rx-vlan-stag-hw-parse|generic-receive-offload|large-receive-offload|tcp-segmentation-offload):'
done

# 6. Confirm equal MTU <= 1500 across the Tier 1B port pair
MTU_A="\$(cat "/sys/class/net/\$DP_A/mtu")"
MTU_B="\$(cat "/sys/class/net/\$DP_B/mtu")"
echo "MTU check: \$DP_A=\$MTU_A \$DP_B=\$MTU_B"
test "\$MTU_A" -eq "\$MTU_B" && test "\$MTU_A" -le 1500

# 7. Confirm virtio-net queue layout (multi-queue enabled when host booted with --net-mode tap)
ethtool -l "\$DP_A"
ethtool -l "\$DP_B"

# 8. Loader & bpftool prog run notes (see docs/qemu-alpine-testing.md §7):
#    - On Debian 13 (trixie) nocloud, install via:
#      apt-get update && apt-get install -y openssh-server ethtool bpftool iputils-ping tcpdump iperf3
#    - aya-ebpf 0.3 emits the legacy 'maps' ELF section rejected by 'bpftool prog load' (libbpf v1.0+);
#      load and pin thunderwall_xdp using an aya Rust loader (verified with aya 0.16).
#    - When calling 'bpftool prog run' with ctx_in, bpf_prog_test_run_xdp does NOT auto-populate
#      xdp_md.data_end: write data.len() as u32 at offset 4, and set ingress_ifindex (offset 12)
#      to a real netdev index (e.g., lo=1, enp0s3=3).
EOF
}

cmd_boot() {
    local image=""
    local dry_run=0
    local ram_mb="$DEFAULT_RAM_MB"
    local cpus="$DEFAULT_CPUS"
    local ssh_port="$DEFAULT_SSH_PORT"
    local queues="$DEFAULT_QUEUES"
    local net_mode="$DEFAULT_NET_MODE"
    local tap_a="$DEFAULT_TAP_A"
    local tap_b="$DEFAULT_TAP_B"
    local disk=""

    while (( $# > 0 )); do
        case "$1" in
            --dry-run)
                dry_run=1
                shift
                ;;
            --ram)
                [[ $# -ge 2 ]] || { echo "Error: --ram requires a value" >&2; exit 2; }
                ram_mb="$2"
                shift 2
                ;;
            --cpus)
                [[ $# -ge 2 ]] || { echo "Error: --cpus requires a value" >&2; exit 2; }
                cpus="$2"
                shift 2
                ;;
            --ssh-port)
                [[ $# -ge 2 ]] || { echo "Error: --ssh-port requires a value" >&2; exit 2; }
                ssh_port="$2"
                shift 2
                ;;
            --queues)
                [[ $# -ge 2 ]] || { echo "Error: --queues requires a value" >&2; exit 2; }
                queues="$2"
                shift 2
                ;;
            --net-mode)
                [[ $# -ge 2 ]] || { echo "Error: --net-mode requires a value" >&2; exit 2; }
                net_mode="$2"
                shift 2
                ;;
            --tap-a)
                [[ $# -ge 2 ]] || { echo "Error: --tap-a requires a value" >&2; exit 2; }
                tap_a="$2"
                shift 2
                ;;
            --tap-b)
                [[ $# -ge 2 ]] || { echo "Error: --tap-b requires a value" >&2; exit 2; }
                tap_b="$2"
                shift 2
                ;;
            --disk)
                [[ $# -ge 2 ]] || { echo "Error: --disk requires a value" >&2; exit 2; }
                disk="$2"
                shift 2
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                echo "Error: unknown option '$1'" >&2
                usage >&2
                exit 2
                ;;
            *)
                if [[ -n "$image" ]]; then
                    echo "Error: unexpected extra positional argument '$1'" >&2
                    usage >&2
                    exit 2
                fi
                image="$1"
                shift
                ;;
        esac
    done

    if [[ -z "$image" ]]; then
        echo "Error: boot requires <alpine-iso-or-qcow2>" >&2
        usage >&2
        exit 2
    fi
    is_pos_int "$ram_mb" || { echo "Error: --ram must be a positive integer (got '$ram_mb')" >&2; exit 2; }
    is_pos_int "$cpus" || { echo "Error: --cpus must be a positive integer (got '$cpus')" >&2; exit 2; }
    is_pos_int "$ssh_port" || { echo "Error: --ssh-port must be a positive integer (got '$ssh_port')" >&2; exit 2; }
    is_pos_int "$queues" || { echo "Error: --queues must be a positive integer (got '$queues')" >&2; exit 2; }
    if (( ssh_port > 65535 )); then
        echo "Error: --ssh-port must be <= 65535 (got '$ssh_port')" >&2
        exit 2
    fi
    if [[ "$net_mode" != "socket" && "$net_mode" != "tap" ]]; then
        echo "Error: --net-mode must be 'socket' or 'tap' (got '$net_mode')" >&2
        exit 2
    fi

    local -a qemu_cmd=(
        qemu-system-x86_64
        -name "thunderwall-alpine-xdp"
        -machine "q35"
        -m "$ram_mb"
        -smp "$cpus"
        -nographic
    )

    if [[ -r /dev/kvm && -w /dev/kvm ]]; then
        qemu_cmd+=(-accel kvm -cpu host)
    else
        echo "Note: /dev/kvm is not readable/writable; falling back to TCG emulation (slow, not for latency/CPU gates)." >&2
        qemu_cmd+=(-accel tcg -cpu qemu64)
    fi

    case "$image" in
        *.iso|*.ISO)
            qemu_cmd+=(-cdrom "$image" -boot d)
            if [[ -n "$disk" ]]; then
                qemu_cmd+=(-drive "file=${disk},if=virtio,format=qcow2")
            fi
            ;;
        *.qcow2|*.QCOW2)
            qemu_cmd+=(-drive "file=${image},if=virtio,format=qcow2")
            ;;
        *.raw|*.img)
            qemu_cmd+=(-drive "file=${image},if=virtio,format=raw")
            ;;
        *)
            echo "Note: unrecognized image extension for '${image}'; assuming qcow2 format." >&2
            qemu_cmd+=(-drive "file=${image},if=virtio,format=qcow2")
            ;;
    esac

    # OOB management NIC (guest eth0): user-mode NAT with SSH forwarded strictly on loopback.
    qemu_cmd+=(
        -netdev "user,id=oob0,hostfwd=tcp:127.0.0.1:${ssh_port}-:22"
        -device "virtio-net-pci,netdev=oob0,mac=${MAC_OOB}"
    )

    # Tier 1B data-plane port pair (guest eth1 = dp0, guest eth2 = dp1).
    if [[ "$net_mode" == "tap" ]]; then
        local vectors
        vectors=$(( queues * 2 + 2 ))
        qemu_cmd+=(
            -netdev "tap,id=dp0,ifname=${tap_a},script=no,downscript=no,queues=${queues}"
            -device "virtio-net-pci,netdev=dp0,mac=${MAC_DP_A},mq=on,vectors=${vectors}"
            -netdev "tap,id=dp1,ifname=${tap_b},script=no,downscript=no,queues=${queues}"
            -device "virtio-net-pci,netdev=dp1,mac=${MAC_DP_B},mq=on,vectors=${vectors}"
        )
    else
        # Rootless UDP socket mode uses single-queue virtio-net-pci because QEMU socket netdevs
        # do not expose multi-queue backends. Use --net-mode tap for multi-queue Tier 1B tests.
        qemu_cmd+=(
            -netdev "socket,id=dp0,udp=${DEFAULT_DP_A_PEER},localaddr=${DEFAULT_DP_A_LOCAL}"
            -device "virtio-net-pci,netdev=dp0,mac=${MAC_DP_A}"
            -netdev "socket,id=dp1,udp=${DEFAULT_DP_B_PEER},localaddr=${DEFAULT_DP_B_LOCAL}"
            -device "virtio-net-pci,netdev=dp1,mac=${MAC_DP_B}"
        )
    fi

    if (( dry_run != 0 )); then
        print_cmd "${qemu_cmd[@]}"
        return 0
    fi

    if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
        echo "Error: qemu-system-x86_64 is not installed (run '${SCRIPT_NAME} check')." >&2
        exit 1
    fi
    if [[ ! -f "$image" ]]; then
        echo "Error: image file not found: ${image}" >&2
        exit 1
    fi
    if [[ -n "$disk" && ! -f "$disk" ]]; then
        echo "Error: disk file not found: ${disk}" >&2
        exit 1
    fi

    exec "${qemu_cmd[@]}"
}

cmd_verify_fail_open() {
    cat <<EOF
# === ThunderWall Phase 1 SIGKILL fail-open & pinned bpffs verification checklist ===
# Gate (docs/architecture.md §9.2):
#   SIGKILL thunderwall -> DEVMAP fail-open activates within 200ms (CLOCK_MONOTONIC),
#   L0 deny entries remain active, and continuous ping across the port pair drops <= 1 packet.

# 1. Preconditions (inside guest, Tier 1B with fail_mode=open, thunderwall running)
#    Confirm bpffs is mounted and pinned link/maps exist:
mountpoint /sys/fs/bpf
ls -l ${BPF_PIN_ROOT}/links ${BPF_PIN_ROOT}/maps
bpftool link show
bpftool map show

# 2. Capture baseline pinned state before SIGKILL
bpftool map dump pinned ${BPF_PIN_ROOT}/maps/BlockFlowMap
bpftool map dump pinned ${BPF_PIN_ROOT}/maps/WorkerStateMap

# 3. Start continuous ping across the Tier 1B port pair (from peer ns-left -> ns-right)
#    Run in a separate terminal (use -i 0.1 for finer resolution around the 200ms window):
ping -i 0.2 -c 50 <peer-ip> | tee /tmp/tw-failopen-ping.log
#    Optionally also send probes to a pre-blocked test flow/prefix in BlockFlowMap or
#    Stage0DenyTrie and confirm they stay dropped after step 4.

# 4. Hard-kill the userspace daemon mid-ping (replace name if binary is thunderwall-engine)
PID="\$(pidof thunderwall || pidof thunderwall-engine)"
test -n "\$PID"
kill -9 "\$PID"

# 5. Assert pinned bpf_link and maps remain active in the kernel (never auto-detached)
bpftool link show
bpftool map show
bpftool map dump pinned ${BPF_PIN_ROOT}/maps/BlockFlowMap
#    Confirm both data-plane interfaces still hold their pinned XDP links under:
#      ${BPF_PIN_ROOT}/links/xdp_<dp_a>
#      ${BPF_PIN_ROOT}/links/xdp_<dp_b>

# 6. Assert ping loss <= 1 packet and blocked flow stayed dropped
grep -E 'packets transmitted|packet loss' /tmp/tw-failopen-ping.log
#    Pass criteria:
#      - <= 1 dropped ping across the SIGKILL transition (DEVMAP fail-open, NOT XDP_PASS)
#      - Previously blocked flow in BlockFlowMap / Stage0DenyTrie / OverrideMap remains dropped
#      - WorkerStateMap heartbeat_ns stops advancing while dead, then resumes on restart

# 7. Restart thunderwall and confirm clean reuse of pinned link/maps (Degraded -> Normal)
#    Verify PID comes up without detaching existing maps and WorkerStateMap.heartbeat_ns advances.
EOF
}

main() {
    if (( $# == 0 )); then
        usage >&2
        exit 2
    fi

    local subcmd="$1"
    shift

    case "$subcmd" in
        check)
            cmd_check "$@"
            ;;
        prepare-guest-cmds)
            cmd_prepare_guest_cmds "$@"
            ;;
        boot)
            cmd_boot "$@"
            ;;
        verify-fail-open)
            cmd_verify_fail_open "$@"
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Error: unknown subcommand '${subcmd}'" >&2
            usage >&2
            exit 2
            ;;
    esac
}

main "$@"
