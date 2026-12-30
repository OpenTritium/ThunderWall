# QEMU + Alpine Dual-NIC XDP Testing Guide

This guide covers host preparation, building `thunderwall-ebpf` (once wired in Phase 1), booting a dual-NIC Alpine Linux VM with [scripts/qemu-alpine-xdp-test.sh](../scripts/qemu-alpine-xdp-test.sh), preparing Tier 1B port-pair NICs, and running the Phase 1 acceptance gates from [docs/architecture.md](architecture.md) §9.2.

> [!NOTE]
> `crates/thunderwall-ebpf/src/main.rs` implements the `thunderwall_xdp` Aya 0.3 program behind `--features bpf` (verified on Debian 13 `trixie` `nocloud` KVM with Linux `6.12.122+deb13-amd64`; see Section 7 below). Default host builds omit `--features bpf`.

## 1. Host Prerequisites

### Arch / CachyOS (Primary)

```bash
sudo pacman -S --needed qemu-base qemu-img clang lld bpf ethtool rustup
# Optional: full QEMU bundle if you want extra devices/firmware
# sudo pacman -S --needed qemu-full

# Add your user to the kvm group (re-login after running)
sudo usermod -aG kvm "$USER"

# eBPF linker and Rust target (Aya eBPF builds also require nightly + rust-src)
cargo install bpf-linker
rustup target add bpfel-unknown-none
rustup toolchain install nightly --component rust-src
```

### Debian / Ubuntu

```bash
sudo apt update
sudo apt install -y qemu-system-x86 qemu-utils clang llvm lld ethtool \
    "linux-tools-$(uname -r)" linux-tools-common
# On newer releases where bpftool is packaged standalone:
# sudo apt install -y bpftool

sudo usermod -aG kvm "$USER"
cargo install bpf-linker
rustup target add bpfel-unknown-none
rustup toolchain install nightly --component rust-src
```

### Verify Host Setup and BTF

```bash
./scripts/qemu-alpine-xdp-test.sh check
ls -l /dev/kvm /sys/kernel/btf/vmlinux
bpftool btf dump file /sys/kernel/btf/vmlinux format c | head -n 5
```

If `/dev/kvm` is missing or not read/write by your user, `qemu-alpine-xdp-test.sh boot` falls back to TCG emulation (functional for smoke tests, not valid for latency, throughput, or CPU gates).

## 2. Building `thunderwall-ebpf` with `bpf-linker`

```bash
cargo +nightly build \
    --manifest-path crates/thunderwall-ebpf/Cargo.toml \
    --features bpf \
    --target bpfel-unknown-none \
    -Z build-std=core \
    --release
```

> [!WARNING]
> `aya-ebpf 0.3` emits the legacy `maps` ELF section, so `bpftool prog load` (libbpf v1.0+) rejects the resulting object. Load and pin it with an `aya` Rust loader (verified with `aya 0.16`).

Verify `bpf-linker` is on `PATH` and matches the host LLVM/Clang major version if you hit bitcode mismatch errors.

## 3. virtio-net vs. Real Hardware Notes

- **QEMU `virtio-net` (Linux 6.6+)**: supports `XDP_DRV` (native XDP hook) and `AF_XDP` `XDP_COPY` in modern kernels (including Alpine `linux-virt` 6.6 LTS+). This makes it suitable for validating eBPF verifier loading, `DEVMAP` Tier 1B forwarding, `bpf_link`/map pinning, `SIGKILL` fail-open, and protocol logic before flashing real hardware.
- **Timing caveat**: virtualized NICs (and especially TCG fallback) cannot faithfully represent physical NIC line-rate throughput, DMA ring behavior, or the `<3%` idle CPU gate. Confirm those gates on physical hardware.
- **Real entry-level hardware (`i226-V`, §5.3)**: keep **all 4 hardware RX queues enabled** with IRQs pinned across cores so L0 XDP executes `DEVMAP` elephant flows concurrently across multiple cores. On non-symmetric-RSS NICs like `i226-V`, run **1 L1 worker thread** polling all 8 XSKs (4 queues × 2 NICs) sharing 1 `XDP_SHARED_UMEM` with 8 independent `FILL`/`COMPLETION` rings — zero cross-core locks and no bidirectional flow-split issues. Multi-core symmetric TPC is reserved for NICs with programmable symmetric Toeplitz RSS keys (`i350` / `X710` / `E810` / `ConnectX-4+`).

## 4. Booting the Dual-NIC Alpine VM

VM interface layout created by `scripts/qemu-alpine-xdp-test.sh boot`:

| Guest NIC | MAC | Role |
| :--- | :--- | :--- |
| `eth0` | `52:54:00:00:00:10` | OOB management NIC (`user` NAT, SSH forward `127.0.0.1:2222 -> 22`) |
| `eth1` | `52:54:00:00:01:01` | Data-plane NIC A (Tier 1B) |
| `eth2` | `52:54:00:00:01:02` | Data-plane NIC B (Tier 1B) |

### Preview Command (No KVM/QEMU Required)

```bash
./scripts/qemu-alpine-xdp-test.sh boot /tmp/alpine-virt.iso --dry-run
```

### Rootless Smoke Boot (`socket` Mode, Default)

```bash
# Download an Alpine virt x86_64 ISO or point to a prepared qcow2 image
./scripts/qemu-alpine-xdp-test.sh boot /path/to/alpine-virt.iso --disk /path/to/alpine.qcow2
```

Default `socket` mode uses single-queue `virtio-net-pci` over loopback UDP sockets so it boots without root privileges. Use `--net-mode tap` below for multi-queue `virtio-net` and real L2 Tier 1B traffic tests.

### Full Tier 1B Port-Pair Topology (`tap` Mode)

Create two isolated host bridges (no IP on the bridges, STP disabled) with peer network namespaces on the same L2 subnet so the **only** path between `ns-left` and `ns-right` passes through the guest's `eth1 <-> eth2` port pair:

```bash
# Left side: ns-left (192.0.2.10/24) <-> br-left <-> tw-dp0 <-> guest eth1
sudo ip netns add ns-left
sudo ip link add veth-l type veth peer name veth-l-br
sudo ip link set veth-l netns ns-left
sudo ip netns exec ns-left ip addr add 192.0.2.10/24 dev veth-l
sudo ip netns exec ns-left ip link set lo up
sudo ip netns exec ns-left ip link set veth-l up

sudo ip link add br-left type bridge stp_state 0
sudo ip link set veth-l-br master br-left
sudo ip tuntap add dev tw-dp0 mode tap user "$USER" multi_queue
sudo ip link set tw-dp0 master br-left
sudo ip link set veth-l-br up
sudo ip link set tw-dp0 up
sudo ip link set br-left up

# Right side: ns-right (192.0.2.20/24) <-> br-right <-> tw-dp1 <-> guest eth2
sudo ip netns add ns-right
sudo ip link add veth-r type veth peer name veth-r-br
sudo ip link set veth-r netns ns-right
sudo ip netns exec ns-right ip addr add 192.0.2.20/24 dev veth-r
sudo ip netns exec ns-right ip link set lo up
sudo ip netns exec ns-right ip link set veth-r up

sudo ip link add br-right type bridge stp_state 0
sudo ip link set veth-r-br master br-right
sudo ip tuntap add dev tw-dp1 mode tap user "$USER" multi_queue
sudo ip link set tw-dp1 master br-right
sudo ip link set veth-r-br up
sudo ip link set tw-dp1 up
sudo ip link set br-right up

# Boot VM with 2-queue virtio-net data-plane NICs
./scripts/qemu-alpine-xdp-test.sh boot /path/to/alpine.qcow2 --net-mode tap --queues 2
```

Connect to the guest over the OOB interface once SSH is running:

```bash
ssh -p 2222 root@127.0.0.1
```

## 5. Prepare Guest NICs

Print the exact in-guest setup commands (also verifies kernel version, BTF, bpffs mount, MAC-matched data-plane NICs, `promisc on`, required `ethtool -K` offload disables, and equal `MTU <= 1500`):

```bash
./scripts/qemu-alpine-xdp-test.sh prepare-guest-cmds
```

Run those commands inside the Alpine VM. Keep `eth0` untouched so SSH over `127.0.0.1:2222` stays isolated from the Tier 1B port pair.

## 6. Phase 1 Acceptance Gates (`docs/architecture.md` §9.2)

1. **Elephant-flow bypass rate >90% & zero-copy `DEVMAP` forwarding**:
   - Run sustained TCP/UDP traffic between `ns-left` and `ns-right` (e.g., `iperf3`) while ThunderWall is active in Tier 1B.
   - Verify established flows appear in `/sys/fs/bpf/thunderwall/maps/ALLOW_FLOW_MAP`, packet/byte counters increment in `/sys/fs/bpf/thunderwall/maps/FLOW_STATS_MAP`, and L1 XSK delivery drops to control/new-flow packets only.
2. **Idle CPU <3%**:
   - Measure steady-state process CPU with no traffic (validate definitively on bare-metal hardware, not TCG).
3. **`SIGKILL` fail-open survival (≤1 dropped ping, L0 denies retained)**:
   - Print and execute the full checklist:
     ```bash
     ./scripts/qemu-alpine-xdp-test.sh verify-fail-open
     ```
   - Trigger `ping -i 0.2 -c 50 192.0.2.20` from `ns-left`, kill the daemon with `kill -9`, and confirm:
     - `DEVMAP` fail-open activates within 200ms (never `XDP_PASS` in Tier 1B).
     - `≤1` ping packet is dropped.
     - Pinned `bpf_link`s and maps under `/sys/fs/bpf/thunderwall/` remain intact via `bpftool link show` and `bpftool map show`.
     - Existing `BLOCK_FLOW_MAP` / `STAGE0_DENY_V4` / `OVERRIDE_FLOW_MAP` / `OVERRIDE_IPV4_MAP` denies continue dropping traffic.
4. **Forged `SYN`/`FIN` flood & `ReasmSlab` 4,096-block pressure test**:
   - Inject forged `SYN`/`FIN` packets against an established `ALLOW_FLOW_MAP` flow and verify they are rate-limited to L1 without tearing down the flow or evicting `BLOCK_FLOW_MAP` entries.
   - Saturate `ReasmSlab` up to 4,096 blocks and verify no false `Degraded` transition occurs and process RSS stays flat.

## 7. Verified Debian 13 (`trixie`) `nocloud` KVM Workflow

Commit `213dfbf` verified `thunderwall-ebpf` end-to-end inside a **Debian 13 (`trixie`) `nocloud` qcow2** KVM VM (bootable directly via `./scripts/qemu-alpine-xdp-test.sh boot /path/to/debian-13-nocloud-amd64.qcow2`).

- **Why Debian 13 `nocloud` beats Kali / full ISOs**: it is a minimal headless qcow2 cloud image with no installer step, desktop, or pentest bloat, boots straight to a root serial console under KVM, and ships Linux `6.12.122+deb13-amd64` with BTF and `AF_XDP` support out of the box.
- **In-guest packages**:
  ```bash
  apt-get update && apt-get install -y openssh-server ethtool bpftool iputils-ping tcpdump iperf3
  ```
- **Kernel BTF / `XDP_SOCKETS` check**:
  ```bash
  uname -r   # verified on 6.12.122+deb13-amd64
  ls -l /sys/kernel/btf/vmlinux
  grep -E 'CONFIG_(BPF_SYSCALL|DEBUG_INFO_BTF|XDP_SOCKETS)=' "/boot/config-$(uname -r)"
  ```
- **`aya 0.16` loader requirement**: `aya-ebpf 0.3` emits the legacy `maps` ELF section, so `bpftool prog load` (libbpf v1.0+) rejects the ELF. Load and pin `thunderwall_xdp` via an **`aya 0.16`** Rust loader (verified verifier PASS: `xlated 14672B`, `jited 8794B`, `XDP_DRV` attach + bpffs pin survival across `SIGABRT` `rc=134`).
- **`bpftool prog run` `ctx_in` gotcha**: When supplying `ctx_in`, Linux `bpf_prog_test_run_xdp` does **not** auto-populate `xdp_md.data_end`. Write `data.len() as u32` at byte offset `4`, and set `ingress_ifindex` (offset `12`) to a real netdev index on the guest kernel (e.g., `lo=1`, `enp0s3=3`). All **15/15** `bpftool prog run` cases passed with this context layout.
