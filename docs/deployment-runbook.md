# ThunderWall 部署与运维手册

> [!NOTE]
> **版本与验证边界**：当前 `main` 已通过 **Waves 1–19** 验证（含 Debian 13 Linux `6.12.122+deb13-amd64` KVM 端到端测试：Wave 10 9/9、Wave 11 生命周期 3/3、Wave 12 6/6、Wave 13 4/4、Wave 14 `TRACK2_WAVE14_ALL_PASS`、Wave 15 `TRACK2_WAVE15_ALL_PASS`、Wave 16 5/5 `TRACK2_WAVE16_ALL_PASS`、Wave 17 3/3 `TRACK2_WAVE17_ALL_PASS`、Wave 18 4/4 `TRACK2_WAVE18_ALL_PASS` 与 Wave 19 3/3 `TRACK2_WAVE19_ALL_PASS`）。`deploy/docker/Dockerfile --target runtime-prebuilt` 亦在 Wave 11（`eaa4800`）通过本地 rootless Docker 冒烟构建（镜像 `103591799` 字节，约 `98.8 MiB`，并验证二进制拒收非法 `--xdp-mode`）。

---

## 1. 部署形态选型（优先推荐 PVE 等独立虚拟化主机）

> [!IMPORTANT]
> **生产首选推荐**：优先将 ThunderWall 部署在 **Proxmox VE (PVE) 等独立虚拟化主机**上的**专用 Debian 13 Linux VM**（双口 PCIe 网卡直通或独立无 IP `vmbr` 透传桥）中，而不是直接与业务容器混部在通用容器宿主机上。
> - **内核与故障域隔离**：eBPF XDP、`bpffs` pin 与 `IFF_PROMISC` 仅影响网关 VM 本身，避免宿主机内核升级或容器编排变更波及转发面。
> - **确定性延迟与核绑定**：为 VM 分配独立 `host` CPU 并通过 `--cpu` 固定 L1 worker，减少通用业务容器抢占与软中断抖动。
> - **干净的 L2 透明桥接拓扑**：独立直通 NIC 或无 IP `vmbr`（关闭 STP）不会干扰宿主机默认路由与业务容器网络栈。
> - **快照与快速回滚**：内核、规则与二进制升级前可对网关 VM 做快照，出问题可秒级回退。

| 部署形态 | 适用场景 | 推荐度 | 关键约束与取舍 |
| :--- | :--- | :--- | :--- |
| **PVE 独立 Debian 13 VM**（PCIe 直通 / 独立无 IP `vmbr`） | 生产边界网关、SMB / 园区出口透明串接（Tier 1B） | **首选推荐** | 故障域隔离、拓扑干净、可做 VM 快照与确定性 vCPU 绑核；若采用 Docker 打包，仍强烈建议运行在此类专用 VM 内 |
| **独立轻量网关主机 + Docker / Compose** | 边缘工控机（如 N100/i226-V）快速交付或 CI/打包流程 | **次选可用** | 宿主机仍须专用且挂载 `bpffs`；使用最小 capabilities，禁止 `privileged: true` 与业务容器混部 |
| **与业务容器混部的通用 Docker 宿主机** | 不建议生产使用 | **不推荐** | 共享宿主机内核、共享网络命名空间（`network_mode: host`），`XDP_DRV` / `IFF_PROMISC` 变更可能影响业务流量 |
| **Docker Desktop（macOS / Windows）** | 仅可做非数据面源码编译 | **不支持** | 无法接管宿主机物理网卡执行内联 XDP 转发与过滤 |

---

## 2. PVE 独立 VM 部署步骤

### 2.1 VM 规格与网卡拓扑

- **操作系统**：Debian 13（`trixie`，Linux 6.12 LTS 内核，自带完整 BTF 与 `AF_XDP` 支持）。
- **机型与 CPU**：`Machine = q35`，`CPU = host`，至少 **2 vCPU**（Core 0 承载控制面/RPC，Core 1 绑定 L1 数据面 worker；按硬件队列与业务规模扩展）。
- **网卡分配（至少 3 口）**：
  - `eth0`：独立 OOB 管理口（SSH 与外部管理流量，不加入数据面端口对）。
  - `eth1` / `eth2`：Tier 1B 透明端口对，**首选 PCIe 网卡直通（VFIO）**；无直通条件时接入两个**独立、无 IP、宿主机侧关闭 STP（`stp_state 0`）**的 `vmbr` 透传桥，确保两网段唯一 L2 通路经过 `eth1 <-> eth2`。

### 2.2 客体内核、网卡卸载与 `bpffs` 准备

```bash
# 1. 检查内核、BTF 与 XDP_SOCKETS
uname -r
ls -l /sys/kernel/btf/vmlinux
grep -E 'CONFIG_(BPF_SYSCALL|DEBUG_INFO_BTF|XDP_SOCKETS)=' "/boot/config-$(uname -r)"

# 2. 关闭数据面 NIC 硬件卸载（以 eth1/eth2 为例，且保证双口 MTU 一致且 <= 1500）
sudo ethtool -K eth1 gro off lro off tso off gso off rxvlan off txvlan off
sudo ethtool -K eth2 gro off lro off tso off gso off rxvlan off txvlan off
ip link show eth1 | grep -i mtu
ip link show eth2 | grep -i mtu

# 3. 挂载 bpffs 并写入 /etc/fstab 持久化
sudo mount -t bpf bpffs /sys/fs/bpf
echo 'bpffs /sys/fs/bpf bpf defaults 0 0' | sudo tee -a /etc/fstab
```

### 2.3 目录布局与原子热更新约定

| 路径 | 权限与用途 |
| :--- | :--- |
| `/usr/local/bin/thunderwall-loader` | 数据面加载器（含 `--features rpc`） |
| `/usr/lib/thunderwall/thunderwall-ebpf` | `thunderwall-ebpf`（`bpfel-unknown-none`，`--features bpf`）ELF |
| `/etc/thunderwall/` | `--watch-dir` 目录，包含 `rules.conf`、`ip_tag_v4.list`、`stage0_deny.list` |
| `/run/thunderwall/` | 运行时目录，存放权限为 `0o600` 的 ConnectRPC Unix Domain Socket `control.sock` |
| `/sys/fs/bpf/thunderwall/` | Pinned `bpf_link`s（`links/xdp_<ifname>`）与全部 23 张 eBPF Maps（`maps/<MAP_NAME>`，热重启原地校验复用） |

文件格式（源自 `crates/thunderwall-loader/src/file_reload.rs`）：
- `rules.conf`：支持注释 `#`、`@evict_existing true|false`，规则行格式为 `<priority:u32> <id> <allow|drop|shadow> <enforce|shadow> <protos> <ports> [cel_expr...]`。
- `ip_tag_v4.list`：每行 `<ipv4>`（默认 tag `1`）或 `<ipv4> <tag:u32>`（非零）。
- `stage0_deny.list`：每行一个 IPv4/IPv6 CIDR（主机位自动掩码清零）。
- **原子更新规则**：`DirSnapshot` 忽略隐藏文件与 `*.tmp` 后缀，更新时**必须先写临时文件再 `mv` 覆盖**，避免读到半写文件：

```bash
sudo install -d -m 0750 /etc/thunderwall /run/thunderwall /usr/lib/thunderwall
sudo tee /etc/thunderwall/rules.conf.tmp >/dev/null <<'EOF'
@evict_existing true
10 deny-ssh drop enforce tcp 22
EOF
sudo mv /etc/thunderwall/rules.conf.tmp /etc/thunderwall/rules.conf
```

### 2.4 `systemd` 服务单元

将敏感 token 放入 `/etc/thunderwall.env`（权限 `0600`），不要直接写进 unit 文件：

```bash
sudo install -m 0600 /dev/null /etc/thunderwall.env
sudo tee /etc/thunderwall.env >/dev/null <<'EOF'
TW_ADMIN_TOKEN=<replace-with-strong-admin-token>
TW_RO_TOKEN=<replace-with-strong-readonly-token>
EOF
```

`/etc/systemd/system/thunderwall.service`：

```ini
[Unit]
Description=ThunderWall L0/L1 Data Plane Engine
After=network-online.target sys-fs-bpf.mount
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/thunderwall.env
ExecStart=/usr/local/bin/thunderwall-loader \
    --bpf-obj /usr/lib/thunderwall/thunderwall-ebpf \
    --iface-a eth1 \
    --iface-b eth2 \
    --cpu 1 \
    --xdp-mode drv \
    --watch-dir /etc/thunderwall \
    --rpc-uds /run/thunderwall/control.sock \
    --token-admin ${TW_ADMIN_TOKEN} \
    --token-readonly ${TW_RO_TOKEN}
KillSignal=SIGTERM
TimeoutStopSec=5s
LimitMEMLOCK=infinity
AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=true
Restart=on-failure
RestartSec=2s

[Install]
WantedBy=multi-user.target
```

> [!NOTE]
> `--xdp-mode drv|skb`、`SIGTERM`/`SIGINT` 优雅停止（`STOP reason=signal`）与原地 `bpf_link_update` 热替换均已在 `eaa4800` 实现并通过 Debian 13 KVM 验证。原地热替换会保留现有 link 的挂载模式；如需在 `drv` 与 `skb` 之间切换，必须先删除旧的 `/sys/fs/bpf/thunderwall/links/xdp_<ifname>`。
>
> **Wave 13 新增运行参数**：
> - `--queues <1..=32>` / `--cpus <list>`（与 `--cpu` 互斥）：启用多队列对称 RSS TPC worker，每队列独占 `UmemRegion`/`FramePool`/`(sock_a, sock_b)`。
> - `--frag-worker`：启用独立 `tw-frag` 线程收敛跨队列 IP 分片（受 Linux `net/xdp/xsk.c:xsk_rcv_check` 要求 `(dev, queue_id)` 匹配约束，不在内核将多队列分片重定向到同一 `XSKMAP` 槽位）。
> - `--send-rst`：对策略阻断的 TCP 流主动注入双向 `TCP RST|ACK` 帧（同样支持 Tier 1A `--span --send-rst`；RPC `UpsertFlowOverride(send_rst=true)` 无需此参数，且拒收 `send_rst && bypass`）。
> - `--no-eager-tls`：关闭默认开启的空策略 TLS/QUIC 指纹预采集，以节省空策略场景的首次握手解析开销（关闭后空策略存量流无法按 SNI/JA4 回溯驱逐）。
>
> **Wave 19 新增运维参数（`--features rpc`）**：
> - **Prometheus 指标**：`--metrics-bind <addr>`（默认仅允许 loopback，非 loopback 须显式加 `--unsafe-allow-metrics-non-loopback`），暴露 `GET /metrics`（Prometheus `0.0.4` 文本格式）与 `GET /healthz`（非 GET 返 `405`，其余返 `404`；头上限 `8 KiB`、超时 `5s`、并发 `32`）。
> - **mTLS 与证书热轮换**：`--rpc-tls-cert <pem> --rpc-tls-key <pem>`（可选 `--rpc-tls-client-ca <pem>` 启用双向 mTLS，须与 `--rpc-bind` 联用）及 `--rpc-tls-reload-ms <ms>`（默认 `1000`）。支持定时检测内容指纹变更及发送 **`SIGHUP`** 立即触发原子热重载；PEM 损坏或校验失败时保留 LKG 凭证且不中断存量已建立的 HTTP/2 流。
> - **反向出站穿 NAT 纳管**：`--reverse-connect <host:port>`、`--reverse-agent-id <id>`（默认 `thunderwall-edge`）、`--reverse-tls-ca <pem>`、`--reverse-tls-sni <name>`、可选 `--reverse-tls-cert`/`--reverse-tls-key`（双向 mTLS）。默认拒绝非 loopback 明文反向隧道（须显式传 `--unsafe-allow-plaintext-reverse`）；断线按 `250ms -> 5s` 退避重连，拨号前热重载客户端 TLS 凭证。
>
> **Wave 18 Tier C 旁路启发式参数（独立进程 `thunderwall-l2`）**：
> - 在原有自动升级封禁与 Webhook 桥接（`--webhook-bind`）基础上，新增 `--heuristics`（命中跨流启发式自动调 `UpsertFlowOverride` 写入 L0 TTL 封禁，受 `IpAllowlist` 与冷却期保护）与 `--heuristics-shadow`（仅打印 `L2_HEURISTIC_ALERT ... action=shadow`，不写 `OVERRIDE_*`）。覆盖慢速 DNS 隧道（`Hll64` + `NXDOMAIN` 客户端归因）、`Hysteria2` UDP 高端口跳跃（`ExactSet32`）、`PT` 多对端扇出、`VLESS`/`MTProto` 与 `Stratum` 启发式。

启用服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now thunderwall.service
```

---

## 3. Docker / Docker Compose 部署与滚动升级

即便使用容器打包，也强烈建议将容器运行在**专用网关主机或 PVE Debian 13 VM** 上。

### 3.1 宿主机前置条件

```bash
sudo mount -t bpf bpffs /sys/fs/bpf
sudo ethtool -K eth1 gro off lro off tso off gso off rxvlan off txvlan off
sudo ethtool -K eth2 gro off lro off tso off gso off rxvlan off txvlan off
sudo mkdir -p /etc/thunderwall /run/thunderwall
```

### 3.2 构建与启动

镜像定义位于 [deploy/docker/Dockerfile](../deploy/docker/Dockerfile)，Compose 配置位于 [deploy/docker/docker-compose.yml](../deploy/docker/docker-compose.yml)：

```bash
# 方式 A（默认推荐）：宿主机预编译后快速打包（--target runtime-prebuilt）
cargo +nightly build --manifest-path crates/thunderwall-ebpf/Cargo.toml \
    --features bpf --target bpfel-unknown-none -Z build-std=core --release
cargo +nightly build --manifest-path crates/thunderwall-loader/Cargo.toml \
    --features rpc --release
docker build -f deploy/docker/Dockerfile -t thunderwall:latest .

# 方式 B：容器内全量编译（--target runtime，可选 RUST_NIGHTLY / BPF_LINKER_VERSION）
docker build -f deploy/docker/Dockerfile --target runtime -t thunderwall:latest .

# 启动
TW_IFACE_A=eth1 TW_IFACE_B=eth2 TW_CPU=1 TW_XDP_MODE=drv \
TW_ADMIN_TOKEN='<admin-token>' TW_RO_TOKEN='<ro-token>' \
docker compose -f deploy/docker/docker-compose.yml up -d
```

### 3.3 最小权限清单（禁止 `privileged: true`）

| 权限 / 资源 | 用途 |
| :--- | :--- |
| `CAP_BPF` | 加载 eBPF 程序、创建/读写 Maps、pin/update `bpf_link` |
| `CAP_PERFMON` | verifier 加载与内核性能/RingBuf 相关辅助调用 |
| `CAP_NET_ADMIN` | 挂载 XDP、`IFF_PROMISC` 开关与 `AF_XDP` 配置 |
| `CAP_NET_RAW` | 绑定 `AF_XDP` 套接字 |
| `ulimits.memlock: -1` | 锁定 `UMEM` 与 eBPF Maps 内存页 |
| `/sys/fs/bpf:rshared` | 持久化 pinned `bpf_link`s（`links/xdp_<ifname>`）与全部 23 张 eBPF Maps（`maps/<MAP_NAME>`） |

外部控制面 / 遥测 sidecar 应与数据面**权限分离**：`cap_drop: [ALL]`、`read_only: true`、`security_opt: [no-new-privileges:true]`，仅挂载 `/run/thunderwall` 与 `/etc/thunderwall`（完整注释模板见 `deploy/docker/docker-compose.yml`）。

### 3.4 滚动升级序列（Zero-Detach 热替换）

1. **构建新镜像**（`thunderwall:<new-tag>`）。
2. **向旧容器发送 `SIGTERM` 优雅停止**（Compose `stop_grace_period: 5s` 匹配 `STOPSIGNAL SIGTERM`）：
   - 进程关闭 RPC、打印退出摘要并保留 pinned `bpf_link` 与 Maps（未传 `--unpin-on-exit` 时）。
   - 空窗期间 L0 `WORKER_STATE_MAP` 心跳超时（>200ms），内核自动按 `default_fail_mode` 走 `DEVMAP`（`open`）或 `XDP_DROP`（`closed`），**Tier 1B 绝不返回 `XDP_PASS`**，且 `BLOCK_FLOW_MAP` / `OVERRIDE_*` / `STAGE0_DENY_*` 持续生效。
3. **启动新容器**：新进程通过 `EbpfLoader::map_pin_path` 校验并原地复用 23 张 pinned maps（打印 `BPF_MAPS dir=/sys/fs/bpf/thunderwall/maps pinned=23 reused=23 created=0`），从内核 map 重建 `OverrideTracker` 与 `GLOBAL_CFG`（保留 `ALLOW_FLOW_MAP`、`BLOCK_FLOW_MAP`、`OVERRIDE_*`、`STAGE0_DENY_*`、`IP_TAG_V4_MAP` 及 `CFG_FLAG_RATE_LIMIT_ACTIVE`），再通过 `bpf_link_update` 原地原子替换已 pin 的 `xdp_<ifname>` link（打印 `XDP_LINK iface=<if> action=replaced pin=<path>`），无 `EBUSY`、无摘挂瞬断、存量流零回踢。
4. **模式切换例外**：在 `drv` 与 `skb` 之间切换 `--xdp-mode` 时，**必须先删除旧的 `/sys/fs/bpf/thunderwall/links/xdp_<ifname>`**，再启动新模式进程。

> [!WARNING]
> **`--xdp-mode skb` 仅作回退**：通用（generic/SKB）XDP 在内核分配 `sk_buff` 后执行，吞吐与延迟显著劣于 `XDP_DRV`，仅适用于无原生 `XDP_DRV` 驱动或调试环境，不应作为生产线速默认模式。

---

## 4. 运维核查与故障恢复

### 4.1 关键日志标记

| 日志标记 | 含义 | 状态 |
| :--- | :--- | :--- |
| `BPF_MAPS dir=<path> pinned=23 reused=<n> created=<m>` | 23 张 `thunderwall-ebpf` maps 的 `bpffs` pinning 创建/复用统计（热重启应为 `reused=23 created=0`） | 已在 Wave 12 实现并 KVM 验证 |
| `XDP_LINK iface=<if> action=attached mode=<Driver\|Skb> pin=<path>` / `XDP_LINK iface=<if> action=replaced pin=<path>` | XDP `bpf_link` 首次挂载或 `bpf_link_update` 原地原子替换 | 已在 `eaa4800` 实现并 KVM 验证 |
| `PROMISC iface=<if> enabled=<bool> already=<bool>` | `PromiscGuard` 自动开启网卡混杂模式 | 已在 `9da568d` 实现 |
| `CPU_PIN worker=<w> cpu=<n>`（单队列兼容 `CPU_PIN cpu=<n>`） | L1 / 分片 worker 线程绑定核（在 Core 0 `tw-core0-rpc` 启动后执行） | 已在 Wave 10/13 实现并 KVM 验证 |
| `FRAG_WORKER worker=<w> status=ready` | `--frag-worker` 独立跨队列分片收敛线程就绪 | 已在 Wave 13 实现并 2 队列 `veth` KVM 验证 |
| `EVICT_PROG mode=bpf_syscall` | `BPF_PROG_TYPE_SYSCALL`（`BPF_F_SLEEPABLE`）内核原子驱逐辅助程序加载成功（失败回退用户态并打 `WARN`） | 已在 Wave 13 实现并 KVM 验证 |
| `RST_INJECT sent=<n> reason=<override\|policy>` | 主动发送双方向校验和合法的 `TCP RST|ACK` 帧 | 已在 Wave 13 实现并 KVM 验证 |
| `RPC_READY addr=unix:///run/thunderwall/control.sock` | ConnectRPC UDS（`0o600`）或 HTTP/HTTPS 监听就绪（mTLS 时为 `addr=https://<bind>`） | 已在 `9da568d` 实现（HTTPS/mTLS 在 Wave 19 KVM 验证） |
| `METRICS_READY addr=http://<bind>` | Prometheus `/metrics` 与 `/healthz` 监听就绪 | 已在 Wave 19 实现并 KVM 验证 |
| `TLS_RELOAD generation=<n> mtls=<bool>` | 服务端 TLS/mTLS 凭证原子热轮换成功（失败时打 `WARN TLS_RELOAD ... keeping LKG` 且不断存量流） | 已在 Wave 19 实现并 KVM 验证 |
| `REVERSE_READY addr=<addr> agent=<id> tls=<bool>` | 反向出站 ConnectRPC 纳管任务已启动 | 已在 Wave 19 实现并 KVM 验证 |
| `REVERSE_TUNNEL state=<connected\|disconnected> agent=<id> addr=<addr>` | 反向出站隧道连接状态迁移（重连失败时打 `WARN REVERSE_TUNNEL ... retry_ms=<n>`） | 已在 Wave 19 实现并 KVM 验证 |
| `L2_HEURISTIC_ALERT ... action=<escalate\|shadow>` | `thunderwall-l2` 跨流启发式命中（`--heuristics-shadow` 仅告警不写 `OVERRIDE_*`） | 已在 Wave 18 实现并 KVM 验证 |
| `WATCH_POLICY rules=<n> evict=<bool> evicted=<m>` | `--watch-dir` 原子热加载 `rules.conf` 成功 | 已在 `9da568d` 实现 |
| `WATCH_DATASET kind=<IpTagV4\|Stage0DenyCidr> upserts=... deletes=...` | `--watch-dir` 增量更新 Stage 0 map 成功 | 已在 `9da568d` 实现（`stage0_deny.list` 已在 Wave 12 KVM 实测） |
| `RPC_DATASET kind=<...> replace_all=<bool> upserts=... deletes=...` | ConnectRPC `PatchDataSet` 增量或零盲区全量替换成功 | 已在 Wave 12 支持 `replace_all=true` 并 KVM 验证 |
| `L1_FRAG status=reassembled_forward len=<n> frags=<k> dir=<dir> verdict=<v>` | 重组分片按出口 MTU 重分片并原子批量入队 TX（`>1522B` 亦支持） | 已在 Wave 12 实现并 KVM 验证 |
| `WARN WATCH_RELOAD ... keeping LKG policy` | 非法配置被拒绝，已保留 LKG 策略/集合 | 已在 `9da568d` 实现 |
| `RPC_OVERRIDE_REAP count=<n> mask=0x<hex>` | `OverrideTracker` 回收过期急刹并更新/清零 `override_active_mask`（热重启后可回收重建条目） | 已在 `9da568d` 实现（跨重启回收已在 Wave 12 KVM 验证） |
| `STOP reason=<signal\|timeout> rx=<n> tx=<n> drop=<n> arp=<n>` | 正常退出统计摘要；`reason=signal` 为 `SIGTERM`/`SIGINT` 优雅停止标记 | 已在 `eaa4800` 实现并 KVM 验证 |

### 4.2 内核与 Map 状态检查

```bash
# 查看已加载的 XDP 程序与 pinned link
sudo bpftool prog show | grep -A3 thunderwall
sudo bpftool link show

# 查看 worker 心跳与过载状态（heartbeat_ns 对齐 CLOCK_MONOTONIC）
sudo bpftool map dump pinned /sys/fs/bpf/thunderwall/maps/WORKER_STATE_MAP

# 查看全局配置（override_active_mask / default_fail_mode / ifindex_a / ifindex_b / l2_flags）
sudo bpftool map dump pinned /sys/fs/bpf/thunderwall/maps/GLOBAL_CFG
```

> [!WARNING]
> `aya-ebpf 0.3` 产出旧式 `maps` ELF 段，`bpftool prog load`（libbpf v1.0+）会拒绝加载。加载与 pin 必须通过 `thunderwall-loader`（`aya 0.16`）。

### 4.3 紧急清理 Pin 与 LKG 回滚

- **紧急清理 pinned link 与 maps（仅在确认需要彻底摘除 XDP、切换 `drv <-> skb`，或重置不兼容 pinned map 时执行；启动参数 `--unpin-on-exit` 退出时会自动清理全部 2 个 links 与 23 张 maps）**：
  ```bash
  sudo rm -f /sys/fs/bpf/thunderwall/links/xdp_eth1 /sys/fs/bpf/thunderwall/links/xdp_eth2
  # 如需同时清除全部 23 张 pinned maps（会丢弃存量 flow/override/stage0 状态）：
  sudo rm -f /sys/fs/bpf/thunderwall/maps/*
  ```
  > 删除最后一个引用该 `bpf_link` 的 pin 文件后，内核会立即卸载对应网卡上的 XDP 程序并终止 L0 过滤/保底；若仅需恢复异常的 `IFF_PROMISC`，可执行 `sudo ip link set eth1 promisc off && sudo ip link set eth2 promisc off`。
- **LKG 回滚行为**：
  - `rules.conf` 解析/CEL 编译失败，或文件被意外删除时，`DirReloader` 打印 `WARN WATCH_RELOAD` 并**保持当前 LKG 策略不变**。
  - `ip_tag_v4.list` 与 `stage0_deny.list` 解析失败时保持 LKG 条目；文件被明确删除时会增量清空对应 Stage 0 条目。
