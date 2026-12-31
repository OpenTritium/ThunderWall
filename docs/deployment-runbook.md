# ThunderWall 部署与运维手册

ThunderWall 仅支持 Linux。本文档说明 PVE 独立 VM 和 Docker Compose 部署步骤、运行参数、关键日志标记，以及 Debian 13 KVM 验证注意事项。架构设计与能力边界见 [architecture.md](architecture.md)。

---

## 1. 部署形态选型（优先推荐 PVE 等独立虚拟化主机）

> [!IMPORTANT]
> **生产首选推荐**：优先将 ThunderWall 部署在 **Proxmox VE (PVE) 等独立虚拟化主机**上的**专用 Debian 13 Linux VM**（双口 PCIe 网卡直通或独立无 IP `vmbr` 透传桥）中，避免与业务容器混部在通用容器宿主机上。
> - **内核与故障域隔离**：eBPF XDP、`bpffs` pin 与 `IFF_PROMISC` 仅影响网关 VM 本身。
> - **确定性延迟与核绑定**：为 VM 分配独立 `host` CPU 并通过 `--cpu`/`--cpus` 固定 L1 worker，减少抢占与软中断抖动。
> - **干净的 L2 透明桥接拓扑**：独立直通 NIC 或无 IP `vmbr`（关闭 STP）不会干扰宿主机默认路由。
> - **快照与快速回滚**：升级前可对网关 VM 打快照，异常时秒级回退。

| 部署形态 | 适用场景 | 推荐度 | 关键约束与取舍 |
| :--- | :--- | :--- | :--- |
| **PVE 独立 Debian 13 VM**（PCIe 直通 / 独立无 IP `vmbr`） | 生产边界网关、SMB / 园区出口透明串接（Tier 1B） | **首选推荐** | 故障域隔离、拓扑干净、支持快照与确定性 vCPU 绑核 |
| **独立轻量网关主机 + Docker / Compose** | 边缘工控机（如 N100/`i226-V`）快速交付或 CI 打包 | **次选可用** | 宿主机须专用且挂载 `bpffs`；使用最小 capabilities，禁止 `privileged: true` |
| **与业务容器混部的通用 Docker 宿主机** | 不建议生产使用 | **不推荐** | 共享宿主机内核与网络命名空间，`XDP_DRV` / `IFF_PROMISC` 可能影响业务流量 |
| **Docker Desktop（macOS / Windows）** | 可在 Linux 构建容器中生成 Linux 产物 | **不支持部署** | 无法接管宿主机物理网卡执行内联 XDP 转发与过滤 |

---

## 2. PVE 独立 VM 部署步骤

### 2.1 VM 规格与网卡拓扑

- **操作系统**：Debian 13（`trixie`，Linux 6.12 LTS 内核，自带完整 BTF 与 `AF_XDP` 支持）。
- **机型与 CPU**：`Machine = q35`，`CPU = host`，至少 **2 vCPU**（Core 0 承载控制面/RPC，Core 1 绑定 L1 worker；按硬件队列扩展）。
- **x86 指令集**要求虚拟机至少暴露 `x86-64-v2`。同一份用户态二进制会根据来宾系统实际可用的 AVX2 能力选择校验和实现。
  仅支持 v2 的虚拟机走通用路径。跨主机迁移时应保持来宾可见的 CPU 特性一致。
- **网卡分配（至少 3 口）**：
  - `eth0`：独立 OOB 管理口（SSH 与管理流量，不加入数据面端口对）。
  - `eth1` / `eth2`：Tier 1B 透明端口对，**首选 PCIe 直通（VFIO）**；否则接入两个**独立、无 IP、关闭 STP（`stp_state 0`）**的 `vmbr` 透传桥。

### 2.2 客体内核、网卡卸载与 `bpffs` 准备

```bash
uname -r
ls -l /sys/kernel/btf/vmlinux
grep -E 'CONFIG_(BPF_SYSCALL|DEBUG_INFO_BTF|XDP_SOCKETS)=' "/boot/config-$(uname -r)"

# 关闭数据面 NIC 硬件卸载（含 rx-vlan-filter），且保证双口 MTU 一致且 <= 1500
sudo ethtool -K eth1 gro off lro off tso off gso off rxvlan off txvlan off rx-vlan-filter off
sudo ethtool -K eth2 gro off lro off tso off gso off rxvlan off txvlan off rx-vlan-filter off
# 可选：若不需要 802.3x pause frame，可关闭以防跨口背压传染
# sudo ethtool -A eth1 rx off tx off
# sudo ethtool -A eth2 rx off tx off
ip link show eth1 | grep -i mtu
ip link show eth2 | grep -i mtu

# 挂载 bpffs 并持久化
sudo mount -t bpf bpffs /sys/fs/bpf
echo 'bpffs /sys/fs/bpf bpf defaults 0 0' | sudo tee -a /etc/fstab
```

### 2.3 目录布局与原子热更新约定

| 路径 | 权限与用途 |
| :--- | :--- |
| `/usr/local/bin/thunderwall-loader` | 数据面加载器（推荐 `--features rpc,wasm-aot`，无 Cranelift/wat） |
| `/usr/lib/thunderwall/thunderwall-ebpf` | `thunderwall-ebpf`（`bpfel-unknown-none`，`--features bpf`）ELF |
| `/etc/thunderwall/` | `--watch-dir` 目录，包含 `rules.conf`、`ip_tag_v4.list`、`stage0_deny.list` |
| `/var/lib/thunderwall/lkg/` | 可选 `--lkg-dir` 持久化目录，原子保存 `policy.lkg` 与 `datasets.lkg` 供冷启动恢复 |
| `/run/thunderwall/` | 运行时目录，存放 `0o600` ConnectRPC Unix Domain Socket `control.sock` |
| `/sys/fs/bpf/thunderwall/` | Pinned `bpf_link`s（`links/xdp_<ifname>`）与全部已注册的 eBPF maps（`maps/<MAP_NAME>`） |
文件格式和发布过程见 [DirReloader](../crates/thunderwall-loader/src/file_reload.rs) 与[检测快照和发布回执](snapshot-publication.md)。
文件格式（源自 `crates/thunderwall-loader/src/file_reload.rs`）：
- 启用 `--watch-dir` 后，文件负责规则发布。它与 `--reverse-connect` 互斥，可以同时使用本地 `--rpc-uds` 或 `--rpc-bind`。RPC 规则预览仍可用，提交规则会返回 `FAILED_PRECONDITION`。避免用文件和 RPC 同时管理同一张 Stage 0 表。
- 配置 `--lkg-dir` 后，规则与实时数据集分别写入 `policy.lkg` 和 `datasets.lkg`。单文件通过临时文件、同步和重命名发布。两个文件可能来自不同时间。CLI 与目录策略优先于冷启动的策略文件。
- **MTU 一致性前置校验**：启动时通过 `SIOCGIFMTU` 强制校验 `NIC_A.mtu == NIC_B.mtu` 且在 `68..=1500` 范围内，并把实际 MTU 传入分片重组出口重分片逻辑。
- `rules.conf`：支持注释 `#`、`@evict_existing true|false`、`@default_action allow|drop|shadow`（默认 `allow`；`drop` 为严格默认拒绝，`shadow` 仅记录告警且不下沉 L0 `ALLOW_FLOW_MAP`），规则行格式为 `<priority:u32> <id> <allow|drop|shadow> <enforce|shadow> <protos> <ports> [cel_expr...]`。开箱基线与严格白名单模板见 [examples/presets/](../examples/presets/)。
- `ip_tag_v4.list`：每行 `<ipv4>`（默认 tag `1`）或 `<ipv4> <tag:u32>`（非零）。
- `stage0_deny.list`：每行一个 IPv4/IPv6 CIDR（主机位自动掩码清零）。
- **原子更新**：`DirSnapshot` 忽略隐藏文件与 `*.tmp` 后缀，更新时**必须先写临时文件再 `mv` 覆盖**：

```bash
sudo install -d -m 0750 /etc/thunderwall /run/thunderwall /usr/lib/thunderwall
sudo tee /etc/thunderwall/rules.conf.tmp >/dev/null <<'EOF'
@evict_existing true
10 deny-ssh drop enforce tcp 22
EOF
sudo mv /etc/thunderwall/rules.conf.tmp /etc/thunderwall/rules.conf
```

### 2.4 `systemd` 服务单元

将敏感 token 放入 `/etc/thunderwall.env`（权限 `0600`）：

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

启用服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now thunderwall.service
```

### 2.5 核心运行参数速查

| 参数组 | 参数 | 说明 |
| :--- | :--- | :--- |
| **数据面与队列** | `--xdp-mode drv\|skb` | 原地热替换保留现有 link 模式；切换 `drv <-> skb` 须先删除旧的 `links/xdp_<ifname>` |
|  | `--queues <1..=32>` / `--cpus <list>`（或 `--cpu <n>`） | 多队列对称 RSS TPC worker（每队列独占 `UmemRegion`/`FramePool`/socket 对） |
|  | `--frag-worker` | 启用独立 `tw-frag` 线程收敛跨队列 IP 分片（受 Linux `xsk_rcv_check` 限制不在内核重定向跨队列分片） |
|  | `--send-rst` | 对策略阻断 TCP 流主动注入双向 `TCP RST\|ACK`（亦支持 Tier 1A `--span --send-rst`；RPC `UpsertFlowOverride(send_rst=true)` 无需此参数） |
|  | `--no-eager-tls` | 关闭默认开启的空策略 TLS/QUIC 指纹预采集（关闭后空策略存量流无法按 SNI/JA4 回溯驱逐） |
|  | `--default-action allow\|drop\|shadow` | 设置启动初始策略与 RPC `ApplyRuleSet` 的默认动作（默认 `allow`；`rules.conf` 中的 `@default_action` 会覆盖文件热加载快照） |
| **Wasm AOT 插件（`--features wasm-aot`）** | `--wasm-plugin <name>:<path>[:tcp\|udp][:ports]` / `--wasm-fuel <n>` / `--wasm-max-mem-kib <n>` | 仅加载由 `tw-wasm-pack` 预编译的信任 `.cwasm` 制品（拒绝原始 `.wasm`；`tw-wasm-pack` 显式输出 `0644` Unix 权限，便于非 root 账号读取），官方 10 插件包见 [plugins/tier-b/](../plugins/tier-b/) |
| **Prometheus 指标（`--features rpc`）** | `--metrics-bind <addr>` / `--unsafe-allow-metrics-non-loopback` | 默认仅允许 loopback；基于 `hyper` 暴露 `GET /metrics`（`0.0.4` 文本格式）与 `GET /healthz`（`405`/`404`、头上限 `8 KiB`、超时 `5s`、并发 `32`） |
| **mTLS 热轮换（`--features rpc`）** | `--rpc-tls-cert` / `--rpc-tls-key` / `--rpc-tls-client-ca` / `--rpc-tls-reload-ms` | 纯 `rustls`+`ring`，定时检测内容指纹变更并响应 **`SIGHUP`** 即时原子热轮换；PEM 损坏保留 LKG 且存量 HTTP/2 流零中断 |
| **反向出站穿 NAT（`--features rpc`）** | `--reverse-connect <host:port>` / `--reverse-agent-id <id>` / `--reverse-tls-{ca,sni,cert,key}` / `--unsafe-allow-plaintext-reverse` | 默认拒绝非 loopback 明文远端隧道；断线按 `250ms -> 5s` 退避重连，拨号前热重载客户端 TLS 凭证 |
| **Tier C 旁路（`thunderwall-l2`）** | `--heuristics` / `--heuristics-shadow` / `--webhook-bind <addr>` | 生产构建经 `thunderwall-rpc`（`default-features = false`）解耦，零 `thunderwall-policy`/`rustls`/`tokio-rustls`；跨流启发式（`lru` + `Hll64` 慢速 DNS 隧道 + `NXDOMAIN` 客户端归因、`ExactSet32` `Hysteria2` 跳跃、`PT` 扇出、`VLESS`/`MTProto`、`Stratum`）与 `hyper` 有界 HTTP/1.1 JSON Webhook（`GET /healthz`、`POST /v1/ban`） |

---

## 3. Docker / Docker Compose 部署与滚动升级

即便使用容器打包，仍建议运行在**专用网关主机或 PVE Debian 13 VM** 上。

### 3.1 构建与启动

镜像定义见 [deploy/docker/Dockerfile](../deploy/docker/Dockerfile)，Compose 模板见 [deploy/docker/docker-compose.yml](../deploy/docker/docker-compose.yml)：

```bash
# 方式 A（默认推荐）：宿主机预编译后快速打包（--target runtime-prebuilt）
cargo +nightly build --manifest-path crates/thunderwall-ebpf/Cargo.toml \
    --features bpf --target bpfel-unknown-none -Z build-std=core --release
cargo +nightly build -p thunderwall-loader \
    --features rpc,wasm-aot --release
docker build -f deploy/docker/Dockerfile -t thunderwall:latest .

# 方式 B：容器内全量编译（可通过 --build-arg LOADER_FEATURES=rpc 定制）
docker build -f deploy/docker/Dockerfile --target runtime -t thunderwall:latest .

# 启动
TW_IFACE_A=eth1 TW_IFACE_B=eth2 TW_CPU=1 TW_XDP_MODE=drv \
TW_ADMIN_TOKEN='<admin-token>' TW_RO_TOKEN='<ro-token>' \
docker compose -f deploy/docker/docker-compose.yml up -d
```

### 3.2 最小权限清单（禁止 `privileged: true`）

| 权限 / 资源 | 用途 |
| :--- | :--- |
| `CAP_BPF` | 加载 eBPF 程序、创建/读写 Maps、pin/update `bpf_link` |
| `CAP_PERFMON` | 加载 eBPF 程序时的 verifier 权限 |
| `CAP_NET_ADMIN` | 挂载 XDP、`IFF_PROMISC` 开关与 `AF_XDP` 配置 |
| `CAP_NET_RAW` | 绑定 `AF_XDP` 套接字 |
| `ulimits.memlock: -1` | 锁定 `UMEM` 与 eBPF Maps 内存页 |
| `/sys/fs/bpf:rshared` | 持久化 pinned `bpf_link`s 与全部已注册的 eBPF maps |

外部 `thunderwall-l2` 旁路容器与数据面权限分离：`cap_drop: [ALL]`、`read_only: true`、`security_opt: [no-new-privileges:true]`，仅挂载 `/run/thunderwall`。

### 3.3 滚动升级序列（Zero-Detach 热替换）

1. **构建新镜像**。
2. **向旧容器发送 `SIGTERM` 优雅停止**（Compose `stop_grace_period: 5s` 匹配 `STOPSIGNAL SIGTERM`）：未传 `--unpin-on-exit` 时保留 pinned `bpf_link` 与全部已注册的 maps；空窗期间内核自动按 `default_fail_mode` 走 `DEVMAP`（`open`）或 `XDP_DROP`（`closed`），`BLOCK_FLOW_MAP` / `OVERRIDE_*` / `STAGE0_DENY_*` 持续生效。
3. **启动新容器**：原地校验并复用全部已注册的 maps（`reused` 等于 `pinned`，`created=0`），重建 `OverrideTracker` 与 `GLOBAL_CFG`，再经 `bpf_link_update` 原子替换 `xdp_<ifname>`（无 `EBUSY`、存量流零回踢）。
4. **模式切换例外**：切换 `drv <-> skb` 前必须先删除旧的 `/sys/fs/bpf/thunderwall/links/xdp_<ifname>`。

从带 ARP 事件的版本升级时，请同时更新 loader 和 XDP 对象。新版仅管理 [`PinnedMap::ALL`](../crates/thunderwall-common/src/maps.rs) 中的 map。旧的 `maps/ARP_RINGBUF` pin 可能留在 `bpffs` 中，待两端 XDP 链接都已切换且无需回滚后，可单独移除该 pin。

> [!WARNING]
> **`--xdp-mode skb` 仅作回退**：通用（generic/SKB）XDP 吞吐与延迟显著劣于 `XDP_DRV`，仅适用于无原生 `XDP_DRV` 驱动或调试环境。

---

## 4. 运维核查、故障恢复与 KVM 验证注意事项

### 4.1 发布核查与日志

1. 更新后先检查回执的 `accepted`。拒绝时读取 `error_detail`。遇到 `NEED_FULL_SYNC` 时，用当前完整集合做替换。Stage 0 写表失败可能已经写入部分条目，先处理容量或权限问题，再重发一致的补丁。
2. 接受后检查 `warnings`。通过 `GetEngineStatus` 比较各工作线程和协调器的 `snapshot_generation`。对应 Prometheus 指标为 `thunderwall_worker_snapshot_generation` 和 `thunderwall_snapshot_generation`。`policy_generation` 和 `dataset_revision` 分别跟踪 RPC 规则与数据集操作。
3. 若持续 `degraded`，检查工作线程心跳、队列、安装进度、驱逐错误与 LKG 目录写入权限。协调器会重试安装后的必要操作。仅 Stage 0 的可选扫描失败时需要调用方处理警告。不要以一次 RPC 超时推断已回滚。
4. 区分 `tx_errors`、`verdict_errors` 和 `offload_errors`，分别检查发送队列、NFQUEUE 裁决和内核流表写入。XDP 统计异常可查看 `flow_stats.scan_errors`、`overflow` 和 `dropped_events`。

`thunderwall-loader` 与 `thunderwall-l2` 保留运维自动化依赖的 **`stdout` 标记**，其余非标记诊断统一经 `tracing` 写入 **`stderr`**（受 `RUST_LOG` 控制，默认 `info`）。

#### 保留的 `stdout` 标记

| 日志标记 | 含义 |
| :--- | :--- |
| `READY ...` | 数据面与控制面就绪（XDP 模式含 `iface_a`/`iface_b`/`mode`/`queues`/`frag_worker`；NFQUEUE 模式含 `mode`/`iface`/`queues`/`nfq_base`/`nft_table`） |
| `BPF_MAPS dir=<path> pinned=<p> reused=<n> created=<m>` | 已注册的 map 总数、复用数和新建数。冷启动时 `created` 等于 `pinned`，同版本热重启时 `reused` 等于 `pinned` |
| `XDP_LINK iface=<if> action=<attached\|replaced> ...` | XDP `bpf_link` 首次挂载或 `bpf_link_update` 原地原子替换 |
| `PROMISC iface=<if> enabled=<bool> already=<bool>` | `PromiscGuard` 自动开启网卡混杂模式 |
| `CPU_PIN worker=<w> cpu=<n>` | L1 / 分片 worker 线程绑定核（在 Core 0 `tw-core0-rpc` 启动后执行） |
| `FRAG_WORKER worker=<w> status=ready` | `--frag-worker` 独立跨队列分片收敛线程就绪 |
| `WASM_PLUGINS loaded=<count> worker=<w>` | Tier B `.cwasm` 插件在 worker 线程加载完成 |
| `EVICT_PROG mode=bpf_syscall` | 加载了检查流代号的内核驱逐辅助程序 |
| `RST_INJECT sent=<n> reason=<override\|policy>` | 已提交到 AF_XDP 的 TCP 重置帧数，无法由此推断对端是否收到 |
| `RPC_READY addr=<unix://\|http://\|https://...>` | ConnectRPC 监听就绪 |
| `METRICS_READY addr=http://<bind>` | Prometheus `/metrics` 与 `/healthz` 监听就绪 |
| `REVERSE_READY addr=<addr> agent=<id> tls=<bool>` | 反向出站 ConnectRPC 纳管任务已启动 |
| `WATCH_POLICY rules=<n> default=<allow\|drop\|shadow> evict=<bool> evicted=<m>` | 已提交规则快照。安装、驱逐和持久化的待办项见警告 |
| `WATCH_DATASET kind=<IpTagV4\|Stage0DenyCidr> upserts=<n> deletes=<m>` | `--watch-dir` 增量更新 Stage 0 map 成功 |
| `RPC_OVERRIDE_REAP count=<n> mask=0x<hex>` | `OverrideTracker` 回收过期急刹并更新/清零 `override_active_mask` |
| `L1_FRAG dir=<dir> len=<n> verdict=<v> submitted=<bool>` | 启用报文跟踪时显示重组后的判决和实际提交结果 |
| `STOP reason=<signal\|timeout> rx=<n> tx=<n> drop=<n> ...` | 正常退出统计摘要 |
| `L2_READY telemetry=<bool> heuristics=<...> webhook=<...> ...` | `thunderwall-l2` 旁路进程就绪 |
| `L2_WEBHOOK_BAN target=<ip> source=<...> reason=<...> ttl=<n> override_id=<id>` | Webhook `POST /v1/ban` 成功下发应急封禁 |
| `L2_STOP reason=signal` | `thunderwall-l2` 旁路进程优雅停止 |

#### `tracing` `stderr` 诊断事件

| 事件 / 消息 | 级别与含义 |
| :--- | :--- |
| `TLS_RELOAD credentials rotated` / `TLS_RELOAD failed; keeping LKG` | `info` / `warn`：服务端 TLS/mTLS 凭证原子热轮换成功或保留 LKG（含 `generation`、`mtls`、`error` 结构化字段） |
| `REVERSE_TUNNEL connected` / `disconnected` / `connect failed; retrying` | `info` / `warn`（配置非法为 `error`）：反向出站隧道状态迁移与退避重连（含 `agent`、`addr`、`retry_ms` 字段） |
| `L2_ESCALATE` / `L2_ESCALATE failed` | `info` / `warn`：`thunderwall-l2` 自动升级封禁结果（含 `ip`、`ttl`、`score`、`reason`、`override_id` 字段） |
| `L2_HEURISTIC_ALERT`（`action=shadow`） / `L2_HEURISTIC_ESCALATE`（`action=escalate`） | `info` / `warn`：`thunderwall-l2` 跨流启发式命中（`--heuristics-shadow` 不写 `OVERRIDE_*`） |
| `RPC_DATASET` | 已接受的集合操作，包含 `revision`、`kind`、`mode`、`upserts` 和 `deletes` |
| `RPC_POLICY`、`RPC_OVERRIDE`、`RPC_OVERRIDE_REVOKE` | RPC 策略和临时覆盖操作 |
| `snapshot committed`、`snapshot synchronized` | 提交后仍有工作待处理，或重试已完成。结合当前代号定位 |
| `WARN WATCH_RELOAD` / `WARN WATCH_DATASET` / `WARN RPC_OVERRIDE` / `WARN RPC_OVERRIDE_REAP` / `WARN EVICT_PROG` / `WARN POLICY_SHADOWED` / `WARN SYSCTL` / `WARN LKG_SAVE` / `WARN NFT_DELETE` / `WARN XDP_LINK` | `warn`：各类可降级告警或策略保留 LKG 提示（按结构化字段输出至 `stderr`） |

### 4.2 内核与 Map 状态检查

```bash
sudo bpftool prog show | grep -A3 thunderwall
sudo bpftool link show
sudo bpftool map dump pinned /sys/fs/bpf/thunderwall/maps/WORKER_STATE_MAP
sudo bpftool map dump pinned /sys/fs/bpf/thunderwall/maps/GLOBAL_CFG
```

### 4.3 紧急清理 Pin 与 LKG 回滚

```bash
# 摘除 XDP、切换 drv <-> skb 或重置 pinned map 时执行（--unpin-on-exit 退出会自动清理）
sudo rm -f /sys/fs/bpf/thunderwall/links/xdp_eth1 /sys/fs/bpf/thunderwall/links/xdp_eth2
sudo rm -f /sys/fs/bpf/thunderwall/maps/*
# 若需恢复异常 IFF_PROMISC：
sudo ip link set eth1 promisc off && sudo ip link set eth2 promisc off
```

- `rules.conf` 解析/CEL 编译失败或被误删时，`DirReloader` 经 `tracing::warn!` 向 `stderr` 输出 `WARN WATCH_RELOAD` 并**保留当前 LKG 策略**。
- `ip_tag_v4.list` / `stage0_deny.list` 解析失败时保持 LKG 条目；文件被明确删除时会增量清空对应 Stage 0 条目。

### 4.4 Debian 13 KVM 验证与 eBPF 工具注意事项

- **推荐使用 Debian 13 (`trixie`) `nocloud` qcow2 镜像**（Linux `6.12` LTS，自带 BTF 与 `AF_XDP`），搭配 `virtio-net-pci`（支持 `XDP_DRV` + `AF_XDP XDP_COPY`）。
- [KVM 快照回归脚本](../scripts/kvm-e2e.sh) 使用临时磁盘覆盖层。镜像需要内置 `tc` 和 `ping`。第二个场景用静态邻居表隔离 ARP，把同一 ICMP 数据报的首片和其余分片分配到不同的 XDP 队列，核对接收、重组和实际发送的计数。第二和第六个场景还会让一个队列绑核失败，检查服务是否拒绝启动。第三个场景通过虚拟机内的 Unix 套接字验证规则预览和发布、实时数据集、IPv4/IPv6 前缀替换、修订冲突与监控指标，并在强制终止和重启后核验 LKG 恢复。其他场景验证插件、XDP 挂载和接管、存量连接驱逐以及 NFQUEUE 绑定和外部规则同步提醒。镜像安装 `nft` 时，第六个场景还验证托管表创建、双队列 UDP 存量流复核与退出清理。它不测量物理网卡性能。
- **`aya-ebpf 0.3` ELF 段限制**：产出旧式 `maps` ELF 段，`bpftool prog load`（libbpf v1.0+）会拒绝加载；加载与 pin 必须通过 `thunderwall-loader`（`aya 0.16`）。
- **`aya 0.16` `BPF_PROG_TYPE_SYSCALL` 边界**：`aya-ebpf 0.3` 与 `aya 0.16` 尚未提供 `BPF_PROG_TYPE_SYSCALL` 程序类型封装，因此 `thunderwall-loader/src/syscall_evict.rs` 直接组装可休眠驱逐字节码并通过 `SYS_bpf`（`BPF_PROG_LOAD` + `BPF_PROG_TEST_RUN`）执行原子 `flow_gen`-checked 驱逐；加载失败时输出 `WARN EVICT_PROG` 至 `stderr` 并回退用户态驱逐。
- **`./scripts/check-all.sh` eBPF 验证**：脚本会自动把 `$HOME/.cargo/bin` 前置到 `PATH`，实跑 `bpfel-unknown-none` 的 `cargo +nightly clippy -- -D warnings`、`--release` ELF 构建，并在存在 `llvm-objdump` 时校验 `xdp` 与 `maps` 段；仅在缺少 `bpf-linker`/nightly 的环境中才应设置 `SKIP_BPF_BUILD=1` 跳过。
- **`bpftool prog run` `ctx_in`**：Linux `bpf_prog_test_run_xdp` 不会自动填充 `xdp_md.data_end`，须在字节偏移 `4` 写入 `data.len() as u32`，并在偏移 `12`（`ingress_ifindex`）写入客体真实网卡索引（如 `lo=1`）。
- **`ip netns exec` 私有 `/sys` 挂载**：每次 `ip netns exec` 会创建独立的 `/sys` 挂载命名空间，在测试 netns 内启动 `thunderwall-loader` 时需在同一条命令内先 `mount -t bpf bpffs /sys/fs/bpf && mkdir -p /sys/fs/bpf/thunderwall && exec thunderwall-loader ...`。
- **测试 `veth` IPv6 噪声**：新建 netns `veth` 会发送 IPv6 RS/NS 帧，编写精确 `L1_PKT` 丢弃断言时建议禁用测试 netns IPv6 并按探测帧长度锚定匹配。

---

## 5. 单口模式部署（`host` 本机防护与 `side-router` 旁路由）

除双口 L2 透明串接（`--mode inline` / `--mode span`，`XDP + AF_XDP`）外，`thunderwall-loader` 提供两类单口运行模式，共享同一套 DPI、策略、数据集与可选 Wasm/RPC 控制面，数据面基于纯 Rust `NETLINK_NETFILTER` `NFQUEUE` 与 `nftables` 双链 `ct mark` 大象流卸载（不改主路由、不自研 NAT/Conntrack）：

| 模式 | 适用场景 | 关键挂载点 | 默认行为 |
| :--- | :--- | :--- | :--- |
| **`host`** | Linux VPS / 云主机抗爆破、防 C2 外联 | `inet input` / `output`（`priority 0` 检视 + `priority 5` 提交） | 自动放行 `lo`、ICMPv6 NDP、DHCP 与 `--allow-mgmt-port`；`--default-action drop` 须显式确认 `--allow-host-default-drop` |
| **`side-router`** | HomeLab / 中小办公室单口旁路由（DHCP 网关指向本机） | `inet forward`（`priority 0` 检视 + `priority 5` 提交）+ 可选 `postrouting masquerade` | 默认开启 IPv4 SNAT（`--no-snat` 可关闭），强制回程对称穿过 `nf_conntrack` |

### 5.1 为什么用 `ct mark` 而非 `tcx ingress` 查 5 元组

在开启 `MASQUERADE` 的旁路由上，去程在 `tcx ingress` 看到的是终端真实源 IP/端口，而回程在反 NAT 之前看到的是旁路由自身 IP/映射端口，双向无法命中同一条 5 元组表。挂载在 Netfilter `inet forward`（或 `input`/`output`）并由 `ct mark` 承载大象流放行/阻断标记，天然对齐 `nf_conntrack` 双向流；已判定大象流在内核直接 `accept`/`drop`，不进入用户态 `NFQUEUE`。

使用 `evict_existing` 时，托管模式先更新 nftables 表，成功后再推进工作线程使用的放行代号。外部管理模式会在回执 `warnings` 或日志中提示新的十六进制放行标记。请把检查链中匹配 `ct mark` 的放行条件和提交链中匹配 `meta mark`、写入 `ct mark` 的放行规则一起更新。切换前旧放行仍有可能绕过复核。进程重启会从初始代号重新开始，部署时还要处理遗留 conntrack 标记的生命周期。

### 5.2 `side-router` 前置 sysctl 强校验

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv4.conf.all.send_redirects=0
sudo sysctl -w net.ipv4.conf.eth0.send_redirects=0
# 若为严格 rp_filter=1，建议改为松散模式 2（启动会经 tracing 向 stderr 输出 WARN SYSCTL）：
sudo sysctl -w net.ipv4.conf.all.rp_filter=2
sudo sysctl -w net.ipv4.conf.eth0.rp_filter=2
```

- 启动 `--mode side-router` 时会硬校验 `ip_forward=1` 与 `all`/`<iface>` 的 `send_redirects=0`，否则拒绝启动（避免 Linux 发送 ICMP Redirect 诱导终端绕开旁路由）。

### 5.3 启动与预览 `nftables` 规则

```bash
# 仅预览生成的规则，不改动内核
thunderwall-loader --mode side-router --iface eth0 --queues 2 --print-nft
thunderwall-loader --mode host --allow-mgmt-port 22 --print-nft

# 托管 nftables 表运行旁路由（先绑定 NFQUEUE 再原子应用规则，SIGTERM 自动删表）
sudo thunderwall-loader --mode side-router --iface eth0 --queues 2 --manage-nft \
  --deny-sni blocked.example --deny-ssh --send-rst

# 托管 nftables 表运行本机防护（保留 SSH 管理端口）
sudo thunderwall-loader --mode host --allow-mgmt-port 22 --manage-nft \
  --deny-sni blocked.example --deny-ssh --send-rst
```

> [!WARNING]
> **Fail-Open 与物理掉电边界**：`thunderwall-loader` 进程崩溃或被 `SIGKILL` 强杀时，默认 `--fail-mode open` 会启用 `queue flags bypass`，内核立即直通放行而不中断业务。但**单口旁路由主机整机断电或死机没有物理继电器 Bypass**，终端默认网关指向它时必然断网；高可用场景须配合 Keepalived/VRRP 做主备，对物理掉电零容忍的核心干线仍应使用双口串联 + 硬件 Bypass 网卡。
