# ThunderWall 镜像打包与不可变系统交付计划

> [!IMPORTANT]
> **交付目标**：在保持 ThunderWall「100% 纯 Rust 零 FFI 数据面 + 最小权限 + 确定性 RSS」架构原则的前提下，收敛出两条清晰的官方交付线——**Fedora `bootc` 不可变虚拟磁盘/裸金属镜像**（PVE 生产首选）与 **Ubuntu 26.04 LTS Docker/OCI 容器镜像**，并通过自动化 CI KVM 回归门禁 + 签名 + `greenboot` 业务自检实现**低攻击面、补丁持续更新、原子切换、失败无人值守自动回滚**。

本文档是打包与操作系统交付的实施蓝图，不改变现有源码或构建脚本。当前已落地的架构与运维细节见 [architecture.md](architecture.md) 与 [deployment-runbook.md](deployment-runbook.md)。

---

## 0. 目标交付形态与统一运行期契约

### 0.1 两条官方交付线

| 交付形态 | 基础镜像 / 体系 | 定位与适用场景 | 更新与回滚模型 |
| :--- | :--- | :--- | :--- |
| **PVE 虚拟磁盘 / 裸金属版（首选）** | **Fedora `bootc`**（`quay.io/fedora/fedora-bootc:45`，CI 按 digest 锁定）+ **全栈 `systemd`**（`systemd-boot` UEFI + `systemd-networkd` + `systemd-resolved` + `systemd-timesyncd`）+ `greenboot` + `bootc-image-builder` | PVE 专用边界网关 VM（`qcow2`，OVMF UEFI + EFI Disk）与裸金属工控机（`raw`），自带 `cloud-init` 与 `qemu-guest-agent`（移除 `NetworkManager` / `firewalld` / `chrony`） | OCI 分层增量拉取 + `bootc-fetch-apply-updates.timer` + `greenboot` 业务自检 + Watchdog 自动回滚 |
| **Docker / OCI 容器版** | **Ubuntu 26.04 LTS**（`ubuntu:26.04`，CI 按 digest 锁定） | 专用轻量网关主机、CI 快速打包、与既有容器生态集成 | CI 定时随安全基础镜像重建 + `docker compose` Zero-Detach 滚动热替换（复用全部已注册的 map） |

> [!NOTE]
> **关于 “Ubuntu 26 slim” 镜像 tag 的核实说明**：Docker Hub 官方仓库并**不存在** `ubuntu:26.04-slim` tag（`*-slim` 是 Debian 的命名习惯，如当前 [Dockerfile](../deploy/docker/Dockerfile) 使用的 `debian:trixie-slim`）。Ubuntu 26.04 LTS（*Resolute Raccoon*，标准安全支持至 2031 年，搭载 glibc 2.43，底层推进 `sudo-rs` / `rust-coreutils` 等内存安全化）官方提供由 **Rockcraft** 构建的精简基础镜像 `ubuntu:26.04`（体量与 `debian:trixie-slim` 同量级）。因此 Docker 线直接迁移至 `ubuntu:26.04`；后续 Phase 4 可针对零特权 sidecar `thunderwall-l2` 进一步评估 Chiseled Ubuntu / distroless 变体。

### 0.2 统一运行期契约（双交付线 100% 对齐）

无论运行在 Docker 还是 Fedora `bootc` 中，所有路径、权限与构建特性保持完全一致，确保规则、证书、LKG 状态与运维手册可直接跨形态迁移：

| 路径 | 权限 / 属性 | 用途 |
| :--- | :--- | :--- |
| `/usr/local/bin/thunderwall-loader` | 只读可执行 | 主数据面加载器（默认 `--features rpc,wasm-aot`，无 Cranelift / `wat`） |
| `/usr/local/bin/thunderwall-l2` | 只读可执行 | 可选 Tier C 旁路进程（消费 `thunderwall-rpc default-features = false`） |
| `/usr/lib/thunderwall/thunderwall-ebpf` | 只读 | `thunderwall-ebpf`（`bpfel-unknown-none`，`--features bpf`）ELF |
| `/usr/lib/thunderwall/plugins/*.cwasm` | `0644` 只读 | 官方 10 个 Tier B 插件（由 `tw-wasm-pack` 构建，来源 [plugins/tier-b/](../plugins/tier-b/)，与同版本 `wasmtime` 强绑定） |
| `/etc/thunderwall/` | 持久化可配置 | `--watch-dir` 目录（`rules.conf`、`ip_tag_v4.list`、`stage0_deny.list`、TLS/mTLS 凭证与环境文件） |
| `/var/lib/thunderwall/lkg/` | 持久化可写 | `--lkg-dir` 目录，原子保存 `policy.lkg` 与 `datasets.lkg` 供冷启动恢复 |
| `/run/thunderwall/control.sock` | `0o600` 运行时 | ConnectRPC Unix Domain Socket |
| `/sys/fs/bpf/thunderwall/` | `bpffs` | Pinned `bpf_link`s（`links/xdp_<ifname>`）与全部已注册的 eBPF maps（`maps/<MAP_NAME>`） |

---

## 1. 全链路交付与更新架构总览

```mermaid
flowchart TD
    SRC["仓库源码 (thunderwall-ebpf / loader / l2 / tw-wasm-pack)"]

    subgraph BUILD["双线构建流水线 (CI)"]
        D_BLD["Docker 线: ubuntu:26.04 (4 个 target: runtime / runtime-prebuilt / l2 / l2-prebuilt)"]
        B_BLD["OS 线: quay.io/fedora/fedora-bootc:45 (全栈 systemd + SELinux + greenboot)"]
        BIB["bootc-image-builder (产出 PVE qcow2 / 裸金属 raw)"]
        B_BLD --> BIB
    end

    GATE["自动化 KVM 实核门禁 (scripts/kvm-e2e.sh 6 场景 + SELinux enforcing 校验)"]
    SIGN["cosign 镜像签名并推送 OCI Registry (ghcr.io)"]

    subgraph DEPLOY["节点部署与自愈更新"]
        DOCKER["Docker 宿主: Zero-Detach 滚动升级 (复用全部 map / action=replaced)"]
        BOOTC["Fedora bootc 节点: bootc-fetch-apply-updates.timer 增量拉取"]
        GB["greenboot 业务自检 + PVE QEMU/硬件 Watchdog"]
        BOOTC -->|"切换重启"| GB
        GB -->|"通过: 固化新代"| OK["正常运行 (保留 /etc 与 /var 持久状态)"]
        GB -->|"失败 / 超时: 自动回滚"| RB["bootc rollback 回退上一代完好镜像"]
    end

    SRC --> D_BLD
    SRC --> B_BLD
    D_BLD --> GATE
    BIB --> GATE
    GATE -->|"全绿才放行 (拦截破坏 eBPF 的上游内核更新)"| SIGN
    SIGN --> DOCKER
    SIGN --> BOOTC
```

---

## 2. Docker 镜像方案（Ubuntu 26.04 LTS）

现有 [deploy/docker/Dockerfile](../deploy/docker/Dockerfile) 使用 `debian:trixie` / `debian:trixie-slim` 并提供 4 个构建目标（`runtime`、`runtime-prebuilt`［默认］、`l2`、`l2-prebuilt`），编排模板见 [deploy/docker/docker-compose.yml](../deploy/docker/docker-compose.yml)。迁移至 Ubuntu 26.04 LTS 时保持这 4 个 target 名称与默认行为不变。

### 2.1 Multi-Stage Target 规划（`FROM ubuntu:26.04`）

| Stage / Target | 基础镜像 | 安装包与职责 | 产物 / 入口 |
| :--- | :--- | :--- | :--- |
| **`builder`** | `ubuntu:26.04` | 安装 `build-essential`、`ca-certificates`、`clang`、`curl`、`lld`、`llvm`、`pkg-config`、`protobuf-compiler` 与 Rust nightly（`rust-src`、`bpfel-unknown-none`、`bpf-linker`）；编译 `thunderwall-ebpf`、`thunderwall-loader --features "${LOADER_FEATURES}"`（默认 `rpc,wasm-aot`）、`thunderwall-l2`，并按需运行 `tw-wasm-pack` 生成官方 10 个 `.cwasm` 插件 | 中间构建产物 |
| **`runtime-base`** | `ubuntu:26.04` | 仅安装 `ca-certificates`、`iproute2`、`nftables`（[nft.rs](../crates/thunderwall-loader/src/nft.rs) 在 `--mode host`/`side-router` `--manage-nft` 时调用 `nft`）；`STOPSIGNAL SIGTERM` | `ENTRYPOINT ["/usr/local/bin/thunderwall-loader"]` |
| **`runtime`** | `runtime-base` | 从 `builder` 拷入 `thunderwall-loader`、`thunderwall-ebpf` 与可选 `.cwasm` 插件 | 容器内全量构建版 |
| **`runtime-prebuilt`（默认）** | `runtime-base` | 从宿主机 `target/release/` 与 `crates/thunderwall-ebpf/target/bpfel-unknown-none/release/` 拷入预编译产物 | 快速打包默认版 |
| **`l2-base`** | `ubuntu:26.04` | 仅安装 `ca-certificates`；配合 Compose 中 `cap_drop: [ALL]`、`read_only: true`、`no-new-privileges:true` | `ENTRYPOINT ["/usr/local/bin/thunderwall-l2"]` |
| **`l2` / `l2-prebuilt`** | `l2-base` | 分别从 `builder` 或宿主机 `target/release/` 拷入 `thunderwall-l2` | 零特权 Tier C sidecar |

### 2.2 Ubuntu 26.04 迁移硬约束与安全护栏

1. **glibc 2.43 兼容性红线**：
   - `runtime-prebuilt` 与 `l2-prebuilt` 直接打包宿主机预编译二进制，因此**构建宿主机 glibc 版本必须 `<= 2.43`**（例如 Debian 13 的 glibc 2.41 可在 `ubuntu:26.04` 中正常运行）。
   - 若构建环境 glibc 高于 `2.43`（如 Freedesktop SDK 26.08 的 glibc 2.44），**必须使用容器内全量编译 `--target runtime` / `--target l2`**，避免运行期出现 `GLIBC_2.44 not found`。
2. **`rust-coreutils` / `sudo-rs` 回归验证**：
   - Ubuntu 26.04 默认推进 `rust-coreutils` 与 `sudo-rs`，迁移后需在真实 `ubuntu:26.04` 容器/VM 中完整验证所有安装、入口与冒烟脚本，避免极少数 GNU 参数差异影响运维脚本。
3. **补丁保鲜与零拆链滚动升级**：
   - 依赖 CI 定时任务检测上游 `ubuntu:26.04` digest 变更并自动重打推送（替代在容器内运行 `apt upgrade`）。
   - 节点侧继续遵循 [deployment-runbook.md](deployment-runbook.md) 的 Zero-Detach 升级序列：`SIGTERM` 保留 pinned `bpf_link` 与全部已注册的 map → 新容器校验 `reused` 等于 `pinned` 且 `created=0` 并经 `bpf_link_update` 原子替换（`action=replaced`）。
4. **后续精简方向（Phase 4 可选）**：
   - 主容器因需调用 `nft` 与运维辅助命令保持 `ubuntu:26.04`；`thunderwall-l2` 无内核特权依赖，可在稳定后评估迁移至 Chiseled Ubuntu 或 distroless 基础镜像。

---

## 3. PVE 虚拟磁盘与裸金属方案（Fedora `bootc`）

### 3.1 规划目录结构（`deploy/bootc/`）

```text
deploy/bootc/
├── Containerfile                      # FROM quay.io/fedora/fedora-bootc:${FEDORA_BOOTC_VERSION:-45}（移除 NetworkManager*/firewalld/chrony，切换 systemd-networkd/resolved/timesyncd/systemd-boot）
├── config.toml                        # bootc-image-builder UEFI systemd-boot 配置（产出 PVE qcow2 / 裸金属 raw，PVE 须设 BIOS = OVMF + EFI Disk）
├── dracut/
│   └── 90-thunderwall.conf            # 极简 initramfs 裁剪 + 快速 zstd 解压
├── network/
│   ├── 10-oob.network                 # OOB 管理口 DHCP/静态配置
│   ├── 20-data-pair.link              # 数据面口原生卸载关闭 + Rx/Tx Ring Buffer
│   └── 20-data-pair.network           # 无 IP 透明二层口（LinkLocalAddressing=no / IPv6AcceptRA=no / ActivationPolicy=up）
├── resolved/
│   └── 90-thunderwall.conf            # LLMNR=no / MulticastDNS=no / stub 监听范围收敛（防 53 端口冲突）
├── cloud-init/
│   └── 90-networkd.cfg                # datasource_list: [ NoCloud, ConfigDrive, None ] + network.renderers: [networkd]
├── sysctl.d/
│   ├── 90-thunderwall-base.conf       # eBPF JIT、安全基线、io_uring_disabled=2、kexec_load_disabled=1
│   ├── 95-inline-l2.conf              # Tier 1B 透明口模板（disable_ipv6 / arp_ignore=8 / ip_forward=0）
│   └── 95-side-router.conf            # 单口 side-router 模板（ip_forward=1 / send_redirects=0 / rp_filter=2 / conntrack）
├── systemd/
│   ├── thunderwall.service            # 最小 CAP_* + LimitMEMLOCK=infinity + ProtectSystem=strict + OOMScoreAdjust=-900
│   ├── thunderwall-l2.service         # 可选零特权 Tier C sidecar（CapabilityBoundingSet= / DynamicUser / MemoryDenyWriteExecute）
│   ├── sys-fs-bpf.mount               # 启动自动挂载 bpffs
│   ├── bootc-fetch-apply-updates.service.d/
│   │   └── 90-cpu-io-isolation.conf   # CPUAffinity=0 / Nice=19 / IOSchedulingClass=idle（防后台解压抢 L1 核）
│   ├── system.conf.d/
│   │   └── 90-fast-boot-watchdog.conf # DefaultTimeoutStopSec=5s / RuntimeWatchdogSec=30s / RebootWatchdogSec=2min
│   └── journald.conf.d/
│       └── 90-thunderwall.conf        # SystemMaxUse=256M 防止小盘被日志写满
├── greenboot/
│   └── 01-thunderwall-health.sh       # 安装至 /usr/lib/greenboot/check/required.d/
└── selinux/
    └── thunderwall.te                 # 最小 SELinux 策略模块（保持 Fedora enforcing 模式）
```

### 3.2 最小软件包清单

镜像内只保留运行、初始化、自愈与一线排障必需的软件包（严禁混入编译器、GUI 或无关守护进程）：

- **全栈 `systemd` 接管**：安装 `systemd-networkd`、`systemd-resolved`、`systemd-timesyncd`（搭配 UEFI `systemd-boot` 引导器，如 `systemd-boot-unsigned`）；**显式移除/mask** `NetworkManager*`、`firewalld`、`chrony`、`ModemManager` 与 `zram-generator*`。
- **数据面与网络工具**：`ethtool`、`nftables`、`iproute`、`bpftool`、`tcpdump`、`conntrack-tools`
- **虚拟化与首次初始化**：`qemu-guest-agent`、`cloud-init`（锁定 `network.renderers: [networkd]`，无缝对接 PVE 面板注入 OOB IP、SSH Key、主机名）
- **自检与回滚**：`greenboot`、`greenboot-default-health-checks`

### 3.3 `systemd` 加固与不可变 / 持久化状态边界

`thunderwall.service` 在保留既定最小 4 项 capabilities（`CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`、`CAP_NET_RAW`）与 `LimitMEMLOCK=infinity` 的基础上，叠加：
- `NoNewPrivileges=true`
- `ProtectSystem=strict`
- `ProtectHome=true`
- `PrivateTmp=true`
- `RestrictNamespaces=true`
- `RestrictSUIDSGID=true`
- `OOMScoreAdjust=-900`、`ManagedOOMPreference=avoid`
- `ReadWritePaths=/var/lib/thunderwall /run/thunderwall /sys/fs/bpf`

文件系统状态边界如下（天然兼顾“系统不可变可回滚”与“排障日志/配置不丢失”）：

| 挂载点 / 路径 | 属性与机制 | 升级 / 回滚行为 |
| :--- | :--- | :--- |
| `/usr` | `composefs` 只读（内核、系统库、ThunderWall 二进制、`.cwasm` 插件、systemd unit） | 随 `bootc` 按 OCI layer 原子整体切换与回滚 |
| `/etc/thunderwall/` | `/etc` 持久化（OSTree 三方合并） | 升级时三方合并；**注意：`bootc rollback` 会将 `/etc` 回退至上一代 deployment 的快照** |
| `/var/lib/thunderwall/lkg/` | `/var` 持久化 | **跨升级与回滚严格保留**；保存 `policy.lkg` / `datasets.lkg` 供断网冷启动恢复 |
| `/var/log/journal` | `/var` 持久化（`SystemMaxUse=256M`） | 保留崩前 `journalctl -b -1` 诊断记录，同时防止写爆磁盘 |
| `/run/thunderwall/` | tmpfs 运行时 | 存放 `0o600` `control.sock`，重启重建 |
| `/sys/fs/bpf/thunderwall/` | `bpffs` | 跨 `thunderwall-loader` 热重启保留全部已注册的 map；整机重启后由启动服务重建 |

> [!WARNING]
> **`bootc rollback` 对 `/etc` 与 `/var` 的语义差异**：`bootc rollback` 仅重排 bootloader 启动项回到上一代 deployment，不会把故障代对 `/etc` 的新改动合并回去，而 `/var` 会严格跨回滚保留。因此**任何必须在回滚后仍保持最新的动态规则、数据集或 `LKG` 状态，应锚定在 `/var/lib/thunderwall/` 下**。

> [!TIP]
> 若后续出现极高安全/全量集中纳管场景（要求每次重启彻底清零一切本地运行态），可在不拆分仓库的前提下，通过额外 profile 为 `/` 临时状态与日志转发外置 syslog 实现严格无状态变体（见 Phase 4）。

### 3.4 全自动更新与自愈闭环

#### （1）CI 镜像工厂（拦截坏内核，取代节点内盲目追补丁）
1. 定时任务（每日或每周 cron）检查上游 `quay.io/fedora/fedora-bootc:45` digest 是否变更（无变更直接退出）。
2. 自动构建新版 `thunderwall-os` 镜像，并通过 `bootc-image-builder` 生成测试用 `qcow2`。
3. 在 CI 的 QEMU/KVM 中自动执行 [scripts/kvm-e2e.sh](../scripts/kvm-e2e.sh) 全部 6 个实核验证场景（含 BPF verifier、`XDP_DRV`、`BPF_PROG_TYPE_SYSCALL`、`SIGKILL` Fail-Open、Zero-Detach 热重启、`socks5.cwasm`、`NFQUEUE`）**以及 SELinux `enforcing` 模式与加固 `sysctl`/cmdline 回归校验**。
4. 全部通过后，使用 `cosign` 签名并推送至 `:stable` tag；**一旦上游新内核破坏 `aya` eBPF 或 `syscall_evict.rs`，直接拦截在 CI 内并告警，绝不污染线上网关**。

#### （2）节点端更新策略（`bootc-fetch-apply-updates.timer`）
- **单机无 Bypass 串接（安全默认）**：启用后台自动 `bootc upgrade`（仅拉取验签并 stage 到下一代，**不自动重启**），避免业务高峰期突发闪断；由管理员或维护窗口显式执行 `systemctl reboot` 切换生效。
- **双机 HA / 硬件 Bypass / Tier 1A 旁路模式（全自动选配）**：配置错峰维护窗口（例如节点 A `OnCalendar=Sun 03:00`、节点 B `OnCalendar=Sun 04:00`）执行 `bootc upgrade --apply`，自动拉取并重启切换。
- **纯用户态更新快速切换（可选评估）**：当新版本不含内核升级时，可评估 `bootc upgrade --soft-reboot=auto`（基于 `systemd-soft-reboot`，约 1 秒重启用户态而不冷重启内核）；**涉及内核变更时一律走标准冷重启 + `greenboot` + Watchdog**。
- **`bootc` 本体零常驻与核/I/O 隔离**：`bootc` 无常驻守护进程，由 `systemd` 定时拉起并随只读 OS 镜像自举更新（默认自动保留 2 代并 GC 清理旧层）；为 `bootc-fetch-apply-updates.service` 注入 `CPUAffinity=0`、`Nice=19`、`IOSchedulingClass=idle`，防止后台解压 OCI 镜像层抢占 L1 数据面核或引入尾延迟抖动。
- **大版本平滑换代与内网离线支持**：Fedora 约每 13 个月大版本换代（如 `45` → `46`）仅需在 CI 升级 `Containerfile` 基础镜像并过 KVM 门禁推送至 `:stable`，节点端无感跨代升级；纯内网/离线环境支持指向私有 Registry（如 Harbor）或 `oci-archive` 离线切换。

#### （3）`greenboot` 业务自检 + Watchdog 无人值守回滚
`01-thunderwall-health.sh`（`/usr/lib/greenboot/check/required.d/`）执行逻辑：
- **未初始化首次启动判定**：若尚无有效数据面接口配置（如刚导入 `qcow2` 等待 `cloud-init`/运维完成初始化），**直接返回 `0` 放行**，防止首次开机误触发回滚。
- **已配置网关强制校验**：
  1. OOB 管理口与数据面网卡均处于预期链路状态；
  2. `thunderwall.service` 处于 `active`；
  3. `/sys/fs/bpf/thunderwall/maps/` 下[`PinnedMap::ALL`](../crates/thunderwall-common/src/maps.rs) 中的全部 map 与 `links/xdp_<ifname>` 存在且就绪（或 NFQUEUE 模式下对应 `nft` 表就绪）；
  4. 本地 `GET /healthz` 返回 HTTP `200`（如启用 `--features rpc` 指标端口）。
- **Watchdog 协同**：PVE VM 配置 QEMU Watchdog（`i6300esb`），裸金属启用硬件 Watchdog 并配 `RuntimeWatchdogSec`。新版本若内核 panic、卡死或连续未通过 `greenboot` 检查，系统自动触发 **`bootc rollback`** 回退至上一代完好镜像恢复上线。

---

## 4. 冷启动加速、基底网络调优与内核安全基线

### 4.1 全栈 `systemd` 接管与冷启动速度优化（PVE 目标 2–4 秒）

PVE VM 冷启动耗时主要来自引导菜单等待、臃肿 `initramfs`、网络上线阻塞与关机超时，而非内核本身：

- **引导与关机零空等**：
  - 使用 UEFI **`systemd-boot`** 并设 `timeout 0`（不卡引导菜单；异常仍由 boot counting 自动回滚）；PVE VM（`BIOS = OVMF (UEFI)` + EFI Disk）关闭网卡 PXE/网络启动项。
  - `system.conf.d/90-fast-boot-watchdog.conf` 设 `DefaultTimeoutStopSec=5s`（与 `thunderwall.service` 的 `TimeoutStopSec=5s` 对齐，避免关机被残余进程卡 90 秒）。
- **`dracut` 极简 `initramfs` 裁剪**：
  - 剔除 GPU、声卡、无线、蓝牙、Plymouth 启动动画及无关存储驱动，仅保留 VirtIO / NVMe / AHCI、根文件系统与 `composefs`/`ostree` 模块；压缩采用低等级 `zstd` 以换取最快解压。
- **彻底消除“网络就绪”阻塞**：
  - 用 **`systemd-networkd`**（启动约 20–50ms）彻底替换 `NetworkManager`；
  - `thunderwall.service` **绝不依赖 `network-online.target`**，仅依赖数据面网卡设备就绪与 `sys-fs-bpf.mount`；
  - mask / 禁用 `systemd-networkd-wait-online.service` 对数据面路径的阻塞，OOB 管理口异步获取地址；
  - 锁定 `cloud-init` 配置 `datasource_list: [ NoCloud, ConfigDrive, None ]` 与 `network.renderers: [networkd]`，消除探测云元数据 `169.254.169.254` 的等待超时。
- **精简常驻组件**：
  - 禁用 Swap / `zram`、`firewalld`（避免与自管 `nftables` 冲突）、`systemd-udev-settle`、`ModemManager`；
  - 用 `systemd-timesyncd` 替代 `chronyd`；
  - 配置 **`systemd-resolved`**：设 `LLMNR=no`、`MulticastDNS=no`，并按模式收敛 stub listener（避免在 `host`/`side-router` 模式下与业务 53 端口冲突）。

### 4.2 系统基底网络与数据面参数调优（按角色严格隔离）

#### （1）eBPF / XDP 全局参数

| 参数 | 推荐值 | 说明 |
| :--- | :--- | :--- |
| `net.core.bpf_jit_enable` | `1` | **必开 JIT**，否则 L0 XDP 退回解释器性能骤降 |
| `net.core.bpf_jit_harden` | `0` | **不要设为 `2`**；常量盲化会显著拖慢特权 XDP 热路径，隔离由 `unprivileged_bpf_disabled=1` 负责 |
| `net.core.bpf_jit_kallsyms` | `0` | 隐藏内核 BPF JIT 符号地址 |

#### （2）Tier 1B 透明串接数据面口（`eth1` / `eth2`）——协议栈彻底隐身

- **`systemd-networkd` `.link` 原生关闭硬件卸载与调大 Ring Buffer**：
  - `GenericReceiveOffload=false`、`LargeReceiveOffload=false`、`TCPSegmentationOffload=false`、`GenericSegmentationOffload=false`
  - `ReceiveVLANCTAGHardwareAcceleration=false`、`TransmitVLANCTAGHardwareAcceleration=false`、`ReceiveVLANCTAGFilter=false`
  - `RxBufferSize=2048`、`TxBufferSize=2048`（按网卡上限调整；必要时额外通过 `ethtool -A <if> rx off tx off` 关 pause frame 防跨口背压传染）
- **`.network` 与 `sysctl` 杜绝内核发包污染二层链路**：
  - `LinkLocalAddressing=no`、`IPv6AcceptRA=no`、`ActivationPolicy=up`
  - `net.ipv6.conf.<data_if>.disable_ipv6 = 1`
  - `net.ipv4.conf.<data_if>.arp_ignore = 8`、`net.ipv4.conf.<data_if>.arp_announce = 2`
  - `net.ipv4.ip_forward = 0`（透明二层模式严禁开启三层转发）
- **多队列 / 直通 IRQ 与 CPU 隔离**：
  - 避免 `irqbalance` 扰动数据面网卡，按队列固定硬件 IRQ 亲和性；
  - 可选内核启动参数 `isolcpus=managed_irq,domain,1..N nohz_full=1..N rcu_nocbs=1..N`（预留 Core 0 承载控制面与 OOB，降低 L1 尾延迟抖动）。

#### （3）单口 `side-router` / `host` 模式（对齐 [nft.rs](../crates/thunderwall-loader/src/nft.rs) 校验）

- `net.ipv4.ip_forward = 1`（仅 `side-router`）
- `net.ipv4.conf.all.send_redirects = 0`、`net.ipv4.conf.<iface>.send_redirects = 0`
- `net.ipv4.conf.all.rp_filter = 2`、`net.ipv4.conf.<iface>.rp_filter = 2`
- `net.netfilter.nf_conntrack_max = 262144`（配合模块参数 `hashsize = 65536`）、`net.netfilter.nf_conntrack_tcp_timeout_established = 3600`
- `net.core.rmem_max = 16777216`、`net.core.wmem_max = 16777216`、`net.core.netdev_max_backlog = 16384`

#### （4）OOB 管理口（`eth0`）

- `net.ipv4.tcp_syncookies = 1`、`net.ipv4.conf.<oob>.rp_filter = 1`、`accept_redirects = 0`、`accept_source_route = 0`
- 管理口独立加载最小 `nftables` 入站白名单（仅放行管理网段 SSH 与 ConnectRPC TLS）。

### 4.3 系统基底安全参数与纵深沙箱基线

- **ThunderWall 架构专属安全红利**：
  - **`kernel.io_uring_disabled = 2`**：呼应 [architecture.md](architecture.md) 铁律 #4（彻底不引入 `io_uring`），全系统禁用 `io_uring`，直接封死近几年 Linux 内核本地提权高发攻击面，对引擎零影响。
  - **`kernel.kexec_load_disabled = 1`**：与本计划放弃 `kexec` 的 Non-Goal 对齐，内核态直接封锁 `kexec` 系统调用。
- **内核 `sysctl` 安全基线**：
  - `kernel.unprivileged_bpf_disabled = 1`（`thunderwall-loader` 持 `CAP_BPF` 不受影响）
  - `kernel.perf_event_paranoid = 3`（需在 KVM 门禁中实测验证 `CAP_PERFMON` 行为）
  - `kernel.kptr_restrict = 2`、`kernel.dmesg_restrict = 1`、`kernel.sysrq = 0`
  - `kernel.yama.ptrace_scope = 2`（防同机进程 `ptrace` 读取 Token 与 TLS 私钥）
  - `fs.suid_dumpable = 0`、`fs.protected_hardlinks = 1`、`fs.protected_symlinks = 1`、`fs.protected_fifos = 2`、`fs.protected_regular = 2`
  - 彻底禁用 Swap / `zram`（配合 `LimitMEMLOCK=infinity`，防凭证换出落盘与延迟抖动）。
- **内核 Cmdline 安全基线**：
  - `lockdown=integrity`（禁止运行期篡改内核，勿用 `confidentiality` 以免误伤 BPF/诊断）
  - `slab_nomerge`、`page_alloc.shuffle=1`、`vsyscall=none`、`mitigations=auto`
  - `init_on_alloc=1`（L0 零拷贝 DEVMAP 与 L1 预分配 Slab 热路径极少触发内核页分配；仍需在物理网卡压测确认 PPS 影响）
  - **禁止添加 `nowatchdog`**，确保 `RuntimeWatchdogSec=30s` 协同 PVE `i6300esb` 生效。
- **服务与 SSH 收敛**：
  - **SSH**：仅通过 `ListenAddress` 绑定 OOB 管理口 IP，禁用密码登录、端口转发与 X11 转发。
  - **`thunderwall.service`**：最小 4 项 `CAP_*` + `NoNewPrivileges=true` + `ProtectSystem=strict` + `ProtectHome=true` + `PrivateTmp=true` + `RestrictNamespaces=true` + `RestrictSUIDSGID=true` + `OOMScoreAdjust=-900` + `ManagedOOMPreference=avoid` + SELinux `enforcing`。
  - **`thunderwall-l2.service`**：`CapabilityBoundingSet=`（全空）、`DynamicUser=yes`、`MemoryDenyWriteExecute=true`、`ProtectSystem=strict`；若仅跑本地 Webhook，叠加 `IPAddressDeny=any` 与 `IPAddressAllow=localhost`。

### 4.4 严禁盲抄通用安全基线的 3 条反例

> [!WARNING]
> 以下参数在通用 CIS/STIG 基线中常见，但会直接破坏 ThunderWall 功能或吞吐，**严禁盲目开启**：
> 1. **禁止对启用 `--features wasm-aot` 的 `thunderwall.service` 开启 `MemoryDenyWriteExecute=true`**：Wasmtime 反序列化 `.cwasm` 需要 `PROT_EXEC` 映射（仅可在无 Wasm 的 `thunderwall-l2.service` 上启用）。
> 2. **禁止设置 `net.core.bpf_jit_harden = 2`**：对特权 XDP 常量盲化会严重拉低转发吞吐；正确组合为 `unprivileged_bpf_disabled = 1` + `bpf_jit_harden = 0`。
> 3. **禁止在启动阶段盲目设置 `kernel.modules_disabled = 1`**：除非确认 `nf_conntrack`、`nf_tables`、`nft_nat`、`8021q` 等按需模块均已静态预加载，否则切换 `host`/`side-router` 模式时 `nft` 加载规则会直接失败。

---

## 5. 分阶段实施计划与验收标准

### Phase 1：Docker `ubuntu:26.04` 迁移与验证
- [ ] 将 [deploy/docker/Dockerfile](../deploy/docker/Dockerfile) 的 `builder`、`runtime-base`、`l2-base` 切换至 `ubuntu:26.04`（保持 `runtime`、`runtime-prebuilt`［默认］、`l2`、`l2-prebuilt` 四个 target 名不变）。
- [ ] 按需补充 `tw-wasm-pack` 产物复制或可选构建参数，保证 `.cwasm` 权限为 `0644`。
- [ ] 同步更新 [deploy/docker/docker-compose.yml](../deploy/docker/docker-compose.yml) 与相关注释（明确宿主 glibc `<= 2.43` 约束）。
- [ ] **验收标准**：4 个 Docker target 全部构建成功；在真实 Ubuntu 26.04 / Linux 7.0 KVM 环境跑通 [scripts/kvm-e2e.sh](../scripts/kvm-e2e.sh)（输出 `KVM_E2E_ALL_PASS`），并验证 `rust-coreutils` / `sudo-rs` 下脚本无兼容性问题；完成一次 Zero-Detach 容器热替换（`reused` 等于 `pinned`、`created=0`、`action=replaced`）。

### Phase 2：Fedora `bootc` 骨架、全栈 `systemd` 与 PVE `qcow2` 出包
- [ ] 创建 `deploy/bootc/` 目录及 `Containerfile`、`config.toml`（`systemd-boot` UEFI，PVE 须配置 `BIOS = OVMF (UEFI)` + EFI Disk）、`dracut/`、`network/`、`resolved/`、`cloud-init/`、`sysctl.d/`、`systemd/*`、`selinux/thunderwall.te`。
- [ ] 完成 `NetworkManager*` / `firewalld` / `chrony` 移除并切换至 `systemd-networkd` / `systemd-resolved` / `systemd-timesyncd`，验证 `cloud-init` `network.renderers: [networkd]` 正常下发 OOB 配置且 `qemu-guest-agent` 正常工作。
- [ ] 通过 `dracut` 裁剪 initramfs 并执行 `systemd-analyze` 测量，调优至 PVE 冷启动目标 **`<= 4s`**。
- [ ] 保持 Fedora **SELinux `enforcing`**，补全最小权限策略以放行 `thunderwall-loader` 的 eBPF / XDP / `bpffs` / `AF_XDP` / `nft` / UDS 行为（禁止一刀切关闭 SELinux）。
- [ ] **验收标准**：在开启全套加固 `sysctl`/cmdline（`io_uring_disabled=2`、`kexec_load_disabled=1`、`unprivileged_bpf_disabled=1`、`perf_event_paranoid=3`、`lockdown=integrity`）且 SELinux `enforcing` 的 Fedora `bootc` 实核 KVM 中跑通 [scripts/kvm-e2e.sh](../scripts/kvm-e2e.sh) 全部 6 个场景，零 AVC 拒绝阻断；`thunderwall.service` 在 `ProtectSystem=strict` 与最小 4 项 `CAP_*` 下稳定运行。

### Phase 3：`greenboot` 自动更新与故障注入回滚演练
- [ ] 编写并集成 `deploy/bootc/greenboot/01-thunderwall-health.sh`（覆盖未初始化首启放行与已配置网关强校验）。
- [ ] 校验 `systemd-boot` 与 `greenboot` 回滚触发单元依赖顺序（避免关机事务冲突导致 rollback trigger 未执行）。
- [ ] 交付两种 `bootc-fetch-apply-updates.timer` 预设（默认 stage-only、HA 错峰 `--apply`），并评估纯用户态更新下的 `bootc upgrade --soft-reboot=auto`。
- [ ] 在 PVE 测试 VM 中启用 QEMU Watchdog（`i6300esb`）并完成 **3 项故障注入回滚演练**：
  1. 故障镜像触发 eBPF / `/healthz` 自检失败 → 验证 `greenboot` 自动回滚至上一代；
  2. 模拟启动卡死 / 内核异常 → 验证 Watchdog 超时重启并自动回退；
  3. 跨升级与回滚校验 `/etc` 快照回退语义与 `/var/lib/thunderwall/lkg/`、`/var/log/journal` 严格保留行为。
- [ ] **验收标准**：3 项演练均在无人工介入下自动恢复业务并符合 `/etc` vs `/var` 持久化边界。

### Phase 4：CI 镜像工厂、签名、文档同步与可选增强
- [ ] 配置定时 CI：监测上游 `ubuntu:26.04` 与 `quay.io/fedora/fedora-bootc:45` digest → 重建 → KVM 门禁 → `cosign` 签名发布至 OCI Registry。
- [ ] 同步更新 [deployment-runbook.md](deployment-runbook.md) 与 [../README.md](../README.md)，补充 Fedora `bootc` PVE 导入、升级、回滚与 Ubuntu 26.04 Docker 构建指引。
- [ ] **后续可选增强**：
  - 评估将 `thunderwall-l2` Docker target 迁至 Chiseled Ubuntu / distroless；
  - 按高安全需求增加严格无状态（tmpfs `/` + 外置 syslog）启动 profile。

---

## 6. 关键风险与缓解矩阵

| 风险 / 坑点 | 影响 | 缓解措施 |
| :--- | :--- | :--- |
| **Docker Hub 无官方 `ubuntu:26.04-slim` tag** | Dockerfile 直接引用会拉取失败 | 统一使用 `ubuntu:26.04`（Rockcraft 精简基础镜像）；`l2` 后续评估 Chiseled / distroless |
| **宿主机 glibc `> 2.43` 执行 `runtime-prebuilt` / `l2-prebuilt`** | 容器启动报 `GLIBC_2.x not found` | 文档与构建注释显式标注宿主 glibc `<= 2.43` 约束；更高 glibc 构建机强制走 `--target runtime` / `--target l2` |
| **`systemd-boot` 依赖 UEFI（不支持旧版 SeaBIOS）** | PVE 导入 `qcow2` 后无法启动 | 在 `config.toml` 与部署文档明确强制 PVE `BIOS = OVMF (UEFI)` + EFI Disk |
| **移除 `NetworkManager` 后未配置 `cloud-init` renderer** | 首次启动无法从 PVE `cloud-init` 注入 OOB 网络配置导致失联 | 镜像内预置 `deploy/bootc/cloud-init/90-networkd.cfg`（`network.renderers: [networkd]`）并在 Phase 2 KVM 中实测 |
| **`bootc rollback` 会将 `/etc` 回退至上一代快照** | 回滚后丢失故障代期间对 `/etc` 的新改动 | 明确 `/etc` vs `/var` 边界：需跨回滚保留的动态规则、数据集与 LKG 统一锚定在 `/var/lib/thunderwall/` 下 |
| **Fedora SELinux `enforcing` 拦截 eBPF / `AF_XDP` / `nft`** | `thunderwall.service` 启动失败 | 编写并随镜像交付最小 `deploy/bootc/selinux/thunderwall.te`，并在 Phase 2 KVM 门禁中强制于 `enforcing` 模式下验证 |
| **首次开机未配置网卡时 `greenboot` 误判失败** | 刚导入的 PVE 镜像陷入循环回滚 | 健康检查脚本显式区分“未初始化首启（放行等待 `cloud-init`/配置）”与“已配置网关（强校验全部已注册的 map / XDP / `/healthz`）” |
| **上游 Fedora / Ubuntu 内核 BPF verifier 变更** | `aya-ebpf 0.3` 旧式 `maps` 段或 `syscall_evict.rs`（`BPF_PROG_TYPE_SYSCALL`）加载失败 | **CI 强制先过 `scripts/kvm-e2e.sh` 才允许签名推 `:stable`**；坏内核直接在 CI 阻断 |
| **单机无 Bypass 串接网关半夜自动重启** | 业务遭遇非预期 5–8 秒闪断 | 节点端默认仅启用后台自动 stage（`bootc upgrade`），仅在双机 HA / 硬件 Bypass / 旁路场景显式开启错峰 `--apply` 自动重启 |

> [!NOTE]
> **明确不做（Non-Goal）：不引入 `kexec` 热切换内核**。PVE 虚拟机冷重启仅 5–8 秒，`kexec` 收益极低，却会引入非标准引导状态机、Secure Boot 签名约束与直通网卡未冷电复位的驱动风险；核心干线零断网诉求统一由双机 HA 错峰升级或硬件 Bypass 解决，PVE 与裸金属全部采用标准 `bootc` 冷重启 + `greenboot` + Watchdog 自动回滚。
