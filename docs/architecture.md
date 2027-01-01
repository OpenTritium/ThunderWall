# ThunderWall 分路径防火墙架构

> [!IMPORTANT]
本项目负责报文接入、流量识别、策略执行和遥测输出。外部控制端通过 Protobuf 和 ConnectRPC 发布规则与数据集。本文保留设计路线和部署目标，具体发布顺序、故障语义和 API 迁移见[检测快照与发布回执](snapshot-publication.md)。

用户态程序只支持 Linux。[公共 crate 入口](../crates/thunderwall-common/src/lib.rs) 统一限制编译目标，
XDP 程序单独使用 `bpfel-unknown-none`。Linux x86-64 的 [v2 构建基线和运行时 AVX2 选择](constants.md#校验和的-cpu-选择) 适用于同一份二进制。

---

## 1. 设计原则

跨层协议编号、位分配、map 清单和默认值的维护位置见[常量归属与 Rust API 迁移](constants.md)。地址类型、流方向与编码边界见[IP 地址与流键](ip-addresses.md)。

1. **分离快慢路径。** XDP 处理已卸载连接与无状态策略，AF_XDP 工作线程检查需要更多信息的流。实际卸载比例由规则、协议与流量分布决定。
2. **显式管理容量。** 预分配 UMEM、流槽位和重组页。快照、片段队列、插件与遥测另行计入容量预算。流在工作线程内持有状态。
3. **保持规则顺序。** 控制面编译 CEL 子集。工作线程先用三四层索引缩小候选范围，再按优先级请求必要的协议事实，保留 First-Match 语义。
4. **隔离 I/O。** AF_XDP 与 NFQUEUE 使用同步工作线程。可选 RPC 运行在独立线程，协调器通过有界队列发布变更。
5. **对外报告可验证的状态。** 区分策略提交、各工作线程安装、内核驱逐与持久化结果。区分报文判决、发送提交和完成通知。

---

## 2. 全景系统架构

```mermaid
flowchart TD
    subgraph EXT["外部控制与生态服务 (完全解耦 · 按需接入)"]
        CTRL["规则编排与策略服务"]
        INTEL["情报与资产标签服务 (CrowdSec/STIX/AD/DHCP/主机探针)"]
        SIEM["外部观测与跨流分析 (SIEM / OTel / Sonata+Sketch聚合)"]
    end

    subgraph API["统一外部边界 (Protobuf + ConnectRPC · 本地FileWatch / 反向出站穿NAT)"]
        IN_RULE["RuleSet 原子快照 (ACK/NACK)"]
        IN_DATA["DataSet 与 EntityTags 原地增量更新"]
        IN_BAN["FlowOverride 带TTL实时急刹"]
        OUT_TEL["FlowEventBatch 异步分级遥测"]
    end

    subgraph ENGINE["ThunderWall 数据面与控制服务"]
        subgraph C0["协调器、可选 RPC 线程与统计采样器"]
            COMP["PolicyCompiler (CEL -> Bit-Vector索引 + 零分配Typed IR + LKG)"]
            SNAP["SnapshotPublisher 管理 InspectionSnapshot"]
            SWEEP["XDP 连接驱逐与独立的统计采样"]
            TEL["TelemetryHub 按优先级合并各线程事件"]
        end

        subgraph L1["Core 1..N · L1 同步 TPC 慢路径 (原生线程 · 无Tokio · 无io_uring)"]
            XSK["AF_XDP 环与自适应 poll"]
            MEM["UMEM、FlowStore 与重组缓冲区"]
            EVAL["Bit-Vector预筛 -> 有序短路求值(Typed IR) -> 按需懒DPI + 纯Rust SIMD多模"]
            DNS["每个工作线程独立的 DnsCache"]
        end

        subgraph L0["L0 Linux 内核极速快路径 (Aya eBPF · XDP_DRV · Pinned Link & Maps)"]
            XDP["XDP 入口: EtherType白名单 -> 有界包头展开 -> Override快跳 -> Allow/BlockFlowMap"]
            PRE["Stage 0 硬防线 (高优静态黑名单 LpmTrie / IpTagMap / 限速)"]
            FAST["已卸载流和 ARP 的直通或镜像副本丢弃"]
        end
    end

    NIC["数据面端口对 (IFF_PROMISC · 禁VLAN卸载 · 独立于OOB管理口)"]

    CTRL --> IN_RULE
    INTEL --> IN_DATA
    SIEM --> IN_BAN
    OUT_TEL --> SIEM

    IN_RULE --> COMP
    IN_DATA -->|"原地原子更新 Set/IpTagMap (零重编译)"| PRE
    IN_DATA -->|"原地原子更新 L1 DataSet"| SNAP
    IN_BAN -->|"写 OverrideMap + 置位 active_mask"| XDP
    COMP --> PRE
    COMP --> SNAP
    COMP -.->|"按需在安装完成后驱逐"| SWEEP
    SWEEP <--> XDP

    NIC <--> XDP
    XDP -->|"ARP 或命中有效流"| FAST
    XDP -->|"新流 / 分片 / 需深审 (经背压与心跳检查)"| XSK
    SNAP -.->|"批次边界准备与安装"| EVAL
    XSK --> MEM --> EVAL
    EVAL <--> DNS
    EVAL -->|"按判决和交付状态更新流表"| XDP
    EVAL -->|"放行发包或旁路干扰 RST"| XSK
    EVAL -.->|"写入有界的分级事件环"| TEL
    TEL --> OUT_TEL
```

---

## 3. L0/L1 快慢路径与存量连接

### 3.1 L0 内核精确查表顺序（消除大象流查表爆炸与有状态断链）

每个进入 L0 XDP（`XDP_DRV`）的报文严格按以下 5 步执行，确保 **90%+ 已判定大象流在常态下仅做 1 次 Map 查询即零拷贝直通**：

1. **EtherType 白名单与有界头解析**：
   - 仅放行 `IPv4`/`IPv6`/`ARP`/受控 `802.1Q VLAN`（最多展开 2 层 VLAN + 可选 IPv4 变长 IHL + 最多 4 层 IPv6 扩展头）；`STP`/`LLDP` 按端口开关受控透传，未知 EtherType、超深扩展头或解析畸形**默认 `XDP_DROP`**（严禁直通）。
   - 展开 VLAN 后，XDP 按 EtherType 识别 ARP，跳过载荷解析和 L1。Tier 1B 通过 `DEVMAP` 转发到对端，Tier 1A 用 `XDP_DROP` 丢弃镜像副本。
   - 任何 **IPv4/IPv6 分片包**（无完整 L4 端口）统一经 `XSKMAP` 导向固定分片重组 worker，绝不在多核 RSS 下撕裂重组表。
   - 对完整 IP 包按地址和端口排序，构造双向 `CanonicalFlowKey`。方向单独保存。访问 BPF map 时转换为 40 字节的 `WireFlowKey`。
2. **急刹位图快跳（`OverrideMap`）**：
   - 检查只读全局配置 `override_active_mask`（bit 标志当前是否存在活跃五元组/IP/CIDR 急刹）；**常态为 0 时直接跳过，0 次查表**。非零时按位查对应 `OverrideMap`（验 `expire_sec`），命中即 `XDP_DROP` 或直通。
3. **流表前置（`BlockFlowMap` 与 `AllowFlowMap` 物理分离）**：
   - **先查独立 `BlockFlowMap`**（防海量短命正常流用 LRU 把已封禁流挤出复活！）：命中直接 `XDP_DROP`（**`BlockFlowMap` 严禁被任何 `SYN` 踢回 L1**，仅允许空闲/TTL 过期）。
   - **再查 `AllowFlowMap`**（`BPF_MAP_TYPE_LRU_HASH`）：
     - 命中且未空闲超时（TCP 300s / UDP 60s）且非 `FLOW_PROBING`：
       - 若为普通数据包：在独立的同 Key **`FLOW_STATS_MAP`（`BPF_MAP_TYPE_PERCPU_HASH`，value 为 `thunderwall_common::FlowStats` 16B）** 累加 `packets`/`bytes`（零原子指令、零多核缓存行乒乓！）；Tier 1B 执行 `bpf_redirect_map(&DEVMAP, peer_ifindex, XDP_DROP)` 零拷贝线速直通，Tier 1A 直接 `XDP_DROP` 丢弃镜像副本。
       - 若为 **`SYN(无ACK)` / `FIN` / `RST`**：**绝不无验证直接删改表项或踢回整条大象流**（防 100x 伪造包放大 DoS）；仅按每流限频（如 1 次/5s）将控制包副本或单包送 L1，由 L1 验证对端双向确认（`SYN-ACK` 匹配 `SEQ+1` 或 `FIN-ACK`）后再原子重置为 `FLOW_PROBING`（递增 `flow_gen`）或置 `closing` 标志缩 TTL 至 5s。
4. **Stage 0 硬防线（仅新流/未决流触发，不拖慢大象流）**：
   - 仅下沉最高优先级的**无状态威胁黑名单 `LpmTrie`（`DROP`）**、**显式双向静态 Bypass** 与限速令牌桶，以及按 `IpTagMap` 原地更新的静态标签封禁。
   - **绝不下沉复杂多维有状态 `ALLOW` 规则至 L0**（彻底消除 `LpmTrie` 最长前缀匹配与 First-Match 优先级冲突，杜绝回程 `SYN-ACK` 断链与遥测漏报）。
5. **背压与心跳检查 → 送入 L1**：
   - 按 `QueueToWorkerMap[port_id * MAX_Q + ctx->rx_queue_index]` 查得 `worker_id`，再读 `WorkerStateMap[worker_id]`：若心跳超时（>200ms，对齐 `CLOCK_MONOTONIC`）或 L1 主动置位 `overloaded = 1`（环/Slab 水位 >80% 置位、<50% 复位），由 L0 **主动**按网段 `fail_mode` 走 `DEVMAP`（`open`）或 `XDP_DROP`（`closed`，**Tier 1B 严禁返回 `XDP_PASS`**）。
   - 健康时经 `bpf_redirect_map(&XSKMAP, port_id * MAX_Q + ctx->rx_queue_index, ...)` 送入 L1。

> [!NOTE]
> **执行与观测边界**
> 1. **确认与发送。** L1 校验报文并处理重组冲突。首次客户请求产生的 TCP 或 QUIC 待确认放行需要符合条件的对端响应。串接模式还要等待对应批次的 TX 完成通知。重置和快照切换会撤销尚未完成的授权。
> 2. **存量连接。** XDP 保存端点、SNI、注册域名、JA4 和应用协议等可用信息。按需驱逐只依据现有证据，无法复原从未采集的事实。工作线程与内核表复用相同的匹配器，扫描前先固定去重后的候选键，再分批读取当前值。
> 3. **多请求与首包暂存边界**：命中含 `http.*` 或 `payload.matches` 分支的明文流，**禁止首请求后卸载 L0**（保持在 L1 持续逐请求审查，防 HTTP/1.1 Keep-Alive 请求#2 走私）；Tier 1B 跨分段拼包**严禁长期扣留 UMEM 帧**，必须拷贝进 `ReasmSlab` 并归还 UMEM，单流暂存超时 ≤50ms，超 32KB 未闭合强制打标 `dpi.truncated=true`（默认 `DROP`）。
> 4. **遥测。** XDP 配合 RPC 运行时由独立线程采样 FLOW_STATS_MAP。完整扫描连续两次未见某条记录后回收其增量状态。中断或失败的扫描不会触发过期。队列丢弃、采样错误和容量不足分别报告。

### 3.2 核心交互时序

```mermaid
sequenceDiagram
    participant Net as 网络流量
    participant L0 as L0_XDP快路径
    participant L1 as L1_TPC数据核
    participant C0 as Core0_控制核
    participant Ext as 外部控制服务

    Note over Net,L1: 阶段一: 新连接首包识别 + 双向确认后卸载 L0
    Net->>L0: TCP SYN / SYN-ACK / ACK / TLS ClientHello
    L0->>L0: Override快跳 -> Block/Allow未命中 -> Stage0未命中
    L0->>L1: AF_XDP (XDP_COPY) 送入绑定 worker
    L1->>L1: Bit-Vector预筛 -> 懒DPI -> Typed IR 判定 ALLOW (等待对端确认SEQ)
    Net->>L0: 对端回包确认 (ServerHello / ACK) -> 送 L1 校验通过
    L1->>Net: 提交发送，登记与流实例绑定的回执
    L1-->>L0: 收齐完成通知后写入 AllowFlowMap，并上报放行事件

    Note over Net,L0: 阶段二，已卸载的普通数据包走内核快路径
    Net->>L0: 包N..M (大文件/视频流)
    L0->>L0: Override快跳(0查表) -> 命中 AllowFlowMap -> 累加 PerCpuStats(FLOW_STATS_MAP)
    L0->>Net: Tier 1B DEVMAP 零拷贝直通 / Tier 1A XDP_DROP 丢弃副本

    Note over L0,Ext: 阶段三A: 定向急刹 (毫秒级, 0惊群)
    Ext->>C0: UpsertFlowOverride(ip/5-tuple, DROP, ttl=300s)
    C0-->>L0: 写 OverrideMap + 置位 override_active_mask
    C0-->>Ext: 返回 Receipt
    Net->>L0: 恶意流下一包到达 -> 命中 OverrideMap -> 立即 XDP_DROP

    Note over L0,Ext: 阶段三B，更新规则并重新检查已放行连接
    Ext->>C0: ApplyRuleSet(v11, evict_existing=true)
    C0->>L1: 发送编译后的候选快照
    L1-->>C0: 各线程在批次边界确认已准备
    C0->>L1: 提交快照
    L1-->>C0: 安装并清理待确认授权，按需撤销匹配的放行
    C0->>L0: 所有工作线程完成安装后，按保存的指纹扫描内核放行表
    C0->>L0: 检查 flow_gen，封禁并移除仍匹配的放行项
    C0-->>Ext: 返回版本、驱逐数和警告，未完成工作由协调器重试
```

---

## 4. 策略生效、热升级与分级熔断状态机

```mermaid
stateDiagram-v2
    state "正常运行 (Enforce / Shadow)" as Normal
    state "预编译与静态校验" as Validating
    state "分级降级 (L0硬防线保底 · 按网段 DEVMAP Fail-Open 或 XDP_DROP)" as Degraded
    state "平滑热重启 (Pinned Link & Maps · XDP_COPY 零硬件队列重置)" as Upgrading

    [*] --> Normal: 启动加载 LKG 快照 + 挂载/复用 Pinned Link & Maps
    Normal --> Validating: Core 0 收到新 RuleSet (vN+1)
    Validating --> Normal: 校验失败 -> 返回 NACK 并保持 vN
    Validating --> Normal: 准备失败或提交前取消，保持原快照
    Validating --> Committed: 全部工作线程准备就绪，协调器提交
    Committed --> Normal: 安装和所需后处理完成
    Committed --> Reconciling: 已提交，返回警告
    Reconciling --> Normal: 完成待办工作并清除降级标记

    Normal --> Upgrading: 旧进程置 UpgradingFlag(500ms) 后退出 · 新进程接管
    Upgrading --> Normal: 新进程接管，空窗期间按 fail_mode 处理

    Normal --> Degraded: 某 worker 心跳超时 (>200ms) 或主动置位 overloaded
    Degraded --> Normal: worker 恢复心跳且水位低于 50%
```

- **Phase 1 即强制 `BPF Link + Maps Pinning`**：`thunderwall-loader` 被 `SIGKILL` 强杀时，Pinned `bpf_link` 保证 XDP 程序与 `DEVMAP`/`OverrideMap`/`BlockFlowMap`/`AllowFlowMap` 留在内核永不卸载，200ms 内触发按网段 `DEVMAP` Fail-Open 或 `XDP_DROP` Fail-Closed，绝不造成双口黑洞。
- **诚实热重启语义**：配合 `XDP_COPY`，旧进程关闭 XSK **不触发网卡硬件队列重置**，已卸载到 `AllowFlowMap` 的 SSH/大文件流真 0 断链、0 丢包；仅在旧进程关口至新进程重新 `bind()` 的 `<20ms` 极短空窗内，新到达的连接按策略 `fail_mode` 透明兜底（若未来需新流 0 空窗，可通过 UDS `SCM_RIGHTS` 移交 `xsk_fd`）。

---

## 5. 线程拓扑、极简 I/O 二分法、硬件适配与冷热拆池

### 5.1 工作线程与控制面

```mermaid
flowchart TD
    NIC["数据面端口对 A/B (多硬件队列全开 · 与 OOB 管理口隔离)"]

    subgraph C0["协调器与可选 RPC 服务"]
        API["ConnectRPC / FileWatch / 反向出站穿NAT"]
        COMP["PolicyCompiler 与 SnapshotPublisher"]
        SWEEP["独立统计采样器"]
        TEL["遥测聚合器 (分级消费 -> 攒批编码 Protobuf)"]
    end

    subgraph C1["Core 1 · 原生同步 TPC Worker (std::thread 绑核)"]
        IO1["自持 AF_XDP 环 + 自适应 poll() (无io_uring)"]
        MEM1["UMEM、FlowStore 与重组缓冲区"]
        ENG1["核内独占态: Bit-Vector预筛 + Typed IR + 懒DPI + Live DataSet"]
        RB1["工作线程 1 的分级事件环"]
    end

    subgraph CN["Core N · 原生同步 TPC Worker (std::thread 绑核)"]
        ION["自持 AF_XDP 环 + 自适应 poll() (无io_uring)"]
        MEMN["UMEM、FlowStore 与重组缓冲区"]
        ENGN["核内独占态: Bit-Vector预筛 + Typed IR + 懒DPI + Live DataSet"]
        RBN["工作线程 N 的分级事件环"]
    end

    DNS1["本地 DNS 缓存 1"]
    DNSN["本地 DNS 缓存 N"]

    NIC -->|"XSK (XDP_COPY 串接 / 可选 ZC 旁路)"| IO1
    NIC -->|"XSK"| ION
    API --> COMP
    COMP -.->|"准备与安装"| ENG1
    COMP -.->|"准备与安装"| ENGN
    SWEEP -->|"低优先级统计"| TEL

    IO1 --> MEM1 --> ENG1 --> RB1
    ION --> MEMN --> ENGN --> RBN
    ENG1 <--> DNS1
    ENGN <--> DNSN
    RB1 -->|"高优先级先出，丢弃计数"| TEL
    RBN -->|"高优先级先出，丢弃计数"| TEL
```

### 5.2 I/O 与线程职责

| 线程域 | 选定 I/O 模型 | 具体职责 | 工程优势 |
| :--- | :--- | :--- | :--- |
| L1 工作线程 | AF_XDP 环或 NFQUEUE | 报文检查、重组、发送与回执处理 | 每个线程独占流状态 |
| 协调器与服务线程 | 同步协调器、可选 Tokio 运行时、独立统计线程 | 文件监听、RPC、快照发布、后端更新、遥测 | 把慢速控制操作移出报文处理循环 |

### 5.3 AF_XDP 硬件现实与双网卡模式适配

启动时通过 netlink/ethtool 对数据面端口对执行**强前置校验**（任一失败拒绝上线）：开启 `IFF_PROMISC`，关闭 `rx-vlan-offload`/`rx-vlan-stag-hw-parse`/`rx-vlan-filter`/`gro`/`lro`/`tso`（并按需关闭 pause frame 防背压传染），通过 `SIOCGIFMTU` 强校验 `NIC_A.mtu == NIC_B.mtu`（Phase 1/2 基线支持标准 MTU 68..=1500B；9000B 巨帧单列为后续 `xdp_frags` 特性）。双口跨设备转发统一使用 `XDP_SHARED_UMEM` + 每 `(netdev, qid)` 独立 `FILL`/`COMPLETION` 环 + CQ 地址按 `chunk_size` 向下对齐归还公共帧池。

1. **多核对称 TPC 模式（万兆 / 企业推荐）**：使用支持自定义对称 Toeplitz RSS Key 的网卡（如 Intel `i350` / `X710` / `E810` / Mellanox `ConnectX-4+`），双口配相同队列数 `N` 与对称 Key，Core `k` 同时绑 `NIC_A[q=k]` 与 `NIC_B[q=k]`。
2. **入门网卡单 L1 核多队列模式（1G/2.5G，如 Intel N100 + `i226-V`）**：**保留网卡全部 4 个硬件 RX 队列**并把 IRQ 绑至多核，让 **L0 XDP 真正多核并发跑满 `DEVMAP` 大象流**；仅用 **1 个 L1 线程同时轮询双口全部 8 个 XSK**（共享 1 个 UMEM + 8 组独立 FQ/CQ），零跨核锁且彻底消除非对称 RSS 双向流归核问题。

### 5.4 容量与内存核算

下表列出默认配置。工作线程还持有解析器、插件和旁表，进程 RSS 也包括共享索引、分配器和运行时开销。部署时应以目标配置实测峰值。

| 资源 | 当前配置 | 核算边界 |
| --- | --- | --- |
| AF_XDP UMEM | 每对队列 2,048 个 4 KiB 块，环深度 256 | 每对队列 8 MiB 数据区，不含描述符和环 |
| FlowStore | 默认 4,096 个流槽位，1,024 个 Stage 2 槽位 | 待确认索引按位标记，流槽位复用时同步释放相关状态 |
| TCP 重组 | 默认 4,096 个 1 KiB 页，单流最多 32 页，单来源默认 64 页 | 按原始 IPv4 或 IPv6 地址计费，另计位图与索引 |
| DNS | 每个管线默认 1,024 组缓存，4,096 个待处理查询槽位 | 工作线程之间不共享命中记录 |
| 跨队列分片 | 输入队列容量 512，重组输出容量 256 | 独立线程完成重组后交给工作线程 0 检测，重分片直接写入出口缓冲区 |
| 遥测 | 启用 RPC 时每个工作线程各有两个容量 1,024 的环 | 统计采样器另用低优先级环，满载时记录丢弃 |

参考 [PipelineConfig](../crates/thunderwall-engine/src/pipeline/types.rs)、[队列绑定](../crates/thunderwall-loader/src/xdp_daemon.rs) 和 [FragmentPort](../crates/thunderwall-loader/src/worker/frag.rs)。

### 5.5 发布与背压

规则和实时集合以同一个不可变快照发布，各线程在批次边界切换。普通刷新只访问待确认或等待交付的授权。要求重新评估已放行连接时，XDP 使用保留的指纹，NFQUEUE 轮换整个放行代号。具体的取消、等待和重试条件见[发布协议](snapshot-publication.md)。

水位统计采用实际占用的 UMEM、Stage 2 槽位和重组页，忽略零容量资源。任意资源超过 80% 触发过载，所有有效资源低于 50% 后解除。流表支持 LRU 淘汰，活跃流数量单独报告。

---

## 6. 规则降维模型、TCP/IP 五层协议矩阵与诚实安全边界

### 6.1 规则索引与按需解析

[编译器](../crates/thunderwall-policy/src/compiler.rs) 把规则转为有序的 Typed IR 和三四层索引。单个候选掩码表示 2,048 位，占 256 字节。完整索引所需内存取决于地址前缀、协议和端口范围的数量。

[端口索引](../crates/thunderwall-policy/src/index.rs) 对精确端口查表。区间数量达到 64 后，按起点排序并保存截至各位置的最大终点。查询跳过起点过大的区间，向前扫描到之前所有区间均不可能命中为止。重叠很密时仍可能扫描许多区间。

工作线程按优先级检查候选规则，按需提取缺失的协议事实。单独启用的 TLS 指纹采集和拒绝集也可能触发解析。Shadow 命中只记录动作，不能覆盖已生效的拒绝集或连接 ID 封禁。需要更多 TLS 数据时保留待定状态。

### 6.2 TCP/IP 五层协议分类与分期落地矩阵

| TCP/IP 层 | 涵盖协议分类 | 引擎归属与落地机制 | 分期归属 |
| :--- | :--- | :--- | :--- |
| **L1 物理层** | `IEEE 802.3 PHY`、光学 TAP、硬件 Bypass 继电器 | 网卡驱动 / 物理基础设施 | 硬件基线 |
| **L2 数据链路层** | `Ethernet II`、`802.1Q (VLAN)`、`QinQ`、`ARP`、`LLDP`/`STP` | **L0 eBPF**：EtherType 白名单 + 有界 VLAN 剥离 + 端口对无状态直通 | Phase 1 |
| **L3 网络层** | IPv4、IPv6、ICMP、ICMPv6、IP 分片、GRE、IPIP、NDP | XDP 按入口队列转交分片。L1 可在本地重组，或通过专用线程跨队列收敛后交给工作线程 0 处理 | 基础 Phase 1，NDP 与隧道 Phase 3 |
| **L4 传输层** | `TCP`、`UDP`、**`QUIC v1/v2`** (RFC 9000/9001/9369)、**`TLS 1.2/1.3`** | **L0 eBPF**：Canonical `Allow/BlockFlowMap` + `PerCpuStats`（`FLOW_STATS_MAP`，`FlowStats` 16B）；<br>**L1**：`JA4T`、TCP 分段重组与反重叠、**只读 SNI 提取**（仅观测判决，不做代理式目标 IP 篡改；含 TLS 后量子跨段重组、SNI/ALPN/`JA4`/`has_ech`）、QUIC v1/v2 Initial 多包 `CRYPTO` 重组（终判前**拦截 0-RTT**） | TLS Phase 0；QUIC v1/v2 Phase 2 |
| **L5 应用层** | **① 核心原生纯 Rust 解析器（Tier A，只吐客观原子字段）**：`DNS` (`valid_proto`/`qname`/`etld1`/`qtype`/`label_max_len`/`rcode`、DNSSEC 元数据 `ad`/`cd`/`do`/`has_rrsig` 及 `DS`/`RRSIG`/`NSEC`/`DNSKEY`/`NSEC3`/`NSEC3PARAM` 符号名，`DoT`/`DoH`/`DoQ` 与加密 `h2`/`h3` 握手元数据复用 TLS/QUIC；仅做元数据检测，不做密码学 `RRSIG` 验签)、极简 `HTTP/1.1` 基础头（仅 `Method`/`Host`/`URI` + Keep-Alive 边界）、内置轻量外层隧道（`SSH`/`OpenVPN`/`WireGuard`，未引用时零开销懒跳过）<br>**② 可选 Wasmtime 插件层（Tier B / Tier C，独立 crate + feature 默认关闭，详见 §6.2.1）**：`ZeroTier`（明文 `HELLO`）、`SOCKS4/5`、`HTTP CONNECT` 扩展、明文 `h2c`、`HTTP` 之上深度 L7（轻 WAF / API / GraphQL / gRPC-Web / WebSocket）、`SMB`/`RDP`/`DHCP`、`BitTorrent` & `PT (uTP/MSE-PE)`、通用反规避行为分析（`VLESS`/`Hysteria2`/`MTProto`/`Stratum`）、明文 `IKE` 及企业私有/工控 OT 协议（注：SaaS/远控/C2 在边界侧直接通过 `DOMAIN`/`JA4`/`CIDR`/`EntityTags` 实时集合匹配；加密 `h2`/`h3` 内容审计交由 TLS 终止网关/代理；已剔除数据库/中间件与载荷正则多模扫描） | **有序候选集按需懒驱动 `DpiDispatcher`**（借鉴 OpenGFW 增量产出 + **`done` 早停自我注销**，4 态：`Probing -> Dissecting / Behavioral -> Decided`，观测预算仅计非重传有效载荷包，默认 ≤16 包 / 16KB）；高频内联扩展保留 `CustomDissector` Rust Trait，长尾/高风险应用层走可选 `Wasmtime` 沙箱插件 | ① 核心 DNS/HTTP1.1/TLS Phase 0，SSH/WireGuard/OpenVPN Phase 2；② Wasmtime 插件层 Phase 3 按需 |

#### 6.2.1 协议四层归属与可选 Wasmtime 插件边界

按 **① 流量覆盖面与热路径耦合度、② 是否需要首包同步 `DROP`、③ 协议解析复杂度与 CVE 攻击面** 三个客观标准，将全部协议划分为四层归属；`thunderwall-wasm` 作为根 workspace 的非默认成员（`wasmtime` 经可选 Cargo feature 默认关闭，不污染 6 个核心 crate 与默认 `thunderwall-loader`）：

| 分层 | 运行位置与约束 | 覆盖协议 / 能力 | 选型理由 |
| :--- | :--- | :--- | :--- |
| **Tier A：原生核心**（常驻必选） | `thunderwall-common` 仅依赖 `no_std` `thiserror` 与 `xxhash-rust`（均关闭默认特性）；核心 6 crate 默认仅含经审计的 `#![no_std]` crate `{foldhash, httparse, subtle, thiserror, xxhash-rust}`（含 `thiserror` 编译期宏依赖链），热路径零堆分配、与 `ReasmSlab`/`DnsCache`/`JA4`/`0-RTT` 直连 | L2–L4、`TLS 1.2/1.3`、`QUIC v1/v2`（含加密 `h2`/`h3` 的 `SNI`/`ALPN`/`JA4`/`has_ech`/`0-RTT` 元数据）、`DNS`/`DNSSEC`（UDP/TCP 53、`DoT`/`DoH`/`DoQ` 元数据）、极简 `HTTP/1.1` 基础头（`Method`/`Host`/`URI` + Keep-Alive 边界）、`FET`、内置轻量外层隧道（`SSH`/`WireGuard`/`OpenVPN`） | 覆盖边界 90%+ 主体流量，必须微秒级零拷贝同步判决 |
| **Tier B：L1 内联 Wasmtime 插件**（可选，默认关闭） | 独立 crate；离线 AOT `.cwasm`、严格 **Fuel 指令配额**、**零 WASI 权限**、定长共享字节缓冲 ABI（禁 JSON/Protobuf 序列化）；仅在端口/首字节预过滤命中且流未终判时触发 1~N 次，**仅回写客观 `Facts` 交核心 CEL 判决** | `ZeroTier`（明文 `HELLO` 握手）、`SOCKS4/5`、`HTTP CONNECT` 扩展规则、明文 `h2c` 连接前导/首帧、明文 `IKE`、`SMB`/`RDP`/`DHCP`、企业私有/工控 OT 协议（如 `MQTT`/`Modbus` 基础头）、可选 `GRE`/`IPIP` 扩展策略 | 需要首包同步阻断，但属于长尾、易变或历史漏洞高发协议，Wasm 沙箱天然隔离崩溃与死循环 DoS |
| **Tier C：L2 旁路 Wasmtime 插件**（可选，默认关闭） | 绝不进入转发核；独立进程消费 `FlowEventBatch` 或首包/HTTP 头采样，命中后调现有 `UpsertFlowOverride`/`PatchDataSet` 毫秒级急刹 L0（允许首包放行，换转发核 **0 尾延迟抖动**） | `HTTP` 之上深度 L7（轻 WAF、API/GraphQL/gRPC-Web/WebSocket）、明文 `h2c` 有状态 HPACK 多流审计、跨流统计反规避（`VLESS`/`Hysteria2`/`MTProto`/`Stratum`、`BitTorrent`/`PT`、慢速隐蔽 DNS / ICMP 隧道）、`NDP` 资产发现、端口扫描、低频 C2 心跳 | 解析重、规则频繁变更、依赖跨包/跨连接状态或易受 HPACK Bomb/正则回溯影响 |
| **Tier D：集合直匹 / 明确不做** | 复用现有 `DOMAIN`/`JA4`/`CIDR`/`EntityTags` 实时集合；或不纳入边界防火墙 | SaaS/网盘/IM/远控/C2 集合直匹；加密 `h2`/`h3` 深层内容与 WAF（交由 TLS 终止网关/显式代理/主机探针，恪守无 MITM 边界）；数据库/中间件有线协议与通用载荷正则多模扫描（明确剔除） | 避免破坏弱侵入式边界定位、确定性 RSS 与最小攻击面 |

### 6.3 协议层与行为特征层严格解耦 + 跨连接降维 + 诚实安全边界

绝不把隧道/反规避的主观判定写死在具体协议连接解析层内，统一拆为三层闭环（以 53 端口 / DNS 隧道为例）：

1. **协议解析层（L1 纯客观，只吐原子事实）**：协议解析器不判断“是否隧道”，仅向 `FlowFact` 输出客观字段（如 `dns.valid_proto`、`dns.ad`、`dns.cd`、`dns.do`、`dns.has_rrsig`、`dns.qname_len`、`dns.label_max_len`、`dns.qtype`、`dns.rcode`、`tls.sni`、`tls.has_ech`；DNSSEC 仅提取线格式元数据并支持 `DS`/`RRSIG`/`NSEC`/`DNSKEY`/`NSEC3`/`NSEC3PARAM` 符号名，不做 `RRSIG` 密码学验签；其中 `dns.qtype`/`dns.rcode` 底层以数值 wire code（`U64`）存储，策略规则支持标准符号名如 `"TXT"`、`"NULL"`、`"NXDOMAIN"`，由 `thunderwall-policy` 在编译期映射为对应 wire code）。
2. **L1 单流行为特征层（实时毫秒级拦截显性隧道，零额外大状态）**：
   - **借鉴 OpenGFW / USENIX Security 2023 `FET`（Fully Encrypted Traffic）**：用 **5 条确定性轻量豁免规则**（`Popcount` 比特 1 密度 `3.4~4.6` + 首 6 字节/整体/连续 20B 可打印 ASCII 占比 + 已知协议头豁免）取代昂贵的 256-bin 香农熵直方图——**快 10 倍、0 持久化状态内存**。
   - **端口伪装与显性编码**：通过通用组合特征（如 `dst.port == 53 && (!dns.valid_proto || fet.yes)` 单包打死借 53 端口跑非 DNS 密文的隧道；`dns.label_max_len > 48 && dns.qtype in ["TXT","NULL"]` 抓显性编码外泄），无需给每种隧道工具写专属解析器。
3. **跨连接降维（强因果 `DnsCache` + 外部 L2 跨流行为层）**：
   - **强因果跨连接（v1 仅留 `DnsCache` 一张无 UB 共享表）**：`DnsCache[(client_ip, resolved_ip) -> (domain_hash, etld1_hash)]` **严禁单独作为免检白名单（ALLOW）依据**，仅用于阻断增强（如无 DNS 直连 IP / SNI-DNS 不一致）与审计；仅采信配置白名单内的可信 DNS 服务器且命中在途 `(txid, src_port, qname)` 的响应，单包最多写 4~8 条记录。
   - **统计聚合型跨连接（外部 L2：Sonata + Sketch 范式）**：**慢速隐蔽 DNS 隧道**（每包合法但跨数百 UDP 包向同一冷门 `etld1` 发出高基数随机子域 + 高 `NXDOMAIN`/`TXT` 占比，按 `(src_ip, dns.etld1)` 用 HyperLogLog 聚合）、端口扫描、`Hysteria2` 跨端口跳跃、`PT` 多高位端口并发刷流、低频 C2 心跳，全部由外部 L2 消费 `FlowEventBatch` 聚合检出，越界即调 `UpsertFlowOverride` / `PatchDataSet` 毫秒级急刹 L0。
- **诚实能力边界声明（不堆黑盒补丁）**：
  1. **无解密密码学边界**：对 TLS 1.3 **ECH** 内层域名、**HTTP/2-3 同连接多域名合并 / Domain Fronting**、及零统计差异强拟态隧道（如完美拟态的 Reality）存在天然不可见盲区；引擎暴露 `tls.has_ech` / `tls.has_sni` 供高敏网段按策略阻断，深层内容/DLP 审计明确交由 Tier 2/3 外部代理或主机探针。
  2. **存量加密流重审边界**：Core 0 后台扫描支持按 **IP/CIDR/`EntityTags`/精确域名/eTLD+1 泛域名/JA4/应用协议** 100% 急刹存量长连接；纯明文载荷子串/正则仅对后续新请求生效。
  3. **Tier 1A 旁路 RST 边界**：旁路模式明确定位为 **“零侵入观测 + Shadow 审计 + 尽力而为（Best-Effort）TCP 干扰”**（对 QUIC/UDP 免疫，且受 SEQ 竞态与端点丢弃 RST 限制）；需可靠阻断强制采用 **Tier 1B 串接**或联动上游路由器 ACL / BGP FlowSpec。

---

## 7. 极简纯 Rust 技术栈与硬件基线

### 7.1 100% 纯 Rust 零 FFI 核心栈

| 架构层次 | 选定技术 / Crate | 选型理由 |
| :--- | :--- | :--- |
| **主体语言** | **Rust** (MSRV 1.101+) | 内存安全根除 DPI RCE、零 GC 停顿、`const_assert!` 钉死内存布局。 |
| **核隔离与内存** | **原生 `libc` 绑核 + 自研定长冷热 Slab / Arena** | 128B `FlowEntry`（内联 `FlowEntryHot`/`FlowEntryMeta` 缓存行）+ 零载荷 `Stage2Slab` 索引池 + `ReasmSlab`，彻底消灭热路径全局堆分配；`thunderwall-common` 仅依赖 `no_std` `thiserror` 与 `xxhash-rust`，核心 6 crate 仅含 `{foldhash, httparse, subtle, thiserror, xxhash-rust}`（`afxdp`/`nfqueue` 按需启用 `libc`）。 |
| **内核 eBPF** | **`aya` (0.16+)** + **`aya-ebpf` (0.3)** | 100% 纯 Rust 前后端共享 `#[repr(C)]` 类型；原生 CO-RE/BTF、`BPF Link & Map Pinning`、`PERCPU_HASH`（因 `aya-ebpf 0.3`/`aya 0.16` 尚未提供 `BPF_PROG_TYPE_SYSCALL`，原子驱逐辅助程序由 `thunderwall-loader/src/syscall_evict.rs` 直接组装并通过 `SYS_bpf` 加载执行）。 |
| **报文接入与 I/O** | **自持原生 AF_XDP 封装（`thunderwall-io --features afxdp`）+ `poll()` + `PacketIo` Trait** | 完全掌控 `XDP_COPY`/`XDP_ZEROCOPY`、`XDP_SHARED_UMEM` 与独立 FQ/CQ；`PacketIo` 抽象 `AfXdpIo`（支持 `XDP_DRV` 与 `XDP_SKB` 通用回退）与 `PcapIo`（离线回归）。 |
| **协议解析** | **纯 Rust 原生核心解析器（`thunderwall-io` / `thunderwall-dpi`）** | 100% 纯 Rust 零 C++ FFI，仅引入经审计的零传递依赖 `#![no_std]` crate（`foldhash`、`httparse`），避免载荷正则/多模扫描破坏确定性 RSS 与攻击面最小化。 |
| **可选应用层插件（默认关闭）** | **非默认 workspace crate `thunderwall-wasm`（`wasmtime 52`，离线 AOT `.cwasm` + Fuel 配额 + 零 WASI）** | 不进 `default-members` 且默认 feature 关闭，以 Tier B 内联定长缓冲 ABI 承载长尾/高危协议，通过 `tw-wasm-pack`（`clap`/`sha2`/`tempfile`，产物权限 `0644`）预编译并由无 Cranelift 的 `thunderwall-loader --features wasm-aot` 加载。 |
| **规则引擎** | **自研 CEL 子集编译器（`thunderwall-policy`，仅依赖 `foldhash`）+ `BoolLogic` 栈式 VM + Bit-Vector 预索引 + 零分配 Typed IR + `InspectionPipeline`** | 保留 CEL 灵活表达力，热路径彻底零堆分配、零树爆炸、零优先级反转，支持 `LiveDataSetStore`（`dataset/`）、形式化验证（`verify/`）与 LKG 持久化。 |
| **序列化与 RPC** | **非默认 workspace crate `thunderwall-rpc`（`default = ["server"]`；Protobuf `buffa 0.9` + `connectrpc 0.10` + `rustls`/`ring`）** | 全栈唯一序列化协议；一份服务同时支持 Connect / 原生 gRPC / gRPC-Web / `curl` JSON，内建 `hyper` Prometheus `/metrics`、`tracing` stderr 诊断、mTLS 热轮换与反向出站 HTTP/2 穿 NAT 纳管（零 `aws-lc`/`openssl`）；生产 `thunderwall-l2` 经 `default-features = false` 消费客户端，零 `thunderwall-policy`/`rustls`/`tokio-rustls`。 |
| **分级遥测** | 每个生产者独立的有界环与 TelemetryHub | 优先消费高优先级环，轮换首个生产者。每个环独立加锁和统计丢弃 |

### 7.2 低成本硬件与布线基线

- **内核**：Linux **6.6 LTS+**（完整 BTF、`XDP_DRV`、BPF Link 原子替换、`bpf_timer`/`BPF_PROG_TYPE_SYSCALL`）。
- **入门硬件（约 ¥1,000–¥2,500）**：4~8 核 x86_64（如 Intel N100/N305）或 ARM64 工控机、4~8GB 内存、**至少 3 个网口**（2 个同型号同 MTU 数据面网口推荐 Intel `i226-V` / `i350` / `X710` 组成透明端口对 + **1 个独立 OOB 管理网口**承载 SSH 与 ConnectRPC）。

---

## 8. 统一外部契约、可选鉴权与极简工程布局

### 8.1 精简 Protobuf 契约（v1 无预埋废接口）

```protobuf
syntax = "proto3";
package thunderwall.engine.v1;

service FirewallControl {
  // 1. 低频规则逻辑：全量原子快照 + 编译校验回执 (ACK/NACK)
  rpc ApplyRuleSet(RuleSetSnapshot) returns (ApplyReceipt);

  // 2. 高频集合与上下文：原地原子增量更新 IP/CIDR/Domain/JA4 及 EntityTags (零重编译)
  rpc PatchDataSet(DataSetDelta) returns (PatchReceipt);

  // 3. 应急处置：带 TTL 的实时急刹/白名单，直接写 L0 OverrideMap (零惊群)
  rpc UpsertFlowOverride(FlowOverrideRequest) returns (OverrideReceipt);

  // 4. 引擎只读状态、各核健康度与遥测丢弃指标快照
  rpc GetEngineStatus(StatusRequest) returns (EngineStatus);
}

service FirewallTelemetry {
  // 异步批量流事件出口 (统一 FlowEvent 含 flow_id 与 oneof { Verdict, InterimUpdate, Summary })
  rpc StreamFlowEvents(TelemetrySubscribe) returns (stream FlowEventBatch);
}
```

> [!TIP]
> **文件热加载。** DirReloader 分别跟踪规则、IPv4 标签和拒绝网段。各文件独立确认，写表部分失败时保留差异以供重试。参见[数据集约定](snapshot-publication.md#数据集)。

### 8.2 可选传输与鉴权档位（不强制 mTLS，防误曝）

| 模式 | 传输与认证机制 | 适用场景 |
| :--- | :--- | :--- |
| **`uds`（单机默认）** | Unix Domain Socket + 文件权限 / `SO_PEERCRED` UID 校验 | 同机部署控制服务，免证书管理、零网络暴露 |
| **`tls_token`（轻量跨机）** | 纯 Rust `tokio-rustls` 单向 TLS 1.3 + Bearer Token（静态配置映射读/写权限） | 不愿维护客户端证书与私有 CA 的中小团队 |
| **`tls_mtls`（跨机高安全）** | `tokio-rustls`（仅 `ring`）双向 TLS 1.3 + 定时内容指纹与 `SIGHUP` 热轮换（LKG 保护、不断存量 HTTP/2 流） | 跨机生产环境、零信任内网或公网直连 |
| **`plaintext`（免加密直连）** | 明文 HTTP/1.1 & HTTP/2（仅允许绑定回环；绑定非回环地址**默认启动拒绝**，须显式传 `--unsafe-allow-plaintext-bind` 放行） | 已在 WireGuard/Tailscale 隧道内、物理隔离 OOB 管理网或本地调试 |

### 8.3 实际 Cargo 工程布局（10 个统一 Workspace Crate + 1 个独立 `exclude` eBPF Crate）

```text
thunderwall/
├── proto/                    # 唯一契约真源: thunderwall/v1/engine.proto
├── crates/                   # 根 workspace（10 个宿主 crate，default-members: 6 个核心 crate，共享 Cargo.lock）
│   ├── thunderwall-common/   # #![no_std] #[repr(C)] L0/L1 ABI 类型 + XXH3-64 (hash.rs)、eTLD+1 (domain.rs)、隧道 ID (tunnel.rs) & checksum/mod.rs（仅依赖 no_std thiserror、xxhash-rust）
│   ├── thunderwall-io/       # PacketIo / PcapIo / parse/{mod,ip,l4,tests}.rs / afxdp_linux/{mod,umem,socket,netdev,cpu,tests}.rs / nfqueue
│   ├── thunderwall-dpi/      # FlowSlab/Stage2Slab/ReasmSlab/IpFragReasm、DnsCache、FET、tls/、quic/、QuicCidTable (foldhash/httparse)
│   ├── thunderwall-policy/   # CEL 子集编译器、BoolLogic (logic.rs)、Bit-Vector、Typed IR、verify/、dataset/ (LiveDataSetStore)、LKG (foldhash)
│   ├── thunderwall-api/      # 传输与鉴权、Stage0Patch、TelemetryHub、StatsDeltaTracker、文件监视
│   ├── thunderwall-engine/   # InspectionSnapshot、FlowStore、InspectionPipeline、驱逐扫描与背压监控
│   ├── thunderwall-loader/   # 主守护进程（lib+bin：cli/、control_bridge/、daemon_common.rs、file_reload.rs、frag_bridge/、live_control/、map_pin.rs、nfq_daemon.rs、rpc_runtime.rs、syscall_evict.rs、worker/、xdp_daemon.rs）
│   ├── thunderwall-rpc/      # ConnectRPC 0.10 + buffa 0.9（default = ["server"]）、hyper /metrics、tracing、rustls+ring 热轮换、反向出站穿 NAT 隧道
│   ├── thunderwall-wasm/     # 可选零导入 Wasmtime Tier B 运行时与 tw-wasm-pack（--features pack；clap/sha2/tempfile，0644 权限产物）
│   └── thunderwall-l2/       # 可选 Tier C 旁路进程（thunderwall-rpc default-features = false、lru、hyper Webhook、clap、tracing）
├── crates/thunderwall-ebpf/  # 独立 exclude crate（独立 Cargo.lock）：Aya 0.3 XDP 内核快路径（bpfel-unknown-none）
├── deploy/docker/            # 多阶段 Dockerfile 与最小权限 docker-compose.yml
├── examples/presets/         # 低误报开箱基线 rules.conf 模板（Shadow / Enforce）
├── plugins/tier-b/           # 官方 10 个零导入 ABI v1 Tier B Wasm 插件（.wat）
└── scripts/check-all.sh      # 自动前置 $HOME/.cargo/bin；fmt / clippy / test / 真 bpfel-unknown-none 构建与段校验 / cargo tree 边界门禁
```

---

## 9. 弱侵入分级部署模型与务实路线图

### 9.1 分级部署演进（高侵入能力完全在引擎外部协同）

```mermaid
flowchart LR
    subgraph D1["Tier 1A · 零侵入旁路 (观测 + 尽力而为RST)"]
        SW1["核心交换机 SPAN / 光学 TAP"] -.->|"镜像流量"| FW1["thunderwall-loader (L0自动丢弃已判大流副本)"]
        FW1 -.->|"可选: 独立三层路由口发RST / 联动上游ACL"| SW1
    end

    subgraph D2["Tier 1B · 双口 L2 透明串接 (推荐默认)"]
        R2["出口路由器"] <-->|"Port Pair 透明直串"| FW2["thunderwall-loader (XDP_DRV+COPY · L0保底 + 默认Fail-Open)"]
        FW2 <--> SW2["内网交换机"]
    end

    subgraph D3["Tier 2 / 3 · 高级纵深与多分支纳管 (按需外挂)"]
        CP3["外部控制面 + 可选入站反代/主机探针 (引擎外部协同)"] <-->|"ConnectRPC / 反向出站HTTP2(443)"| FW3A["总部网关 (可选Fail-Closed/HA/硬件Bypass)"]
        CP3 <-->|"单向出站穿NAT"| FW3B["分支 / 云上 VPC 网关"]
    end

    D1 -->|"Shadow 验证零误报后切换"| D2 -->|"按需通过标准契约外挂增强"| D3
```

| 部署级别 | 目标群体 | 接入与熔断 | 能力边界与外部协同 |
| :--- | :--- | :--- | :--- |
| **Tier 1A：零侵入旁路** | Day 1 试用、严禁动线缆的存量网络 | SPAN/TAP 镜像；尽力而为 L3 路由发 RST（防 MAC Flapping）或联动上游 ACL | 零拓扑改动、零断网风险；明确为观测/Shadow 审计级（不对抗主动逃逸） |
| **Tier 1B：双口 L2 透明串接（推荐默认）** | **80%+ 中小企业日常主力** | 双口透明直串（`IFF_PROMISC` + 禁 VLAN 卸载 + 独立 OOB 口）；默认 `fail_mode: open`，降级期间 L0 黑名单持续生效 | 同步单记录硬阻断 + UDP/QUIC 精准控制；零终端证书、零 Agent |
| **Tier 2：核心生产纵深（可选增强）** | 有公网暴露面或核心库区的企业 | 高敏 VLAN 显式开启 `fail_mode: closed`；支持双机 HA / 硬件 Bypass 网卡 | **外部协同**：入站业务联动前置反代或服务器 `eBPF uprobe`（仍免客户端证书），经标准契约同步上下文 |
| **Tier 3：高敏合规与多分支（可选增强）** | 强 DLP 合规或多分公司集团 | 多分支经**反向出站 ConnectRPC（443 端口）**单向穿 NAT 纳管 | **外部协同**：高敏子网外接选择性出站代理或主机轻量探针，通过 `EntityTags`/`FlowOverride` 联动，`thunderwall-loader` 本体零侵入 |

### 9.2 四阶段务实技术路线图（按 2~3 人小团队校准，~16~21 周达生产可用）

| 阶段 | 校准周期 | 核心交付物 | 硬核验收门禁 |
| :--- | :--- | :--- | :--- |
| **Phase 0：离线内核与零爆炸规则闭环** | 4~5 周 | `proto/`（统一 `FlowEvent` + `flow_id`）、`fw-common`（`const_assert!` 字节布局）、`PcapIo`、冷热拆池 Slab + 无 UB 4-Way `DnsCache`；**`DNS`（含 `valid_proto`/`label_max_len` 原子字段）+ `HTTP/1.1` + `TLS 1.2/1.3`（只读 SNI、后量子跨段重组、`JA4`/`has_ech`）+ 0 状态 `FET` 轻量全加密特征**；**`cel-parser` + Bit-Vector 预索引 + 零分配 Typed IR + 懒 DPI** + Shadow + Fuzz 语料 | 离线回放 10 万条混合 PCAP：50→2,000 规则单包耗时近恒定、**随机交错规则与线性求值 100% 等价（零反转）**、热路径堆分配次数逼近 0、连续压测 RSS 呈直线、脱同步/重叠/超 32KB 截断/53 端口非 DNS 密文测试 100% 检出；非法规则 100% NACK。 |
| **Phase 1：L0/L1 真机 Tier 1A/1B MVP** | 6~8 周 | `thunderwall-ebpf`（**含 `BPF Link + Maps Pinning`**、`XDP_DRV + XDP_COPY`、`OverrideMap` 位图快跳、分离 `Allow/BlockFlowMap` + `PerCpuStats`（`FLOW_STATS_MAP`）+ `IpTagMap`、EtherType 白名单、分片固定核分流、背压/心跳 `DEVMAP` 降级）；自持 AF_XDP + 40 行 `poll()`（支持对称 RSS 与单 L1 核多队列模式）；Core 0 ConnectRPC（`uds`/`tls_token`/`plaintext`）+ `FileWatch` + 分级遥测双环 | 1G/2.5G/10G 真机打流：大象流 Bypass 率 >90% 且真正 0 拷贝直通、空载 CPU <3%；**`SIGKILL` 强杀 `thunderwall-loader`，200ms 内触发 `DEVMAP` 降级且 L0 黑名单不撤、办公网 ping 丢包 ≤1**；伪造 `SYN`/`FIN` 洪泛与 `ReasmSlab` 4,096 块压测不触发误降级且 RSS 平直。 |
| **Phase 2：QUIC/现代流量补齐与零中断加固** | 6~8 周 | **QUIC v1/v2 Initial 解密 + 后量子多包 `CRYPTO` 帧重组（严禁 0-RTT 透传）**；Tier 1B 跨分段原始帧暂存重放与反重叠；**Core 0 后台批量扫描 `AllowFlowMap` 实现零惊群存量急刹**（含 `etld1_hash` 泛域名）与 `FlowInterimUpdate`/`FlowSummary`；**原地热重启（`XDP_COPY` 零硬件队列重置）**；补齐 `SSH`/`OpenVPN`/`WireGuard` 外层识别 + 7×24h 混沌 Soak 压测 | 热重启期间持续 SSH / 大文件下载 **0 断链**；`evict_existing` 泛域名封禁 50ms 内阻断存量加密连接且**零正常流回踢惊群**；Keep-Alive 请求#2 与 PQ Chrome HTTP/3 100% 检出；7×24h 混沌/碎片洪泛 Soak 零泄漏零崩溃。 |
| **Phase 3：需求驱动的生态与扩展能力** | 按需排期 | 生产运维刚需：双机 HA / 硬件 Bypass 网卡联调、Prometheus `/metrics`、**反向出站 ConnectRPC 双向流穿 NAT 纳管**、mTLS 证书热轮换；按需求落地可选 **`Wasmtime` 插件运行时**（Tier B 内联 `.cwasm` + Tier C 旁路进程，详见 §6.2.1）及 `CustomDissector`，按需承载 `ZeroTier`/`SOCKS4/5`/明文 `h2c`/`HTTP` 之上 L7/`SMB`/`RDP`/`DHCP`/`PT`/反规避与行业私有协议。 | 反向出站穿多层 NAT 稳定纳管；HA 主备倒换与硬件 Bypass 掉电实测业务不断链；Wasm 插件触发 Fuel 超限/trap 时转发核零崩溃零卡顿。 |

---

## 10. 当前实现矩阵与诚实边界

验证入口为离线检查 `./scripts/check-all.sh --offline` 和 Debian 13 快照回归 `./scripts/kvm-e2e.sh`。部署运维细节见 [deployment-runbook.md](deployment-runbook.md)，仅剩硬件待验项见 [todo.md](todo.md)。

| 子系统 | 实现状态与核心组件 | 验证摘要 |
| :--- | :--- | :--- |
| **L0 eBPF XDP (`thunderwall-ebpf`)** | [已注册的 map](../crates/thunderwall-common/src/maps.rs)、`XDP_DRV` + `DEVMAP` 直通、分离 `ALLOW_FLOW_MAP`/`BLOCK_FLOW_MAP`、`FLOW_STATS_MAP`（`PERCPU_HASH`）、`OVERRIDE_*` 位图快跳、`STAGE0_DENY`/`STAGE0_BYPASS`/`IP_TAG_V4_MAP`/`STAGE0_RATE_V4`、显式 `bpffs` link+map pinning 与热重启时的全量复用；`check-all.sh` 实跑 `bpfel-unknown-none` `clippy -D warnings`、`release` ELF 与 `xdp`/`maps` 段检查（支持 `SKIP_BPF_BUILD=1` 跳过） | `check-all.sh` 比对 ELF 与 `PinnedMap::ALL`。KVM 场景以冷启动的实际 pin 数量核对热重启复用情况 |
| **L1 I/O 与分片 (`thunderwall-io`, `thunderwall-loader`)** | `AF_XDP` `XDP_COPY` + `XDP_SHARED_UMEM`（拆分自 `afxdp_linux/{mod,umem,socket,netdev,cpu}.rs`）、`PromiscGuard`、多队列对称 RSS TPC（`--queues`/`--cpus`、`worker/`）、独立 `tw-frag` 跨队列分片重组与零堆出口重分片（`<= 1500B` MTU、原子批量 TX、`frag_bridge/`）、有界 `GRE`/`IPIP`/`6in4`/`6in6` 解封装（最多 2 层、超限 Fail-Closed） | 2 队列 `veth` `XDP_DRV` 分流、IPv4/IPv6 `2042B` 重分片逐字节一致、3 层嵌套隧道 Fail-Closed 丢弃实测通过 |
| **核心 DPI 与流安全 (`thunderwall-dpi`, `thunderwall-engine`)** | 强类型 `FlowIdx`/`Stage2Idx`、`DomainHash`/`Etld1Hash`/`Ja4Hash`/`MonotonicSec`、`FlowFlags`、`foldhash` 驱动的零堆 `FixedLruMap<K, V>`（支撑 `QuicCidTable`/`PendingDnsTable`/`LifecycleTracker`/`RstMetaCache`）与 `FlowSlab` LRU 尾增量 TTL 回收；严格 L3/L4 流量规范化（`NormFlags`：IPv4 LSRR/SSRR、畸形选项、TCP 保留位 `0x0E` 且保留 `0x01` `AccECN`、非法标志位组合、`min_tcp_payload_ttl` 防低 TTL 诱饵、可选 `drop_syn_with_payload`，在任何 slab/DPI 分配前拒绝）；`JA4T` TCP SYN 指纹、`NDP` Rogue RA / `mac_mismatch`、`DNS`/`DNSSEC` 元数据（不做 `RRSIG` 验签）与 `DnsCache`、`httparse` 驱动的明文 HTTP/1.1 Keep-Alive 走私信号（`host_conflict`/`cl_te_conflict`/`invalid_ctl`/`path_traversal`）、零状态 `FET`、`SSH`（含分片 banner `NeedMore`）/`WireGuard`/`OpenVPN`、TLS 1.2/1.3（`tls/`，空策略预采集 `SNI`/`eTLD+1`/`JA4`/`has_ech`）、QUIC v1/v2 Initial 解密 + 双向确认 + 被动 `QuicCidTable` 迁移跟踪 + 短包无状态丢弃（`quic/`）；`InspectionPipeline` 拆分自 `pipeline/`（含 `eval/`）；零依赖确定性仿真测试（`dst_simulation.rs`，支持 `TW_DST_SEED` 复现） | 离线 BIND 9 DNSSEC PCAP、真实 Docker 协议抓包、8 种子混沌 DST 与差分等价验证及 Debian 13 KVM 内联测试全部通过 |
| **策略引擎与主动干扰 (`thunderwall-policy`, `thunderwall-loader`)** | CEL 子集编译 → `BoolLogic` 栈式 VM（`logic.rs`）+ Bit-Vector 预索引 + 零分配 Typed IR、纯 Rust 形式化验证（`verify/`：IPv4/IPv6 独立原子区间划分遮蔽/不可达检测 + 保守健全的 L3/L4 不变量证明与反例见证，接入 `ApplyRuleSet(dry_run=true)` 与 `WARN POLICY_SHADOWED`）、支持 `@default_action allow\|drop\|shadow` 与 `--default-action`（含 `examples/presets/strict-allowlist-{shadow,enforce}.conf` 与无 `FlowSlab` 分配的纯 SYN 默认拒绝）、`dataset/`（`LiveDataSetStore`：`DOMAIN`/`JA4` + `.inDataSet(...)` 原地增量更新）、`LKG` 持久化、主动双向 `TCP RST\|ACK` 干扰、`BPF_PROG_TYPE_SYSCALL`（`BPF_F_SLEEPABLE`）原子 `flow_gen`-checked 驱逐（因 `aya-ebpf 0.3`/`aya 0.16` 尚未提供该程序类型，由 `syscall_evict.rs` 直接组装并经 `SYS_bpf` 调用）、`--watch-dir` 原子热重载、`cli/`/`control_bridge/`（`thiserror` `OverrideError`）/`live_control/`、`clap`/`signal-hook`/`tracing` | 策略零反转、遮蔽检测与不变量证明、实时数据集热切换、内核原子驱逐零 `L1_PKT` 与非法配置保留 LKG 实测通过 |
| **控制面与运维加固 (`thunderwall-rpc`, `thunderwall-loader`)** | `default = ["server"]` 的 ConnectRPC 0.10 + `buffa` 0.9（`uds`/`tls_token`/`tls_mtls`/受限 `plaintext`）、`subtle` 常值 Bearer RBAC、`hyper` Prometheus `GET /metrics` & `GET /healthz`（默认 loopback）、`rustls`+`ring` 定时/`SIGHUP` mTLS 热轮换（LKG 保护、不断存量流）、`TW-REV-1` 反向出站 HTTP/2 穿 NAT 纳管（`250ms -> 5s` 重连退避）、非标记诊断经 `tracing` 输出至 stderr（保留 runbook 关键 stdout 标记） | 零 `aws-lc`/`openssl`；Debian 13 KVM 实测 Prometheus 指标、热轮换零中断与真实 `iptables MASQUERADE` NAT 反向纳管通过 |
| **Tier B Wasm 插件 (`thunderwall-wasm`, `plugins/tier-b/`)** | 官方 10 个零导入、无 WASI ABI v1 `.wat` 插件（`zerotier`/`socks5`/`socks4`/`h2c`/`ike`/`smb`/`rdp`/`dhcp`/`llmnr_nbns`/`modbus`）、`tw-wasm-pack`（`--features pack`；`clap`/`sha2`/`tempfile`，产物显式设 `0644` Unix 权限）AOT `.cwasm` 与 `manifest.sha256` 校验、无 Cranelift `thunderwall-loader --features wasm-aot` | `sha256sum -c` 10/10 OK；全部插件实机拦截与恶意 Fuel 耗尽/trap 故障隔离通过 |
| **Tier C 旁路服务 (`thunderwall-l2`)** | 独立进程订阅 `StreamFlowEvents`（`thunderwall-rpc` 使用 `default-features = false`，零 `thunderwall-policy`/`rustls`/`tokio-rustls`）：`lru` 驱动的双桶滑窗自动升级封禁（`IpAllowlist` 保护）、跨流启发式（`Hll64` 慢速 DNS 隧道 + `NXDOMAIN` 客户端归因、`ExactSet32` `Hysteria2` 跳跃、`PT` 扇出、`VLESS`/`MTProto`、`Stratum`，`--heuristics`/`--heuristics-shadow`）、`hyper` 有界 HTTP/1.1 JSON Webhook（`GET /healthz`、`POST /v1/ban`）、`clap` + `tracing` stderr 诊断 | `SIGKILL` 强杀旁路转发面零中断；自动封禁、白名单 `403`、启发式 Enforce/Shadow 实测零误封通过 |
| **单口模式 (`host` / `side-router`)** | 纯 Rust 零依赖 `nfqueue_abi` + 零 FFI `NETLINK_NETFILTER` `NfqueueSocket`（`thunderwall-io --features nfqueue`），复用 `InspectionPipeline::inspect_ip_packet`（`NFQA_SKB_CSUMNOTREADY` 仅跳过 L4 校验、仍校验 IPv4 头校验和）；`nftables` 双链 `ct mark`（`priority 0` 检视 + `priority 5` 提交与可选 `TCP RST`）大象流卸载 + 可选 `masquerade` SNAT；`side-router` 强制校验 `ip_forward=1` 与 `send_redirects=0` | `inline`/`span`、`host`、`side-router` 正交解耦；不引入 `XDP_TX + bpf_fib_lookup` 也不自研 NAT/Conntrack；`queue flags bypass` 保证崩溃秒级 Fail-Open |

### 尚存诚实边界

1. 无 TLS MITM 解密（ECH 内层 SNI、HTTP/2-3 连接合并、域前置及加密 1-RTT 帧内主动协商的 `NEW_CONNECTION_ID` 备用 CID 均不可见；高敏网段可按 `quic.is_short_header && !quic.migrated` 无状态丢弃孤立未知短包迫使重握手）。
2. 多队列 RSS TPC 实测基于 2 队列 `veth`（`XDP_DRV` + `XDP_COPY`），尚未在物理多队列 RSS 网卡（`i226-V`/`X710`）与 `XDP_ZEROCOPY` 上压测；双机 HA 与硬件 Bypass 网卡亦待实机联调。
3. 受 Linux `net/xdp/xsk.c:xsk_rcv_check` 要求 `(dev, queue_id)` 匹配约束，跨队列分片收敛在用户态 `tw-frag` 线程完成，`GLOBAL_CFG.frag_xsk_slot` 保持 `FRAG_SLOT_INGRESS`。
4. 主动 `send_rst` 属于尽力而为 TCP 干扰（对 QUIC/UDP 无效）；可靠阻断仍须依赖 Tier 1B 串接或上游 ACL/FlowSpec。
5. `DOMAIN`/`JA4` 实时集合运行在 Stage 1（L1 worker 零堆匹配），而非 eBPF L0 map；L0 继续专注 `IP_TAG_V4_MAP`/`STAGE0_DENY`/`STAGE0_BYPASS` 无状态拦截。
6. 单口 `side-router` / `host` 模式走 `NFQUEUE` + `nftables ct mark` 而非 `XDP_TX`：崩溃/被 `SIGKILL` 时由 `queue flags bypass` 自动 Fail-Open，但单口旁路由主机**整机掉电或死机没有物理 Bypass**（默认网关指向它时必然断网，生产高可用须配合 Keepalived/VRRP 主备）。
7. `aya-ebpf 0.3` / `aya 0.16` 尚未提供 `BPF_PROG_TYPE_SYSCALL` 程序类型封装，因此 `thunderwall-loader/src/syscall_evict.rs` 直接组装字节码并通过 `SYS_bpf`（`BPF_PROG_LOAD` + `BPF_PROG_TEST_RUN`）执行原子 `flow_gen`-checked 驱逐（加载失败时打印 `WARN EVICT_PROG` 并回退用户态驱逐）。
