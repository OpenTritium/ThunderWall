# 现代分路径防火墙引擎：架构设计与技术路线（对抗审校定稿）

> [!IMPORTANT]
> **唯一边界**：本项目是一个**纯粹、极速、100% 纯 Rust 零 FFI、弱侵入的网络边界数据面引擎（`fw-engine`）**。自身只做四件事：**报文接入、深度流量识别、分路径策略执行、标准化遥测输出**。规则编排、UI、RBAC、威胁情报采集、资产同步、SIEM 存储、主机探针与跨流异常分析全部解耦交给外部服务，通过统一契约协同，绝不侵入引擎内核。

---

## 1. 五条不可妥协的架构铁律

1. **快慢路径彻底分工（L0 零拷贝线速卸载 + L1 懒重构）**：Tier 1B 内核 eBPF 走 **`XDP_DRV + AF_XDP XDP_COPY`**，确保 **90%+ 已判定大象流在内核 `DEVMAP` 真正 0 分配、0 拷贝线速转发**（规避 `XDP_ZEROCOPY` 进 `DEVMAP` 触发逐包页分配+拷贝的倒挂陷阱）；L1 仅对 <10% 新流首包按需懒分配重组与协议解析，等**双向确认**后才卸载回 L0。
2. **100% 纯 Rust 零 FFI 与确定性定长内存**：数据面绝不引入 C/C++ DPI 或正则库；采用 **TPC 核隔离 + 冷热拆池三层内存域（UMEM / Bumpalo / 预分配 Slab）**，所有核心结构体用 `const_assert!` 钉死字节与缓存行对齐，进程 RSS 恒定为直线，天然免疫碎片与连接洪泛 OOM。
3. **规则零爆炸、零优先级反转、零堆分配**：对外保留 **CEL** 表达语法，但 `cel-parser` 仅在 Core 0 编译期运行；热路径使用 **L3/L4 Bit-Vector 预索引 + 强类型零装箱谓词字节码（Typed IR）+ 按需懒 DPI**，彻底规避 First-Match 决策树维度爆炸与运行时堆分配，并使高频 `PatchDataSet` 永远零重编译。
4. **极简二分法 I/O，拒绝运行时膨胀**：L1 数据面使用原生绑核 `std::thread` + **AF_XDP 环 + 标准 `poll()`（~40 行）**，彻底不引入 `io_uring`（避免 seccomp 封禁、空载 `POLLOUT` 忙旋与 `io-wq` 核逃逸）；Core 0 控制与遥测使用 `Tokio`。
5. **弱侵入默认、失败安全闭环与绝对可测**：默认不改拓扑（旁路观测或双口 L2 透明串接）、零客户端根证书、零终端 Agent；所有资源淘汰与异常解析路径严守失败安全防绕过底线；全栈唯一序列化 **Protobuf** + **ConnectRPC**（mTLS 可选），内置 **PCAP 离线确定性回放 + Fuzz** 门禁。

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

    subgraph ENGINE["防火墙数据面引擎 (单一 100% 纯 Rust 零 FFI 二进制 · fw-engine)"]
        subgraph C0["Core 0 · 控制与遥测核 (Tokio Reactor)"]
            COMP["PolicyCompiler (CEL -> Bit-Vector索引 + 零分配Typed IR + LKG)"]
            SNAP["双代只读 PolicySnapshot (current+prev · ArcSwap + AtomicU64)"]
            SWEEP["FlowMap 后台批量扫描器 (存量急刹原地覆写 / 中期统计 / 安全老化)"]
            TEL["遥测聚合器 (轮询各核分级SPSC -> 攒批编码Protobuf)"]
        end

        subgraph L1["Core 1..N · L1 同步 TPC 慢路径 (原生线程 · 无Tokio · 无io_uring)"]
            XSK["自持 AF_XDP 环 (XDP_SHARED_UMEM) + 40行 poll() 自适应休眠"]
            MEM["冷热拆池: UMEM / Bumpalo / 128B FlowSlab / Stage2Slab / FlowMetaSlab / ReasmSlab"]
            EVAL["Bit-Vector预筛 -> 有序短路求值(Typed IR) -> 按需懒DPI + 纯Rust SIMD多模"]
            DNS["全局 4-Way 全原子无UB DnsCache (仅作阻断/审计增强)"]
        end

        subgraph L0["L0 Linux 内核极速快路径 (Aya eBPF · XDP_DRV · Pinned Link & Maps)"]
            XDP["XDP 入口: EtherType白名单 -> 有界包头展开 -> Override快跳 -> Allow/BlockFlowMap"]
            PRE["Stage 0 硬防线 (高优静态黑名单 LpmTrie / IpTagMap / 限速)"]
            FAST["90%+大象流直通: Tier 1B DEVMAP 零拷贝转发 / Tier 1A XDP_DROP"]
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
    COMP -.->|"evict_existing=true: 后台扫表原地封禁 (零惊群)"| SWEEP
    SWEEP <--> XDP

    NIC <--> XDP
    XDP -->|"命中有效流 (1次查表)"| FAST
    XDP -->|"新流 / 分片 / 需深审 (经背压与心跳检查)"| XSK
    XDP -.->|"ARP 20B摘要进 RingBuf"| TEL
    SNAP -.->|"批间与10ms唤醒检查版本号"| EVAL
    XSK --> MEM --> EVAL
    EVAL <--> DNS
    EVAL -->|"双向确认后回写 Allow/BlockFlowMap"| XDP
    EVAL -->|"放行发包或旁路干扰 RST"| XSK
    EVAL -.->|"高/低优先级 SPSC 写入定长事件"| TEL
    TEL --> OUT_TEL
```

---

## 3. L0/L1 快慢路径闭环、冷热拆表与零惊群急刹

### 3.1 L0 内核精确查表顺序（消除大象流查表爆炸与有状态断链）

每个进入 L0 XDP（`XDP_DRV`）的报文严格按以下 5 步执行，确保 **90%+ 已判定大象流在常态下仅做 1 次 Map 查询即零拷贝直通**：

1. **EtherType 白名单与有界头解析**：
   - 仅放行 `IPv4`/`IPv6`/`ARP`/受控 `802.1Q VLAN`（最多展开 2 层 VLAN + 可选 IPv4 变长 IHL + 最多 4 层 IPv6 扩展头）；`STP`/`LLDP` 按端口开关受控透传，未知 EtherType、超深扩展头或解析畸形**默认 `XDP_DROP`**（严禁直通）。
   - `ARP` 在 Tier 1B 立即 `DEVMAP` 直通，同时经 `ARP_RINGBUF` 写入 20B 紧凑摘要 `thunderwall_common::ArpSummaryEvent`（字段：`sender_ip` 4B、`target_ip` 4B、`sender_mac` 6B、`vlan_id` 2B、`op` 2B、`reserved` 2B）异步送 Core 0（单包不双发，L1 故障也不影响 ARP）。
   - 任何 **IPv4/IPv6 分片包**（无完整 L4 端口）统一经 `XSKMAP` 导向固定分片重组 worker，绝不在多核 RSS 下撕裂重组表。
   - 对完整 IP 包构造 **Canonical 双向 `FlowKey`**（较小端点放 `ep0`、较大放 `ep1`；**方向 bit 绝不进 Key 结构体**，仅作局部变量）。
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
> **四项安全与并发闭环铁律**：
> 1. **防脱同步诱饵与卸载乱序**：L1 在 DPI 前强制校验 L3/L4 校验和、禁带载荷 `SYN`（TFO）无检放行、发现同 `SEQ` 不同字节重叠分段立即打标 `evasion.tcp_overlap=true` 阻断；**严禁仅凭单向 `ClientHello` 就卸载 L0**，必须等**对端回包确认覆盖 `SEQ+len`（如 `ServerHello` 或对应 `ACK`）且首包 TX 出队完成后**，才将 `ALLOW` 回写 L0，彻底消除诱饵绕过与卸载乱序。
> 2. **零惊群存量急刹（取代全局 `policy_epoch` 踢回）**：L0 `AllowFlowMap` 终判时留存紧凑元指纹（`sni_hash: u64` + **`etld1_hash: u64`** 支持 `*.evil.com` 泛域名 + `ja4_hash: u64` + `app_proto_id: u16` + `flow_gen: u32`）。当外部推紧急策略 `evict_existing=true` 时，**不再递增全局 epoch 把全网数万大象流惊群踢回 L1**，而是由 **Core 0 后台用 `BPF_MAP_LOOKUP_BATCH` 遍历 `AllowFlowMap` 比对指纹，命中者直接写入 `BlockFlowMap`（并经 `BPF_PROG_TYPE_SYSCALL` 校验 `flow_gen` 防 ABA 删除旧 `AllowFlowMap` + 可选发 RST）**——零惊群、零 XSK 冲爆！
> 3. **多请求与首包暂存边界**：命中含 `http.*` 或 `payload.matches` 分支的明文流，**禁止首请求后卸载 L0**（保持在 L1 持续逐请求审查，防 HTTP/1.1 Keep-Alive 请求#2 走私）；Tier 1B 跨分段拼包**严禁长期扣留 UMEM 帧**，必须拷贝进 `ReasmSlab` 并归还 UMEM，单流暂存超时 ≤50ms，超 32KB 未闭合强制打标 `dpi.truncated=true`（默认 `DROP`）。
> 4. **全生命周期遥测闭环**：`FlowEvent` 统一携带贯穿会话的 `flow_id: u64` 与 `oneof { FlowVerdict, FlowInterimUpdate, FlowSummary }`；Core 0 定时批量扫描 `PerCpuStats`（即 `FLOW_STATS_MAP`，`BPF_MAP_TYPE_PERCPU_HASH`，value 为 `thunderwall_common::FlowStats` 16B）对活跃大流按阈值（每 10MB 或 60s）发 `FlowInterimUpdate` 防静默长流外泄，老化清理时发 `FlowSummary`（并诚实声明极高并发下内核 LRU 静默淘汰不保证 100% `FlowSummary` 触达，但 100% 保证首包 `FlowVerdict`）。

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
    L1-->>L0: TX出队后写入 AllowFlowMap(flow_gen, sni/etld1/ja4/proto)
    L1->>Net: 放行发包 + 写 FlowVerdict(flow_id) 进分级 SPSC

    Note over Net,L0: 阶段二: 90%+ 大象流纯内核 0 拷贝线速直通
    Net->>L0: 包N..M (大文件/视频流)
    L0->>L0: Override快跳(0查表) -> 命中 AllowFlowMap -> 累加 PerCpuStats(FLOW_STATS_MAP)
    L0->>Net: Tier 1B DEVMAP 零拷贝直通 / Tier 1A XDP_DROP 丢弃副本

    Note over L0,Ext: 阶段三A: 定向急刹 (毫秒级, 0惊群)
    Ext->>C0: UpsertFlowOverride(ip/5-tuple, DROP, ttl=300s)
    C0-->>L0: 写 OverrideMap + 置位 override_active_mask
    C0-->>Ext: 返回 Receipt
    Net->>L0: 恶意流下一包到达 -> 命中 OverrideMap -> 立即 XDP_DROP

    Note over L0,Ext: 阶段三B: 全局紧急规则存量急刹 (Core 0 批量扫表, 0惊群)
    Ext->>C0: ApplyRuleSet(v11, evict_existing=true)
    C0->>C0: 编译校验 Bit-Vector + Typed IR -> 更新双代 PolicySnapshot
    C0-->>L0: 后台 LOOKUP_BATCH 扫 AllowFlowMap 比对 sni/etld1/ja4/proto
    C0-->>L0: 命中流写入 BlockFlowMap + 校验 flow_gen 删除 AllowFlowMap + 可选发 RST
    C0-->>Ext: 返回 ACK(v11)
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
    Validating --> Normal: 校验通过 -> 先存 ArcSwap 再递增 POLICY_GEN -> 返回 ACK

    Normal --> Upgrading: 旧进程置 UpgradingFlag(500ms) 后退出 · 新进程接管
    Upgrading --> Normal: 存量已卸载连接 0 断链 · <20ms 空窗新连接按 fail_mode 兜底

    Normal --> Degraded: 某 worker 心跳超时 (>200ms) 或主动置位 overloaded
    Degraded --> Normal: worker 恢复心跳且水位低于 50%
```

- **Phase 1 即强制 `BPF Link + Maps Pinning`**：`fw-engine` 被 `SIGKILL` 强杀时，Pinned `bpf_link` 保证 XDP 程序与 `DEVMAP`/`OverrideMap`/`BlockFlowMap`/`AllowFlowMap` 留在内核永不卸载，200ms 内触发按网段 `DEVMAP` Fail-Open 或 `XDP_DROP` Fail-Closed，绝不造成双口黑洞。
- **诚实热重启语义**：配合 `XDP_COPY`，旧进程关闭 XSK **不触发网卡硬件队列重置**，已卸载到 `AllowFlowMap` 的 SSH/大文件流真 0 断链、0 丢包；仅在旧进程关口至新进程重新 `bind()` 的 `<20ms` 极短空窗内，新到达的连接按策略 `fail_mode` 透明兜底（若未来需新流 0 空窗，可通过 UDS `SCM_RIGHTS` 移交 `xsk_fd`）。

---

## 5. 线程拓扑、极简 I/O 二分法、硬件适配与冷热拆池

### 5.1 核隔离与无锁线程拓扑

```mermaid
flowchart TD
    NIC["数据面端口对 A/B (多硬件队列全开 · 与 OOB 管理口隔离)"]

    subgraph C0["Core 0 · 控制与遥测核 (Tokio Reactor)"]
        API["ConnectRPC / FileWatch / 反向出站穿NAT"]
        COMP["PolicyCompiler -> 双代快照(ArcSwap) + POLICY_GEN"]
        SWEEP["FlowMap 后台批量扫描 (存量急刹/老化/PerCpu统计)"]
        TEL["遥测聚合器 (分级消费 -> 攒批编码 Protobuf)"]
    end

    subgraph C1["Core 1 · 原生同步 TPC Worker (std::thread 绑核)"]
        IO1["自持 AF_XDP 环 + 40行标准 poll() (无io_uring)"]
        MEM1["冷热拆池: UMEM + Bumpalo + FlowSlab/Stage2/Meta/Reasm/Frag"]
        ENG1["核内独占态: Bit-Vector预筛 + Typed IR + 懒DPI + Live DataSet"]
        RB1["分级 SPSC (高优告警环 + 常规流环)"]
    end

    subgraph CN["Core N · 原生同步 TPC Worker (std::thread 绑核)"]
        ION["自持 AF_XDP 环 + 40行标准 poll() (无io_uring)"]
        MEMN["冷热拆池: UMEM + Bumpalo + FlowSlab/Stage2/Meta/Reasm/Frag"]
        ENGN["核内独占态: Bit-Vector预筛 + Typed IR + 懒DPI + Live DataSet"]
        RBN["分级 SPSC (高优告警环 + 常规流环)"]
    end

    DNS["全局 4-Way 全原子无UB DnsCache (64B CacheSlot · 最多重试2次)"]

    NIC -->|"XSK (XDP_COPY 串接 / 可选 ZC 旁路)"| IO1
    NIC -->|"XSK"| ION
    API --> COMP
    COMP -.->|"批间与10ms唤醒检查 POLICY_GEN"| ENG1
    COMP -.->|"批间与10ms唤醒检查 POLICY_GEN"| ENGN

    IO1 --> MEM1 --> ENG1 --> RB1
    ION --> MEMN --> ENGN --> RBN
    ENG1 <-->|"99.9% 无锁读 / 限速写"| DNS
    ENGN <-->|"99.9% 无锁读 / 限速写"| DNS
    RB1 -->|"高优严保不丢 / 常规满则丢并计数"| TEL
    RBN -->|"高优严保不丢 / 常规满则丢并计数"| TEL
```

### 5.2 极简二分法 I/O（彻底移除 `io_uring`）

| 线程域 | 选定 I/O 模型 | 具体职责 | 工程优势 |
| :--- | :--- | :--- | :--- |
| **Core 1..N（L1 数据面）** | **自持原生 AF_XDP 环（~350 行）+ 40 行标准 `poll()`** | ① 高载纯用户态轮询，仅 `needs_wakeup()` 时调用 `sendto(MSG_DONTWAIT)`；<br>② 空转 N 轮后调用 `poll(xsk_fds, n, 10)`（默认只听 `POLLIN`，TX 满才加 `POLLOUT`）同时完成多口休眠、10ms 心跳与 `xsk_wakeup()` | 零 Future 调度开销、无 `io_uring` seccomp 封禁风险、无 `POLLOUT` 空载忙旋与 `io-wq` 跨核逃逸、完全掌控 `XDP_SHARED_UMEM` 与独立 FQ/CQ 生命周期 |
| **Core 0（控制与遥测）** | **Tokio（Reactor）** | `connectrpc` 服务端/反向出站客户端、`FileWatch`、`PolicyCompiler`、`aya` 控制与 `FlowMap` 批量扫描、本地滚动导出 | 100% 契合 Rust 网络生态，职责与数据面彻底隔离 |

### 5.3 AF_XDP 硬件现实与双网卡模式适配

启动时通过 netlink/ethtool 对数据面端口对执行**强前置校验**（任一失败拒绝上线）：开启 `IFF_PROMISC`，关闭 `rx-vlan-offload`/`rx-vlan-stag-hw-parse`/`gro`/`lro`/`tso`，强校验 `NIC_A.mtu == NIC_B.mtu`（Phase 1/2 基线支持标准 MTU ≤ 1500B；9000B 巨帧单列为后续 `xdp_frags` 特性）。双口跨设备转发统一使用 `XDP_SHARED_UMEM` + 每 `(netdev, qid)` 独立 `FILL`/`COMPLETION` 环 + CQ 地址按 `chunk_size` 向下对齐归还公共帧池。

1. **多核对称 TPC 模式（万兆 / 企业推荐）**：使用支持自定义对称 Toeplitz RSS Key 的网卡（如 Intel `i350` / `X710` / `E810` / Mellanox `ConnectX-4+`），双口配相同队列数 `N` 与对称 Key，Core `k` 同时绑 `NIC_A[q=k]` 与 `NIC_B[q=k]`。
2. **入门网卡单 L1 核多队列模式（1G/2.5G，如 Intel N100 + `i226-V`）**：**保留网卡全部 4 个硬件 RX 队列**并把 IRQ 绑至多核，让 **L0 XDP 真正多核并发跑满 `DEVMAP` 大象流**；仅用 **1 个 L1 线程同时轮询双口全部 8 个 XSK**（共享 1 个 UMEM + 8 组独立 FQ/CQ），零跨核锁且彻底消除非对称 RSS 双向流归核问题。

### 5.4 冷热拆池三层内存域与精确字节账本（`const_assert!` 钉死）

彻底拆分**单包栈内视图 `PacketView<'a>`**（绝不跨包存留）与**流级持久化事实**，并将 Stage 1/2 冷热物理拆池，避免海量 SYN 短流浪费 DPI 内存：

| 内存域 / 池 | 实现方式与硬约束 | 存放对象与死账 | 单核预分配上限 |
| :--- | :--- | :--- | :--- |
| **1. 包缓冲 UMEM** | 每 worker 独占 `XDP_SHARED_UMEM` | 16,384 帧 × 4KB（严禁跨包扣留 UMEM 帧，彻底杜绝双口多环 FQ 饥饿死锁） | **64 MB** |
| **2. 瞬态 Bump Arena** | 每 worker 独占 `bumpalo` | 单包/单批临时解码草稿；批末 **`arena.reset()` O(1) 归零** | **4 MB** |
| **3. 独立流索引 + `FlowSlab`** | SwissTable 索引（262K × `u32` ≈ 2 MB）+ **精确 128B `FlowEntry`（2 Cache Lines）** | CL0(64B)：`FlowKey(40)+snapshot_gen(4)+eval_cursor(4)+last_seen_tick(4)+stage2_idx(4)+flags(4)+pkt_cnt(2)+proto(2)`；<br>CL1(64B)：`lru(8)+cand_mask(8)+sni_hash(8)+etld1_hash(8)+ja4(8)+ja4t(4)+dns_hash(8)+meta_idx(4)+fact_mask(4)+bytes(4)`（10 万条 = 12.8 MB） | **~15 MB** |
| **4. 懒分配深审池（Stage 2）** | 按需分配，满池 LRU 淘汰时**强制 Fail-Closed 阻断** + 单 `src_ip` 配额上限（≤64 块） | `Stage2Slab`（16K × 192B = 3.1 MB，存双向 TCP 重组头 + 160B 协议/在线统计态）+ `FlowMetaSlab`（16K × 256B = 4.2 MB，存跨包 SNI/Host/原始 JA4 串）+ `ReasmSlab`（1KB 小页 + 4KB 大页混合 = 16 MB，单流硬上限 32KB）+ `FragSlab`（2 MB，3s 回收） | **~25.3 MB** |

> [!NOTE]
> **诚实确定性 RSS 上限**：单 TPC worker 数据面固定 **~108 MB**（1 核入门模式整机数据面 ~116 MB；4 核万兆模式整机数据面 ~440 MB，含 8 MB 全局 `DnsCache`；叠加 Core 0 控制面与规则快照后，4 核整机 RSS 稳定锁定在 **< 600 MB**，绝不随恶意洪泛上涨）。

### 5.5 Rust 零 UB 与并发发布硬约束

1. **双代快照发布顺序与低载释放**：Core 0 严格执行 `ArcSwap::store(new_snap)` → `POLICY_GEN.store(new_gen, Release)`；L1 在批末**及每 `10ms` `poll()` 唤醒路径**检查 `POLICY_GEN.load(Acquire)`（旧快照滞留封顶 10ms）。L1 保留 `current + prev` 双代快照让普通变更下的半截握手流自然收尾；紧急变更保留协议解析态不动，仅用 `FlowEntry + FlowMeta` 已持久化事实重放新策略，错过阶段按 `fact_mask` 标 `Missed`，绝不重置回 `Probing`。
2. **100% 无 UB 共享 `DnsCache`**：采用固定 **4-Way Set-Associative Cache**（无开放寻址探测链断裂），64B 对齐槽严格为 `#[repr(C, align(64))] struct CacheSlot { seq: AtomicU64, data: [AtomicU64; 7] }`（全原子整数，杜绝 Rust Data Race UB）。读端 `seq(Acquire)` → 读 7 个 `AtomicU64(Relaxed)` → **`fence(Acquire)`** → 重读 `seq(Relaxed)`，**最多重试 2 次即返回 Miss（杜绝活锁）**；多写者用 `CAS` 抢奇数锁 + **`fence(Release)`** + 写前脏检查 + 每核写限速。

---

## 6. 规则降维模型、TCP/IP 五层协议矩阵与诚实安全边界

### 6.1 放弃会爆炸的 First-Match 决策树：Bit-Vector 预索引 + 零分配 Typed IR + 懒 DPI

Retina/Iris 适用于无序监测订阅，而防火墙是严格 **First-Match**，强行编译单一全维度决策树在通配符交错时会触发指数级规则复制爆炸。本引擎采用数学 100% 稳定、零爆炸、零堆分配的三步执行模型：

1. **编译期（Core 0）**：使用 `cel-parser` 校验 CEL 语法并静态类型检查，编译出两份只读扁平数据：
   - **L3/L4 Bit-Vector 预索引**：2,000 条规则仅占 256B（4 个 Cache Line）。按 `(src_cidr, dst_cidr, proto, dst_port)` 查 4 个位图做按位与，~30ns 将 2,000 条规则收束为 **2~5 条候选规则号**（50→2,000 规则耗时近乎恒定，绝无节点爆炸）。
   - **强类型扁平谓词字节码（Typed Predicate IR）**：直接按 `FieldId(u16)` 读取 `FlowEntry` / `PacketView` / `FlowMeta` 切片，**零装箱、零 `HashMap`、零堆分配**；引用 `DataSet`/`EntityTags` 仅存稳定 `set_id`/`tag_bit`，因此高频 **`PatchDataSet` 原地原子更新外部集合，永不触发策略重编**。
2. **执行期（L1 按优先级短路 + 懒重构）**：
   - 按候选规则序号从小到大求值；若当前最高优候选规则需要的字段尚未提取（查 `needed_fields_mask & !flow.fact_mask`），才**懒分配 `Stage2Slab`/`ReasmSlab` 并激活对应协议解析器**。
   - 一旦某高优规则命中或全部候选证伪，立即停机落叶，100% 保证**零优先级反转**且未被引用的高级协议 **0 CPU、0 内存损耗**。

### 6.2 TCP/IP 五层协议分类与分期落地矩阵

| TCP/IP 层 | 涵盖协议分类 | 引擎归属与落地机制 | 分期归属 |
| :--- | :--- | :--- | :--- |
| **L1 物理层** | `IEEE 802.3 PHY`、光学 TAP、硬件 Bypass 继电器 | 网卡驱动 / 物理基础设施 | 硬件基线 |
| **L2 数据链路层** | `Ethernet II`、`802.1Q (VLAN)`、`QinQ`、`ARP`、`LLDP`/`STP` | **L0 eBPF**：EtherType 白名单 + 有界 VLAN 剥离 + 端口对无状态直通；`ARP` 20B 摘要（`ArpSummaryEvent`）经 `ARP_RINGBUF` 送 Core 0 | Phase 1 |
| **L3 网络层** | `IPv4`/`IPv6`、`ICMP`/`ICMPv6`、有界 IP 分片、`GRE`/`IPIP`、可选 `NDP` 资产采集与 `ICMP Tunnel` | **L0 eBPF**：头解析、高优黑名单 `LpmTrie`、所有分片踢入固定 L1 核；<br>**L1**：固定核 `FragSlab`（3s 回收，畸形/微小分片丢弃）；超 2 层隧道封装默认 `XDP_DROP` | 基础 Phase 1；NDP/隧道 Phase 3 |
| **L4 传输层** | `TCP`、`UDP`、**`QUIC v1/v2`** (RFC 9000/9001/9369)、**`TLS 1.2/1.3`** | **L0 eBPF**：Canonical `Allow/BlockFlowMap` + `PerCpuStats`（`FLOW_STATS_MAP`，`FlowStats` 16B）；<br>**L1**：`JA4T`、TCP 分段重组与反重叠、**只读 SNI 提取**（仅观测判决，不做代理式目标 IP 篡改；含 TLS 后量子跨段重组、SNI/ALPN/`JA4`/`has_ech`）、QUIC v1/v2 Initial 多包 `CRYPTO` 重组（终判前**拦截 0-RTT**） | TLS Phase 0；QUIC v1/v2 Phase 2 |
| **L5 应用层** | **① 核心原生纯 Rust 解析器（Tier A，只吐客观原子字段）**：`DNS` (`valid_proto`/`qname`/`etld1`/`qtype`/`label_max_len`/`rcode`、DNSSEC 元数据 `ad`/`cd`/`do`/`has_rrsig` 及 `DS`/`RRSIG`/`NSEC`/`DNSKEY`/`NSEC3`/`NSEC3PARAM` 符号名，`DoT`/`DoH`/`DoQ` 与加密 `h2`/`h3` 握手元数据复用 TLS/QUIC；仅做元数据检测，不做密码学 `RRSIG` 验签)、极简 `HTTP/1.1` 基础头（仅 `Method`/`Host`/`URI` + Keep-Alive 边界）、内置轻量外层隧道（`SSH`/`OpenVPN`/`WireGuard`，未引用时零开销懒跳过）<br>**② 可选 Wasmtime 插件层（Tier B / Tier C，独立 crate + feature 默认关闭，详见 §6.2.1）**：`ZeroTier`（明文 `HELLO`）、`SOCKS4/5`、`HTTP CONNECT` 扩展、明文 `h2c`、`HTTP` 之上深度 L7（轻 WAF / API / GraphQL / gRPC-Web / WebSocket）、`SMB`/`RDP`/`DHCP`、`BitTorrent` & `PT (uTP/MSE-PE)`、通用反规避行为分析（`VLESS`/`Hysteria2`/`MTProto`/`Stratum`）、明文 `IKE` 及企业私有/工控 OT 协议（注：SaaS/远控/C2 在边界侧直接通过 `DOMAIN`/`JA4`/`CIDR`/`EntityTags` 实时集合匹配；加密 `h2`/`h3` 内容审计交由 TLS 终止网关/代理；已剔除数据库/中间件与载荷正则多模扫描） | **有序候选集按需懒驱动 `DpiDispatcher`**（借鉴 OpenGFW 增量产出 + **`done` 早停自我注销**，4 态：`Probing -> Dissecting / Behavioral -> Decided`，观测预算仅计非重传有效载荷包，默认 ≤16 包 / 16KB）；高频内联扩展保留 `CustomDissector` Rust Trait，长尾/高风险应用层走可选 `Wasmtime` 沙箱插件 | ① 核心 DNS/HTTP1.1/TLS Phase 0，SSH/WireGuard/OpenVPN Phase 2；② Wasmtime 插件层 Phase 3 按需 |

#### 6.2.1 协议四层归属与可选 Wasmtime 插件边界

按 **① 流量覆盖面与热路径耦合度、② 是否需要首包同步 `DROP`、③ 协议解析复杂度与 CVE 攻击面** 三个客观标准，将全部协议划分为四层归属；`wasmtime` 作为独立 `exclude` crate + 可选 Cargo feature（默认关闭，不污染根零依赖 workspace）：

| 分层 | 运行位置与约束 | 覆盖协议 / 能力 | 选型理由 |
| :--- | :--- | :--- | :--- |
| **Tier A：原生零依赖核心**（常驻必选） | 核心 6 crate 内零外部依赖、零堆分配、与 `ReasmSlab`/`DnsCache`/`JA4`/`0-RTT` 直连 | L2–L4、`TLS 1.2/1.3`、`QUIC v1/v2`（含加密 `h2`/`h3` 的 `SNI`/`ALPN`/`JA4`/`has_ech`/`0-RTT` 元数据）、`DNS`/`DNSSEC`（UDP/TCP 53、`DoT`/`DoH`/`DoQ` 元数据）、极简 `HTTP/1.1` 基础头（`Method`/`Host`/`URI` + Keep-Alive 边界）、`FET`、内置轻量外层隧道（`SSH`/`WireGuard`/`OpenVPN`） | 覆盖边界 90%+ 主体流量，必须微秒级零拷贝同步判决 |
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
| **主体语言** | **Rust** (MSRV 1.88+) | 内存安全根除 DPI RCE、零 GC 停顿、`const_assert!` 钉死内存布局。 |
| **核隔离与内存** | **`core_affinity` + `bumpalo` + 自研定长冷热 Slab** | 128B `FlowEntry` + 懒分配 `Stage2`/`Meta`/`Reasm` 池，彻底消灭热路径全局堆分配。 |
| **内核 eBPF** | **`aya` (0.16+)** + **`aya-ebpf`** | 100% 纯 Rust 前后端共享 `#[repr(C)]` 类型；原生 CO-RE/BTF、`BPF Link & Map Pinning`、`PERCPU_HASH`、`RingBuf`。 |
| **报文接入与 I/O** | **自持原生 AF_XDP 封装（~350 行 `libc`/`rustix`）+ 40 行 `poll()` + `PacketIO` Trait** | 完全掌控 `XDP_COPY`/`XDP_ZEROCOPY`、`XDP_SHARED_UMEM` 与独立 FQ/CQ；`PacketIO` 仅抽象 `AfXdpIo`（支持 `XDP_DRV` 与 `XDP_SKB` 通用回退）与 `PcapIo`（离线回归）。 |
| **协议解析** | **纯 Rust 零外部依赖原生核心解析器（`thunderwall-io` / `thunderwall-dpi`）** | 100% 纯 Rust 零 C++ FFI、核心数据面零外部 crate 依赖，避免载荷正则/多模扫描破坏确定性 RSS 与攻击面最小化。 |
| **可选应用层插件（Phase 3，默认关闭）** | **独立 `wasmtime` crate（离线 AOT `.cwasm` + Fuel 配额 + 零 WASI）** | 隔离于根零依赖 workspace 之外，以 Tier B 内联定长缓冲 ABI 或 Tier C 旁路进程承载长尾/高危/HTTP 之上应用层协议，崩溃与超时绝不拖垮转发核。 |
| **规则引擎** | **`cel-parser`（仅 Core 0 前端）+ Bit-Vector 预索引 + 零分配 Typed IR + `arc-swap`** | 保留 CEL 灵活表达力，热路径彻底零堆分配、零树爆炸、零优先级反转。 |
| **序列化与 RPC** | **Protobuf (`buffa`) + `connectrpc` (0.10+) + `tokio-rustls`** | 全栈唯一序列化协议；一份服务同时支持 Connect / 原生 gRPC / gRPC-Web / `curl` JSON，跨公网 NAT 纳管直接复用反向出站 HTTP/2 双向流（443 端口）。 |
| **核间无锁遥测** | **`rtrb`**（每 worker 独立高优告警 + 常规流双 SPSC 环） | 零跨核 CAS 竞争；水位 >75% 仅丢常规 `ALLOW` 并上报 `dropped_events`，严保 `DROP`/`Alert`/`Unknown` 不丢，绝不反压转发核。 |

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
> **单机零依赖模式**：内置 `FileWatcher` 监听 `/etc/fw-engine/{rules.yaml, datasets/}`，进程内直调同一套 `ApplyRuleSet` / `PatchDataSet` 逻辑，保证单机与集中纳管行为 100% 一致。

### 8.2 可选传输与鉴权档位（不强制 mTLS，防误曝）

| 模式 | 传输与认证机制 | 适用场景 |
| :--- | :--- | :--- |
| **`uds`（单机默认）** | Unix Domain Socket + 文件权限 / `SO_PEERCRED` UID 校验 | 同机部署控制服务，免证书管理、零网络暴露 |
| **`tls_token`（轻量跨机）** | 纯 Rust `tokio-rustls` 单向 TLS 1.3 + Bearer Token（静态配置映射读/写权限） | 不愿维护客户端证书与私有 CA 的中小团队 |
| **`tls_mtls`（跨机高安全）** | `tokio-rustls` 双向 TLS 1.3 + 客户端证书 SAN 映射权限（Phase 3 补齐证书热轮换） | 跨机生产环境、零信任内网或公网直连 |
| **`plaintext`（免加密直连）** | 明文 HTTP/1.1 & HTTP/2（仅允许绑定回环；绑定非回环地址**默认启动拒绝**，须显式传 `--unsafe-allow-plaintext-bind` 放行） | 已在 WireGuard/Tailscale 隧道内、物理隔离 OOB 管理网或本地调试 |

### 8.3 极简 Cargo Workspace（7 个核心 Crate）

```text
thunderwall/
├── proto/                 # 唯一契约真源: thunderwall/v1/*.proto (buf lint / breaking)
├── crates/
│   ├── thunderwall-common/ # 内核与用户态共享 #[repr(C)] 类型 + const_assert! 字节/对齐门禁
│   ├── thunderwall-ebpf/   # Aya 内核 XDP 程序 (bpfel-unknown-none)
│   ├── thunderwall-io/     # PacketIO Trait + 自持原生 AfXdpIo(SHARED_UMEM + 40行 poll) + PcapIo
│   ├── thunderwall-dpi/    # 冷热拆池 Slab + 无UB 4-Way DnsCache + Bumpalo + 核心DPI + CustomDissector Trait
│   ├── thunderwall-policy/ # cel-parser前端 + Bit-Vector预索引 + 零分配Typed IR + 双代快照 + LKG
│   ├── thunderwall-api/    # ConnectRPC (0.10+/buffa) + 可选鉴权 + FileWatch (+ Phase 3 反向出站穿NAT)
│   └── thunderwall-engine/ # 主二进制: Core 0 Tokio 与 Core 1..N TPC 编排、分级SPSC遥测、BPF Pinning
└── tests/
    └── pcap-corpus/       # 真实混合流量 + 脱同步/重叠/分片/PQ QUIC 恶意回归集与 Fuzz 语料
```

---

## 9. 弱侵入分级部署模型与务实路线图

### 9.1 分级部署演进（高侵入能力完全在引擎外部协同）

```mermaid
flowchart LR
    subgraph D1["Tier 1A · 零侵入旁路 (观测 + 尽力而为RST)"]
        SW1["核心交换机 SPAN / 光学 TAP"] -.->|"镜像流量"| FW1["fw-engine (L0自动丢弃已判大流副本)"]
        FW1 -.->|"可选: 独立三层路由口发RST / 联动上游ACL"| SW1
    end

    subgraph D2["Tier 1B · 双口 L2 透明串接 (推荐默认)"]
        R2["出口路由器"] <-->|"Port Pair 透明直串"| FW2["fw-engine (XDP_DRV+COPY · L0保底 + 默认Fail-Open)"]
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
| **Tier 3：高敏合规与多分支（可选增强）** | 强 DLP 合规或多分公司集团 | 多分支经**反向出站 ConnectRPC（443 端口）**单向穿 NAT 纳管 | **外部协同**：高敏子网外接选择性出站代理或主机轻量探针，通过 `EntityTags`/`FlowOverride` 联动，`fw-engine` 本体零侵入 |

### 9.2 四阶段务实技术路线图（按 2~3 人小团队校准，~16~21 周达生产可用）

| 阶段 | 校准周期 | 核心交付物 | 硬核验收门禁 |
| :--- | :--- | :--- | :--- |
| **Phase 0：离线内核与零爆炸规则闭环** | 4~5 周 | `proto/`（统一 `FlowEvent` + `flow_id`）、`fw-common`（`const_assert!` 字节布局）、`PcapIo`、冷热拆池 Slab + 无 UB 4-Way `DnsCache` + `bumpalo`；**`DNS`（含 `valid_proto`/`label_max_len` 原子字段）+ `HTTP/1.1` + `TLS 1.2/1.3`（只读 SNI、后量子跨段重组、`JA4`/`has_ech`）+ 0 状态 `FET` 轻量全加密特征**；**`cel-parser` + Bit-Vector 预索引 + 零分配 Typed IR + 懒 DPI** + Shadow + Fuzz 语料 | 离线回放 10 万条混合 PCAP：50→2,000 规则单包耗时近恒定、**随机交错规则与线性求值 100% 等价（零反转）**、热路径堆分配次数逼近 0、连续压测 RSS 呈直线、脱同步/重叠/超 32KB 截断/53 端口非 DNS 密文测试 100% 检出；非法规则 100% NACK。 |
| **Phase 1：L0/L1 真机 Tier 1A/1B MVP** | 6~8 周 | `fw-ebpf`（**含 `BPF Link + Maps Pinning`**、`XDP_DRV + XDP_COPY`、`OverrideMap` 位图快跳、分离 `Allow/BlockFlowMap` + `PerCpuStats`（`FLOW_STATS_MAP`）+ `IpTagMap`、EtherType 白名单、分片固定核分流、背压/心跳 `DEVMAP` 降级）；自持 AF_XDP + 40 行 `poll()`（支持对称 RSS 与单 L1 核多队列模式）；Core 0 ConnectRPC（`uds`/`tls_token`/`plaintext`）+ `FileWatch` + 分级 `rtrb` 遥测 | 1G/2.5G/10G 真机打流：大象流 Bypass 率 >90% 且真正 0 拷贝直通、空载 CPU <3%；**`SIGKILL` 强杀 `fw-engine`，200ms 内触发 `DEVMAP` 降级且 L0 黑名单不撤、办公网 ping 丢包 ≤1**；伪造 `SYN`/`FIN` 洪泛与 `ReasmSlab` 4,096 块压测不触发误降级且 RSS 平直。 |
| **Phase 2：QUIC/现代流量补齐与零中断加固** | 6~8 周 | **QUIC v1/v2 Initial 解密 + 后量子多包 `CRYPTO` 帧重组（严禁 0-RTT 透传）**；Tier 1B 跨分段原始帧暂存重放与反重叠；**Core 0 后台批量扫描 `AllowFlowMap` 实现零惊群存量急刹**（含 `etld1_hash` 泛域名）与 `FlowInterimUpdate`/`FlowSummary`；**原地热重启（`XDP_COPY` 零硬件队列重置）**；补齐 `SSH`/`OpenVPN`/`WireGuard` 外层识别 + 7×24h 混沌 Soak 压测 | 热重启期间持续 SSH / 大文件下载 **0 断链**；`evict_existing` 泛域名封禁 50ms 内阻断存量加密连接且**零正常流回踢惊群**；Keep-Alive 请求#2 与 PQ Chrome HTTP/3 100% 检出；7×24h 混沌/碎片洪泛 Soak 零泄漏零崩溃。 |
| **Phase 3：需求驱动的生态与扩展能力** | 按需排期 | 生产运维刚需：双机 HA / 硬件 Bypass 网卡联调、Prometheus `/metrics`、**反向出站 ConnectRPC 双向流穿 NAT 纳管**、mTLS 证书热轮换；按需求落地可选 **`Wasmtime` 插件运行时**（Tier B 内联 `.cwasm` + Tier C 旁路进程，详见 §6.2.1）及 `CustomDissector`，按需承载 `ZeroTier`/`SOCKS4/5`/明文 `h2c`/`HTTP` 之上 L7/`SMB`/`RDP`/`DHCP`/`PT`/反规避与行业私有协议。 | 反向出站穿多层 NAT 稳定纳管；HA 主备倒换与硬件 Bypass 掉电实测业务不断链；Wasm 插件触发 Fuel 超限/trap 时转发核零崩溃零卡顿。 |

---

## 10. 当前实现状态（Waves 1–19 已验证）

本节仅记录截至 Wave 19 已验证落地的事实状态，不改变上文设计契约；生产部署与容器化运维说明见 [docs/deployment-runbook.md](deployment-runbook.md) 与 [deploy/docker/](../deploy/docker/)，后续待办路线图见 [docs/todo.md](todo.md)：

- **Workspace 结构**：核心 6 个 crate 保留在根 workspace（`common`/`io`/`dpi`/`policy`/`api`/`engine`）；`thunderwall-ebpf`（`aya-ebpf 0.3`）、`thunderwall-loader`（`aya 0.16` + `AF_XDP`）与 `thunderwall-rpc`（`connectrpc 0.10` + `buffa 0.9`）作为独立 `exclude` crate 单独构建。默认 `thunderwall-loader`（不启用 `--features rpc`）经 `cargo tree` 核实不含 `tokio`/`connectrpc`/`buffa`/`thunderwall-rpc`。
- **L0 eBPF 快路径**：`thunderwall-ebpf` 已实现 23 张 map 的 `thunderwall_xdp`，在 Debian 13（Linux `6.12.122+deb13-amd64`）KVM 上通过 verifier（`xlated 27664B`、`jited 16777B`、栈 `248B`、零 `UND`）、**42/42 `bpftool prog run`**、`bpffs` pin 抗 `SIGABRT`/`SIGKILL`、双向 `FIN`/`FIN-ACK` 缩 TTL 与 `SYN`/`SYN-ACK` 五元组复用重置。
- **L1 I/O、分片与安全守卫**：`thunderwall-io --features afxdp` 已实现 `XDP_COPY`、`XDP_SHARED_UMEM`、`PromiscGuard`、受检 `UmemRegion::write_chunk` TX、原子 `tx_enqueue_batch` 与线程绑核 `--cpu`（`taskset -cp` 实测 `cpu=1`，在 `tw-core0-rpc` 启动后执行）；`IpFragReasm` + `FragBridge` + `fragment_egress_frame`（零堆分配、`DEFAULT_EGRESS_L3_MTU = 1500`、`MAX_EGRESS_FRAGS = 16`、批量原子 TX 保持铁律 #1）支持 `>1522B` 重组分片出口重分片；`thunderwall-engine` 已落地 P0.1 对端 `ACK` 确认后才卸载 TCP `ALLOW`、P0.2 HTTP/1.x Keep-Alive 禁卸载守卫、`BackpressureMonitor` 迟滞背压与 `Phase0Pipeline::replace_policy`；`thunderwall-dpi` 的 QUIC v1/v2 Initial 解密与 `CRYPTO` 重组已在离线测试（`wave4_quic_tunnels`）及实机 KVM（经 `crates/thunderwall-dpi/examples/quic_frame_gen.rs` 生成 1242B 加密 Initial 包 + 短包 L0 直通，0 额外 `L1_PKT`）验证。
- **Core 0 控制面、热重载与实机 E2E**：`thunderwall-loader --features rpc` 已打通 `ConnectRPC` + `buffa` 控制面（Bearer RBAC、`ControlPlaneHook`、`OVERRIDE_*`、`IP_TAG_V4_MAP`、`STAGE0_DENY`/`STAGE0_BYPASS`、选择性 `ALLOW_FLOW_MAP` 驱逐 `EbpfEvictOps` 与 `DualTelemetryRing`/`StreamFlowEvents`）；Wave 10 在默认构建中也打通了 `OverrideTracker` TTL 回收（`>=`、`CLOCK_MONOTONIC` 秒）及 `GLOBAL_CFG.override_active_mask` 自动清零，以及 `--watch-dir` 原子热重载（`rules.conf`、`ip_tag_v4.list`、`stage0_deny.list`，非法 CEL 保留 LKG）。已通过 Debian 13 KVM **8/8 Wave 9 E2E** 与 **9/9 Wave 10 KVM 套件**（`CPU_PIN cpu=1`、加密 QUIC v1/v2 + 短包 L0 卸载、`TTL=2` 回收 `count=1 mask=0x0` 且 `bpftool` 确认 `override_active_mask` 归零、`--watch-dir` 规则/标签增删与 LKG 保护、干净退出恢复 `IFF_PROMISC` off）。
- **部署生命周期、BPF Map Pinning 与零丢失热重启（Waves 11–12）**：`thunderwall-loader` 已实现 `--xdp-mode drv|skb`、async-signal-safe `SIGTERM`/`SIGINT` 优雅停止（`STOP reason=signal|timeout`）、`bpf_link_update` 原地原子热替换（`XDP_LINK ... action=replaced`）、23 张 map 的显式 `bpffs` pinning/复用（`map_pin.rs`，复用时校验 6 项内核属性且不兼容响亮报错）、零盲区 `PatchDataSet replace_all=true`、热重启前重建 `OverrideTracker` + 数据集键集 + 合并 `GLOBAL_CFG`，以及 `--unpin-on-exit` 清理全部 2 个 links 与 23 张 maps。已在 Debian 13（`6.12.122+deb13-amd64`）KVM 完成 Wave 11 三项实测与 Wave 12 六项实测（23 pinned maps、`stage0_deny.list` 热加载、`replace_all=true`、`reused=23 created=0` 零丢失热重启且存量 `ALLOW`/`BLOCK`/`OVERRIDE` 0 `L1_PKT` + 跨重启 override TTL 回收、`2042B` IPv4 出口重分片 `frags=2` + `>1600B` 阻断、`--unpin-on-exit` 全量清理与恢复 `PROMISC off`）；`deploy/docker/Dockerfile --target runtime-prebuilt` 在 `eaa4800` 通过本地 rootless Docker 冒烟构建（`103591799` 字节，约 `98.8 MiB`）。生产环境仍优先推荐 **PVE 独立 Debian 13 VM**。
- **Wave 13 待办清零与实机验证**：在不变更 `proto/thunderwall/v1/engine.proto` 与 `thunderwall-ebpf/src/main.rs`（`29920B` ELF）的前提下落地并验证全部 5 项待办，在 Debian 13（`6.12.122+deb13-amd64`）KVM 完成 **4/4 实测**：
  1. **空策略预采集 TLS/QUIC 指纹（默认开启，`--no-eager-tls` 关闭）**：即使初始策略无 TLS 规则，L1 仍写入 `sni_hash`/`etld1_hash`/`ja4_hash` 到 `ALLOW_FLOW_MAP`（实测 `(0xda5739decce77393, 0xda5739decce77393, 0x6d242cd32d63eef8)`），支持后续策略热更新按 SNI/JA4 回溯驱逐存量流。
  2. **`BPF_PROG_TYPE_SYSCALL` 内核原子驱逐（`syscall_evict.rs`）**：纯 Rust 生成字节码（`BPF_PROG_TYPE_SYSCALL = 31`、`BPF_F_SLEEPABLE = 1 << 4`），单次 `BPF_PROG_TEST_RUN` 内完成 `ALLOW_FLOW_MAP` lookup、`flow_gen` 校验、`BLOCK_FLOW_MAP` insert 与 `ALLOW_FLOW_MAP` delete（日志 `EVICT_PROG mode=bpf_syscall`，实测 `evictedFlows=1` 且后续包 L0 丢弃、零 `L1_PKT`）。
  3. **实时 `DOMAIN` 与 `JA4` Stage 1 数据集 + CEL `.inDataSet(...)`**：`LiveDataSetStore` 支持精确与前导 `*.` 通配域名匹配（ASCII 小写化、去尾点、零堆匹配）及 JA4 精确匹配、`replace_all=true` 零盲区替换、内置 `domain_deny`/`ja4_deny` 规则与自定义 `tls.sni.inDataSet("...")`；通过 `WorkerControlMsg::SwapDataSets` 广播至全部 worker（实测 JA4 `t13d010200_0f2cb44170f4_b9a491fefe05` 精确拦截与清空恢复）。
  4. **主动 TCP `RST|ACK` 干扰（`rst_inject.rs`）**：支持 `UpsertFlowOverride(send_rst=true)`（拒绝 `send_rst && bypass`）与 `--send-rst` 策略阻断（含 Tier 1A `--span --send-rst`），构造 IPv4/VLAN/IPv6 校验和合法的双方向 `TCP RST|ACK` 帧并实测两端收到有效 RST 帧（`RST_INJECT sent=2 reason=override|policy`）。
  5. **多队列对称 RSS TPC 与跨队列分片收敛（`worker.rs`）**：支持 `--queues N`、`--cpus list`（兼容 `--cpu`）与 `--frag-worker`，每队列独占 `UmemRegion`/`FramePool`/`(sock_a, sock_b)` 并通过独立 `tw-frag` 线程收敛跨队列 IP 分片。2 队列 `veth` 实测（`--xdp-mode drv`，`CPU_PIN worker=0 cpu=1`、`worker=1 cpu=2`、`FRAG_WORKER worker=2 status=ready`）：32 个多端口 UDP 包分流命中双队列（`worker0_rx=21`、`worker1_rx=19`），`2042B` 分片 UDP 经 `tw-frag` 重组并重分片为 2 个有效帧且载荷逐字节一致。
- **真实协议抓包与 KVM 内联 DPI 复验（`d8d2f71`）**：通过 Docker 隔离网真实抓包（Caddy `2.11.9`、OpenSSL `4.1.1`、curl `8.24.0`、OpenSSH `10.6`、OpenVPN）及 Debian 13（`6.12.122+deb13-amd64`）KVM **10/10 实机内联测试**（含真实内核 WireGuard `wg0`、双包 PQ `curl --http3-only` QUIC v1 Initial、HTTP/1.1 Keep-Alive P0.2、EDNS0/TXT 隧道 DNS、独立 `dns.cache_hit && dns.mismatch`、乱序 IPv4/IPv6 分片及 FET 正负样本），并按 TDD 修复 3 项真实缺陷：非 QUIC UDP `Enforce Drop` 静默放行、`parse_openvpn_outer` 在 QUIC 1-RTT 短包上的控制重置误报、独立 `dns.mismatch` 规则未按需提取 TLS/QUIC/HTTP 域名。同时收敛 DPI 范围：剔除数据库/中间件与载荷正则/多模扫描，保留核心传输/隧道协议与 Phase 3 按需扩展。
- **DNSSEC 元数据检测与双向 TCP/53 复验（`17ddf49`、`054002c`）**：零分配线格式提取 `dns.ad`、`dns.cd`、`dns.do`、`dns.has_rrsig`（有界 `RrCursor`，`MAX_SCAN_RRS = 128`，不做密码学 `RRSIG` 验签）及 `DS`/`RRSIG`/`NSEC`/`DNSKEY`/`NSEC3`/`NSEC3PARAM` 符号名；经真实 `dig 9.20.30 +dnssec +tcp` 抓包发现并 TDD 修复 TCP/53 `Enforce Allow` 提前锁死双向 `ALLOW_FLOW_MAP` 问题（`keepalive_tcp_dns`）。已完成离线真实 BIND 9（`ECDSAP256SHA256` KSK/ZSK + NSEC3 + 信任锚校验）**9/9 PCAP 审计**（`TRACK1_DNSSEC_ALL_9_PCAPS_PASS`）、Debian 13 KVM **6/6 实机内联验证**（`TRACK2_DNSSEC_ALL_6_LIVE_PASS`，含双向 Linux TCP/53 socket、`DnsCache` 跨域拦截与 `tw-frag` 乱序双分片）及全套 Rust 门禁（workspace `226`、`loader --features rpc` `56`、`loader` 默认 `48`、`rpc` `13`，`clippy -D warnings` 与 `fmt --check` 全绿）。
- **Tier B 可选 `Wasmtime` 插件运行时与全链路集成（`980da5f` 及后续集成提交）**：在根零依赖 workspace 之外落地独立 `crates/thunderwall-wasm`（`wasmtime 52`，`compile` 与无 Cranelift `.cwasm` 双模式、定长 24B/64B 缓冲 ABI、零导入禁 WASI、Fuel 配额、256 KiB `StoreLimits` 内存上限、预热约 `3.4 us/call` debug），经 `FACT_PLUGIN` 与零依赖 `AppPluginDispatcher` 接入 `thunderwall-policy`（`plugin.matched`/`plugin.proto`/`plugin.detail`/`plugin.tag`/`plugin.aux`）、`thunderwall-engine`（懒调用 + TCP `NeedMore` + `reset_flow`）与 `thunderwall-loader`（可选 `--features wasm` 与 `--wasm-plugin`/`--wasm-fuel`/`--wasm-max-mem-kib`；默认 `loader` 经 `cargo tree` 校验不含 `wasmtime`/`thunderwall-wasm`/`tokio`/`connectrpc`/`buffa`/`thunderwall-rpc`）。已在 Debian 13 KVM（`--features rpc,wasm` release、`XDP_DRV + AF_XDP + tw-frag`）通过 **4/4 实机内联验证**（`TRACK2_WASM_ALL_4_LIVE_PASS`：非标端口 `41234` ZeroTier 明文 `HELLO`、`1080` SOCKS5 greeting、`8080` 明文 `h2c` 前导实时 `DROP` 并入 `BLOCK_FLOW_MAP`，加密帧/HTTP 放行及无 `plugin.*` 策略懒跳过）。
- **Wave 14 核心 L3/L4 协议补齐（`JA4T`、`NDP` Rogue RA 防护与有界 `GRE`/`IPIP` 解封装）**：在不改动 `proto/thunderwall/v1/engine.proto` 与 `thunderwall-ebpf`（保持 `29920B` ELF 与 23 张 pinned maps）且根 workspace 6 个核心 crate 保持零外部依赖的前提下，新增 `FACT_JA4T`/`FACT_NDP`/`FACT_TUNNEL`、`thunderwall-io::parse` 迭代有界解封装（`GRE` 含 C/K/S 与 `GRETAP`、`IPIP`、`6in4`/`6in6`，最多 2 层、超 2 层 `TooManyTunnels` Fail-Closed 丢弃）、零分配 FoxIO `JA4T`（`parse_ja4t` + `fnv1a_32`，裸 `SYN` 策略未引用时不分配 `FlowSlab`，引用时严格防止优先级反转，支持 `tcp.ja4t.inDataSet(...)`）、零分配 RFC 4861 `NDP`（`parse_ndp` 含 ICMPv6 校验和、`hop_limit == 255`、link-local RA、SLLA/TLLA `mac_mismatch`、SLAAC/RDNSS 及选项环保护）、`thunderwall-policy` 动态 IP 字段（`FactView::get_ip`）与 `evict.rs` 防误匹配守卫、`FlowSlab` 跨隧道身份哈希防碰撞隔离（`flow_tunnel_hash`），以及 `thunderwall-loader` `ipip`/`ip6ip`/`ipv6_encap`/`gre`/`esp` 协议名支持。已通过全部门禁（workspace **240 passed, 0 failed**，`thunderwall-wasm` **5 passed, 0 failed**，`thunderwall-loader` default **49** / `rpc` **57** / `wasm` **50** / `rpc,wasm` **58**，clippy `-D warnings` 与 fmt 全绿，默认 `loader` 零重依赖）及 Debian 13（`6.12.122+deb13-amd64`）KVM 实机内联验证 **`TRACK2_WAVE14_ALL_PASS`**（真实内核 SYN `64240_2-4-8-1-3_1460_7` 阻断入 `BLOCK_FLOW_MAP` + 优先级守卫、授权/恶意/off-link/MAC 伪造 RA 与良性 NS、GRE 内层 TLS 阻断放行及 `key=42` 跨隧道隔离、IPIP 内层 HTTP 阻断放行、allow-all 下 3 层嵌套隧道 Fail-Closed 丢弃）。注：有界 L3 隧道解封装与超 2 层丢弃在 L1 执行，且隧道流禁用 L0 `ALLOW`/`BLOCK` 卸载与 RST/生命周期追踪以防内外层流串扰。
- **Wave 15 安全联动与开箱体验闭环（HTTP 结构走私信号、定向遥测、基线规则包与独立 `thunderwall-l2` 旁路服务）**：在保持 `proto/thunderwall/v1/engine.proto`、`crates/thunderwall-ebpf`（`29920B` ELF / 23 maps）零改动、根 workspace 6 个核心 crate 零外部依赖与默认 `thunderwall-loader` 零重依赖的前提下落地 4 项能力：(1) `thunderwall-common` 新增 9 个 `EVASION_SIGNAL_*` 遥测位掩码；`thunderwall-dpi::parsers::http` 零堆分配提取 `http.host_conflict`、`http.cl_te_conflict`（含 CL.TE / TE.CL / 不一致多重与逗号分隔 CL.CL）、`http.invalid_ctl`（含请求行/首部控制字符、obs-fold、首部名与 `:` 间空白且继续捕捉 CL.TE、以及单次解码 `NUL`/`CR`/`LF`）与 `http.path_traversal`（有界 `2048B` 单次非递归 percent-decode，允许合法 `HTAB` 与 `/api/v1/../v2`）；(2) `thunderwall-engine` 扩展 `FlowDecision.{src_is_ep0, evasion_signals, directional_endpoints()}`，`thunderwall-api` 新增 `TelemetryFlowKey`，`thunderwall-loader` 打通 `FlowVerdict.key`（IPv4 4B / IPv6 16B）与 `evasion_signals` 在普通/分片/Shadow/未卸载 Keep-Alive 路径的全链路输出；(3) 新增 `examples/presets/{baseline-shadow.conf, baseline-enforce.conf, README.md}`；(4) 新增独立 excluded crate `crates/thunderwall-l2`（release `4.2 MiB`），通过 `StreamFlowEvents` + `UpsertFlowOverride` 实现固定容量双桶滑窗自动升级 L0 TTL 封禁（`ShadowLog` 默认权重 `0` 且不计入端口扫描、`IpAllowlist` 防自锁）及有界 HTTP/1.1 JSON Webhook 桥接（`GET /healthz`、`POST /v1/ban` 兼容 SafeLine/Nginx/Caddy 格式、常量时间 token 校验、拒重复 `Content-Length` 与 chunked、非 loopback 默认拒绝）。已通过全部 Rust 门禁（`thunderwall-api` **20**、`thunderwall-common` **3**、`thunderwall-dpi` **59**、`thunderwall-policy` **27**、`thunderwall-wasm` **5**、`thunderwall-rpc` **13**、`thunderwall-loader` default **50** / `rpc` **58** / `wasm` **51** / `rpc,wasm` **59**、`thunderwall-l2` **4**，clippy `-D warnings` 与 fmt 全绿）及 Debian 13（`6.12.122+deb13-amd64`）KVM 实机内联闭环验证 **`TRACK2_WAVE15_ALL_PASS`**（Case 1 Shadow 基线放行并推 `ACTION_SHADOW_LOG` + `evasionSignals`；Case 2 Enforce 基线放行 `/api/v1/../v2/status`、阻断 HTTP/1.1 Keep-Alive Request #2 CL.TE / 多 `Host` / 编码路径穿越；Case 3 `thunderwall-l2` 自动封禁 `10.1.0.20` 写入 `OVERRIDE_IPV4_MAP` 且 L0 丢弃 `0` 新增 `L1_PKT` 并于 TTL=4 后自动回收恢复；Case 4 Webhook 桥接 SafeLine 风格封禁 `10.1.0.21` 入 `OVERRIDE_IPV4_MAP`、白名单 `10.1.0.99` 返 `403`、`SIGKILL` 强杀 `thunderwall-l2` 后转发面零中断且存量 L0 封禁维持至 TTL 到期）。
- **Wave 16 QUIC 连接迁移与流跟踪加固（双向确认、`QuicCidTable` 与短包策略字段）**：在保持 `proto/thunderwall/v1/engine.proto`、`crates/thunderwall-common` 与 `crates/thunderwall-ebpf`（`29920B` ELF / 23 maps）零改动、根 workspace 6 个核心 crate 零外部依赖与默认 `thunderwall-loader` 零重依赖的前提下落地：(1) `thunderwall-dpi` 新增 `MIN_QUIC_SHORT_HEADER_BYTES = 21`、`is_quic_short_header`、`QuicLongHeader`/`parse_quic_long_header` 与固定容量零堆分配开放寻址 + LRU 缓存 `QuicCidTable[(server_ip, server_port, ip_version, server_scid)]`（维护 `len_counts`/`active_len_mask` 按活跃长度从长到短探测并支持懒 TTL 回收）；`quic_frame_gen` 向后兼容支持 `[scid_hex]`/`[dcid_hex]` 与 `server-initial` 子命令；(2) `thunderwall-policy` 暴露 `quic.is_short_header` 与 `quic.migrated`（`Bool` / `FACT_QUIC`，`evict.rs` 中映射为 `Unknown` 不误驱逐存量流）；(3) `thunderwall-engine` 将 `PendingAllow` 升级为内联 `Tcp | Quic` 枚举（零热路径堆分配），QUIC Client Initial（含默认 `eager_tls_fingerprints = true` 路径）推迟 `FlowOffload::Allow` 至对端匹配 `version` 与 `client_scid` 的 `Initial`/`Handshake` 确认后才登记 `server_scid` 并卸载，`Enforce Drop` Client Initial 缓存 `client_odcid`（`blocked = true`）防换端口短包绕过（`tunnel.depth > 0` 隔离不读写 `QuicCidTable`），孤立未知 1-RTT 短包命中 `Enforce Drop` 时无状态丢弃（`stateless_drop = true`，不污染 `BLOCK_FLOW_MAP`，保障同端口重握手）。已通过全部 Rust 门禁（workspace **256 passed, 0 failed**：`thunderwall-api` `20`、`thunderwall-common` `3`、`thunderwall-dpi` `62` lib + `13` `ip_frag`、`thunderwall-engine` `59` 含 `6/6 wave16_quic_migration`、`thunderwall-io` `71`、`thunderwall-policy` `28`；`thunderwall-loader` default `50` / `rpc` `58` / `wasm` `51` / `rpc,wasm` `59`；`thunderwall-wasm` `5`；`thunderwall-rpc` `13`；`thunderwall-l2` `4`；clippy `-D warnings` 与 fmt 全绿）及 Debian 13（`6.12.122+deb13-amd64`）KVM 实机 5/5 验证 **`TRACK2_WAVE16_ALL_PASS`**（Case 1 双向确认前不卸载 `ALLOW_FLOW_MAP`、确认后写入；Case 2 NAT IP+端口迁移继承精确 `sni_hash`/`etld1_hash`/`ja4_hash` 且后续包 `0` 新增 `L1_PKT`；Case 3 热更新策略拦截迁移短包入 `BLOCK_FLOW_MAP` 且后续包 `0` 新增 `L1_PKT`；Case 4 被拒 Client Initial 缓存 `odcid` 拦截换端口短包；Case 5 孤立 1-RTT 短包无状态丢弃且不污染 `BLOCK_FLOW_MAP`，同端口重握手及迁移短包均放行卸载）。
- **Wave 17 首批正式 Tier B Wasm 插件包与无 Cranelift AOT 流水线**：在保持根 workspace 6 个核心 crate 以及 `proto/`、`crates/thunderwall-ebpf` 零改动、零新依赖下载（纯 `--offline`）且默认 `thunderwall-loader` 仅依赖 `aya` + `libc` 的前提下落地：(1) [plugins/tier-b/](../plugins/tier-b/) 交付 10 个官方零导入、无 WASI、无可变全局、有界循环 ABI v1 `.wat` 插件（`zerotier`、`socks5`、`socks4`/`4a`、`h2c`、`ike` 含 NAT-T、`smb` v1/v2/v3、`rdp` X.224 `neg_req`/`cookie`、`dhcp`/`bootp`、`llmnr_nbns`、`modbus`）及规则示例；(2) `crates/thunderwall-wasm` 新增 `--features pack` 工具 `tw-wasm-pack`（`build`/`verify`），将插件预编译为 AOT `.cwasm`（10 个正式制品各 `18472B`）并生成 `sha256sum -c` 兼容的 `manifest.sha256`（验证零导入、ABI v1 往返与篡改检出）；(3) `crates/thunderwall-loader` 新增无 Cranelift `wasm-aot` feature（`--features rpc,wasm-aot` release `7.8M` vs `tw-wasm-pack` `15M`；`cargo tree` 确认零 `cranelift`/`wat`，且拒载原始 `.wasm`）。已通过全部离线 Rust 门禁（workspace `256`、`thunderwall-wasm --features pack` `9`、`thunderwall-loader` default `50` / `rpc` `58` / `wasm-aot` `52` / `wasm` `51` / `rpc,wasm-aot` `60` / `rpc,wasm` `59`、`thunderwall-rpc` `13`、`thunderwall-l2` `4`，clippy `-D warnings` 与 fmt 全绿）及 Debian 13（`6.12.122+deb13-amd64`）KVM 实机验证 **`TRACK2_WAVE17_ALL_PASS`**（`sha256sum -c` 10/10 OK；Case 1–2 全部 10 个官方 `.cwasm` 实机阻断入 `BLOCK_FLOW_MAP` 与良性/负样本放行；Case 3 前置恶意 `spin_loop` Fuel 耗尽与 `trap_abort` trap 后转发核零崩溃零阻塞、`socks5` 仍精确阻断）。
- **Wave 18 Tier C `thunderwall-l2` 进阶跨流启发式检测**：在保持 `proto/`、`crates/thunderwall-ebpf` 零改动、根 workspace 6 个核心 crate 零外部依赖与默认 `thunderwall-loader` 仅依赖 `aya` + `libc` 的前提下落地：(1) `thunderwall-api` 新增 `dns_qname_hash`，`thunderwall-engine` 新增 `PipelineConfig::eager_fet_telemetry`（默认 `false`）、`FlowDecision.{app_proto_id, dns_qname_hash, dns_etld1_hash, dns_qtype, dns_label_max_len, dns_rcode}` 与 `is_flow_allow_pending`，`thunderwall-loader` 打通多批 `pump_telemetry_once`（每 25ms tick 最多 8 批）并在启用遥测环时向低优先级环推送非挂起 `ALLOW` 判决（不重复挂起的 TCP/QUIC 确认）；(2) `crates/thunderwall-l2` 新增 `heuristics.rs`（64 寄存器 `Hll64` 基数估计、`ExactSet32` 精确去重滑窗，覆盖慢速跨流 DNS 隧道 `NXDOMAIN` 客户端归因、`Hysteria2` UDP 端口跳跃、`PT` 多对端/高端口扇出、`VLESS`/`MTProto` 与 `Stratum` 启发式，支持 `--heuristics` 与 `--heuristics-shadow`、`IpAllowlist` 与冷却保护）。已通过全部离线 Rust 门禁（workspace `258`、`thunderwall-l2` `9`、`thunderwall-rpc` `13`、`thunderwall-wasm --features pack` `9`、`thunderwall-loader` default `50` / `rpc` `58` / `wasm-aot` `52` / `wasm` `51` / `rpc,wasm-aot` `60` / `rpc,wasm` `59`，clippy `-D warnings` 与 fmt 全绿；release `thunderwall-loader` `7.8M`、`thunderwall-l2` `4.3M`）及 Debian 13（`6.12.122+deb13-amd64`）KVM 4/4 验证 **`TRACK2_WAVE18_ALL_PASS`**（Case 1 慢速 DNS 隧道入 `OVERRIDE_IPV4_MAP` 且良性 DNS 零误封；Case 2 `Hysteria2` 端口跳跃入 `OVERRIDE_IPV4_MAP`；Case 3 `VLESS`/`PT`/`Stratum` 入 `OVERRIDE_IPV4_MAP` 且良性 HTTP/3333 零误封；Case 4 Shadow 模式仅告警不写入 `OVERRIDE_IPV4_MAP`）。
- **Wave 19 生产运维加固（Prometheus `/metrics`、mTLS 热轮换与反向出站穿 NAT 纳管）**：在保持 `proto/`、`crates/thunderwall-ebpf` 零改动、根 workspace 6 个核心 crate 零外部依赖、默认 `thunderwall-loader` 仅依赖 `aya` + `libc`、`wasm-aot` 零 `cranelift`/`wat` 且 TLS 仅依赖 `rustls`+`ring`（零 `aws-lc`/`openssl`，纯 `--offline`）的前提下落地：(1) `crates/thunderwall-rpc/src/metrics.rs` 暴露 loopback 默认的 `GET /metrics`（Prometheus `0.0.4`）与 `GET /healthz`（头 `8 KiB`、超时 `5s`、并发 `32`，非 GET 返 `405`、其他返 `404`）；(2) `crates/thunderwall-rpc/src/tls.rs` 实现 `HotReloadServerTls`/`HotReloadClientTls`（内容指纹 `(len, fnv1a_64)`、LKG 损坏保护、支持定时与 `SIGHUP` 原子热轮换、存量已建立 HTTP/2 流零中断）；(3) `crates/thunderwall-rpc/src/reverse.rs` 实现 `TW-REV-1` 握手前导 + 一次性 `hyper`/`tower` 连接器的反向出站 HTTP/2 角色反转（`250ms -> 5s` 重连退避、拨号前重加载客户端 TLS、默认拒绝非 loopback 明文远端隧道）及 `examples/tw-ctrl-probe.rs` 验证探针；(4) `crates/thunderwall-loader`（仅 `--features rpc`）接线 `--metrics-bind`、`--rpc-tls-*` + `SIGHUP` 与 `--reverse-connect` 参数。已通过全部离线 Rust 门禁（`thunderwall-rpc` `16`、`thunderwall-l2` `9`、`thunderwall-loader` default `50` / `rpc` `58` / `wasm-aot` `52` / `wasm` `51` / `rpc,wasm-aot` `60` / `rpc,wasm` `59`，clippy `-D warnings` 与 fmt 全绿；release `thunderwall-loader` `12M`、`tw-ctrl-probe` `6.2M`）及 Debian 13（`6.12.122+deb13-amd64`）KVM 3/3 验证 **`TRACK2_WAVE19_ALL_PASS`**（Case 1 `/metrics`、`/healthz`、`405`/`404` 与实时 `rx_packets_total`；Case 2 mTLS 拒无证与错 CA、损坏 PEM `SIGHUP` 保留 LKG、`cert2/CA2` 热轮换不断存量 `cert1/CA1` 流且新连接切换指纹并拒旧 `CA1`；Case 3 真实 `iptables MASQUERADE` NAT 后反向 mTLS 隧道完成状态查询、L0 `10.1.0.55` 拦截零泄漏、遥测回传、实时 `connected=1` 与断线重连 `reconnects_total >= 1`）。
- **尚存诚实边界**：
  1. 无 TLS MITM 解密（ECH 内层 SNI、HTTP/2-3 连接合并与域前置不可见）。
  2. 多队列 RSS TPC 实测基于 2 队列 `veth`（`XDP_DRV` + `XDP_COPY`），尚未在物理多队列 RSS 网卡（`i226-V`/`X710`）与 `XDP_ZEROCOPY` 上压测。
  3. 受 Linux 内核 `net/xdp/xsk.c:xsk_rcv_check` 要求 `(dev, queue_id)` 匹配限制，跨队列分片收敛在用户态 `tw-frag` 线程完成，`GLOBAL_CFG.frag_xsk_slot` 保持 `FRAG_SLOT_INGRESS`。
  4. 主动 `send_rst` 属于尽力而为 TCP 干扰（对 QUIC/UDP 无效且受 SEQ 竞态约束）；可靠阻断仍须采用 Tier 1B 串接或上游 ACL/FlowSpec。
  5. `DOMAIN`/`JA4` 实时集合运行在 Stage 1（L1 worker 零堆匹配），而非 eBPF L0 map；L0 继续专注 `ip_tag_v4`/`stage0_deny`/`stage0_bypass` 无状态 IP/CIDR 拦截。
  6. 非 MITM 边界无法透视加密 1-RTT 帧内主动协商的 `NEW_CONNECTION_ID` 备用 CID（RFC 9000 §9.5）；高敏网段可通过策略 `quic.is_short_header && !quic.migrated` 无状态丢弃孤立未知短包迫使重新握手。
