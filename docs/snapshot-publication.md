# 检测快照、发布回执与连接生命周期

本文描述当前实现。入口位于 [Coordinator](../crates/thunderwall-loader/src/live_control/coordinator.rs)、[SnapshotPublisher](../crates/thunderwall-loader/src/worker/publication.rs) 和 [InspectionPipeline](../crates/thunderwall-engine/src/pipeline/mod.rs)。

## 启动与就绪

[启动确认](../crates/thunderwall-loader/src/worker/startup.rs) 把正在启动的 `StartingWorker` 与可接收更新的 `WorkerHandle` 分开。`spawn_l1_worker` 和 `spawn_nfq_worker` 返回前者，调用 `StartingWorker::wait_all` 后才能获得后者。所有检测队列并行初始化，共用 5 秒等待预算。可选的分片线程另有 5 秒。如果出现绑核、插件或映射初始化失败，进程返回错误。等待超时或线程提前退出同样会阻止 `READY`。

- AF_XDP 在新工作线程接管前清零旧心跳，完成两侧填充环的首次补充后才写入新心跳。NFQUEUE 在各队列完成初始化后安装托管的 nftables 规则。
- `READY` 表示工作线程完成启动确认，首次目录加载和配置安装也已完成。它不能保证所有队列在同一时刻开始收包，也不保证后续持续健康。
- `RPC_READY`、`METRICS_READY` 和 `/healthz` 只反映相应服务可用。运行期间请同时检查 `GetEngineStatus` 中的 `degraded`、工作线程心跳和快照代号。

## 一次更新的边界

每个工作线程在一批报文中只使用一个 `InspectionSnapshot`。它把编译后的策略、规范化的域名与 JA4 数据集、可选的策略版本放在一起。工作线程共享不可变内容，各自持有流表、重组页、DNS 缓存和待确认的放行记录。复制快照只增加引用计数。修改大集合时，写入者只复制受影响的分区。跨越分区阈值或全量替换仍需重建索引。

```mermaid
sequenceDiagram
    participant S as 文件或 RPC
    participant C as Coordinator
    participant W as 全部工作线程
    participant B as XDP 或 NFQUEUE
    S->>C: 校验并构造候选快照
    C->>W: 发送同一代候选快照
    W-->>C: Ready
    alt 准备失败或调用者先取消
        C-->>W: Cancelled，丢弃候选
        C-->>S: 拒绝，当前快照保持不变
    else 提交成功
        C-->>W: Committed
        W->>W: 在批次边界安装快照并清理待确认状态
        W-->>C: Installed，更新本地代号
        C->>B: 按需处理已放行连接
        C->>C: 保存启用的 LKG 文件
        C-->>S: 接受，附带诊断和未完成操作
    end
```

- 每个线程的队列都有容量限制。准备和等待安装共用一个截止时间，最多 2 秒，且受调用者剩余预算约束。队列满、断开、准备超时、没有可用工作线程都会阻止提交。
- 提交与取消竞争同一个原子状态。提交之后，工作线程可以在不同批次边界看到新快照。协调器发现安装落后时会先返回带警告的接受回执，暂缓驱逐和持久化。图中展示的是所有线程及时完成安装的路径。
- RPC 桥接层默认等待 5 秒。超时时若取消成功，候选更新无法再提交。若提交先成功，桥接层会继续等待最终回执或通道断开，**提交后的等待没有硬超时**。网络中断时客户端仍需查询状态。
- 安装或策略驱逐未完成时，协调器约每秒重试一次，期间拒绝新的检测快照。已完成的驱逐不会因保存文件失败而重复执行。仅 LKG 写入失败时允许继续发布，之后重试保存最新版本。`policy.lkg` 和 `datasets.lkg` 各自原子替换，两个文件之间没有跨文件事务。
- 规则与数据集都经过同一个发布者。RPC 的写锁串行化修改操作，读取状态无需等待整个后端调用。`dry_run` 仅执行校验与诊断。

### 恢复边界

启用 `--lkg-dir` 时，两个编码器在创建临时文件前检查读取端的长度限制。规则文件上限为 16 MiB，数据集文件上限为 32 MiB。单个字符串最多 64 KiB，每个规则列表字段最多 4,096 项。文件超限时保留旧文件，已提交的内存快照继续工作。持久化警告持续出现时，需修正造成超限的内容。重复提交同一份超限数据无法解决问题。

重启时，命令行规则或 `--watch-dir` 会取代规则文件的冷启动加载。实时数据集单独恢复。已保存的规则版本可以恢复，RPC 发布次数、数据集修订号和快照代号从零重新计数。外部控制器应重新读取状态并在需要时全量同步。

## 读回执和状态

| 字段 | 含义 |
| --- | --- |
| `ApplyReceipt.generation`、`EngineStatus.policy_generation` | 该进程已提交的 RPC 规则发布次数。文件更新和预览不会递增 |
| `PatchReceipt.revision`、`EngineStatus.dataset_revision` | 全部 RPC 数据集共用的修订号。增量请求的非零 `expected_base_revision` 必须匹配。全量替换跳过该检查 |
| `EngineStatus.snapshot_generation` | 协调器已提交的检测快照代号。文件规则、RPC 规则与实时域名和 JA4 集合共用，Stage 0 直接写表不递增 |
| `WorkerStatus.snapshot_generation` | 单个线程完成安装的代号。与协调器代号比较可定位落后线程 |
| `accepted`、`error_detail`、`warnings` | 拒绝原因放入 `error_detail`。接受后的策略诊断、待安装、待驱逐、持久化异常放入 `warnings`。预览成功也可能有诊断 |
| `evicted_flows` | 本次回执前已成功驱逐的内核放行项数。NFQUEUE 切换代号时返回 0。后台重试不会修改已返回的回执 |

状态按周期采样，提交时也会触发刷新。代号只在单次进程生命周期内有序。控制端超时后，先对比版本、修订号、各线程代号和 `degraded`。规则警告本身不代表发布失败。

`FlowVerdict.rule_index` 是可选的零基索引，对应事件生成时 `policy_version` 标记的已编译规则顺序。第 0 条规则和没有命中规则含义不同。默认动作、内置拒绝集没有可归属的规则时，事件省略该字段。应通过该版本的规则表取得字符串 `Rule.id` 与优先级。文件发布使用固定版本标签 `watch-dir`，它本身不能唯一标识某次文件内容。

## 数据集

[RPC 转换](../crates/thunderwall-rpc/src/dataset.rs) 在调用后端前校验目标和全部键，包括删除项。上送的写入数按已接受的输入行计，删除数按实际移除的键计。全量替换包含隐式清理，显式删除优先于同一补丁中的写入。

| 目标 | 输入与执行位置 |
| --- | --- |
| `ip_tag_v4` | `ENTITY_TAG`，IPv4 和非零 32 位掩码，在 XDP 写入标签表 |
| `stage0_deny` | `CIDR`，IPv4 或 IPv6 前缀，在 XDP 写入拒绝表 |
| `stage0_bypass` | `CIDR`，前缀和非零 32 位组掩码，在 XDP 写入旁路表 |
| `DOMAIN`、`JA4` | 其他命名集合由 L1 快照持有。`domain_deny` 与 `ja4_deny` 分别保留给对应类型的隐式拒绝集。普通命名集合由策略表达式引用 |

`tag_bits` 只适用于 `ip_tag_v4` 和 `stage0_bypass`。其他集合必须省略或置零。集合名不能含控制字符或首尾空白。CEL 编译器按字段选择集合类型，拒绝引用 Stage 0 名称和类型不符的内置集合。`tls.sni`、`tls.etld1`、`http.host`、`dns.qname` 和 `dns.etld1` 使用域名集合，`tls.ja4` 和 `tcp.ja4t` 使用 JA4 集合。自定义集合可以在规则发布后创建。

[Stage0Patch](../crates/thunderwall-api/src/stage0.rs) 对网段清除主机位。写表先写入再删除，最后同步启用标志。**后端失败可能留下部分成功的写入**。此时 RPC 不推进修订号，重发相同内容可完成同步。满表时先写入可能失败，须先腾出容量。若写表成功而后续可选扫描失败，回执会包含警告与已完成数量。Stage 0 的扫描不会自动进入快照重试队列。NFQUEUE 后端不提供这些内核表。

文件目录只跟踪 `rules.conf`、`ip_tag_v4.list`、`stage0_deny.list`。首次轮询在数据面 `READY` 前执行。各文件独立确认，未获确认的差异在下次轮询保留，文件再次修改时按已确认基线和可能部分写入的键重新计算。解析错误保留之前的有效内容。启用 `--watch-dir` 时，RPC 规则发布被拒绝，RPC 预览仍可用。文件与 RPC 同时修改同一张 Stage 0 表时，文件增量只跟踪自己的基线，建议每张表只指定一个写入来源。

## 放行、撤销与实际交付

- 普通刷新使用 `FlowInvalidation::PendingAllows`。所有待确认的 TCP、QUIC 放行和等待发送完成的授权失效。重组数据保留，旧确认包不能使旧授权重新生效。
- 对策略和实时集合指定 `evict_existing` 时，XDP 使用 `MatchingAllows`。L1 与 L0 根据保留的端点、协议和指纹判断是否能够证明命中强制丢弃规则。两种端点方向分别按规则顺序判断，任一方向满足即可撤销。缺失的原始载荷、深层子域和未采集的指纹无法还原。即使没有 CEL 规则，内置 `domain_deny` 和 `ja4_deny` 也能按已保留的 SNI、可注册域后缀和 JA4 指纹撤销放行。通配项需要非零 SNI 和对应的后缀指纹，排除裸域。隐式拒绝优先于普通放行。需要允许例外时，请让规则引用自定义集合。
- L0 扫描先在有界预算内拍下去重键，再分批读值。删除前检查 `flow_gen`。可用时使用内核辅助程序，用户态回退的复查与写入之间仍有竞争窗口。代号回绕或重启也不提供全局唯一性。Stage 0 的定向扫描只检查更新后仍存在的标签和拒绝前缀，不扫描旁路条目。
- NFQUEUE 使用 `AllAllows`，清理 L1 已确认的强制放行，再更新托管的 nftables 规则和放行代号。外部管理 nftables 时，回执或日志会提供新的放行标记。外部管理者需要同时切换检查链和提交链中的放行标记，切换前旧的 conntrack 放行可能继续生效。这条提醒不会触发进程内重试。
- AF_XDP 串接路径把授权绑定到本次发送的完成描述符。最后一个相符的完成通知到达后才能写入放行表。发送失败、流重置、槽位复用或快照切换会使旧回执失效。TX 完成只证明本机回收了描述符，不能证明远端收到报文。
- 默认 `PipelineReport` 只计数。离线 `run_io` 自动记录决策。逐帧回放使用 `PipelineReport::recording()`，按窗口调用 `clear_decisions()`，以限制历史记录占用。

## 观测与迁移

每个工作线程持有高低优先级各 1,024 条的有界环，统计采样器使用独立的低优先级环。环内使用互斥锁。消费端优先排空高优先级，并轮换起始生产者。队列满时高优先级事件也可能丢失。采样器在完整扫描连续两次未见某条流后回收该记录，中断或报错的扫描不参与过期判断。

| 原接入方式 | 当前用法 |
| --- | --- |
| 分别热替换规则、数据集 | 从 `pipeline.snapshot()` 派生新快照并调用 `install_snapshot(next, invalidation)` |
| 读取多个可同时存在的报文结果字段 | 使用 `PacketOutcome::verdict()`、`decision()`、`offload()`。仅确认先前决策时从 `offload().decision()` 取回原记录 |
| 后端解析原始数据集请求 | `ControlPlaneHook::on_patch_dataset` 接收自有的 `DataSetPatch` 与下一修订号。钩子返回 `PatchHookResult` 或 `ApplyHookResult` |
| 分散的 Stage 0 增量与替换函数 | `Stage0Patch::apply` 配合 `PatchMode::Merge` 或 `Replace`。适配器实现 `Stage0Map<K>` 与 `Stage0Maps` |
| 以错误字符串兼作成功诊断 | 根据 [engine.proto](../proto/thunderwall/v1/engine.proto) 重新生成客户端，显式处理 `warnings`。移除没有运行时语义的 `RuleSetSnapshot.default_fail_mode` 与 `DataSetEntry.ttl_sec`，保留字段号和名称。故障模式在启动时配置，流覆盖仍有 TTL |
| 分别传递策略和可选数据集进行驱逐 | `run_eviction_scan(&snapshot, …)` 统一接收 `InspectionSnapshot`，工作线程和内核扫描共用匹配逻辑 |
| 直接使用编码结果 | `encode_lkg`、`encode_datasets_lkg` 都返回 `Result<Vec<u8>, LkgError>`。有效数据使用 v2 格式（XXH3-64 校验和） |
| 用 `matched_rule_id` 读取索引，或依赖 `matched_rule_priority` | 读取 `EvalOutcome.matched_rule_index` 和 `FlowDecision.matched_rule_index`，在原快照规则表中查询优先级。RPC 事件把 `rule_id` 改为可选的 `rule_index`，二进制字段号仍为 3。旧事件中的零值和缺省值无法事后区分 |
