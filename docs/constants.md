# 常量归属与 Rust API 迁移

每个协议值、位分配和默认值都有一个维护位置。调用方优先使用能表达含义的类型，在读写报文、系统调用、BPF map 和 RPC 消息时才按边界要求转换。修改默认值时，先确认它属于哪一层。

地址与流键的迁移见 [IP 地址与流键](ip-addresses.md)，包含 BPF map、RPC、DNS 缓存与插件接口的约定。

## 从哪里改

| 要改的契约 | 定义位置 | 一致性检查 |
| --- | --- | --- |
| 以太网、VLAN、IP 协议和 TCP 标志 | [common/types.rs](../crates/thunderwall-common/src/types.rs) 中的 `EtherType`、`VlanId`、`IpProto`、`TcpFlags`、`NormFlags` | 开启 Linux I/O 后，测试将协议编号与 `libc` 逐项对照 |
| 以太网 MAC 地址 | [common/mac.rs](../crates/thunderwall-common/src/mac.rs) 中的 `MacAddr` 和 `FormattedMac` | 编译期检查地址大小和对齐。文本测试覆盖每个位置的所有 ASCII 字符。迁移说明见[以太网地址](ip-addresses.md#以太网地址) |
| 链路层、IP 和传输层报头长度、分片偏移和解析上限 | [common/wire.rs](../crates/thunderwall-common/src/wire.rs) | XDP 和用户态共用上限。普通解析、重组和再次分片共用 [IPv6 扩展头遍历](../crates/thunderwall-io/src/parse/ipv6.rs) |
| Internet 校验和与 IP 伪首部 | [common/checksum/mod.rs](../crates/thunderwall-common/src/checksum/mod.rs) | [RFC 1071 §3](https://www.rfc-editor.org/rfc/rfc1071.html#section-3) 提供测试向量。[IPv6 路由规则](ip-addresses.md#上层校验和与-ipv6-路由) 决定最终目的地址 |
| ARP | [common/arp.rs](../crates/thunderwall-common/src/arp.rs) 定义 `ArpOp` 并解码以太网 IPv4 ARP 报头 | Linux I/O 测试对照 `libc::ARPOP_*`。其他操作码保留原始的 16 位值，完整列表见 [IANA](https://www.iana.org/assignments/arp-parameters/) |
| NDP | [common/ndp.rs](../crates/thunderwall-common/src/ndp.rs) 定义 NDP 消息类型、固定头长度和字段 | [DPI](../crates/thunderwall-dpi/src/parsers/ndp.rs) 处理选项、校验和与 MAC 一致性。[策略解析器](../crates/thunderwall-policy/src/parser.rs) 将符号名映射到同一组 `NdpType` |
| 事实请求、遥测信号、配置和覆盖表 | [common/masks.rs](../crates/thunderwall-common/src/masks.rs) | `FactMask`、`EvasionSignals`、`ConfigFlags`、`OverrideMask` 是独立类型。位位置由测试固定 |
| BPF map 名称、固定路径与热重启 | [common/maps.rs](../crates/thunderwall-common/src/maps.rs) 的 `PinnedMap` 和 [eBPF 声明](../crates/thunderwall-ebpf/src/main.rs) | `check-all.sh` 用 `aya-obj` 读取编译后的 ELF，对比全部持久化 map 名称 |
| Linux 接口与可移植编解码 | [AF_XDP](../crates/thunderwall-io/src/afxdp_abi.rs)、[NFQUEUE](../crates/thunderwall-io/src/nfqueue_abi.rs)、[BPF 系统调用](../crates/thunderwall-loader/src/syscall_evict.rs) | Linux 实现直接用 `libc` 和 `aya_obj::generated`。离线编解码保留定宽字段，在启用 Linux 后端时做编译期校验 |
| 检查预算、规则容量和持久化 | [RuleSpec](../crates/thunderwall-policy/src/compiler.rs)、[CandidateMask2048](../crates/thunderwall-policy/src/lib.rs)、[LKG](../crates/thunderwall-policy/src/lkg.rs) | CLI 和热重载使用同一默认预算。快照的编码、读取、校验使用同一格式描述，测试独立固定 v2 文件头 |
| 流表与 LRU 的槽位和索引 | [DPI 槽位类型](../crates/thunderwall-dpi/src/types.rs) | `slot_count` 保留空槽标记。`probe_table_len` 统一线性探测表的装载率和溢出检查。二级槽池可为空，带索引的表至少需要一个槽位 |
| 重组容量和字节位图 | [TCP](../crates/thunderwall-dpi/src/reasm.rs)、[IP 分片](../crates/thunderwall-dpi/src/frag.rs)、[QUIC](../crates/thunderwall-dpi/src/parsers/quic/crypto_reasm.rs) | 各自决定容量和超时，共用 [位图计算](../crates/thunderwall-dpi/src/presence.rs)。分片桥按重组器的字节上限分配输出缓冲区 |
| Wasm 字段容量、燃料和内存 | [AppPluginFacts](../crates/thunderwall-dpi/src/plugin.rs)、[Wasm 参数](../crates/thunderwall-wasm/src/filter.rs)、[Wasm ABI](../crates/thunderwall-wasm/src/abi.rs) | loader 与打包工具共用参数解析。输出字段偏移和总长度有编译期断言 |
| 控制面超时和重试 | [OverrideTtl](../crates/thunderwall-api/src/control.rs)、[连接策略](../crates/thunderwall-rpc/src/connection.rs)、[RPC 监听](../crates/thunderwall-rpc/src/transport.rs) | L2 和反向隧道共用退避策略，TLS 与 UDS 共用并发限制。HTTP 指标与 webhook 保留各自的连接预算 |

`thunderwall-common` 仅依赖关闭默认特性的 `thiserror`（`no_std`）与 `xxhash-rust`（`no_std`、`xxh3`），只有 x86-64 用户态校验和模块引入 `std` 做 CPU 检测。eBPF 保持 `no_std`。涉及不同业务含义的相同数字可以独立调整，例如 TCP 重组窗口与 HTTP 头上限。测试中独立写出的协议字节、边界期望和旧版文件头用于检测兼容性回归。

## 校验和的 CPU 选择

[工作区配置](../.cargo/config.toml) 将 Linux x86-64 用户态的编译基线设为 `x86-64-v2`。发布通用二进制时应保留该配置，
避免用全局 `target-cpu=native` 或 `+avx2` 提高最低要求。显式设置的 `RUSTFLAGS` 会覆盖 [Cargo 的目标配置](https://doc.rust-lang.org/cargo/reference/config.html#buildrustflags)。

x86-64-v2 和 v3 共用同一份二进制，部署时无需选择 Cargo feature。
[校验和实现](../crates/thunderwall-common/src/checksum/x86_64.rs) 从 16 字节起直接使用 v2 基线内的 SSSE3。
如果覆盖编译参数后目标未启用 SSSE3，所有长度都使用通用实现。
每次处理一个 16 字节向量，尾部重读最后一个向量并屏蔽已计入的字节。
从 128 字节起，程序通过 [`is_x86_feature_detected!("avx2")`](https://doc.rust-lang.org/std/macro.is_x86_feature_detected.html)
选择 AVX2 路径，先处理四个完整的 32 字节向量。缺少 AVX2 时继续使用 SSSE3。
不足 16 字节的切片、eBPF 和 ARM64 使用通用实现。阈值按校验切片长度计算，测量方法见[校验和与解析基准](../benchmarks/README.md)。

## 迁移已有调用方

本次调整移除了旧的 Rust 别名。已部署 map 的字段宽度、信号位、Wasm ABI v1 与快照 v1 的编码保持不变。

| 原调用 | 新调用 |
| --- | --- |
| `common::proto` 或 `io::parse` 的 `ETH_TYPE_*`、`IP_PROTO_*`、`TCP_*`、`NORM_*` | 从 `thunderwall_common` 导入对应类型。IPv6 封装用 `IpProto::IP6IP`，TCP 指纹入口 `parse_ja4t` 直接接收 `TcpFlags` |
| `ArpInfo.op` 与裸整数比较 | 从 `thunderwall_common` 导入 `ArpOp`，使用 `arp.op == ArpOp::REQUEST`。读取原值用 `arp.op.raw()`，写回报文用 `arp.op.to_be_bytes()` |
| `thunderwall_dpi::NdpMessage` 和数字消息类型 | 从 `thunderwall_common` 导入 `NdpMessage` 和 `NdpType`。`msg.msg_type()` 返回枚举，取协议号用 `.raw()`。从 `facts.options` 读取 `link_mac`、`has_slaac` 和 `has_rdnss`。CEL 字段名及数值保持不变 |
| `PINNED_MAP_NAMES`、手写 map 名称 | 遍历 `PinnedMap::ALL`，查找用 `PinnedMap::GLOBAL_CFG` 等。访问 ELF 或文件路径时调用 `name()` |
| `GlobalCfg.l2_flags`、`CFG_FLAG_*`、`L2_FLAG_*` | `GlobalCfg.flags` 与 `ConfigFlags`。覆盖表用 `OverrideTarget::map()` 和 `OverrideMap::mask()` |
| `FLOW_STATE_*`、手写封禁来源 | `AllowFlowState`、`BlockReason`。未命中规则仍用 `NO_MATCHED_RULE`，规则编号零是有效值 |
| `FACT_*`、`EVASION_SIGNAL_*` | 用 `FactMask::TLS \| FactMask::DNS` 组合事实请求，遥测使用 `EvasionSignals`。原 `FACT_IP_FRAG` 位保留。RPC 信号通过 `bits()` 和 `from_bits()` 转换，保留未知位 |
| `POLLIN_BIT`、`POLLOUT_BIT` 和 `PollAction::Sleep.events` | `AdaptivePoller::on_iteration(work)` 决定休眠。`AfXdpSocket::poll_pair` 按端口分别选择可写事件 |
| 纳秒整数和手写换算 | `clock_monotonic_ns()` 返回 `MonotonicNs`，使用 `as_sec()`、`as_ms()`。分片桥的处理与回收接收同一种时间类型 |
| `DEFAULT_MAX_FLOW_BYTES`、`MAX_PAGES_PER_FLOW`、`DEFAULT_MAX_DATAGRAMS`、`DEFAULT_MAX_DATAGRAM_BYTES`、`DEFAULT_FRAG_TIMEOUT_MS` | `ReasmStream::MAX_BYTES`、`ReasmStream::MAX_PAGES`。`IpFragReasm::default()` 提供默认配置，可从实例读取实际限制 |
| `QUIC_VERSION_1`、`QUIC_VERSION_2` 和裸 CID 长度 | `QuicVersion::V1`、`QuicVersion::V2`、`QuicCid::MAX_LEN`、`TrackedQuicCid::MIN_LEN`。新缓存条目用 `QuicCidEntry::new(version)` |
| `FetResult.is_fully_encrypted` 和裸豁免掩码 | 调用 `is_fully_encrypted()` 或 `exempted_by(FetExemption::KnownProtocol)` |
| `MAX_OVERRIDE_TTL_SEC` 和 `INTERIM_*` | `OverrideTtl::MAX_SEC` 与 `StatsDeltaTracker` 的关联默认值。零秒撤销由 `OverrideOp::from_parts` 处理 |
| `MAX_PLUGIN_PROTO_LEN`、`MAX_PLUGIN_DETAIL_LEN` 及 Wasm 同义名称 | `AppPluginFacts::MAX_PROTO_NAME_LEN`、`AppPluginFacts::MAX_DETAIL_LEN`，插件数量用 `PluginRegistry::MAX_PLUGINS` |
| 直接依赖 `xxhash-rust` 或重复导出的哈希函数 | 从 `thunderwall_common::hash` 导入 `xxh3_64` / `xxh3_64_ascii_lower`，增量计算用 `Xxh3Default` |

## 验证修改

在仓库根目录运行 `bash scripts/check-all.sh --offline`。完整检查需安装 nightly、`rust-src` 和 `bpf-linker`，并已缓存依赖。设置 `SKIP_BPF_BUILD=1` 会同时跳过真实 ELF 构建和 map 清单比对。

需要独立检查两条 Linux I/O 路径时，运行 `cargo test -p thunderwall-io --all-features`。修改发布或热重启行为后，按[部署手册](deployment-runbook.md)在快照虚拟机内复核。
