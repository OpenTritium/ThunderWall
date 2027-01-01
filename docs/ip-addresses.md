# IP 地址与流键

业务代码用标准库的 `Ipv4Addr`、`Ipv6Addr` 和 `IpAddr`。`no_std` 代码从 `core::net` 导入，用户态也可以从 `std::net` 导入。两种路径指向同一组类型。

## 选用类型

| 场景 | 类型和约束 |
| --- | --- |
| 单个地址 | 已知地址族时用 `Ipv4Addr` 或 `Ipv6Addr`。允许两种地址族时用 `IpAddr`。缺失值用 `Option<IpAddr>`，保留全零地址本身的含义 |
| 同一层 IP 报头 | [`IpAddrPair`](../crates/thunderwall-common/src/ip.rs) 的 `V4` 和 `V6` 分支各持有两个同族的标准库地址。`version()` 从分支推导版本 |
| 网段 | [`Ipv4Cidr`、`Ipv6Cidr`、`IpCidr`](../crates/thunderwall-common/src/cidr.rs) 在构造时规范化网络地址，匹配使用 `contains` |
| 报文和遥测 | [`PacketMeta`](../crates/thunderwall-common/src/flow_key.rs) 按报文方向保存地址和端口。`ParsedIp::packet_meta()` 可恢复原始方向 |
| 邻居发现 | [`ArpInfo`](../crates/thunderwall-common/src/arp.rs) 的发送方和目标地址为 `Ipv4Addr`。[`NdpMessage::target_ip()`](../crates/thunderwall-common/src/ndp.rs) 返回 `Option<Ipv6Addr>` |
| 双向流 | `CanonicalFlowKey` 按地址、端口依次排序，方向单独返回。`ip_pair()` 和 `port_pair()` 只读，首项都指向端点 0 |
| DNS 缓存 | 客户端和应答地址各用一个 `IpAddr`。同一条记录可包含两种地址族，例如 IPv4 客户端收到 AAAA 应答 |

## 地址字段命名

以太网和 IP 报头的源地址、目的地址用 `src`、`dst`。本机接口的接收、发送方向用 `rx`、`tx`，例如 `rx_queue`。

- ARP 按 [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html) 使用 `sender_*` 和 `target_*`。
  `sender_mac` 和 `target_mac` 分别读取 ARP 载荷的 `ar$sha` 和 `ar$tha`。`src_mac` 取自以太网头。
  请求中的 `target_mac` 即使全零也按原值保留，不能用以太网广播地址替代。
  [ARP Probe](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) 通过广播发送，
  `sender_ip` 为 `0.0.0.0`，`target_ip` 为待探测地址。
- NDP 的 `target_ip` 对应 Target Address。
  在 [Redirect](https://www.rfc-editor.org/rfc/rfc4861.html#section-4.5) 中，
  Target Address 指明到达 Destination Address 的下一跳。

## 以太网地址

[`MacAddr`](../crates/thunderwall-common/src/mac.rs) 按报文顺序保存 6 个字节。解码用 `MacAddr::from_octets`，写入报文时用 `octets()`。
以太网帧先写目的地址，再写源地址。[`wire::ethernet_addresses`](../crates/thunderwall-common/src/wire.rs) 与 IP 辅助函数一致，返回 `(源地址, 目的地址)`。
裸 IP 包沿用 `MacAddr::ZERO` 作为缺少以太网头时的源地址占位值。GRETAP 解封后采用内层以太网源地址。

文本格式采用 [RFC 9911 §3](https://www.rfc-editor.org/rfc/rfc9911.html#section-3) 中的 YANG 类型 `mac-address`。
输入必须为 6 组由冒号分隔的两位十六进制数，每一位均可使用大写或小写字母。`Display` 和 `FormattedMac` 统一输出小写。
例如 `52:54:Ab:cD:EF:01` 输出为 `52:54:ab:cd:ef:01`。NDP 缓存 `FormattedMac`，供 CEL 的 `ndp.link_mac` 借用字符串。

编译 CEL 规则时，`ndp.link_mac` 的 `==`、`!=` 和 `in` 会校验完整地址，并将合法地址统一成小写。
空字符串保留“没有可用地址选项”的含义。`startsWith`、`endsWith` 和 `contains` 可以匹配片段，例如 `ndp.link_mac.startsWith('52:54:')`。

## 从报文到双向流

`PacketMeta` 和 `CanonicalFlowKey` 的 `from_ipv4`、`from_ipv6` 参数顺序一致。两个地址之后依次传源端口、目的端口、协议号和 VLAN。

```rust
use std::net::Ipv4Addr;
use thunderwall_common::{CanonicalFlowKey, IpProto, PacketMeta, VlanId};

let packet = PacketMeta::from_ipv4(
    Ipv4Addr::new(192, 0, 2, 10),
    Ipv4Addr::new(192, 0, 2, 1),
    50_000, 443, IpProto::TCP, VlanId::new(42).unwrap(),
);
let (flow, forward) = CanonicalFlowKey::from_packet(packet);
assert!(!forward);
assert_eq!(flow.port_pair(), [443, 50_000]);
assert_eq!(PacketMeta::from_flow(&flow, forward), packet);
assert_eq!(CanonicalFlowKey::from_packet(packet.reversed()).0, flow);
assert_eq!(flow.to_wire().decode(), Some(flow));
```

## 收包校验与分片重组

[分片入口](../crates/thunderwall-loader/src/frag_bridge/mod.rs) 按 [RFC 791 §3.1](https://www.rfc-editor.org/rfc/rfc791.html#section-3.1)
对每个 IPv4 分片校验 IHL 指定的完整首部，包含选项，不含负载和以太网填充。首部校验失败时，
接收线程直接丢弃该片并计入 `fragment_drops`，不向跨队列通道复制数据，也不改变已有重组状态。
重组完成后重新计算 IPv4 首部校验和，再由主解析器对完整的 TCP 或 UDP 报文应用校验规则。未分片 IPv4 报文的首部只在主解析器校验。

Linux 的 [XDP RX 元数据接口](https://docs.kernel.org/networking/xdp-rx-metadata.html) 提供时间戳、RSS 哈希和 VLAN 标签，
[AF_XDP 接收描述符](https://github.com/torvalds/linux/blob/master/include/uapi/linux/if_xdp.h) 也没有逐包校验结果。
因此即使网卡启用了 RX checksum offload，AF_XDP 路径仍执行软件校验。
[`XDP_TXMD_FLAGS_CHECKSUM`](https://docs.kernel.org/networking/xsk-tx-metadata.html) 仅用于发送时请求计算四层校验和。

## 上层校验和与 IPv6 路由

流键和策略通过 `ParsedIp::packet_meta()` 读取当前 IP 报头的地址。TCP、UDP 和 NDP 的 ICMPv6 校验使用最终目的地址，
延迟校验时调用 `ParsedIp::checksum_ips()`。[RFC 8200 §8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1)
规定伪首部使用上层协议号和上层报文长度，长度不包含 IPv6 扩展头。

当 `Segments Left` 为零时，直接使用 IPv6 基本头中的目的地址。仍有路段时，
[解析器](../crates/thunderwall-io/src/parse/ipv6.rs) 按类型确定最终目的地址。

| Routing Type | 地址来源 |
| --- | --- |
| [2 · Mobile IPv6](https://www.rfc-editor.org/rfc/rfc6275.html#section-6.4) | 唯一的归属地址 |
| [3 · RPL](https://www.rfc-editor.org/rfc/rfc6554.html#section-3) | 按压缩前缀长度与填充长度还原地址向量的最后一项 |
| [4 · SRH](https://www.rfc-editor.org/rfc/rfc8754.html#section-2) | 逆序存放的段列表中的 `Segment List[0]` |

其他仍有路段的类型返回 `UnsupportedIpv6Routing`，包括已弃用的 [Type 0](https://www.rfc-editor.org/rfc/rfc5095.html#section-3)
和依赖外部映射的 [CRH](https://www.rfc-editor.org/rfc/rfc9631.html#section-4)。受支持类型的地址越界或段数非法时返回 `MalformedIpv6Routing`。

按 [RFC 8200 §4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5)，重组保留偏移量为零的分片中位于 Fragment 之前的头部，
并恢复该片的 Next Header。再次分片时，Routing Header 和它之前的扩展头随每个分片发送。

## 编码边界

- **报头** 的 IPv4 和 IPv6 地址位置由 [`common::wire`](../crates/thunderwall-common/src/wire.rs) 维护。XDP、普通解析器和分片重组分别验证报头长度，再调用 `ipv4_addresses` 或 `ipv6_addresses`。
- **BPF** 使用 [`WireFlowKey`](../crates/thunderwall-common/src/flow_key.rs)。每个地址占 16 字节。IPv4 写在前 4 字节，尾部清零，版本字段区分地址族。端口与 VLAN 按本机字节序存储。`decode()` 拒绝未知版本、错误的 IPv4 填充和乱序端点。只有这个固定布局可以用作 BPF 流键。
- **流 ID 和隧道 ID** 通过 `flow_id()` 和 [`hash::tunnel_identity`](../crates/thunderwall-common/src/hash.rs) 计算。稳定 ID 使用约定的字段顺序和网络字节序。Rust 内存布局和 `Hash` 实现可独立演进。
- **RPC** 的 [`FlowKey`](../crates/thunderwall-rpc/src/flow.rs) 仍用 4 或 16 字节的原始网络序地址。`FlowKey::from(packet)` 负责编码，`PacketMeta::try_from(&key)` 调用 `common` 的地址解码器并检查端口、协议号和 VLAN。控制面返回校验错误，L2 忽略无效流键。
- **DNS** 的 [64 字节缓存槽](../crates/thunderwall-dpi/src/dns_cache.rs) 通过 `common::ip::{ip_to_words, ip_from_words}` 存取地址。两个独立的版本字节可区分 `192.0.2.1`、`c000:201::` 和 `::ffff:192.0.2.1`。空槽的版本为零。
- **ARP** 的 [`ArpInfo::from_header`](../crates/thunderwall-common/src/arp.rs) 只接收 ARP 报文。VLAN 标签栈由 [`parse_eth_header`](../crates/thunderwall-io/src/parse/mod.rs) 解码，保存在 `EthHeader.vlan_stack`（流键只取最外层 `outer_id()`，主动 `RST` 按原标签栈回写）。XDP 根据 EtherType 和部署模式处理 ARP，跳过载荷解析。

## Rust 调用方迁移

- 从 `thunderwall_common` 导入 `checksum`，使用 `checksum::compute` 和 `checksum::verify`。分段计算时用 `sum` 和 `finalize`，除最后一段外各段长度应为偶数。
  伪首部函数接收 `IpProto`。IPv4 长度用 `u16`，IPv6 用 `u32`。`IpAddrPair::pseudo_sum` 用于普通 IP 包，长度为 `u16`。
- `FragKey::ipv4` 接收 `IpProto`，`FragKey::ipv6` 移除 Next Header 参数。完整 IPv6 重组在偏移量为零时传入 `FragInput::ipv6_headers`，输出长度包含保留的头部。
- `ArpInfo.sender_mac`、`EthHeader.src_mac`、`ParsedIp.src_mac` 和 `parse_ndp` 的以太网源地址改用 `thunderwall_common::MacAddr`。
  用 `thunderwall_common::FormattedMac::from(mac)` 替代 `thunderwall_dpi::FormattedMac::from_octets(bytes)`。
- 从 `thunderwall_common` 导入 `PacketMeta`、`IpVersion` 和 `ArpInfo`。遥测中的 `TelemetryFlowKey` 已由 `PacketMeta` 取代。
- 从 `PacketMeta.ips` 读取 `src()`、`dst()` 与 `version()`。`FactView::get_ip` 返回 `Option<IpAddr>`。插件通过 `AppPluginInput::new(IpVersion)` 指定版本。
- `OverrideTarget::from_flow_bytes` 已移除。RPC 消息先解码成 `PacketMeta`，再用 `CanonicalFlowKey::from_packet` 生成 `OverrideTarget::Flow` 所需的键。
- `DnsEntry.flags` 从 `u32` 缩为 `u16`，高位空间用于独立的地址族标记。调用方无需设置有效位。`PipelineConfig.trusted_dns_servers` 使用 `HashSet<IpAddr>`。
