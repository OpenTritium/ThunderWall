# ThunderWall 待办路线图（TODO）

本文档汇总 ThunderWall 后续待办事项，严格遵循既定的**非 MITM、零 FFI 数据面、分路径极简内核**设计边界。已验证里程碑见 [architecture.md](architecture.md)，部署与运维说明见 [deployment-runbook.md](deployment-runbook.md)。

---

## 一、安全联动与开箱体验（吸收自雷池 SafeLine 的设计哲学）

- [x] **高频攻击自动升级封禁闭环（Tier C L2 → L0 TTL `UpsertFlowOverride`）** *(Wave 15 已验证：`crates/thunderwall-l2` + `TRACK2_WAVE15_ALL_PASS`)*
  - **所属层级**：Tier C（独立 L2 旁路服务）→ Core 0 ConnectRPC → L0 eBPF `OVERRIDE_*`
  - **已落地实现**：
    - `thunderwall-api` / `thunderwall-engine` / `thunderwall-loader` 打通定向 `TelemetryFlowKey`（保留真实包方向 `src_ip`）与 `EVASION_SIGNAL_*` 位掩码遥测（含 Shadow / 阻断 / 未卸载 TCP Keep-Alive 与 DNS UDP/53 路径）。
    - 独立进程 `crates/thunderwall-l2` 订阅 `StreamFlowEvents`，按 `src_ip` 维护固定容量双桶滑动窗口（`AutoEscalator`，`ShadowLog` 默认权重 `0` 且不计入端口扫描），超阈值自动调用 `UpsertFlowOverride(src_ip, DROP, ttl=300s)` 下沉至 L0 XDP 线速拦截，复用 `OverrideTracker` TTL 到期自动回收，并通过 `IpAllowlist` 保护指定 CIDR、未指定地址与多播地址。
  - **实机结果**：Debian 13 KVM Case 3 实测 `10.1.0.20` 触发 `L2_ESCALATE` 并进入 `OVERRIDE_IPV4_MAP`，后续良性请求在 L0 丢弃（`0` 新增 `L1_PKT`），TTL 到期后自动回收恢复放行。

- [x] **明文 HTTP 协议结构走私信号（结构化而非堆正则）** *(Wave 15 已验证：`thunderwall-dpi` / `thunderwall-policy` / `thunderwall-engine` + `TRACK2_WAVE15_ALL_PASS`)*
  - **所属层级**：L1 零分配 HTTP/1.x 解析器 → CEL 规则字段（无规则引用时懒跳过）
  - **已落地实现**：在 `HttpFacts` 零堆分配提取 4 个客观结构异常事实并暴露至 CEL：
    - `http.host_conflict`：多 `Host` 头值冲突（保留首个 `Host` 不被后置诱饵覆盖）
    - `http.cl_te_conflict`：`Content-Length` 与 `Transfer-Encoding` 同时出现冲突（CL.TE / TE.CL）或不一致的多重/逗号分隔 `Content-Length`（CL.CL）
    - `http.invalid_ctl`：请求行/首部非法控制字符（允许合法 `HTAB`）、obs-fold、首部名与 `:` 间空白（且仍继续识别 CL.TE），以及单次解码产生的 `NUL`/`CR`/`LF`
    - `http.path_traversal`：有界（`2048B`）**单次** percent-decode 后的 URI 路径穿越规范化异常（不递归解码 `%252e`，不误报 `/api/v1/../v2` 与查询参数）
  - **实机结果**：Debian 13 KVM Case 2 实测 HTTP/1.1 Keep-Alive Request #1 放行、Request #2 CL.TE 走私阻断，多 `Host` 与 `/api/%2e%2e/%2e%2e/etc/passwd` 阻断，良性 `/api/v1/../v2/status` 零误报放行。

- [x] **外部反代 / 雷池 Tier 2 协同桥接（极简窄契约解耦）** *(Wave 15 已验证：`crates/thunderwall-l2/src/webhook.rs` + `TRACK2_WAVE15_ALL_PASS`)*
  - **所属层级**：独立桥接器进程（外部 WAF / 反代 ↔ ConnectRPC `UpsertFlowOverride`）
  - **已落地实现**：
    - `crates/thunderwall-l2` 内置有界 HTTP/1.1 JSON Webhook 服务（头 `8 KiB`、体 `16 KiB`、超时 `5s`、并发上限 `64`、拒重复 `Content-Length` 与 chunked、非 loopback 默认拒绝除非显式 opt-in 且配置 token、常量时间 token 校验）。
    - `GET /healthz` 健康检查与 `POST /v1/ban`（兼容 `ip`/`src_ip`/`client_ip`/`cidr`、`source`、`reason`、`ttl_sec` 默认 `600s`），命中 `IpAllowlist` 返回 `403`。
  - **实机结果**：Debian 13 KVM Case 4 实测 SafeLine 风格 JSON 封禁 `10.1.0.21` 进入 `OVERRIDE_IPV4_MAP`（`0` 新增 `L1_PKT`），白名单 `10.1.0.99` 返回 `403`，`SIGKILL` 强杀 `thunderwall-l2` 后转发面零中断且存量 L0 封禁持续生效至 TTL 到期。

- [x] **面向中小企业的低误报开箱基线规则包（Presets）** *(Wave 15 已验证：`examples/presets/` + `TRACK2_WAVE15_ALL_PASS`)*
  - **所属层级**：策略模板（[examples/presets/](../examples/presets/)）
  - **已落地实现**：提供严格一一对应的 `baseline-shadow.conf`（默认 Day-1 零中断观察）与 `baseline-enforce.conf`（确认零误报后原子切换拦截），以及 `README.md` 切换核对清单与内置硬守卫说明；覆盖 `evasion.tcp_overlap`、53 端口非 DNS 与长标签隧道、IPv6 Rogue RA / `ndp.mac_mismatch`、HTTP 走私与路径穿越、以及未授权隧道。
  - **实机结果**：`crates/thunderwall-loader/tests/file_reload.rs` 与 Debian 13 KVM Case 1–2 均验证两份预设正常编译、Shadow 下零阻断且带 `evasionSignals`、Enforce 下攻击阻断且良性流量零误报放行。

### 明确红线（Non-Goals，坚决不做）

- 不在 ThunderWall 数据面做 TLS 终止 / MITM 反向代理（不引入私钥托管、动态签发、上游连接池）。
- 不做 JS 混淆、人机挑战（CAPTCHA）、等候室等侵入式浏览器交互。
- 不在数据面引入 PostgreSQL、AI 大模型或重型多容器依赖栈（根 workspace 6 个核心 crate 持续保持 0 外部依赖，默认 `thunderwall-loader` 保持零重依赖）。
- 不在 L1 热路径做多层递归解码或海量 PCRE 正则扫描。

---

## 二、QUIC 连接迁移与流跟踪加固

- [x] **被动 NAT 重绑定 / 同 CID 迁移无损跟踪** *(Wave 16 已验证：`thunderwall-dpi` / `thunderwall-policy` / `thunderwall-engine` + `TRACK2_WAVE16_ALL_PASS`)*
  - **所属层级**：L1 `thunderwall-dpi` / `thunderwall-engine`
  - **已落地实现**：
    - `thunderwall-dpi::parsers::quic` 新增 `MIN_QUIC_SHORT_HEADER_BYTES = 21`、`is_quic_short_header` 与 `parse_quic_long_header`（支持 v1/v2 `Initial`/`ZeroRtt`/`Handshake`/`Retry`）；新增 `quic_cid.rs` 实现固定容量、零热路径堆分配开放寻址 + 侵入式 LRU 缓存 `QuicCidTable[(server_ip, server_port, ip_version, server_scid)]`（维护 `len_counts` / `active_len_mask` 按活跃长度从长到短探测，懒 TTL 过期）。
    - `thunderwall-engine::pipeline` 将 `PendingAllow` 升级为 `Tcp | Quic`（均内联于预分配数组，零堆分配），对 QUIC Client Initial（含默认 `eager_tls_fingerprints = true` 路径）推迟 `FlowOffload::Allow` 至收到对端匹配 `version` 与 `client_scid` 的 `Initial`/`Handshake` 确认后才登记 `server_scid` 并卸载；`replace_policy` / `reset_flow` / LRU 淘汰同步清理挂起态。
    - 对 `Enforce Drop` 的 Client Initial 缓存 `client_odcid`（`blocked = true`）防止换端口短包绕过；隧道流（`tunnel.depth > 0`）隔离不读写 `QuicCidTable`。
  - **实机结果**：Debian 13 KVM Case 1–4 实测单向 Client Initial 不提前卸载、双向确认后写入 `ALLOW_FLOW_MAP`，客户端更换 NAT IP 与源端口发送同 `server_scid` 1-RTT 短包后无损继承 `sni_hash`/`etld1_hash`/`ja4_hash` 且后续包 `0` 新增 `L1_PKT`，热更新策略可立即将迁移短包打入 `BLOCK_FLOW_MAP`，被阻断 Client Initial 的 `odcid` 换端口短包仍被拦截。

- [x] **主动 `NEW_CONNECTION_ID` 迁移高敏策略字段** *(Wave 16 已验证：`thunderwall-dpi` / `thunderwall-policy` / `thunderwall-engine` + `TRACK2_WAVE16_ALL_PASS`)*
  - **所属层级**：`thunderwall-dpi` / `thunderwall-policy` / `thunderwall-engine`
  - **已落地实现**：`thunderwall-policy::ir` 暴露 `quic.is_short_header` 与 `quic.migrated`（均为 `Bool` / `FACT_QUIC`，在 `evict.rs` 中映射为 `Unknown` 不误驱逐存量流）。命中文明/高敏规则（如 `quic.is_short_header && !quic.migrated`）丢弃孤立未知 1-RTT 短包时走**无状态丢弃**（`stateless_drop = true`，不入 `FlowSlab` 也不写入 `BLOCK_FLOW_MAP`），确保同端口重新发起握手不被误封。
  - **诚实边界**：非 MITM 防火墙无法透视加密 1-RTT 帧内协商的备用 CID（RFC 9000 §9.5）；该策略字段用于在无需解密的前提下收敛盲区。
  - **实机结果**：Debian 13 KVM Case 5 实测孤立未知 UDP/443 1-RTT 短包被无状态丢弃且 `BLOCK_FLOW_MAP` 无记录，随后同端口重握手 Client/Server Initial 正常放行并写入 `ALLOW_FLOW_MAP`，迁移后的合法 `quic.migrated == true` 短包正常放行并卸载。

---

## 三、协议插件与 Tier C 旁路生态（Phase 3 按需演进）

- [x] **首批正式 Tier B Wasm 插件包** *(Wave 17 已验证：`plugins/tier-b/` + `tw-wasm-pack` + `wasm-aot` + `TRACK2_WAVE17_ALL_PASS`)*
  - **所属层级**：独立 `plugins/tier-b/` 插件包、`crates/thunderwall-wasm` 预编译工具 `tw-wasm-pack`（`--features pack`）与无 Cranelift 加载器 `thunderwall-loader --features wasm-aot`
  - **已落地实现**：
    - 在 [plugins/tier-b/](../plugins/tier-b/) 交付 10 个官方零导入、无 WASI、无可变全局状态、有界循环 ABI v1 `.wat` 插件（`zerotier`、`socks5`、`socks4`/`4a`、`h2c`、`ike` 含 NAT-T、`smb` v1/v2/v3、`rdp` X.224 `neg_req`/`cookie`、`dhcp`/`bootp`、`llmnr_nbns`、`modbus`），附 [README.md](../plugins/tier-b/README.md) 与 [examples-plugins.conf](../plugins/tier-b/examples-plugins.conf)。
    - `crates/thunderwall-wasm` 新增可选 `--features pack` 二进制 `tw-wasm-pack`（`build`/`verify`），输出 AOT `.cwasm` 与 `sha256sum -c` 兼容的 `manifest.sha256`（复用 `thunderwall_dpi::sha256` 与 `wat`，零新增依赖），构建时强制做零导入与 ABI v1 往返实例化校验。
    - `crates/thunderwall-loader` 新增无 Cranelift `wasm-aot` feature（`--features rpc,wasm-aot` release `7.8M`，`cargo tree` 确认零 `cranelift`/`wat`），并保持默认 `loader` 仅依赖 `aya` + `libc`；`wasm-aot` 模式下拒绝加载原始 `.wasm`。
  - **实机结果**：Debian 13 KVM `sha256sum -c manifest.sha256` 10/10 OK，无 Cranelift `thunderwall-loader --features rpc,wasm-aot` 同时加载全部 10 个 `.cwasm`（各 `18472B`）并通过 3/3 实机场景（Case 1 `zerotier`/`socks4`/`socks4a`/`socks5`/`h2c` 阻断与良性放行；Case 2 `ike`/`ike_natt`/`smb2`/`rdp`/`dhcp`/`llmnr`/`nbns`/`modbus` 阻断与畸形/负样本放行；Case 3 前置恶意 `spin_loop` Fuel 耗尽与 `trap_abort` `unreachable` 后转发核零崩溃、零阻塞且后续 `socks5` 仍精确阻断入 `BLOCK_FLOW_MAP`）。

- [x] **Tier C L2 独立旁路服务（`thunderwall-l2`）** *(Wave 18 已验证：`crates/thunderwall-l2/src/heuristics.rs` + `TRACK2_WAVE18_ALL_PASS`)*
  - **所属层级**：独立旁路进程（经 `StreamFlowEvents` + `UpsertFlowOverride` 与引擎通信）
  - **已落地实现**：
    - 基础框架、高频攻击自动升级封禁（见 §一）与外部 WAF Webhook 桥接已在 Wave 15 落地并通过 `SIGKILL` 隔离实测。
    - Wave 18 零 `proto/` / 零 `thunderwall-ebpf` 改动补齐 L1→Core 0 遥测元数据（`app_proto_id`、`dns_qname_hash`、`dns_etld1_hash`、`dns_qtype`、`dns_label_max_len`、`dns_rcode`、可选 `eager_fet_telemetry` 与非挂起 `ALLOW` 遥测），并在 `thunderwall-l2` 新增有界双桶跨流启发式引擎 `HeuristicEngine`（`--heuristics` / `--heuristics-shadow`，保护 `IpAllowlist`、冷却期与每表 `max_entries` 上限）：
      - 慢速跨流 DNS 隧道 Sketch（64 寄存器 `Hll64` 基数估计 + `NXDOMAIN` / 可疑 qtype / 长标签占比，响应包归因客户端 `dst_ip` 不误封解析器）
      - `Hysteria2` 同目标 IP UDP 高端口跳跃关联（`ExactSet32` 精确去重，零生日碰撞）
      - `PT`（BitTorrent/uTP/MSE-PE）多对端 IP + 高端口扇出关联
      - `VLESS` / `MTProto` 匿名全加密 TCP 与 `Stratum` 矿池端口统计启发式（豁免已识别 TLS/HTTP/SSH）
  - **实机结果**：Debian 13 KVM 4/4 通过（`TRACK2_WAVE18_ALL_PASS`）：Case 1 慢速 DNS 隧道 `10.1.0.20` 触发 `dns_tunnel` 入 `OVERRIDE_IPV4_MAP` 且后续良性包 `0` 新增 `L1_PKT`、良性 DNS `10.1.0.30` 零误封；Case 2 `Hysteria2` `10.1.0.21` 端口跳跃入 `OVERRIDE_IPV4_MAP` 且 L0 丢弃；Case 3 `VLESS`/`PT`/`Stratum` 分别命中入 `OVERRIDE_IPV4_MAP` 且良性 HTTP/3333 `10.1.0.34` 零误封；Case 4 `--heuristics-shadow` 仅输出 `L2_HEURISTIC_ALERT ... action=shadow` 不写入 `OVERRIDE_IPV4_MAP`。

---

## 四、生产部署与运维加固

- [ ] **物理多队列 RSS 网卡实测**
  - **所属层级**：`thunderwall-io` / `thunderwall-loader` / 实机压测
  - **切入点与设计**：在物理多队列网卡（如 `i226-V` / `X710`）实测 `--queues N --cpus ... --frag-worker` 与 `XDP_ZEROCOPY` 的吞吐、延迟与丢包基线，补齐此前仅在 2 队列 `veth` 上完成的验证。
  - **约束与验收**：记录网卡型号、内核版本、驱动队列配置、PPS/吞吐与 RSS 分流均匀度数据。

- [ ] **运维与纳管能力（软件可实现项已清零；硬件项待实机联调）**
  - **所属层级**：`thunderwall-rpc` / `thunderwall-loader` / 高可用部署
  - **已落地软件能力** *(Wave 19 已验证：`crates/thunderwall-rpc/src/{metrics,tls,reverse}.rs` + `thunderwall-loader --features rpc` + `TRACK2_WAVE19_ALL_PASS`)*：
    - [x] **Prometheus `/metrics` 指标导出**：`--metrics-bind`（默认仅 loopback，非 loopback 须 `--unsafe-allow-metrics-non-loopback`），提供 `0.0.4` 文本格式 `GET /metrics` 与 `GET /healthz`（头 `8 KiB`、超时 `5s`、并发 `32`，非 GET 返 `405`、其他返 `404`），暴露策略代数、RSS、活跃急刹、TLS 凭证代数/轮换计数、反向隧道连接/重连状态与各 worker RX/活跃流/背压/遥测丢弃指标。
    - [x] **mTLS 证书热轮换**：纯 Rust `rustls`（仅 `ring`，零 `aws-lc`/`openssl`）服务端/客户端双向 TLS（`--rpc-tls-cert`/`--rpc-tls-key`/`--rpc-tls-client-ca`/`--rpc-tls-reload-ms`），支持定时内容指纹校验与 **`SIGHUP`** 即时原子热重载；损坏 PEM 保留 LKG 不中断存量已建立的 HTTP/2 流。
    - [x] **反向出站 ConnectRPC 双向流穿 NAT 纳管**：基于 `TW-REV-1` 握手前导 + `hyper`/`tower` 一次性连接器的 HTTP/2 角色反转（`--reverse-connect`/`--reverse-agent-id`/`--reverse-tls-*`），默认拒绝非 loopback 明文远端隧道，`250ms -> 5s` 退避重连并在拨号前热重载客户端 TLS 凭证。
  - **待硬件条件项（诚实保留，不伪造验证）**：
    - [ ] **双机 HA 与硬件 Bypass 网卡联调**（需要双机物理节点与带继电器的硬件 Bypass 网卡实测主备倒换及掉电直通不断链）
  - **实机结果（Wave 19）**：Debian 13 KVM 3/3 通过（`TRACK2_WAVE19_ALL_PASS`）：Case 1 `/metrics`（`200` / `text/plain; version=0.0.4`）、`/healthz`（`200`）、`POST /metrics`（`405`）、`/nope`（`404`）及实时 `rx_packets_total` 增长；Case 2 无证书与 `CA2` 客户端被拒、损坏 PEM `SIGHUP` 保留 LKG（`generation=1`）、原子切换 `cert2/CA2` 后存量 `cert1/CA1` 流继续接收 verdict 与 `GetEngineStatus`，新 `CA2` 连接拿到新指纹且旧 `CA1` 被拒；Case 3 经真实 `iptables MASQUERADE` NAT（控制端确认无到内网 `10.98.0.2` 的路由）建立反向 mTLS 隧道，完成 `GetEngineStatus`、`UpsertFlowOverride(10.1.0.55)`（L0 拦截 `0` 泄漏 `L1_PKT`）、`StreamFlowEvents` 遥测回传、实时 `connected=1` 指标与断线重连（`reconnects_total >= 1`）。

---

## 五、已落地基线速览

以下核心能力已完成验证并记录于 [architecture.md](architecture.md) 与 [deployment-runbook.md](deployment-runbook.md)：

- **Waves 1–13**：23-map `thunderwall-ebpf` XDP 快路径与 `bpffs` 显式 pin/热重启、`AF_XDP`（`XDP_COPY`、`XDP_SHARED_UMEM`、`PromiscGuard`、绑核）、IPv4/IPv6 分片重组与出口重分片、QUIC v1/v2 Initial 解密、ConnectRPC 控制面与 `--watch-dir` 原子热重载、`DOMAIN`/`JA4` Stage 1 实时数据集、主动 TCP `RST|ACK` 干扰、`BPF_PROG_TYPE_SYSCALL` 内核原子驱逐，以及 2 队列 `veth` 多队列 TPC + `tw-frag`。
- **DNSSEC 元数据与双向 TCP/53**：零分配提取 `dns.ad`/`dns.cd`/`dns.do`/`dns.has_rrsig` 与 DNSSEC 记录类型符号，修复 TCP/53 `Enforce Allow` 过早锁死双向卸载问题（9/9 离线 BIND 9 PCAP + 6/6 KVM 实机验证）。
- **Tier B 可选 `Wasmtime` 运行时**：独立 `crates/thunderwall-wasm`（零导入、Fuel、内存上限、`.cwasm` 支持）及全链路接入（KVM `--features rpc,wasm` 实机 4/4 验证）。
- **Wave 14 核心 L3/L4 协议补齐**：`JA4T` TCP SYN 指纹、`NDP` Rogue RA 与 `mac_mismatch` 防护、有界 `GRE`/`IPIP`/`6in4`/`6in6` 解封装（最多 2 层、超限 Fail-Closed），以及 `flow_tunnel_hash` 跨隧道防碰撞隔离（KVM 实机验证通过）。
- **Wave 15 安全联动与开箱体验闭环**：零分配明文 HTTP 结构走私信号（`http.{host_conflict,cl_te_conflict,invalid_ctl,path_traversal}`）、定向 `TelemetryFlowKey` 与 `EVASION_SIGNAL_*` 遥测闭环、低误报开箱基线规则包（`examples/presets/`），以及独立 Tier C 旁路进程 `crates/thunderwall-l2`（自动升级 L0 TTL 封禁 + 外部雷池/反代 Webhook 桥接；Debian 13 KVM `TRACK2_WAVE15_ALL_PASS`）。
- **Wave 16 QUIC 连接迁移与流跟踪加固**：双向 Server Initial/Handshake 确认后卸载 `ALLOW_FLOW_MAP`、固定容量零堆分配 `QuicCidTable`（被动 NAT IP/端口迁移继承 `sni_hash`/`etld1_hash`/`ja4_hash` 与热更新策略阻断、被拒 `odcid` 防换端口绕过）、`quic.is_short_header`/`quic.migrated` CEL 字段与孤立 1-RTT 短包无状态丢弃（不污染 `BLOCK_FLOW_MAP`、支持同端口重握手）；Debian 13 KVM `TRACK2_WAVE16_ALL_PASS`。
- **Wave 17 首批正式 Tier B Wasm 插件包与无 Cranelift AOT 流水线**：`plugins/tier-b/` 交付 10 个官方零导入 ABI v1 插件（`zerotier`/`socks5`/`socks4`/`h2c`/`ike`/`smb`/`rdp`/`dhcp`/`llmnr_nbns`/`modbus`），`tw-wasm-pack`（`--features pack`）完成 AOT `.cwasm`（各 `18472B`）预编译与 `manifest.sha256` 校验，`thunderwall-loader --features wasm-aot`（release `7.8M`）实现零 `cranelift`/`wat` 生产加载；Debian 13 KVM `TRACK2_WAVE17_ALL_PASS`（含恶意 Fuel 耗尽与 trap 故障隔离）。
- **Wave 18 Tier C `thunderwall-l2` 进阶跨流启发式检测**：零 `proto/` 与 `thunderwall-ebpf` 改动打通 L1→Core 0 遥测元数据（`app_proto_id`、`dns_qname_hash`/`dns_etld1_hash`/`dns_qtype`/`dns_label_max_len`/`dns_rcode`、可选 `eager_fet_telemetry` 与非挂起 `ALLOW` 遥测）；`thunderwall-l2` 新增 `HeuristicEngine`（`Hll64` 慢速 DNS 隧道 Sketch、`Hysteria2` UDP 端口跳跃、`PT` 多对端扇出、`VLESS`/`MTProto` 与 `Stratum` 统计启发式，支持 `--heuristics` 与 `--heuristics-shadow`、`IpAllowlist` 与冷却保护）；Debian 13 KVM 4/4 `TRACK2_WAVE18_ALL_PASS`。
- **Wave 19 生产运维加固（Prometheus `/metrics`、mTLS 热轮换与反向出站穿 NAT 纳管）**：零 `proto/` 与 `thunderwall-ebpf` 改动、纯 `rustls`+`ring`（零 `aws-lc`/`openssl`），在 `thunderwall-rpc` 与 `thunderwall-loader --features rpc` 落地 `--metrics-bind`（loopback 默认、`/metrics` & `/healthz`）、`--rpc-tls-*` + `SIGHUP` 内容指纹原子热轮换（LKG 保护、存量 HTTP/2 流不断链）及 `--reverse-connect` HTTP/2 角色反转反向出站隧道（`250ms -> 5s` 重连退避、拨号前重加载客户端 TLS）；Debian 13 KVM 3/3 `TRACK2_WAVE19_ALL_PASS`。
