# ThunderWall 待办路线图（TODO）

本文档汇总 ThunderWall 后续待办事项，严格遵循既定的**非 MITM、零 FFI 数据面、分路径极简内核**设计边界。已验证里程碑见 [architecture.md](architecture.md)，部署与运维说明见 [deployment-runbook.md](deployment-runbook.md)。

---

## 一、安全联动与开箱体验（吸收自雷池 SafeLine 的设计哲学）

- [ ] **高频攻击自动升级封禁闭环（Tier C L2 → L0 TTL `UpsertFlowOverride`）**
  - **所属层级**：Tier C（独立 L2 旁路服务）→ Core 0 ConnectRPC → L0 eBPF `OVERRIDE_*`
  - **切入点与设计**：
    - 订阅 `StreamFlowEvents`，按 `src_ip` 维护固定容量滑动窗口 / Count-Min Sketch，统计单位时间内命中的 `DROP`、`evasion.tcp_overlap`、`dns.mismatch`、`ndp.mac_mismatch`、超深隧道丢弃以及高频端口 / `SYN` 扫描。
    - 超过阈值后自动调用 `UpsertFlowOverride(src_ip, DROP, ttl=300s)` 下沉至 L0 XDP 线速拦截。
    - 复用现有 `OverrideTracker` 的 TTL 到期自动回收机制，防止永久误封；必须支持白名单 CIDR（`stage0_bypass` / 配置排除列表）防止网关或核心业务自锁。
  - **约束与验收**：旁路服务故障不得影响 L1 转发；超阈值来源在设定窗口内写入 L0 `OVERRIDE_*`，TTL 到期后自动清除并恢复放行，白名单源 IP 永不被自动封禁。

- [ ] **明文 HTTP 协议结构走私信号（Tier B / Tier C 插件，结构化而非堆正则）**
  - **所属层级**：Tier B 可选 Wasm 插件或 Tier C 旁路插件 → CEL 规则字段
  - **切入点与设计**：提取高确定性的协议结构异常客观事实交由 CEL 判决，不堆叠海量正则、不在 L1 热路径执行多层递归解码：
    - 多 `Host` 头冲突（同名首部值不一致）
    - `Content-Length` 与 `Transfer-Encoding` 同时出现冲突（CL.TE / TE.CL 走私信号）
    - 请求行 / 首部非法控制字符（如裸 `CR`、`NUL`、非法分隔符）
    - 有界**单次** percent-decode 后的 URI 路径穿越规范化异常（归一化后越过根路径 `..`）
  - **约束与验收**：每项信号提供正向走私样本与反向正常请求样本；无规则引用时保持零额外开销，触发单次解码预算上限时不 panic、不阻塞转发核。

- [ ] **外部反代 / 雷池 Tier 2 协同桥接（极简窄契约解耦）**
  - **所属层级**：独立桥接器进程（外部 WAF / 反代 ↔ ConnectRPC `UpsertFlowOverride`）
  - **切入点与设计**：
    - 保持 L1 转发核与外部 WAF / 旁路检测进程彻底物理隔离。
    - 提供独立轻量桥接器（HTTP Webhook / 结构化日志尾随 → ConnectRPC `UpsertFlowOverride`），将外部雷池（SafeLine）、Nginx、Caddy 或 Envoy 在 L7 捕获的恶意源 IP 自动下沉至 ThunderWall L0 XDP 线速丢弃（如 `ttl=600s`）。
    - 形成“外置 WAF 管 HTTPS L7 语义 + ThunderWall 管全端口 L0/L4 线速封禁与防逃逸”的纵深防御；内部 Tier C 进程复刻同一窄契约（`StreamFlowEvents` + `UpsertFlowOverride`），保证旁路崩溃绝不影响转发面。
  - **约束与验收**：零新增 L1 热路径依赖；桥接器支持鉴权与白名单 CIDR 过滤，断连/重启期间 L0 既有封禁与 TTL 正常运转。

- [ ] **面向中小企业的低误报开箱基线规则包（Presets）**
  - **所属层级**：策略模板（如 `examples/presets/`）
  - **切入点与设计**：
    - 提供分级预设 `rules.conf` 模板，默认覆盖近零误报的边界防逃逸项：`evasion.tcp_overlap`、异常校验和、>2 层嵌套隧道（已内置 Fail-Closed）及未授权 `GRE`/`IPIP`、53 端口非 DNS 密文与高熵长标签隧道（`dns.valid_proto == false`、`dns.label_max_len`）、IPv6 Rogue RA（非白名单 link-local RA、非 255 `hop_limit`）与 `ndp.mac_mismatch`。
    - 全套预设支持默认 `Shadow` 模式观察，确认零误报后一键切换 `Enforce`。
  - **约束与验收**：所有预设文件通过策略编译器严格校验且零错误；附带 `Shadow` → `Enforce` 上线检查清单与已知豁免说明。

### 明确红线（Non-Goals，坚决不做）

- 不在 ThunderWall 数据面做 TLS 终止 / MITM 反向代理（不引入私钥托管、动态签发、上游连接池）。
- 不做 JS 混淆、人机挑战（CAPTCHA）、等候室等侵入式浏览器交互。
- 不在数据面引入 PostgreSQL、AI 大模型或重型多容器依赖栈（根 workspace 6 个核心 crate 持续保持 0 外部依赖，默认 `thunderwall-loader` 保持零重依赖）。
- 不在 L1 热路径做多层递归解码或海量 PCRE 正则扫描。

---

## 二、QUIC 连接迁移与流跟踪加固

- [ ] **被动 NAT 重绑定 / 同 CID 迁移无损跟踪**
  - **所属层级**：L1 `thunderwall-dpi` / `thunderwall-engine`
  - **切入点与设计**：将 QUIC 确认从单向 Client Initial 升级为双向 Server Initial / Handshake 确认，并在 L1 引入固定容量零堆分配 `QuicCidTable[(dst_ip, dst_port, server_scid)]`。当客户端出口 IP / Port 变化但沿用相同 Server CID 时无缝继承既有 `FlowEntry`，保留 SNI / JA4 指纹与阻断状态，防止通过更换源端口绕过已生效封禁。
  - **约束与验收**：固定内存上限且零热路径堆分配；模拟客户端 NAT 端口/IP 切换后的同 CID 1-RTT 流量仍维持原有放行/拦截决策与指纹归属。

- [ ] **主动 `NEW_CONNECTION_ID` 迁移高敏策略字段**
  - **所属层级**：`thunderwall-dpi` / `thunderwall-policy`
  - **切入点与设计**：暴露 `quic.is_short_header`（及 `quic.migrated`）CEL 字段，允许高敏网段按策略丢弃无前置 Initial 记录的孤立 UDP/443 1-RTT 短包，迫使端点重新握手或回退 HTTPS。
  - **诚实边界**：非 MITM 防火墙无法透视加密 1-RTT 帧内协商的备用 CID（RFC 9000 §9.5）；该策略字段用于在无需解密的前提下收敛盲区。
  - **约束与验收**：合法已握手短包与孤立未知短包正反向用例均准确判决，且不影响未引用该字段的默认策略性能。

---

## 三、协议插件与 Tier C 旁路生态（Phase 3 按需演进）

- [ ] **首批正式 Tier B Wasm 插件包**
  - **所属层级**：独立 `wasm32` 插件工程与预编译 `.cwasm` 构建流水线（复用 `crates/thunderwall-wasm`）
  - **切入点与设计**：将已实机验证的 `ZeroTier` / `SOCKS5` / 明文 `h2c` 原型沉淀为独立插件包与发布构建流程；按需扩展 `SOCKS4`、明文 `IKE`、内网 `SMB`/`RDP`/`DHCP`/`LLMNR`/`NBNS` 及工控 OT 协议。
  - **约束与验收**：默认 `thunderwall-loader` 不引入 `wasmtime`/`thunderwall-wasm`；插件触发 Fuel 超限或 trap 时转发核零崩溃、零阻塞。

- [ ] **Tier C L2 独立旁路服务（`thunderwall-l2`）**
  - **所属层级**：独立旁路进程（经 `StreamFlowEvents` + `UpsertFlowOverride` 与引擎通信）
  - **切入点与设计**：统一承载慢速/跨流/统计启发式检测与自动封禁联动：
    - 高频攻击自动升级封禁（见 §一）
    - 慢速跨流 DNS 隧道 Sketch
    - `Hysteria2` 端口跳跃关联
    - `PT` / `VLESS` / `MTProto` / `Stratum` 统计启发式
  - **约束与验收**：保持与 L1 转发面零共享内存、零进程耦合；模拟旁路 `SIGKILL` 后转发面与既有 L0 规则零中断。

---

## 四、生产部署与运维加固

- [ ] **物理多队列 RSS 网卡实测**
  - **所属层级**：`thunderwall-io` / `thunderwall-loader` / 实机压测
  - **切入点与设计**：在物理多队列网卡（如 `i226-V` / `X710`）实测 `--queues N --cpus ... --frag-worker` 与 `XDP_ZEROCOPY` 的吞吐、延迟与丢包基线，补齐此前仅在 2 队列 `veth` 上完成的验证。
  - **约束与验收**：记录网卡型号、内核版本、驱动队列配置、PPS/吞吐与 RSS 分流均匀度数据。

- [ ] **运维与纳管能力**
  - **所属层级**：`thunderwall-rpc` / `thunderwall-loader` / 高可用部署
  - **切入点与设计**：
    - 反向出站 ConnectRPC 双向流穿 NAT 纳管
    - mTLS 证书热轮换
    - Prometheus `/metrics` 指标导出
    - 双机 HA 与硬件 Bypass 网卡联调
  - **约束与验收**：反向出站纳管可穿透多层 NAT 保持控制通道稳定；mTLS 轮换无连接中断；HA 倒换与掉电 Bypass 实测业务不断链。

---

## 五、已落地基线速览

以下核心能力已完成验证并记录于 [architecture.md](architecture.md) 与 [deployment-runbook.md](deployment-runbook.md)：

- **Waves 1–13**：23-map `thunderwall-ebpf` XDP 快路径与 `bpffs` 显式 pin/热重启、`AF_XDP`（`XDP_COPY`、`XDP_SHARED_UMEM`、`PromiscGuard`、绑核）、IPv4/IPv6 分片重组与出口重分片、QUIC v1/v2 Initial 解密、ConnectRPC 控制面与 `--watch-dir` 原子热重载、`DOMAIN`/`JA4` Stage 1 实时数据集、主动 TCP `RST|ACK` 干扰、`BPF_PROG_TYPE_SYSCALL` 内核原子驱逐，以及 2 队列 `veth` 多队列 TPC + `tw-frag`。
- **DNSSEC 元数据与双向 TCP/53**：零分配提取 `dns.ad`/`dns.cd`/`dns.do`/`dns.has_rrsig` 与 DNSSEC 记录类型符号，修复 TCP/53 `Enforce Allow` 过早锁死双向卸载问题（9/9 离线 BIND 9 PCAP + 6/6 KVM 实机验证）。
- **Tier B 可选 `Wasmtime` 运行时**：独立 `crates/thunderwall-wasm`（零导入、Fuel、内存上限、`.cwasm` 支持）及全链路接入（KVM `--features rpc,wasm` 实机 4/4 验证）。
- **Wave 14 核心 L3/L4 协议补齐**：`JA4T` TCP SYN 指纹、`NDP` Rogue RA 与 `mac_mismatch` 防护、有界 `GRE`/`IPIP`/`6in4`/`6in6` 解封装（最多 2 层、超限 Fail-Closed），以及 `flow_tunnel_hash` 跨隧道防碰撞隔离（KVM 实机验证通过）。
