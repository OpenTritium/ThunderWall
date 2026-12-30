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

- [~] **Tier C L2 独立旁路服务（`thunderwall-l2`）**
  - **所属层级**：独立旁路进程（经 `StreamFlowEvents` + `UpsertFlowOverride` 与引擎通信）
  - **进度**：基础框架、高频攻击自动升级封禁（见 §一）与外部 WAF Webhook 桥接已在 Wave 15 落地并通过 `SIGKILL` 隔离实测；以下进阶启发式检测待按需补充：
    - 慢速跨流 DNS 隧道 Sketch
    - `Hysteria2` 端口跳跃关联
    - `PT` / `VLESS` / `MTProto` / `Stratum` 统计启发式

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
- **Wave 15 安全联动与开箱体验闭环**：零分配明文 HTTP 结构走私信号（`http.{host_conflict,cl_te_conflict,invalid_ctl,path_traversal}`）、定向 `TelemetryFlowKey` 与 `EVASION_SIGNAL_*` 遥测闭环、低误报开箱基线规则包（`examples/presets/`），以及独立 Tier C 旁路进程 `crates/thunderwall-l2`（自动升级 L0 TTL 封禁 + 外部雷池/反代 Webhook 桥接；Debian 13 KVM `TRACK2_WAVE15_ALL_PASS`）。
