# ThunderWall 开箱基线规则包（Presets）

面向中小企业的低误报边界防逃逸模板，配合 `--watch-dir` 原子热加载使用，实现 Day-1 零断网观察到一键切拦截。

## 文件说明

- `baseline-shadow.conf`：默认 Day-1 观察模板（全部规则 `shadow` 模式，不阻断流量）。
- `baseline-enforce.conf`：与 shadow 版规则 ID 与表达式严格一一对应的强制拦截模板（`enforce` 模式）。

## 内置硬守卫（无需在规则文件中声明）

以下低误报底线已由 ThunderWall 数据面内核内置强制执行：

- 损坏的 IPv4/TCP/UDP/ICMPv6 校验和包丢弃（防止 Desync / 诱饵包污染状态机）
- 超过 2 层（`MAX_TUNNEL_LAYERS = 2`）的嵌套 `GRE`/`IPIP`/`6in4`/`6in6` 隧道 Fail-Closed 丢弃

## 部署与切换流程（Shadow → Enforce）

1. 准备监控目录（例如 `/etc/thunderwall/watch`），先以原子方式拷贝 Shadow 模板：

   ```bash
   cp examples/presets/baseline-shadow.conf /etc/thunderwall/watch/rules.conf.tmp
   mv /etc/thunderwall/watch/rules.conf.tmp /etc/thunderwall/watch/rules.conf
   ```

2. 启动 `thunderwall-loader` 并指定 `--watch-dir /etc/thunderwall/watch`。

3. 观察核对清单：
   - `anti-evasion-unauthorized-tunnel`：确认是否有合法 GRE/IPIP 站点互联隧道；如有，在优先级 `50` 前添加按 `tunnel.outer_src_ip` / `tunnel.gre_key` 收敛的豁免规则。
   - `anti-evasion-ndp-rogue-ra` / `anti-evasion-ndp-mac-spoof`：确认合法网关 RA 均满足 `hop_limit == 255`、link-local 源地址且以太网源 MAC 与 SLLA 一致。
   - `anti-evasion-dns-tunnel-label` / `anti-evasion-dns-non-proto`：确认业务 DNS 解析不存在超长编码标签（`>= 52`）或复用 53 端口的非 DNS 私有协议。
   - `anti-evasion-http-smuggling` / `anti-evasion-http-path-traversal`：确认不存在老旧代理发出的多 `Host`、`CL+TE` 混用、obs-fold 或越过根路径的 URI。

4. 确认零误报后原子切换至 Enforce 模板：

   ```bash
   cp examples/presets/baseline-enforce.conf /etc/thunderwall/watch/rules.conf.tmp
   mv /etc/thunderwall/watch/rules.conf.tmp /etc/thunderwall/watch/rules.conf
   ```

## 与 Tier C 旁路 `thunderwall-l2` 协同

- `baseline-shadow.conf` 发出的 `ACTION_SHADOW_LOG` 告警在 `thunderwall-l2` 默认权重为 `0`（仅记录、不自动封禁）。
- 切换 `baseline-enforce.conf` 后，命中的 `DROP` 与 `evasion_signals`（如 `tcp_overlap`、`dns.valid_proto == false`、`ndp.mac_mismatch`、HTTP 走私与路径穿越）经 `StreamFlowEvents` 推送至 `thunderwall-l2`，超过阈值后自动调用 `UpsertFlowOverride(src_ip, DROP, ttl)` 下沉到 L0 XDP 线速拦截，TTL 到期后自动解封。
