# ThunderWall 待办路线图（TODO）

所有软件可落地的核心能力、Tier B/C 生态与生产运维加固均已落地并经 Debian 13 KVM 实机验证（见 [architecture.md](architecture.md) 与 [deployment-runbook.md](deployment-runbook.md)）。本文档仅保留**依赖物理硬件条件**的待验证项与明确红线。

---

## 一、待硬件条件验证项

- [ ] **物理多队列 RSS 网卡实测**
  - **所属层级**：`thunderwall-io` / `thunderwall-loader` / 实机压测
  - **验证目标**：在物理多队列网卡（如 `i226-V` / `X710`）实测 `--queues N --cpus ... --frag-worker` 与 `XDP_ZEROCOPY` 的 PPS、吞吐、延迟与丢包基线，补齐此前基于 2 队列 `veth`（`XDP_DRV` + `XDP_COPY`）的验证。
  - **验收标准**：记录网卡型号、内核版本、驱动队列配置、PPS/吞吐与 RSS 分流均匀度数据。

- [ ] **双机 HA 与硬件 Bypass 网卡联调**
  - **所属层级**：高可用部署 / 物理基础设施
  - **验证目标**：在双机物理节点与带继电器的硬件 Bypass 网卡上实测主备倒换与掉电直通不断链。
  - **验收标准**：HA 倒换与掉电 Bypass 场景下业务不断链且恢复后策略/状态一致。

---

## 二、明确红线（Non-Goals）

- 不在 ThunderWall 数据面做 TLS 终止 / MITM 反向代理（不引入私钥托管、动态签发、上游连接池）。
- 不做 JS 混淆、人机挑战（CAPTCHA）、等候室等侵入式浏览器交互。
- 不在数据面引入 PostgreSQL、AI 大模型或重型多容器依赖栈（`thunderwall-common` 仅依赖 `no_std` `thiserror` 与 `xxhash-rust`；根 workspace 6 个核心 crate 默认特性仅允许经审计的 `#![no_std]` crate `{foldhash, httparse, subtle, thiserror, xxhash-rust}` 及其编译期宏依赖链，默认 `thunderwall-loader` 不引入 `tokio`/`connectrpc`/`buffa`/`thunderwall-rpc`/`wasmtime`/`thunderwall-wasm`/`rustls`/`aws-lc`/`openssl`）。
- 不在 L1 热路径做多层递归解码、通用数据库/中间件有线协议解析或海量 PCRE 正则扫描。
