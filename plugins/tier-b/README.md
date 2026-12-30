# ThunderWall 首批正式 Tier B Wasm 插件包

本目录提供 10 个官方、零导入、无 WASI、无可变全局状态、有界循环的 ABI v1 WebAssembly 插件（`.wat` 源码），供 `thunderwall-wasm` / `tw-wasm-pack` 预编译为 `.cwasm` 后交由 `thunderwall-loader --features wasm-aot`（无 Cranelift 运行时）在 L1 内联沙箱中执行。

> 所有插件均仅输出客观 `plugin.*` 事实字段，**不直接决定放行或拦截**；最终判决统一由核心 CEL 规则引擎执行。

## 插件清单

| 插件文件 | 传输层 | `plugin.proto` | `plugin.tag` | `plugin.detail` | `plugin.aux` |
| --- | --- | --- | --- | --- | --- |
| `zerotier.wat` | UDP（任意端口） | `zerotier` | `1` | `hello` | `(major<<16)\|(minor<<8)\|rev` |
| `h2c.wat` | TCP | `h2c` | `2` | `preface` | `2` |
| `socks4.wat` | TCP | `socks4` | `4` | `connect` / `bind` / `4a_connect` / `4a_bind` | `dst_port` |
| `socks5.wat` | TCP | `socks5` | `5` | `greeting` | `nmethods` |
| `ike.wat` | UDP（支持 NAT-T 4B 零前缀） | `ike` | `10` | `ikev2_sa_init` / `ikev1_main` / `ikev1_aggr` | `version` (`0x10`/`0x20`) |
| `smb.wat` | TCP | `smb` | `11` | `smb2_negotiate` / `smb2` / `smb1_negotiate` / `smb1` | `command` |
| `rdp.wat` | TCP | `rdp` | `12` | `x224_neg_req` / `x224_cookie` | `requestedProtocols` 或 `0` |
| `dhcp.wat` | UDP | `dhcp` | `13` | `discover` / `offer` / `request` / `ack` / `nak` / `dhcp` / `bootp` | option 53 `msg_type` 或 `0` |
| `llmnr_nbns.wat` | UDP（5355 / 137） | `llmnr` / `nbns` | `14` / `15` | `query` / `response` | `qdcount` |
| `modbus.wat` | TCP | `modbus` | `16` | `tcp` / `exception` | `function_code` |

## 预编译与完整性校验（`tw-wasm-pack`）

```bash
# 1. 构建预编译工具（仅构建机需要 Cranelift / wat）
cargo build --release --manifest-path crates/thunderwall-wasm/Cargo.toml --features pack --bin tw-wasm-pack

# 2. 编译官方插件包为 AOT .cwasm 并生成 manifest.sha256
crates/thunderwall-wasm/target/release/tw-wasm-pack build \
  --input-dir plugins/tier-b \
  --out-dir /opt/thunderwall/plugins/tier-b

# 3. 校验 SHA-256 与 ABI v1 / 零导入兼容性
crates/thunderwall-wasm/target/release/tw-wasm-pack verify \
  --dir /opt/thunderwall/plugins/tier-b
```

## 无 Cranelift 生产加载（`--features wasm-aot`）

```bash
# 构建不含 Cranelift / wat 的轻量加载器
cargo build --release --manifest-path crates/thunderwall-loader/Cargo.toml --features rpc,wasm-aot

# 启动并按协议/端口预过滤挂载（未在规则中引用 plugin.* 时完全懒跳过）
thunderwall-loader \
  --bpf-obj /opt/thunderwall/thunderwall-ebpf \
  --iface-a eth0 --iface-b eth1 \
  --watch-dir /etc/thunderwall \
  --wasm-plugin zerotier:/opt/thunderwall/plugins/tier-b/zerotier.cwasm:udp \
  --wasm-plugin socks5:/opt/thunderwall/plugins/tier-b/socks5.cwasm:tcp:1080 \
  --wasm-plugin socks4:/opt/thunderwall/plugins/tier-b/socks4.cwasm:tcp:1080 \
  --wasm-plugin h2c:/opt/thunderwall/plugins/tier-b/h2c.cwasm:tcp:8080 \
  --wasm-plugin modbus:/opt/thunderwall/plugins/tier-b/modbus.cwasm:tcp:502 \
  --wasm-fuel 50000 \
  --wasm-max-mem-kib 256
```

## 安全约束与资源配额

- **零能力沙箱**：拒绝任何导入函数/内存/表；不提供 WASI、文件、网络或系统调用能力。
- **Fuel 与内存上限**：必须与 `tw-wasm-pack` 构建时保持一致的引擎配置（默认 `fuel=50000`、`max_memory_kib=256`、`memory_guard_size=64 KiB`）；任一插件触发 Fuel 耗尽或 `unreachable` trap 仅终止该插件对当前流的处理，转发核及后续插件零崩溃、零阻塞。
- **可信制品前提**：`.cwasm` 属于 Wasmtime 预编译本地机器码，必须仅加载由受控构建流水线生成并通过 `manifest.sha256` 校验的制品。
