# Internet 校验和基准

从仓库根目录运行 [Criterion.rs](https://docs.rs/criterion/0.8.2/criterion/)。基准独立维护依赖和锁文件，沿用工作区的 Linux x86-64-v2 编译目标及 release 优化设置。

```bash
cargo bench --locked --manifest-path benchmarks/Cargo.toml --bench checksum
python3 benchmarks/compare.py
```

默认 HTML 报告位于 `benchmarks/target/criterion/report/index.html`。只想测一个长度时，可以传入正则过滤器。

```bash
cargo bench --locked --manifest-path benchmarks/Cargo.toml --bench checksum -- 'tcp4_cpu/.*/1480$'
```

## 比较口径

| 分组 | 每次计时包含的工作 |
| --- | --- |
| `checksum_cpu` | 计算一段连续字节的 [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.html) 校验和，包含进位折叠与取反。长度覆盖 20 到 9000 字节，包含 95、96、97 字节的 AVX2 分派边界 |
| `tcp4_cpu` | 从 IPv4 地址、协议号和 TCP 段长度开始，计算含伪首部的校验和。长度包含 TCP 头，不含 IP 头。1480 字节对应 MTU 1500 的无选项 IPv4 包 |

`thunderwall` 调用正式 API，包含运行时分派成本。`portable` 直接编译[相同的通用累加函数](../crates/thunderwall-common/src/checksum/portable.rs)，保留编译器自动向量化，供单段基准对照。
外部实现使用 [ip4sum](https://docs.rs/ip4sum/)、[internet-checksum](https://docs.rs/internet-checksum/)、
[etherparse](https://docs.rs/etherparse/latest/etherparse/checksum/struct.Sum16BitWords.html) 和 [pnet_packet](https://docs.rs/pnet_packet/latest/pnet_packet/util/)。

在 x86-64 上，20 和 40 字节的切片走 [SSE2 快速路径](../crates/thunderwall-common/src/checksum/x86_64.rs)。
用过滤器 `'(checksum_cpu|tcp4_cpu)/.*/(20|40)$'` 可以单独比较这两个长度。TCP 组按整个 TCP 段的长度分派，伪首部单独累加。

看 AVX2 尾部时，重点对比 127、128、129 字节，分别剩余 31、0、1 字节。
96 和 97 字节覆盖刚进入 AVX2 时的整块和单字节尾部。只测这些长度可以使用过滤器 `'checksum_cpu/.*/(96|97|127|128|129)$'`。

基准比较最终校验和。ThunderWall 的 `sum()` 还需返回网络序 16 位字的精确未折叠和。
[ip4sum 的本机字节序累加](https://github.com/fereidani/ip4sum/blob/f86e1e564a5c7c56b1579277f8f9bf23a03b5290/src/checksum.rs#L109-L177)
利用 [RFC 1071 §2](https://www.rfc-editor.org/rfc/rfc1071.html#section-2) 的字节序独立性，折叠后可以得到相同结果，中间累加值不宜直接互换。

每组使用相同的确定性输入。从 64 字节对齐的帧起点偏移 34 字节，模拟以太网和 IPv4 头之后的传输层数据。
计时前逐项与独立的逐字进位实现比较。所有结果都转为相同的 `u16`，计时循环对输入引用和输出使用 `black_box`。
TCP 校验和字段预先清零。ThunderWall 和 pnet_packet 使用各自的 IPv4 辅助函数，其余库通过增量 API 依次加入伪首部和 TCP 段。

每项默认预热 350 ms，目标采样时间 1 s，共 60 个样本。通过 [ThreadTime](https://docs.rs/cpu-time/latest/cpu_time/struct.ThreadTime.html)
统计线程实际占用 CPU 的时间，降低被抢占的影响。数据重复使用，属于热缓存微基准。CPU 频率、共享缓存和其他负载仍会影响结果。
吞吐量仅计算被测字节数，不包含收发包、报文解析或策略处理。

## 重复测量

混合架构机器建议固定在同一核心。下例选择 Linux x86-64 的逻辑 CPU 3，运行前按本机拓扑调整。保留 v2 基线，避免设置 `target-cpu=native`。

```bash
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='taskset -c 3'
for round in 1 2 3; do
    cargo bench --locked --manifest-path benchmarks/Cargo.toml --bench checksum -- --noplot --save-baseline "round-$round"
done
python3 benchmarks/compare.py round-1 round-2 round-3
```

汇总脚本以每轮 Criterion 的 `median.point_estimate` 为单位，再对多轮取中位数。表中耗时为 ns/次，越小越好。
相对速度等于最快外部实现耗时除以 ThunderWall 耗时，大于 1 表示 ThunderWall 更快。`TW range` 显示各轮 ThunderWall 中位数的最小值和最大值。
对比多轮结果时使用相同的过滤条件和未用过的基线名，避免混入之前的结果。只传 `new` 或省略参数会读取各项最近一次测量。

改动实现后，可以将新一轮与前面的三轮对比。分派路径和通用路径分别计算耗时变化，负数表示耗时降低。新增长度没有历史样本时显示 `—`。

```bash
cargo bench --locked --manifest-path benchmarks/Cargo.toml --bench checksum -- --save-baseline after
python3 benchmarks/compare.py after --before round-1 round-2 round-3
```
