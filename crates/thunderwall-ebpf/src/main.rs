#![no_std]
#![no_main]

use core::mem::size_of;

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{
        Array, DevMap, HashMap, LpmTrie, LruHashMap, LruPerCpuHashMap, RingBuf, XskMap,
        lpm_trie::Key as LpmKey,
    },
    programs::XdpContext,
};
use thunderwall_common::{
    AllowFlowVal, ArpSummaryEvent, BlockFlowVal, CFG_FLAG_IP_TAG_ACTIVE,
    CFG_FLAG_RATE_LIMIT_ACTIVE, CFG_FLAG_STAGE0_BYPASS_ACTIVE, CanonicalFlowKey, CtrlNotifyKey,
    FLOW_STATE_ALLOW, FLOW_STATE_CLOSING, FRAG_SLOT_INGRESS, FailMode, FlowStats,
    L2_FLAG_ALLOW_LLDP_A, L2_FLAG_ALLOW_LLDP_B, L2_FLAG_ALLOW_STP_A, L2_FLAG_ALLOW_STP_B,
    OVERRIDE_FLAG_BYPASS, OVERRIDE_MASK_CIDR, OVERRIDE_MASK_FLOW, OVERRIDE_MASK_IPV4,
    OVERRIDE_MASK_IPV6, RateBucket, RateLimitCfg, WorkerState,
};

const ETH_HLEN: usize = 14;
const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021AD: u16 = 0x88A8;
const ETH_P_LLDP: u16 = 0x88CC;
const ETH_P_MAX_IEEE802_3_LEN: u16 = 0x05DC;
const STP_DST_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00];

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_HOPOPT: u8 = 0;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_AH: u8 = 51;
const IPPROTO_DSTOPT: u8 = 60;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;

const MAX_QUEUES_PER_PORT: u32 = 32;
const HEARTBEAT_TIMEOUT_NS: u64 = 200_000_000; // 200 ms
const CTRL_NOTIFY_INTERVAL_NS: u64 = 5_000_000_000; // 5 s

/// Global runtime configuration populated by Core 0 at startup (exact 32 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GlobalCfg {
    pub override_active_mask: u32,
    pub default_fail_mode: u32,
    pub ifindex_a: u32,
    pub ifindex_b: u32,
    /// `0` = Tier 1B inline (`DEVMAP`), `1` = Tier 1A passive SPAN (`XDP_DROP` on allowed flow).
    pub deploy_mode: u32,
    /// Bitmask of `L2_FLAG_ALLOW_*` switches for controlled STP/LLDP passthrough.
    pub l2_flags: u32,
    /// Dedicated `XSKMAP` slot for IPv4/IPv6 fragments, or `FRAG_SLOT_INGRESS` for ingress queue.
    pub frag_xsk_slot: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<GlobalCfg>() == 32);

#[map]
static GLOBAL_CFG: Array<GlobalCfg> = Array::with_max_entries(1, 0);

#[map]
static OVERRIDE_FLOW_MAP: HashMap<CanonicalFlowKey, BlockFlowVal> =
    HashMap::with_max_entries(16_384, 0);

#[map]
static OVERRIDE_IPV4_MAP: HashMap<[u8; 4], BlockFlowVal> = HashMap::with_max_entries(16_384, 0);

#[map]
static OVERRIDE_IPV6_MAP: HashMap<[u8; 16], BlockFlowVal> = HashMap::with_max_entries(16_384, 0);

/// Emergency IPv4 CIDR override map (`BPF_F_NO_PREALLOC = 1`, gated by `OVERRIDE_MASK_CIDR`).
#[map]
static OVERRIDE_CIDR_V4: LpmTrie<[u8; 4], BlockFlowVal> = LpmTrie::with_max_entries(16_384, 1);

/// Emergency IPv6 CIDR override map (`BPF_F_NO_PREALLOC = 1`, gated by `OVERRIDE_MASK_CIDR`).
#[map]
static OVERRIDE_CIDR_V6: LpmTrie<[u8; 16], BlockFlowVal> = LpmTrie::with_max_entries(16_384, 1);

/// Checked BEFORE `ALLOW_FLOW_MAP` and never evicted back to L1 by `SYN`.
#[map]
static BLOCK_FLOW_MAP: LruHashMap<CanonicalFlowKey, BlockFlowVal> =
    LruHashMap::with_max_entries(65_536, 0);

#[map]
static ALLOW_FLOW_MAP: LruHashMap<CanonicalFlowKey, AllowFlowVal> =
    LruHashMap::with_max_entries(131_072, 0);

/// Per-direction rate-limit timestamp (`CLOCK_MONOTONIC` ns) for `SYN`/`FIN`/`RST` notifications to L1.
#[map]
static CTRL_NOTIFY_MAP: LruHashMap<CtrlNotifyKey, u64> = LruHashMap::with_max_entries(65_536, 0);

/// Per-CPU LRU counters split from `ALLOW_FLOW_MAP` to avoid cross-CPU cache-line bouncing
/// and prevent `-E2BIG` orphan counter leaks when `ALLOW_FLOW_MAP` LRU-evicts old flows.
#[map]
static FLOW_STATS_MAP: LruPerCpuHashMap<CanonicalFlowKey, FlowStats> =
    LruPerCpuHashMap::with_max_entries(196_608, 0);

/// Stage 0 highest-priority IPv4 CIDR denylist (`BPF_F_NO_PREALLOC = 1`).
#[map]
static STAGE0_DENY_V4: LpmTrie<[u8; 4], u32> = LpmTrie::with_max_entries(65_536, 1);

/// Stage 0 highest-priority IPv6 CIDR denylist (`BPF_F_NO_PREALLOC = 1`).
#[map]
static STAGE0_DENY_V6: LpmTrie<[u8; 16], u32> = LpmTrie::with_max_entries(65_536, 1);

/// Static IPv4 entity-tag block map updated in place (gated by `CFG_FLAG_IP_TAG_ACTIVE`).
#[map]
static IP_TAG_V4_MAP: HashMap<[u8; 4], u32> = HashMap::with_max_entries(65_536, 0);

/// Stage 0 explicit bidirectional static bypass map (gated by `CFG_FLAG_STAGE0_BYPASS_ACTIVE`).
///
/// Keyed by symmetric `CanonicalFlowKey`; any non-zero value bypasses L1 after deny checks.
#[map]
static STAGE0_BYPASS_FLOW: HashMap<CanonicalFlowKey, u32> = HashMap::with_max_entries(16_384, 0);

/// Stage 0 IPv4 CIDR bypass group bitmasks (`BPF_F_NO_PREALLOC = 1`).
///
/// Bypasses only when both endpoints match and `(src_mask & dst_mask) != 0`.
#[map]
static STAGE0_BYPASS_V4: LpmTrie<[u8; 4], u32> = LpmTrie::with_max_entries(16_384, 1);

/// Stage 0 IPv6 CIDR bypass group bitmasks (`BPF_F_NO_PREALLOC = 1`).
///
/// Bypasses only when both endpoints match and `(src_mask & dst_mask) != 0`.
#[map]
static STAGE0_BYPASS_V6: LpmTrie<[u8; 16], u32> = LpmTrie::with_max_entries(16_384, 1);

/// Stage 0 global new-flow IPv4 rate-limit parameters (gated by `CFG_FLAG_RATE_LIMIT_ACTIVE`).
#[map]
static RATE_CFG_MAP: Array<RateLimitCfg> = Array::with_max_entries(1, 0);

/// Per-source IPv4 token buckets for new/unclassified flows (gated by `CFG_FLAG_RATE_LIMIT_ACTIVE`).
#[map]
static STAGE0_RATE_V4: LruHashMap<[u8; 4], RateBucket> = LruHashMap::with_max_entries(65_536, 0);

#[map]
static QUEUE_TO_WORKER_MAP: Array<u32> = Array::with_max_entries(128, 0);

#[map]
static WORKER_STATE_MAP: Array<WorkerState> = Array::with_max_entries(64, 0);

#[map]
static DEVMAP: DevMap = DevMap::with_max_entries(16, 0);

#[map]
static XSKMAP: XskMap = XskMap::with_max_entries(128, 0);

#[map]
static ARP_RINGBUF: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = size_of::<T>();
    let addr = start.checked_add(offset).ok_or(())?;
    let stop = addr.checked_add(len).ok_or(())?;
    if stop > end {
        return Err(());
    }
    Ok(addr as *const T)
}

#[inline(always)]
fn peer_port_redirect(ctx: &XdpContext, cfg: &GlobalCfg) -> u32 {
    let ingress = unsafe { (*ctx.ctx).ingress_ifindex };
    let peer_slot = if ingress == cfg.ifindex_a {
        1u32
    } else if ingress == cfg.ifindex_b {
        0u32
    } else {
        return xdp_action::XDP_DROP;
    };
    DEVMAP
        .redirect(peer_slot, xdp_action::XDP_DROP as u64)
        .unwrap_or(xdp_action::XDP_DROP)
}

#[inline(always)]
fn apply_fail_mode(ctx: &XdpContext, cfg: &GlobalCfg) -> u32 {
    if cfg.deploy_mode == 1 {
        return xdp_action::XDP_DROP;
    }
    if cfg.default_fail_mode == FailMode::Closed as u32 {
        xdp_action::XDP_DROP
    } else {
        // Tier 1B Fail-Open MUST redirect via DEVMAP, never XDP_PASS.
        peer_port_redirect(ctx, cfg)
    }
}

#[inline(always)]
fn port_id(ctx: &XdpContext, cfg: &GlobalCfg) -> u32 {
    let ingress = unsafe { (*ctx.ctx).ingress_ifindex };
    if ingress == cfg.ifindex_b { 1 } else { 0 }
}

#[inline(always)]
fn handle_arp(ctx: &XdpContext, offset: usize, vlan_id: u16, cfg: &GlobalCfg) -> u32 {
    // Best-effort 20B ARP summary to Core 0; never blocks transparent forwarding.
    if let Ok(arp) = ptr_at::<[u8; 28]>(ctx, offset) {
        let b = unsafe { *arp };
        let htype = u16::from_be_bytes([b[0], b[1]]);
        let ptype = u16::from_be_bytes([b[2], b[3]]);
        let hlen = b[4];
        let plen = b[5];
        if htype == 1 && ptype == ETH_P_IPV4 && hlen == 6 && plen == 4 {
            if let Some(mut entry) = ARP_RINGBUF.reserve::<ArpSummaryEvent>(0) {
                let evt = ArpSummaryEvent {
                    sender_ip: [b[14], b[15], b[16], b[17]],
                    target_ip: [b[24], b[25], b[26], b[27]],
                    sender_mac: [b[8], b[9], b[10], b[11], b[12], b[13]],
                    vlan_id,
                    op: u16::from_be_bytes([b[6], b[7]]),
                    reserved: 0,
                };
                entry.write(evt);
                entry.submit(0);
            }
        }
    }
    if cfg.deploy_mode == 1 {
        xdp_action::XDP_DROP
    } else {
        peer_port_redirect(ctx, cfg)
    }
}

#[inline(always)]
fn apply_override(ctx: &XdpContext, cfg: &GlobalCfg, flags: u16) -> u32 {
    if (flags & OVERRIDE_FLAG_BYPASS) != 0 {
        if cfg.deploy_mode == 1 {
            xdp_action::XDP_DROP
        } else {
            peer_port_redirect(ctx, cfg)
        }
    } else {
        xdp_action::XDP_DROP
    }
}

#[inline(always)]
fn parse_l4_ports(ctx: &XdpContext, offset: usize, ip_proto: u8) -> Result<(u16, u16, bool), ()> {
    if ip_proto == IPPROTO_TCP {
        let hdr = ptr_at::<[u8; 20]>(ctx, offset)?;
        let b = unsafe { *hdr };
        let src_port = u16::from_be_bytes([b[0], b[1]]);
        let dst_port = u16::from_be_bytes([b[2], b[3]]);
        let flags = b[13];
        // Any SYN/FIN/RST (including SYN-ACK and FIN-ACK) is rate-limited per direction in Step 3b
        // so bidirectional confirmation reaches L1 independently without single-side flood DoS.
        let is_ctrl = (flags & (TCP_SYN | TCP_FIN | TCP_RST)) != 0;
        Ok((src_port, dst_port, is_ctrl))
    } else if ip_proto == IPPROTO_UDP {
        let hdr = ptr_at::<[u8; 8]>(ctx, offset)?;
        let b = unsafe { *hdr };
        Ok((
            u16::from_be_bytes([b[0], b[1]]),
            u16::from_be_bytes([b[2], b[3]]),
            false,
        ))
    } else {
        Ok((0, 0, false))
    }
}

#[inline(always)]
fn send_to_l1_slot(ctx: &XdpContext, cfg: &GlobalCfg, slot: u32, now_ns: u64) -> u32 {
    let worker_id = QUEUE_TO_WORKER_MAP.get(slot).copied().unwrap_or(0);
    if let Some(ws) = WORKER_STATE_MAP.get(worker_id) {
        if ws.heartbeat_ns == 0
            || ws.overloaded != 0
            || now_ns.saturating_sub(ws.heartbeat_ns) > HEARTBEAT_TIMEOUT_NS
        {
            return apply_fail_mode(ctx, cfg);
        }
    } else {
        return apply_fail_mode(ctx, cfg);
    }

    match XSKMAP.redirect(slot, 0) {
        Ok(action) => action,
        Err(_) => apply_fail_mode(ctx, cfg),
    }
}

#[inline(always)]
fn send_to_l1(ctx: &XdpContext, cfg: &GlobalCfg, now_ns: u64) -> u32 {
    let rxq = unsafe { (*ctx.ctx).rx_queue_index };
    let pid = port_id(ctx, cfg);
    let slot = pid.saturating_mul(MAX_QUEUES_PER_PORT).saturating_add(rxq);
    send_to_l1_slot(ctx, cfg, slot, now_ns)
}

#[inline(always)]
fn send_frag_to_l1(ctx: &XdpContext, cfg: &GlobalCfg, now_ns: u64) -> u32 {
    if cfg.frag_xsk_slot != FRAG_SLOT_INGRESS {
        send_to_l1_slot(ctx, cfg, cfg.frag_xsk_slot, now_ns)
    } else {
        send_to_l1(ctx, cfg, now_ns)
    }
}

#[inline(always)]
fn forward_l2_if_allowed(ctx: &XdpContext, cfg: &GlobalCfg, allow_a: u32, allow_b: u32) -> u32 {
    let pid = port_id(ctx, cfg);
    let required = if pid == 0 { allow_a } else { allow_b };
    if (cfg.l2_flags & required) == 0 {
        return xdp_action::XDP_DROP;
    }
    if cfg.deploy_mode == 1 {
        xdp_action::XDP_DROP
    } else {
        peer_port_redirect(ctx, cfg)
    }
}

#[inline(always)]
fn record_allow_stats(flow_key: &CanonicalFlowKey, pkt_len: u64) {
    if let Some(stats) = FLOW_STATS_MAP.get_ptr_mut(flow_key) {
        unsafe {
            (*stats).packets = (*stats).packets.saturating_add(1);
            (*stats).bytes = (*stats).bytes.saturating_add(pkt_len);
        }
    } else {
        let _ = FLOW_STATS_MAP.insert(
            flow_key,
            &FlowStats {
                packets: 1,
                bytes: pkt_len,
            },
            0,
        );
    }
}

#[inline(always)]
fn bypass_action(ctx: &XdpContext, cfg: &GlobalCfg) -> u32 {
    if cfg.deploy_mode == 1 {
        xdp_action::XDP_DROP
    } else {
        peer_port_redirect(ctx, cfg)
    }
}

/// Exact 64-bit saturating multiply via 32-bit limbs so LLVM does not emit `__multi3`
/// (128-bit multiply helper is unavailable in eBPF).
#[inline(always)]
fn sat_mul_u64(a: u64, b: u64) -> u64 {
    let a_hi = a >> 32;
    let a_lo = a & 0xffff_ffff;
    let b_hi = b >> 32;
    let b_lo = b & 0xffff_ffff;
    if a_hi != 0 && b_hi != 0 {
        return u64::MAX;
    }
    let lo = a_lo.wrapping_mul(b_lo);
    let mid = a_hi
        .wrapping_mul(b_lo)
        .wrapping_add(a_lo.wrapping_mul(b_hi));
    if (mid >> 32) != 0 {
        return u64::MAX;
    }
    lo.saturating_add(mid << 32)
}

#[inline(always)]
fn allow_new_ipv4_rate(src: &[u8; 4], now_ns: u64) -> bool {
    let Some(rate) = RATE_CFG_MAP.get(0) else {
        return true;
    };
    if rate.tokens_per_sec == 0 || rate.burst == 0 {
        return true;
    }
    // Best-effort lock-free token bucket: single-packet precision under multi-CPU softirq is traded for zero contention.
    if let Some(bucket) = STAGE0_RATE_V4.get_ptr_mut(src) {
        let last_ns = unsafe { (*bucket).last_ns };
        let cur_tokens = unsafe { (*bucket).tokens };
        let elapsed_ns = now_ns.saturating_sub(last_ns);
        let added = sat_mul_u64(elapsed_ns / 1_000, rate.tokens_per_sec) / 1_000_000;
        let tokens = cur_tokens.saturating_add(added).min(rate.burst);
        if tokens == 0 {
            return false;
        }
        unsafe {
            (*bucket).tokens = tokens - 1;
            if added > 0 {
                (*bucket).last_ns = now_ns;
            }
        }
        true
    } else {
        let _ = STAGE0_RATE_V4.insert(
            src,
            &RateBucket {
                tokens: rate.burst - 1,
                last_ns: now_ns,
            },
            0,
        );
        true
    }
}

#[inline(always)]
fn is_expired(expire_sec: u32, now_sec: u32) -> bool {
    expire_sec != 0 && now_sec >= expire_sec
}

#[inline(always)]
fn try_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let cfg = GLOBAL_CFG.get(0).copied().ok_or(())?;

    // Step 1: Bounded VLAN strip (max 2 tags) and EtherType allowlist.
    let eth = unsafe { *ptr_at::<[u8; ETH_HLEN]>(ctx, 0)? };
    let mut eth_type = u16::from_be_bytes([eth[12], eth[13]]);
    let mut offset = ETH_HLEN;
    let mut vlan_id = 0u16;

    // Controlled per-port passthrough for untagged link-local LLDP and IEEE 802.1D STP.
    if eth_type == ETH_P_LLDP {
        return Ok(forward_l2_if_allowed(
            ctx,
            &cfg,
            L2_FLAG_ALLOW_LLDP_A,
            L2_FLAG_ALLOW_LLDP_B,
        ));
    }
    if eth_type <= ETH_P_MAX_IEEE802_3_LEN
        && eth[0] == STP_DST_MAC[0]
        && eth[1] == STP_DST_MAC[1]
        && eth[2] == STP_DST_MAC[2]
        && eth[3] == STP_DST_MAC[3]
        && eth[4] == STP_DST_MAC[4]
        && eth[5] == STP_DST_MAC[5]
    {
        return Ok(forward_l2_if_allowed(
            ctx,
            &cfg,
            L2_FLAG_ALLOW_STP_A,
            L2_FLAG_ALLOW_STP_B,
        ));
    }

    // Unrolled max 2 VLAN tags.
    for tag_idx in 0..2 {
        if eth_type == ETH_P_8021Q || eth_type == ETH_P_8021AD {
            let vlan = unsafe { *ptr_at::<[u8; 4]>(ctx, offset)? };
            if tag_idx == 0 {
                vlan_id = u16::from_be_bytes([vlan[0], vlan[1]]) & 0x0fff;
            }
            eth_type = u16::from_be_bytes([vlan[2], vlan[3]]);
            offset += 4;
        }
    }

    if eth_type == ETH_P_ARP {
        return Ok(handle_arp(ctx, offset, vlan_id, &cfg));
    }

    let now_ns = unsafe { bpf_ktime_get_ns() };
    let now_sec = (now_ns / 1_000_000_000) as u32;
    let pkt_len = ctx.data_end().saturating_sub(ctx.data()) as u64;

    let (flow_key, is_forward, is_ctrl_flag, ipv4_src, ipv4_dst, ipv6_src, ipv6_dst) = if eth_type
        == ETH_P_IPV4
    {
        let ip = unsafe { *ptr_at::<[u8; 20]>(ctx, offset)? };
        if (ip[0] >> 4) != 4 {
            return Ok(xdp_action::XDP_DROP);
        }
        let ihl = (ip[0] & 0x0f) as usize;
        if !(5..=15).contains(&ihl) {
            return Ok(xdp_action::XDP_DROP);
        }
        let l4_off = offset.checked_add(ihl * 4).ok_or(())?;
        if ctx.data().checked_add(l4_off).ok_or(())? > ctx.data_end() {
            return Ok(xdp_action::XDP_DROP);
        }
        let frag = u16::from_be_bytes([ip[6], ip[7]]);
        if (frag & 0x3fff) != 0 {
            return Ok(send_frag_to_l1(ctx, &cfg, now_ns));
        }
        let ip_proto = ip[9];
        let src = [ip[12], ip[13], ip[14], ip[15]];
        let dst = [ip[16], ip[17], ip[18], ip[19]];
        let (src_port, dst_port, ctrl) = parse_l4_ports(ctx, l4_off, ip_proto)?;
        let (key, fwd) =
            CanonicalFlowKey::from_ipv4(src, dst, src_port, dst_port, ip_proto, vlan_id);
        (key, fwd, ctrl, Some(src), Some(dst), None, None)
    } else if eth_type == ETH_P_IPV6 {
        let ip6 = unsafe { *ptr_at::<[u8; 40]>(ctx, offset)? };
        if (ip6[0] >> 4) != 6 {
            return Ok(xdp_action::XDP_DROP);
        }
        let mut next_hdr = ip6[6];
        let mut l4_off = offset + 40;
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&ip6[8..24]);
        dst.copy_from_slice(&ip6[24..40]);

        // Unrolled bounded walk (max 4 extension headers).
        for _ in 0..4 {
            match next_hdr {
                IPPROTO_HOPOPT | IPPROTO_ROUTING | IPPROTO_DSTOPT => {
                    let ext = unsafe { *ptr_at::<[u8; 2]>(ctx, l4_off)? };
                    let ext_len = (ext[1] as usize + 1) * 8;
                    let next_off = l4_off.checked_add(ext_len).ok_or(())?;
                    if ctx.data().checked_add(next_off).ok_or(())? > ctx.data_end() {
                        return Ok(xdp_action::XDP_DROP);
                    }
                    next_hdr = ext[0];
                    l4_off = next_off;
                }
                IPPROTO_AH => {
                    let ext = unsafe { *ptr_at::<[u8; 2]>(ctx, l4_off)? };
                    let ext_len = (ext[1] as usize + 2) * 4;
                    let next_off = l4_off.checked_add(ext_len).ok_or(())?;
                    if ctx.data().checked_add(next_off).ok_or(())? > ctx.data_end() {
                        return Ok(xdp_action::XDP_DROP);
                    }
                    next_hdr = ext[0];
                    l4_off = next_off;
                }
                IPPROTO_FRAGMENT => {
                    return Ok(send_frag_to_l1(ctx, &cfg, now_ns));
                }
                _ => break,
            }
        }
        if matches!(
            next_hdr,
            IPPROTO_HOPOPT | IPPROTO_ROUTING | IPPROTO_DSTOPT | IPPROTO_AH | IPPROTO_FRAGMENT
        ) {
            // Exceeded bounded extension-header limit -> fail closed.
            return Ok(xdp_action::XDP_DROP);
        }
        let (src_port, dst_port, ctrl) = parse_l4_ports(ctx, l4_off, next_hdr)?;
        let (key, fwd) =
            CanonicalFlowKey::from_endpoints(src, dst, src_port, dst_port, next_hdr, 6, vlan_id);
        (key, fwd, ctrl, None, None, Some(src), Some(dst))
    } else {
        // Fail-closed on unknown EtherType (or >2 stacked VLAN tags).
        return Ok(xdp_action::XDP_DROP);
    };

    // Step 2: Override fast-skip (zero lookups when override_active_mask == 0).
    let ov_mask = cfg.override_active_mask;
    if (ov_mask & OVERRIDE_MASK_FLOW) != 0 {
        if let Some(ov) = unsafe { OVERRIDE_FLOW_MAP.get(&flow_key) } {
            if !is_expired(ov.expire_sec, now_sec) {
                return Ok(apply_override(ctx, &cfg, ov.flags));
            }
        }
    }
    if (ov_mask & OVERRIDE_MASK_IPV4) != 0 {
        if let (Some(src), Some(dst)) = (ipv4_src, ipv4_dst) {
            if let Some(ov) = unsafe { OVERRIDE_IPV4_MAP.get(&src) } {
                if !is_expired(ov.expire_sec, now_sec) {
                    return Ok(apply_override(ctx, &cfg, ov.flags));
                }
            }
            if let Some(ov) = unsafe { OVERRIDE_IPV4_MAP.get(&dst) } {
                if !is_expired(ov.expire_sec, now_sec) {
                    return Ok(apply_override(ctx, &cfg, ov.flags));
                }
            }
        }
    }
    if (ov_mask & OVERRIDE_MASK_IPV6) != 0 {
        if let (Some(src), Some(dst)) = (ipv6_src, ipv6_dst) {
            if let Some(ov) = unsafe { OVERRIDE_IPV6_MAP.get(&src) } {
                if !is_expired(ov.expire_sec, now_sec) {
                    return Ok(apply_override(ctx, &cfg, ov.flags));
                }
            }
            if let Some(ov) = unsafe { OVERRIDE_IPV6_MAP.get(&dst) } {
                if !is_expired(ov.expire_sec, now_sec) {
                    return Ok(apply_override(ctx, &cfg, ov.flags));
                }
            }
        }
    }
    if (ov_mask & OVERRIDE_MASK_CIDR) != 0 {
        if let (Some(src), Some(dst)) = (ipv4_src, ipv4_dst) {
            let src_key = LpmKey::new(32, src);
            if let Some(ov) = OVERRIDE_CIDR_V4.get(&src_key) {
                if !is_expired(ov.expire_sec, now_sec) {
                    return Ok(apply_override(ctx, &cfg, ov.flags));
                }
            }
            let dst_key = LpmKey::new(32, dst);
            if let Some(ov) = OVERRIDE_CIDR_V4.get(&dst_key) {
                if !is_expired(ov.expire_sec, now_sec) {
                    return Ok(apply_override(ctx, &cfg, ov.flags));
                }
            }
        } else if let (Some(src), Some(dst)) = (ipv6_src, ipv6_dst) {
            let src_key = LpmKey::new(128, src);
            if let Some(ov) = OVERRIDE_CIDR_V6.get(&src_key) {
                if !is_expired(ov.expire_sec, now_sec) {
                    return Ok(apply_override(ctx, &cfg, ov.flags));
                }
            }
            let dst_key = LpmKey::new(128, dst);
            if let Some(ov) = OVERRIDE_CIDR_V6.get(&dst_key) {
                if !is_expired(ov.expire_sec, now_sec) {
                    return Ok(apply_override(ctx, &cfg, ov.flags));
                }
            }
        }
    }

    // Step 3: Independent BlockFlowMap FIRST (never evicted or kicked back by SYN).
    if let Some(blk) = unsafe { BLOCK_FLOW_MAP.get(&flow_key) } {
        if !is_expired(blk.expire_sec, now_sec) {
            return Ok(xdp_action::XDP_DROP);
        }
    }

    // Step 3b: AllowFlowMap fast-path offload (1 lookup on 90%+ elephant flows).
    if let Some(allow) = unsafe { ALLOW_FLOW_MAP.get(&flow_key) } {
        let idle = allow.timeout_sec != 0
            && now_sec.saturating_sub(allow.last_seen_sec) > allow.timeout_sec;
        if (allow.state == FLOW_STATE_ALLOW || allow.state == FLOW_STATE_CLOSING) && !idle {
            if is_ctrl_flag {
                // Rate-limit SYN/SYN-ACK/FIN/FIN-ACK/RST per direction (1 per 5s) so peer
                // confirmations reach L1 independently while single-side floods cannot DoS L1.
                let ctrl_key = CtrlNotifyKey {
                    flow_key,
                    is_forward: u8::from(is_forward),
                    reserved: [0; 7],
                };
                let should_notify = match unsafe { CTRL_NOTIFY_MAP.get(&ctrl_key) } {
                    Some(last_ns) => now_ns.saturating_sub(*last_ns) >= CTRL_NOTIFY_INTERVAL_NS,
                    None => true,
                };
                if should_notify {
                    let _ = CTRL_NOTIFY_MAP.insert(&ctrl_key, &now_ns, 0);
                    return Ok(send_to_l1(ctx, &cfg, now_ns));
                }
            }
            record_allow_stats(&flow_key, pkt_len);
            return Ok(if cfg.deploy_mode == 1 {
                xdp_action::XDP_DROP
            } else {
                peer_port_redirect(ctx, &cfg)
            });
        }
    }

    // Step 4a: Stage 0 highest-priority CIDR denylist & optional IP tag map (new flows only).
    if let (Some(src), Some(dst)) = (ipv4_src, ipv4_dst) {
        let src_key = LpmKey::new(32, src);
        if STAGE0_DENY_V4.get(&src_key).is_some() {
            return Ok(xdp_action::XDP_DROP);
        }
        let dst_key = LpmKey::new(32, dst);
        if STAGE0_DENY_V4.get(&dst_key).is_some() {
            return Ok(xdp_action::XDP_DROP);
        }
        if (cfg.l2_flags & CFG_FLAG_IP_TAG_ACTIVE) != 0 {
            if let Some(tag) = unsafe { IP_TAG_V4_MAP.get(&src) } {
                if *tag != 0 {
                    return Ok(xdp_action::XDP_DROP);
                }
            }
            if let Some(tag) = unsafe { IP_TAG_V4_MAP.get(&dst) } {
                if *tag != 0 {
                    return Ok(xdp_action::XDP_DROP);
                }
            }
        }
    } else if let (Some(src), Some(dst)) = (ipv6_src, ipv6_dst) {
        let src_key = LpmKey::new(128, src);
        if STAGE0_DENY_V6.get(&src_key).is_some() {
            return Ok(xdp_action::XDP_DROP);
        }
        let dst_key = LpmKey::new(128, dst);
        if STAGE0_DENY_V6.get(&dst_key).is_some() {
            return Ok(xdp_action::XDP_DROP);
        }
    }

    // Step 4b: Explicit bidirectional static bypass after deny checks (zero lookups when flag is 0).
    if (cfg.l2_flags & CFG_FLAG_STAGE0_BYPASS_ACTIVE) != 0 {
        if let Some(val) = unsafe { STAGE0_BYPASS_FLOW.get(&flow_key) } {
            if *val != 0 {
                return Ok(bypass_action(ctx, &cfg));
            }
        }
        if let (Some(src), Some(dst)) = (ipv4_src, ipv4_dst) {
            let src_key = LpmKey::new(32, src);
            if let Some(src_mask) = STAGE0_BYPASS_V4.get(&src_key) {
                if *src_mask != 0 {
                    let dst_key = LpmKey::new(32, dst);
                    if let Some(dst_mask) = STAGE0_BYPASS_V4.get(&dst_key) {
                        if (*src_mask & *dst_mask) != 0 {
                            return Ok(bypass_action(ctx, &cfg));
                        }
                    }
                }
            }
        } else if let (Some(src), Some(dst)) = (ipv6_src, ipv6_dst) {
            let src_key = LpmKey::new(128, src);
            if let Some(src_mask) = STAGE0_BYPASS_V6.get(&src_key) {
                if *src_mask != 0 {
                    let dst_key = LpmKey::new(128, dst);
                    if let Some(dst_mask) = STAGE0_BYPASS_V6.get(&dst_key) {
                        if (*src_mask & *dst_mask) != 0 {
                            return Ok(bypass_action(ctx, &cfg));
                        }
                    }
                }
            }
        }
    }

    // Step 4c: New-flow per-source IPv4 token bucket (zero lookups when flag is 0).
    if (cfg.l2_flags & CFG_FLAG_RATE_LIMIT_ACTIVE) != 0 {
        if let Some(src) = ipv4_src {
            if !allow_new_ipv4_rate(&src, now_ns) {
                return Ok(xdp_action::XDP_DROP);
            }
        }
    }

    // Step 5: L1 worker health/backpressure check -> AF_XDP redirect.
    Ok(send_to_l1(ctx, &cfg, now_ns))
}

#[xdp]
pub fn thunderwall_xdp(ctx: XdpContext) -> u32 {
    try_xdp(&ctx).unwrap_or(xdp_action::XDP_DROP)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
