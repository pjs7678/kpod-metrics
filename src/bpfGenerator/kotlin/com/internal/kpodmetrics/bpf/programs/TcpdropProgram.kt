package com.internal.kpodmetrics.bpf.programs

import dev.ebpf.dsl.api.ebpf
import dev.ebpf.dsl.tools.CgroupKey
import dev.ebpf.dsl.tools.Counter
import dev.ebpf.dsl.types.BpfScalar

/**
 * Custom tcpdrop program that handles `tcp_drop` being inlined on newer kernels.
 *
 * On kernel 6.x, `tcp_drop()` is inlined by GCC and cannot be kprobed.
 * We use `#ifdef LEGACY_IOVEC` to select the correct attachment:
 *   - Legacy build (4.18): kprobe/tcp_drop (function exists)
 *   - Core build (5.17+): tracepoint/skb/kfree_skb with reason filtering
 *
 * The kfree_skb tracepoint fires for ALL skb frees. We filter by
 * reason >= SKB_DROP_REASON_NOT_SPECIFIED (2) to only count actual drops, and attribute each
 * drop to the cgroup of the TCP socket that owns the skb (see the core path below). The legacy
 * kprobe still uses the current task (pre-5.15 sock_cgroup_data is a packed union).
 */
val tcpdropProgram = ebpf("tcpdrop") {
    license("GPL")
    targetKernel("5.3")

    preamble("#define SKB_DROP_REASON_NOT_SPECIFIED 2")

    // Emit entire program as conditional raw C
    postamble("""
#ifdef LEGACY_IOVEC
SEC("kprobe/tcp_drop")
int kprobe_tcp_drop(struct pt_regs *ctx)
{
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    struct cgroup_key key = { .cgroup_id = cgroup_id };
    struct counter *e = bpf_map_lookup_elem(&tcp_drops, &key);
    if (e) {
        __sync_fetch_and_add(&e->count, 1ULL);
    } else {
        struct counter v = { .count = 1ULL };
        bpf_map_update_elem(&tcp_drops, &key, &v, 1);
    }
    return 0;
}
#else
/*
 * Attribution comes from the socket that owns the skb, not the current task: most drops happen
 * in softirq (receive path, qdisc, timers), where bpf_get_current_cgroup_id() is whatever task
 * the interrupt landed on. That used to charge drops to unrelated pods (e.g. CPU-only ones).
 * The tracepoint also fires for every protocol (UDP, ARP, ...); only TCP sockets count here.
 * Drops without an owning full socket (no listener, pre-demux, timewait/request socks) cannot
 * be attributed to a pod and are skipped rather than guessed. Counted: real discards such as
 * QDISC_DROP, TCP_OLD_SEQUENCE, SOCKET_BACKLOG, NETFILTER_DROP, and unannotated NOT_SPECIFIED
 * (on 5.17-6.0 most TCP drops are still unannotated, so excluding it would hide them).
 *
 * The context is the kernel's own trace_event_raw_kfree_skb (CO-RE): 6.11+ inserted rx_sk
 * before protocol/reason, which shifted the offsets of a hand-written layout.
 */
#define KPOD_TCP_TIME_WAIT 6
#define KPOD_TCP_NEW_SYN_RECV 12
#define KPOD_IPPROTO_TCP 6

SEC("tracepoint/skb/kfree_skb")
int tp_kfree_skb(struct trace_event_raw_kfree_skb *ctx)
{
    __u32 reason = (__u32)ctx->reason;
    if (reason < SKB_DROP_REASON_NOT_SPECIFIED) return 0;
    /* QUEUE_PURGE is socket teardown freeing leftover queues, not packet loss; it was ~2/3 of all
       "drops" on the dogfood node (nginx, coredns, k3s closing connections). Its number differs
       across kernels (82 on 6.8), so resolve it through CO-RE rather than hardcoding it. */
    if (bpf_core_enum_value_exists(enum skb_drop_reason, SKB_DROP_REASON_QUEUE_PURGE) &&
        reason == bpf_core_enum_value(enum skb_drop_reason, SKB_DROP_REASON_QUEUE_PURGE)) return 0;
    struct sk_buff *skb = (struct sk_buff *)ctx->skbaddr;
    struct sock *sk = BPF_CORE_READ(skb, sk);
    if (!sk) return 0;
    __u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
    if (state == KPOD_TCP_TIME_WAIT || state == KPOD_TCP_NEW_SYN_RECV) return 0; /* not a full sock */
    if (BPF_CORE_READ(sk, sk_protocol) != KPOD_IPPROTO_TCP) return 0;
    if (!bpf_core_field_exists(sk->sk_cgrp_data.cgroup)) return 0; /* < 5.15 layout: skip, don't misattribute */
    __u64 cgroup_id = BPF_CORE_READ(sk, sk_cgrp_data.cgroup, kn, id);
    if (!cgroup_id) return 0;
    struct cgroup_key key = { .cgroup_id = cgroup_id };
    struct counter *e = bpf_map_lookup_elem(&tcp_drops, &key);
    if (e) {
        __sync_fetch_and_add(&e->count, 1ULL);
    } else {
        struct counter v = { .count = 1ULL };
        bpf_map_update_elem(&tcp_drops, &key, &v, BPF_NOEXIST);
    }
    return 0;
}
#endif
""".trimIndent())

    // Map declaration only — program logic is in postamble
    val tcpDrops by lruHashMap(CgroupKey, Counter, maxEntries = 10240)
}
