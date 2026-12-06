package com.internal.kpodmetrics.bpf.programs

import dev.ebpf.dsl.api.generateC
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Regressions from dogfooding: tcpdrop misattribution and the never-written `*_stats` maps. */
class TcpdropAndStatsMapsTest {

    private val corePath: String by lazy {
        val c = tcpdropProgram.generateC()
        c.substring(c.indexOf("int tp_kfree_skb("), c.lastIndexOf("#endif")) // code only, not the comment
    }

    @Test
    fun `tcpdrop attributes drops to the owning TCP socket, not the interrupted task`() {
        assertFalse(corePath.contains("bpf_get_current_cgroup_id"), "softirq current task is unrelated to the drop")
        assertTrue(corePath.contains("BPF_CORE_READ(skb, sk)"))
        assertTrue(corePath.contains("BPF_CORE_READ(sk, sk_cgrp_data.cgroup, kn, id)"))
    }

    @Test
    fun `tcpdrop counts only TCP full sockets`() {
        assertTrue(corePath.contains("BPF_CORE_READ(sk, sk_protocol) != KPOD_IPPROTO_TCP"), "kfree_skb fires for UDP, ARP, ...")
        assertTrue(corePath.contains("KPOD_TCP_TIME_WAIT") && corePath.contains("KPOD_TCP_NEW_SYN_RECV"),
            "timewait/request socks have no sk_cgrp_data")
    }

    @Test
    fun `tcpdrop ignores socket-teardown queue purges, resolved per kernel`() {
        assertTrue(corePath.contains("bpf_core_enum_value(enum skb_drop_reason, SKB_DROP_REASON_QUEUE_PURGE)"))
        assertFalse(corePath.contains("== 82"), "enum values differ across kernels")
    }

    @Test
    fun `tcpdrop reads the tracepoint through the kernel's CO-RE type`() {
        // 6.11+ added rx_sk before protocol/reason; a hand-written layout read the wrong reason.
        assertTrue(corePath.contains("struct trace_event_raw_kfree_skb *ctx"))
        assertFalse(tcpdropProgram.generateC().contains("struct kfree_skb_args"))
    }

    @Test
    fun `no program carries the dead per-map stats arrays`() {
        val all = listOf(
            cpuSchedProgram, netProgram, syscallProgram, dnsProgram, httpProgram, tcpPeerProgram,
            redisProgram, mysqlProgram, kafkaProgram, mongoProgram, tcpdropProgram, memProgram,
        )
        for (p in all) {
            val c = p.generateC()
            assertFalse(c.contains("DEFINE_STATS_MAP") || c.contains("STATS_INC"), p.name)
        }
    }
}
