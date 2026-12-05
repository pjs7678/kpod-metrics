package com.internal.kpodmetrics.bpf.programs

import dev.ebpf.dsl.types.BpfScalar
import dev.ebpf.dsl.types.BpfStruct

object CounterKey : BpfStruct("counter_key") {
    val cgroupId by u64()
}

object CounterValue : BpfStruct("counter_value") {
    val count by u64()
}

/** Per-thread key (bpf_get_current_pid_tgid) for kprobe→kretprobe state. */
object PidTgidKey : BpfStruct("pid_tgid_key") {
    val pidTgid by u64()
}

/** Socket pointer key, for per-connection state that must survive across recv calls. */
object SockPtrKey : BpfStruct("sock_ptr_key") {
    val sockPtr by u64()
}

/** Fixed-size L7 message header read by itself (see L7_HDR_REASSEMBLY doc in the programs). */
object L7HdrStash : BpfStruct("l7_hdr_stash") {
    val hdr by array(BpfScalar.U8, 16)
}

object HistKey : BpfStruct("hist_key") {
    val cgroupId by u64()
}

object HistValue : BpfStruct("hist_value") {
    val slots by array(BpfScalar.U64, 27)
    val count by u64()
    val sumNs by u64()
}

val COMMON_PREAMBLE = """
#define MAX_ENTRIES 10240
#define MAX_SLOTS 27


struct span_event {
    __u64 ts_ns;
    __u64 latency_ns;
    __u64 cgroup_id;
    __u32 dst_ip;
    __u16 dst_port;
    __u16 src_port;
    __u8 protocol;
    __u8 method;
    __u16 status_code;
    __u8 direction;
    __u8 pad[3];
    __u8 url_path[64];  // must match SpanEvent (SpanStructs.kt) and SpanCollector.SPAN_EVENT_SIZE
};

static __always_inline __u32 log2l(__u64 v) {
    __u32 r = 0;
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        if (v <= 1) break;
        v >>= 1;
        r++;
    }
    return r;
}
""".trimIndent()
