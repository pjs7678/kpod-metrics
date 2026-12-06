package com.internal.kpodmetrics.bpf.programs

import dev.ebpf.dsl.api.ebpf
import dev.ebpf.dsl.ir.BpfExpr
import dev.ebpf.dsl.types.BpfScalar
import dev.ebpf.dsl.types.BpfStruct

// ── HTTP-specific structs ────────────────────────────────────────────

object HttpPortKey : BpfStruct("http_port_key") {
    val port by u16()
    val pad1 by u16()
    val pad2 by u32()
}

object HttpPortVal : BpfStruct("http_port_val") {
    val enabled by u8()
    val pad by array(BpfScalar.U8, 7)
}

object HttpEventKey : BpfStruct("http_event_key") {
    val cgroupId by u64()
    val method by u8()
    val direction by u8()
    val statusCode by u16()
    val pad by u32()
}

object HttpEventVal : BpfStruct("http_event_val") {
    val count by u64()
}

object HttpLatKey : BpfStruct("http_latency_key") {
    val cgroupId by u64()
    val method by u8()
    val direction by u8()
    val pad1 by u16()
    val pad2 by u32()
}

object HttpInflightKey : BpfStruct("http_inflight_key") {
    val cgroupId by u64()
    val sockCookie by u64()
}

object HttpInflightVal : BpfStruct("http_inflight_val") {
    val ts by u64()
    val method by u8()
    val direction by u8()
    val pad1 by u16()
    val pad2 by u32()
}

/**
 * tcp_recvmsg entry state, keyed by pid_tgid. The user buffer address is captured at entry:
 * by the kretprobe the kernel has advanced msg_iter (for ITER_IOVEC, __iov points past the
 * consumed segments), so re-reading the iovec from the msghdr there reads the wrong memory.
 * A per-CPU slot (the previous design) was also overwritten whenever a blocking recv slept and
 * another task on the same CPU entered tcp_recvmsg.
 */
object HttpRecvStash : BpfStruct("http_recv_stash") {
    val sockPtr by u64()
    val iovBase by u64()
    val iovLen by u64()
    val cgroupId by u64()
    val sockCookie by u64()
}

// ── HTTP preamble ────────────────────────────────────────────────────

private val HTTP_PREAMBLE = """
#define MAX_PAYLOAD 128

$COMMON_PREAMBLE


#define METHOD_UNKNOWN 0
#define METHOD_GET     1
#define METHOD_POST    2
#define METHOD_PUT     3
#define METHOD_DELETE  4
#define METHOD_PATCH   5
#define METHOD_HEAD    6

#define DIR_REQUEST_OUT 0
#define DIR_REQUEST_IN  1

static __always_inline __u8 detect_method(const __u8 *buf, __u32 len)
{
    if (len >= 4 && buf[0] == 'G' && buf[1] == 'E' && buf[2] == 'T' && buf[3] == ' ')
        return METHOD_GET;
    if (len >= 5 && buf[0] == 'P' && buf[1] == 'O' && buf[2] == 'S' && buf[3] == 'T' && buf[4] == ' ')
        return METHOD_POST;
    if (len >= 4 && buf[0] == 'P' && buf[1] == 'U' && buf[2] == 'T' && buf[3] == ' ')
        return METHOD_PUT;
    if (len >= 7 && buf[0] == 'D' && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'E' && buf[4] == 'T' && buf[5] == 'E' && buf[6] == ' ')
        return METHOD_DELETE;
    if (len >= 6 && buf[0] == 'P' && buf[1] == 'A' && buf[2] == 'T' && buf[3] == 'C' && buf[4] == 'H' && buf[5] == ' ')
        return METHOD_PATCH;
    if (len >= 5 && buf[0] == 'H' && buf[1] == 'E' && buf[2] == 'A' && buf[3] == 'D' && buf[4] == ' ')
        return METHOD_HEAD;
    return METHOD_UNKNOWN;
}

static __always_inline __u16 detect_response(const __u8 *buf, __u32 len)
{
    if (len < 12) return 0;
    if (buf[0] != 'H' || buf[1] != 'T' || buf[2] != 'T' || buf[3] != 'P' ||
        buf[4] != '/' || buf[5] != '1' || buf[6] != '.') return 0;
    if (buf[8] != ' ') return 0;
    __u16 code = 0;
    if (buf[9] >= '0' && buf[9] <= '9') code += (buf[9] - '0') * 100; else return 0;
    if (buf[10] >= '0' && buf[10] <= '9') code += (buf[10] - '0') * 10; else return 0;
    if (buf[11] >= '0' && buf[11] <= '9') code += (buf[11] - '0'); else return 0;
    return code;
}

static __always_inline int read_first_iov(struct msghdr *msg, struct iovec *out)
{
#ifdef LEGACY_IOVEC
    struct iovec *msg_iov;
    if (bpf_probe_read(&msg_iov, sizeof(msg_iov), &msg->msg_iter.__iov) < 0)
        return -1;
    if (!msg_iov) return -1;
    if (bpf_probe_read(out, sizeof(*out), msg_iov) < 0)
        return -1;
    return 0;
#else
    __u8 iter_type;
    if (bpf_probe_read(&iter_type, sizeof(iter_type), &msg->msg_iter.iter_type) < 0)
        return -1;
    if (iter_type == 0) {
        if (bpf_probe_read(out, sizeof(*out), &msg->msg_iter.__ubuf_iovec) < 0)
            return -1;
        return 0;
    }
    struct iovec *msg_iov;
    if (bpf_probe_read(&msg_iov, sizeof(msg_iov), &msg->msg_iter.__iov) < 0)
        return -1;
    if (!msg_iov) return -1;
    if (bpf_probe_read(out, sizeof(*out), msg_iov) < 0)
        return -1;
    return 0;
#endif
}

static __always_inline void read_sock_addr(struct sock *sk, __u16 *dport, __u16 *sport)
{
    __u16 dport_be;
    bpf_probe_read(&dport_be, sizeof(dport_be), &sk->__sk_common.skc_dport);
    *dport = __builtin_bswap16(dport_be);
    __u16 sport_be;
    bpf_probe_read(&sport_be, sizeof(sport_be), &sk->__sk_common.skc_num);
    *sport = sport_be;
}

#define PROTO_HTTP  1
#define PROTO_REDIS 2
#define PROTO_MYSQL 3

static __always_inline void parse_url_path(const __u8 *buf, __u32 buf_len, __u8 *out, __u32 out_len)
{
    __u32 i = 0;
    // Skip method (find first space)
    #pragma unroll
    for (i = 0; i < 10 && i < buf_len; i++) {
        if (buf[i] == ' ') { i++; break; }
    }
    if (i >= buf_len) return;
    __u32 start = i;
    __u32 path_len = 0;
    #pragma unroll
    for (; i < buf_len && i < 128 && path_len < out_len; i++) {
        if (buf[i] == ' ' || buf[i] == '\r' || buf[i] == '?') break;
        path_len++;
    }
    if (path_len > 0) {
        if (path_len > out_len) path_len = out_len;
        path_len &= (out_len - 1);
        bpf_probe_read_kernel(out, path_len, &buf[start]);
    }
}

""".trimIndent()

private val HTTP_POSTAMBLE = """
// All-zero initial value for update_hist, read from a map: a 232-byte `struct hist_value x = {}`
// on the stack, inlined next to the payload buffers, overflows the 512-byte BPF stack.
// Never written, so it stays zero.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct hist_value);
} hist_zero SEC(".maps");

static __always_inline void update_hist(void *map, void *key, __u64 val_ns)
{
    struct hist_value *hist = bpf_map_lookup_elem(map, key);
    if (!hist) {
        __u32 zero_key = 0;
        struct hist_value *zero = bpf_map_lookup_elem(&hist_zero, &zero_key);
        if (!zero) return;
        bpf_map_update_elem(map, key, zero, BPF_NOEXIST);
        hist = bpf_map_lookup_elem(map, key);
        if (!hist) return;
    }
    /* Bucket on ns >> HIST_SLOT_SHIFT like the kernel histograms (see HistUnits.kt): on raw ns the
       last slot clamped at 2^26 ns = 67 ms, so every slower request landed in one bucket. */
    __u32 slot = log2l(val_ns >> ${HIST_SLOT_SHIFT});
    if (slot >= MAX_SLOTS) slot = MAX_SLOTS - 1;
    __sync_fetch_and_add(&hist->slots[slot], 1);
    __sync_fetch_and_add(&hist->count, 1);
    __sync_fetch_and_add(&hist->sum_ns, val_ns);
}

static __always_inline int check_http_port(struct sock *sk)
{
    __u16 dport, sport;
    read_sock_addr(sk, &dport, &sport);
    struct http_port_key pk = { .port = dport };
    if (bpf_map_lookup_elem(&http_ports, &pk)) return 1;
    pk.port = sport;
    __builtin_memset(&pk.pad1, 0, sizeof(pk.pad1) + sizeof(pk.pad2));
    if (bpf_map_lookup_elem(&http_ports, &pk)) return 1;
    return 0;
}

static __always_inline void inc_http_event(void *map, void *key)
{
    struct http_event_val *ev = bpf_map_lookup_elem(map, key);
    if (ev) {
        __sync_fetch_and_add(&ev->count, 1);
    } else {
        struct http_event_val one = { .count = 1 };
        bpf_map_update_elem(map, key, &one, BPF_NOEXIST);
    }
}

static __always_inline void maybe_emit_span(
    void *rb, void *cfg_map,
    __u64 start_ts, __u64 latency_ns, __u64 cgroup_id,
    __u32 dst_ip, __u16 dst_port, __u16 src_port,
    __u8 protocol, __u8 method, __u16 status_code, __u8 direction,
    const __u8 *buf, __u32 buf_len)
{
    __u32 zero = 0;
    struct tracing_config *cfg = bpf_map_lookup_elem(cfg_map, &zero);
    if (!cfg || !cfg->enabled || latency_ns <= cfg->threshold_ns)
        return;

    struct span_event *evt = bpf_ringbuf_reserve(rb, sizeof(*evt), 0);
    if (!evt)
        return;

    __builtin_memset(evt, 0, sizeof(*evt));
    evt->ts_ns = start_ts;
    evt->latency_ns = latency_ns;
    evt->cgroup_id = cgroup_id;
    evt->dst_ip = dst_ip;
    evt->dst_port = dst_port;
    evt->src_port = src_port;
    evt->protocol = protocol;
    evt->method = method;
    evt->status_code = status_code;
    evt->direction = direction;

    if (protocol == PROTO_HTTP && buf && buf_len > 0) {
        parse_url_path(buf, buf_len, evt->url_path, sizeof(evt->url_path));
    }

    bpf_ringbuf_submit(evt, 0);
}
""".trimIndent()

// ── HTTP program ─────────────────────────────────────────────────────

@Suppress("DEPRECATION")
val httpProgram = ebpf("http") {
    license("GPL")
    targetKernel("5.8")

    preamble(HTTP_PREAMBLE)
    postamble(HTTP_POSTAMBLE)

    // ── Maps ─────────────────────────────────────────────────────────
    val httpPorts by hashMap(HttpPortKey, HttpPortVal, maxEntries = 8)
    val httpEvents by lruHashMap(HttpEventKey, HttpEventVal, maxEntries = 10240)
    val httpLatency by lruHashMap(HttpLatKey, HistValue, maxEntries = 10240)
    val httpInflight by lruHashMap(HttpInflightKey, HttpInflightVal, maxEntries = 8192)
    val httpRecvStash by lruHashMap(PidTgidKey, HttpRecvStash, maxEntries = 10240)
    val tracingConfig by array(TracingConfig, maxEntries = 1)
    val spanEvents by ringBuf(maxEntries = 262144) // 256KB

    // ── kprobe/tcp_sendmsg ───────────────────────────────────────────
    kprobe("tcp_sendmsg") {
        // The send path: detect HTTP request or response, update maps
        // Uses preamble helpers for method/response detection + iov reading
        declareVar("_http_send", raw("""({
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);

    if (!check_http_port(sk)) return 0;

    struct iovec iov0;
    if (read_first_iov(msg, &iov0) < 0) return 0;
    if (iov0.iov_len < 8) return 0;

    __u8 buf[MAX_PAYLOAD];
    __builtin_memset(buf, 0, sizeof(buf));
    __u32 to_read = iov0.iov_len;
    /* Clamp to MAX_PAYLOAD - 1, not MAX_PAYLOAD: the mask below is the verifier's bound, and
       MAX_PAYLOAD & (MAX_PAYLOAD - 1) == 0, so every payload >= MAX_PAYLOAD (e.g. any real HTTP
       response header) used to be read as 0 bytes and never parsed. */
    if (to_read > MAX_PAYLOAD - 1) to_read = MAX_PAYLOAD - 1;
    to_read &= (MAX_PAYLOAD - 1);  /* provable bound for older verifiers */
    if (bpf_probe_read_user(buf, to_read, iov0.iov_base) < 0) return 0;

    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u64 sock_cookie = (__u64)sk;

    struct http_inflight_key inf_key = {
        .cgroup_id = cgroup_id,
        .sock_cookie = sock_cookie,
    };

    __u8 method = detect_method(buf, to_read);
    if (method != METHOD_UNKNOWN) {
        __u8 direction = DIR_REQUEST_OUT;
        struct http_event_key ev_key = {
            .cgroup_id = cgroup_id,
            .method = method,
            .direction = direction,
            .status_code = 0,
        };
        inc_http_event(&http_events, &ev_key);
        struct http_inflight_val inf_val = {
            .ts = bpf_ktime_get_ns(),
            .method = method,
            .direction = direction,
        };
        bpf_map_update_elem(&http_inflight, &inf_key, &inf_val, BPF_ANY); /* latest request wins: a stale entry on a reused socket pointer kept its old ts */
        return 0;
    }

    __u16 status = detect_response(buf, to_read);
    if (status == 0) return 0;

    struct http_inflight_val *inf = bpf_map_lookup_elem(&http_inflight, &inf_key);
    if (!inf) return 0;

    __u64 latency_ns = bpf_ktime_get_ns() - inf->ts;
    __u8 req_method = inf->method;
    __u8 req_dir = inf->direction;

    struct http_event_key ev_key = {
        .cgroup_id = cgroup_id,
        .method = req_method,
        .direction = req_dir,
        .status_code = status,
    };
    inc_http_event(&http_events, &ev_key);

    struct http_latency_key lat_key = {
        .cgroup_id = cgroup_id,
        .method = req_method,
        .direction = req_dir,
    };
    update_hist(&http_latency, &lat_key, latency_ns);
    {
        __u32 dst_ip = 0;
        bpf_probe_read(&dst_ip, sizeof(dst_ip), &sk->__sk_common.skc_daddr);
        __u16 dport, sport;
        read_sock_addr(sk, &dport, &sport);
        maybe_emit_span(&span_events, &tracing_config,
            inf->ts, latency_ns, cgroup_id,
            dst_ip, dport, sport,
            PROTO_HTTP, req_method, status, req_dir,
            buf, to_read);
    }
    bpf_map_delete_elem(&http_inflight, &inf_key);
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }

    // ── kprobe/tcp_recvmsg ───────────────────────────────────────────
    kprobe("tcp_recvmsg") {
        declareVar("_http_recv", raw("""({
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (!check_http_port(sk)) return 0;

    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    struct iovec iov0;
    if (read_first_iov(msg, &iov0) < 0) return 0;

    struct pid_tgid_key sk_key = { .pid_tgid = bpf_get_current_pid_tgid() };
    struct http_recv_stash st = {
        .sock_ptr = (__u64)sk,
        .iov_base = (__u64)iov0.iov_base,
        .iov_len = (__u64)iov0.iov_len,
        .cgroup_id = bpf_get_current_cgroup_id(),
        .sock_cookie = (__u64)sk,
    };
    bpf_map_update_elem(&http_recv_stash, &sk_key, &st, BPF_ANY);
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }

    // ── kretprobe/tcp_recvmsg ────────────────────────────────────────
    kretprobe("tcp_recvmsg") {
        declareVar("_http_recv_exit", raw("""({
    /* tcp_recvmsg returns int. The upper half of the 64-bit return register is not sign-extended
       (arm64 and x86-64 both zero it on a 32-bit write), so (long) turned -EAGAIN into
       +4294967285: every failed recv parsed stale bytes left in the user buffer, e.g. mysqld's
       last response header, or a keep-alive server's previous request counted again. */
    int ret = (int)PT_REGS_RC(ctx);

    /* Consume the stash before any early return, or a later recv by this thread on a
       non-HTTP socket (no stash written) would pick up this stale one. */
    struct pid_tgid_key sk_key = { .pid_tgid = bpf_get_current_pid_tgid() };
    struct http_recv_stash *stash = bpf_map_lookup_elem(&http_recv_stash, &sk_key);
    if (!stash) return 0;

    void *iov_base = (void *)stash->iov_base;
    __u64 iov_len = stash->iov_len;
    __u64 cgroup_id = stash->cgroup_id;
    __u64 sock_cookie = stash->sock_cookie;
    struct sock *sk = (struct sock *)stash->sock_ptr;
    bpf_map_delete_elem(&http_recv_stash, &sk_key);
    if (ret < 8 || !iov_base || !sk) return 0;

    __u16 dport, sport;
    read_sock_addr(sk, &dport, &sport);
    struct http_port_key pk = { .port = sport };
    int sport_http = 0;
    if (bpf_map_lookup_elem(&http_ports, &pk)) sport_http = 1;

    __u8 buf[MAX_PAYLOAD];
    __builtin_memset(buf, 0, sizeof(buf));
    __u32 to_read = (__u32)ret;
    if (to_read > iov_len) to_read = (__u32)iov_len; /* data beyond the first segment is elsewhere */
    /* Clamp to MAX_PAYLOAD - 1, not MAX_PAYLOAD: the mask below is the verifier's bound, and
       MAX_PAYLOAD & (MAX_PAYLOAD - 1) == 0, so every payload >= MAX_PAYLOAD (e.g. any real HTTP
       response header) used to be read as 0 bytes and never parsed. */
    if (to_read > MAX_PAYLOAD - 1) to_read = MAX_PAYLOAD - 1;
    to_read &= (MAX_PAYLOAD - 1);  /* provable bound for older verifiers */
    if (bpf_probe_read_user(buf, to_read, iov_base) < 0) return 0;

    struct http_inflight_key inf_key = {
        .cgroup_id = cgroup_id,
        .sock_cookie = sock_cookie,
    };

    __u8 method = detect_method(buf, to_read);
    if (method != METHOD_UNKNOWN) {
        __u8 direction = DIR_REQUEST_OUT;
        if (sport_http) direction = DIR_REQUEST_IN;
        struct http_event_key ev_key = {
            .cgroup_id = cgroup_id,
            .method = method,
            .direction = direction,
            .status_code = 0,
        };
        inc_http_event(&http_events, &ev_key);
        struct http_inflight_val inf_val = {
            .ts = bpf_ktime_get_ns(),
            .method = method,
            .direction = direction,
        };
        bpf_map_update_elem(&http_inflight, &inf_key, &inf_val, BPF_ANY); /* latest request wins: a stale entry on a reused socket pointer kept its old ts */
        return 0;
    }

    __u16 status = detect_response(buf, to_read);
    if (status == 0) return 0;

    struct http_inflight_val *inf = bpf_map_lookup_elem(&http_inflight, &inf_key);
    if (!inf) return 0;

    __u64 latency_ns = bpf_ktime_get_ns() - inf->ts;
    __u8 req_method = inf->method;
    __u8 req_dir = inf->direction;

    struct http_event_key ev_key = {
        .cgroup_id = cgroup_id,
        .method = req_method,
        .direction = req_dir,
        .status_code = status,
    };
    inc_http_event(&http_events, &ev_key);

    struct http_latency_key lat_key = {
        .cgroup_id = cgroup_id,
        .method = req_method,
        .direction = req_dir,
    };
    update_hist(&http_latency, &lat_key, latency_ns);
    {
        __u32 dst_ip = 0;
        bpf_probe_read(&dst_ip, sizeof(dst_ip), &sk->__sk_common.skc_daddr);
        maybe_emit_span(&span_events, &tracing_config,
            inf->ts, latency_ns, cgroup_id,
            dst_ip, dport, sport,
            PROTO_HTTP, req_method, status, req_dir,
            buf, to_read);
    }
    bpf_map_delete_elem(&http_inflight, &inf_key);
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }
}
