package com.internal.kpodmetrics.bpf.programs

import dev.ebpf.dsl.api.ebpf
import dev.ebpf.dsl.ir.BpfExpr
import dev.ebpf.dsl.types.BpfScalar
import dev.ebpf.dsl.types.BpfStruct

// ── Kafka-specific structs ───────────────────────────────────────────

object KafkaPortKey : BpfStruct("kafka_port_key") {
    val port by u16()
    val pad1 by u16()
    val pad2 by u32()
}

object KafkaPortVal : BpfStruct("kafka_port_val") {
    val enabled by u8()
    val pad by array(BpfScalar.U8, 7)
}

object KafkaEventKey : BpfStruct("kafka_event_key") {
    val cgroupId by u64()
    val apiKey by u16()   // Produce=0, Fetch=1, etc.
    val direction by u8() // DIR_CLIENT=0, DIR_SERVER=1
    val pad1 by u8()
    val pad2 by u32()
}

object KafkaLatKey : BpfStruct("kafka_latency_key") {
    val cgroupId by u64()
    val apiKey by u16()
    val direction by u8()
    val pad1 by u8()
    val pad2 by u32()
}

object KafkaInflightKey : BpfStruct("kafka_inflight_key") {
    val cgroupId by u64()
    val sockCookie by u64()
}

object KafkaInflightVal : BpfStruct("kafka_inflight_val") {
    val ts by u64()
    val apiKey by u16()
    val direction by u8()
    val apiVersion by u8()   // request api_version: the response's error_code position depends on it
    val corrId by u32()      // request correlation_id: a buffer is this request's response only if it echoes it
}

object KafkaErrKey : BpfStruct("kafka_err_key") {
    val cgroupId by u64()
    val errCode by u16()  // Kafka error code from response
    val pad1 by u16()
    val pad2 by u32()
}

object KafkaRecvStash : BpfStruct("kafka_rcv_stash") {
    val sockPtr by u64()
    val iovBase by u64()  // user buffer captured at tcp_recvmsg entry (msg_iter is advanced by return)
    val iovLen by u64()
    val cgroupId by u64()
    val sockCookie by u64()
}

// ── Kafka preamble ───────────────────────────────────────────────────

private val KAFKA_PREAMBLE = """
#define MAX_PAYLOAD 64

$COMMON_PREAMBLE


/* Kafka API keys we track */
#define KAFKA_PRODUCE          0
#define KAFKA_FETCH            1
#define KAFKA_LIST_OFFSETS     2
#define KAFKA_METADATA         3
#define KAFKA_OFFSET_COMMIT    8
#define KAFKA_OFFSET_FETCH     9
#define KAFKA_FIND_COORDINATOR 10
#define KAFKA_JOIN_GROUP       11
#define KAFKA_HEARTBEAT        12
#define KAFKA_LEAVE_GROUP      13
#define KAFKA_SYNC_GROUP       14
#define KAFKA_API_VERSIONS     18
#define KAFKA_CREATE_TOPICS    19
#define KAFKA_DELETE_TOPICS    20
#define KAFKA_API_OTHER        0xFFFF

/* Direction */
#define DIR_CLIENT 0
#define DIR_SERVER 1

#define PROTO_HTTP  1
#define PROTO_REDIS 2
#define PROTO_MYSQL 3
#define PROTO_KAFKA 4

/*
 * Kafka wire protocol (request):
 *   [0..3]  message_size (int32 big-endian, excludes itself)
 *   [4..5]  api_key     (int16 big-endian)
 *   [6..7]  api_version (int16 big-endian)
 *   [8..11] correlation_id (int32 big-endian)
 *
 * Kafka wire protocol (response):
 *   [0..3]  message_size (int32 big-endian, excludes itself)
 *   [4..7]  correlation_id (int32 big-endian)
 *   (no api_key in response — matched by correlation_id at higher layer)
 *
 * We detect requests by checking:
 *   - message_size > 0 and reasonable (< 100MB)
 *   - api_key in known range (0..67)
 *   - api_version in sane range (0..15)
 *
 * We detect responses by:
 *   - having an inflight entry for this socket
 *   - message_size > 0 and reasonable
 */

static __always_inline int is_kafka_request(const __u8 *buf, __u32 len, __u16 *out_api_key, __u8 *out_api_ver)
{
    if (len < 12) return 0;

    /* message_size (big-endian int32) */
    __u32 msg_size = ((__u32)buf[0] << 24) | ((__u32)buf[1] << 16) |
                     ((__u32)buf[2] << 8)  | (__u32)buf[3];
    if (msg_size == 0 || msg_size > 104857600) return 0; /* 0 or > 100MB */

    /* api_key (big-endian int16) */
    __u16 api_key = ((__u16)buf[4] << 8) | (__u16)buf[5];
    if (api_key > 67) return 0; /* max known Kafka API key */

    /* api_version (big-endian int16) */
    __u16 api_ver = ((__u16)buf[6] << 8) | (__u16)buf[7];
    if (api_ver > 31) return 0; /* sanity check; was 15, which hid Fetch v16/v17 from Kafka 3.x clients */

    *out_api_key = api_key;
    *out_api_ver = (__u8)api_ver;
    return 1;
}

static __always_inline __u16 classify_api_key(__u16 api_key)
{
    switch (api_key) {
    case KAFKA_PRODUCE:
    case KAFKA_FETCH:
    case KAFKA_LIST_OFFSETS:
    case KAFKA_METADATA:
    case KAFKA_OFFSET_COMMIT:
    case KAFKA_OFFSET_FETCH:
    case KAFKA_FIND_COORDINATOR:
    case KAFKA_JOIN_GROUP:
    case KAFKA_HEARTBEAT:
    case KAFKA_LEAVE_GROUP:
    case KAFKA_SYNC_GROUP:
    case KAFKA_API_VERSIONS:
    case KAFKA_CREATE_TOPICS:
    case KAFKA_DELETE_TOPICS:
        return api_key;
    default:
        return KAFKA_API_OTHER;
    }
}

/*
 * Detect a Kafka response. Responses lack api_key, so we just check
 * that message_size is reasonable (the caller must have an inflight entry).
 */
static __always_inline int is_kafka_response(const __u8 *buf, __u32 len)
{
    if (len < 8) return 0;
    __u32 msg_size = ((__u32)buf[0] << 24) | ((__u32)buf[1] << 16) |
                     ((__u32)buf[2] << 8)  | (__u32)buf[3];
    if (msg_size == 0 || msg_size > 104857600) return 0;
    /* correlation_id at [4..7] — any value is valid */
    return 1;
}

static __always_inline __u32 kafka_be32(const __u8 *b)
{
    return ((__u32)b[0] << 24) | ((__u32)b[1] << 16) | ((__u32)b[2] << 8) | (__u32)b[3];
}

/*
 * Offset of the top-level error_code in a response, or -1 if the response has none at a fixed
 * position. Body starts after size (4) + correlation_id (4); flexible versions use response
 * header v1, which adds a tagged-field section (1 byte, 0x00, when empty). ApiVersions always
 * uses header v0. Produce, Metadata, ListOffsets, OffsetCommit, CreateTopics, ... carry errors
 * per topic/partition only, which a 64-byte prefix cannot reach reliably: they report none.
 *
 * The old code read bytes 8..9 for every response. For Produce that is inside the topic name, so
 * every produce looked like an error (dogfood: error_code 28519 = "og" from topic "dogfood").
 */
static __always_inline int kafka_err_offset(__u16 api_key, __u8 ver)
{
    switch (api_key) {
    case KAFKA_API_VERSIONS:     return 8;                                   /* error first, header v0 */
    case KAFKA_FETCH:            return ver >= 12 ? 13 : ver >= 7 ? 12 : -1; /* throttle, error (v7+) */
    case KAFKA_FIND_COORDINATOR: return ver == 0 ? 8 : ver <= 2 ? 12 : ver == 3 ? 13 : -1; /* v4+: per key */
    case KAFKA_JOIN_GROUP:       return ver <= 1 ? 8 : ver <= 5 ? 12 : 13;   /* throttle v2+, flexible v6+ */
    case KAFKA_HEARTBEAT:
    case KAFKA_LEAVE_GROUP:
    case KAFKA_SYNC_GROUP:       return ver == 0 ? 8 : ver <= 3 ? 12 : 13;   /* throttle v1+, flexible v4+ */
    default:                     return -1;
    }
}

static __always_inline int kafka_flexible(__u16 api_key, __u8 ver)
{
    switch (api_key) {
    case KAFKA_FETCH:            return ver >= 12;
    case KAFKA_FIND_COORDINATOR: return ver >= 3;
    case KAFKA_JOIN_GROUP:       return ver >= 6;
    case KAFKA_HEARTBEAT:
    case KAFKA_LEAVE_GROUP:
    case KAFKA_SYNC_GROUP:       return ver >= 4;
    default:                     return 0;
    }
}

/* Returns the top-level error code, or 0 (NONE) when there is none or it cannot be located. */
static __always_inline __u16 extract_kafka_error(const __u8 *buf, __u32 len, __u16 api_key, __u8 ver)
{
    int off = kafka_err_offset(api_key, ver);
    if (off < 0 || off > MAX_PAYLOAD - 2 || (__u32)off + 2 > len) return 0;
    /* Non-empty response-header tagged fields would shift the body: don't guess. */
    if (kafka_flexible(api_key, ver) && buf[8] != 0) return 0;
    __u16 err = ((__u16)buf[off & (MAX_PAYLOAD - 1)] << 8) | (__u16)buf[(off + 1) & (MAX_PAYLOAD - 1)];
    return err;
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
""".trimIndent()

private val KAFKA_POSTAMBLE = """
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

#define KAFKA_ROLE_CLIENT 1  /* remote port is a Kafka port: we send requests, receive responses */
#define KAFKA_ROLE_SERVER 2  /* local port is a Kafka port: we receive requests, send responses */

/* The socket's end of the conversation, or 0 if neither port is a Kafka port. Without it, any
   buffer was tried as a request first: record bytes in a Fetch response's continuation reads
   (zeros: api_key 0) became phantom Produce requests "received" by consumers. */
static __always_inline int kafka_role(struct sock *sk)
{
    __u16 dport, sport;
    read_sock_addr(sk, &dport, &sport);
    struct kafka_port_key pk = { .port = dport };
    if (bpf_map_lookup_elem(&kafka_ports, &pk)) return KAFKA_ROLE_CLIENT;
    pk.port = sport;
    __builtin_memset(&pk.pad1, 0, sizeof(pk.pad1) + sizeof(pk.pad2));
    if (bpf_map_lookup_elem(&kafka_ports, &pk)) return KAFKA_ROLE_SERVER;
    return 0;
}

static __always_inline int check_kafka_port(struct sock *sk)
{
    return kafka_role(sk) != 0;
}

static __always_inline void inc_kafka_event(void *map, void *key)
{
    struct counter_value *ev = bpf_map_lookup_elem(map, key);
    if (ev) {
        __sync_fetch_and_add(&ev->count, 1);
    } else {
        struct counter_value one = { .count = 1 };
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

    bpf_ringbuf_submit(evt, 0);
}
""".trimIndent()

// ── Kafka program ────────────────────────────────────────────────────

@Suppress("DEPRECATION")
val kafkaProgram = ebpf("kafka") {
    license("GPL")
    targetKernel("5.8")

    preamble(KAFKA_PREAMBLE)
    postamble(KAFKA_POSTAMBLE)

    // ── Maps ─────────────────────────────────────────────────────────
    val kafkaPorts by hashMap(KafkaPortKey, KafkaPortVal, maxEntries = 8)
    val kafkaEvents by lruHashMap(KafkaEventKey, CounterValue, maxEntries = 10240)
    val kafkaLatency by lruHashMap(KafkaLatKey, HistValue, maxEntries = 10240)
    val kafkaInflight by lruHashMap(KafkaInflightKey, KafkaInflightVal, maxEntries = 8192)
    val kafkaErrors by lruHashMap(KafkaErrKey, CounterValue, maxEntries = 10240)
    val kafkaRcvStash by lruHashMap(PidTgidKey, KafkaRecvStash, maxEntries = 10240)
    val kafkaHdrStash by lruHashMap(SockPtrKey, L7HdrStash, maxEntries = 8192)
    val tracingConfig by array(TracingConfig, maxEntries = 1)
    val spanEvents by ringBuf(maxEntries = 262144) // 256KB

    // ── kprobe/tcp_sendmsg ───────────────────────────────────────────
    kprobe("tcp_sendmsg") {
        declareVar("_kafka_send", raw("""({
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);

    if (!check_kafka_port(sk)) return 0;

    struct iovec iov0;
    if (read_first_iov(msg, &iov0) < 0) return 0;
    if (iov0.iov_len < 12) return 0;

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

    struct kafka_inflight_key inf_key = {
        .cgroup_id = cgroup_id,
        .sock_cookie = sock_cookie,
    };

    /* A response starts with size + correlation_id; with correlation_id < 32 it also parses as a
       Produce request (api_key 0, api_version = id), so every new connection's first ~31
       responses were counted as phantom Produce requests and lost as responses (dogfood: 62
       Produce "sent" by the broker, JoinGroup MEMBER_ID_REQUIRED never seen). A buffer that echoes
       the pending request's correlation_id is that request's response. */
    struct kafka_inflight_val *pend = bpf_map_lookup_elem(&kafka_inflight, &inf_key);
    int role = kafka_role(sk);
    int is_reply = pend && pend->direction == DIR_SERVER && kafka_be32(buf + 4) == pend->corr_id;
    /* Check if this is a Kafka request */
    __u16 api_key_raw = 0;
    __u8 api_ver_raw = 0;
    if (role != KAFKA_ROLE_SERVER && !is_reply && is_kafka_request(buf, to_read, &api_key_raw, &api_ver_raw)) {
        __u16 api_key = classify_api_key(api_key_raw);
        __u8 direction = DIR_CLIENT;
        struct kafka_event_key ev_key = {
            .cgroup_id = cgroup_id,
            .api_key = api_key,
            .direction = direction,
        };
        inc_kafka_event(&kafka_events, &ev_key);
        struct kafka_inflight_val inf_val = {
            .ts = bpf_ktime_get_ns(),
            .api_key = api_key,
            .direction = direction,
            .api_version = api_ver_raw,
            .corr_id = kafka_be32(buf + 8),
        };
        /* BPF_ANY: the latest request wins; an unanswered one can't pin the socket, and a
           pipelined earlier response fails the correlation check instead of being misattributed. */
        bpf_map_update_elem(&kafka_inflight, &inf_key, &inf_val, BPF_ANY);
        return 0;
    }

    /* Check if this is a Kafka response (we're the broker sending a reply) */
    if (is_reply && is_kafka_response(buf, to_read)) {
        struct kafka_inflight_val *inf = pend;
        if (!inf) return 0;

        __u64 latency_ns = bpf_ktime_get_ns() - inf->ts;
        __u16 req_api_key = inf->api_key;
        __u8 req_api_ver = inf->api_version;
        __u8 req_dir = inf->direction;

        struct kafka_latency_key lat_key = {
            .cgroup_id = cgroup_id,
            .api_key = req_api_key,
            .direction = req_dir,
        };
        update_hist(&kafka_latency, &lat_key, latency_ns);

        __u16 err_code = extract_kafka_error(buf, to_read, req_api_key, req_api_ver);
        if (err_code != 0) {
            struct kafka_err_key ek = { .cgroup_id = cgroup_id, .err_code = err_code };
            inc_kafka_event(&kafka_errors, &ek);
        }
        {
            __u32 dst_ip = 0;
            bpf_probe_read(&dst_ip, sizeof(dst_ip), &sk->__sk_common.skc_daddr);
            __u16 dport, sport;
            read_sock_addr(sk, &dport, &sport);
            maybe_emit_span(&span_events, &tracing_config,
                inf->ts, latency_ns, cgroup_id,
                dst_ip, dport, sport,
                PROTO_KAFKA, (__u8)(req_api_key & 0xFF), err_code, req_dir,
                NULL, 0);
        }

        bpf_map_delete_elem(&kafka_inflight, &inf_key);
    }
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }

    // ── kprobe/tcp_recvmsg ───────────────────────────────────────────
    kprobe("tcp_recvmsg") {
        declareVar("_kafka_recv", raw("""({
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (!check_kafka_port(sk)) return 0;

    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    struct iovec iov0;
    if (read_first_iov(msg, &iov0) < 0) return 0;

    /* Keyed by thread, not a per-CPU slot: a blocking recv sleeps between entry and return,
       and another task entering tcp_recvmsg on this CPU would overwrite a per-CPU stash. */
    struct pid_tgid_key sk_key = { .pid_tgid = bpf_get_current_pid_tgid() };
    struct kafka_rcv_stash st = {
        .sock_ptr = (__u64)sk,
        .iov_base = (__u64)iov0.iov_base,
        .iov_len = (__u64)iov0.iov_len,
        .cgroup_id = bpf_get_current_cgroup_id(),
        .sock_cookie = (__u64)sk,
    };
    bpf_map_update_elem(&kafka_rcv_stash, &sk_key, &st, BPF_ANY);
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }

    // ── kretprobe/tcp_recvmsg ────────────────────────────────────────
    kretprobe("tcp_recvmsg") {
        declareVar("_kafka_recv_exit", raw("""({
    /* tcp_recvmsg returns int. The upper half of the 64-bit return register is not sign-extended
       (arm64 and x86-64 both zero it on a 32-bit write), so (long) turned -EAGAIN into
       +4294967285: every failed recv parsed stale bytes left in the user buffer, e.g. mysqld's
       last response header, or a keep-alive server's previous request counted again. */
    int ret = (int)PT_REGS_RC(ctx);

    /* Consume the stash before any early return, or a later recv by this thread on a
       non-Kafka socket (no stash written) would pick up this stale one. */
    struct pid_tgid_key sk_key = { .pid_tgid = bpf_get_current_pid_tgid() };
    struct kafka_rcv_stash *stash = bpf_map_lookup_elem(&kafka_rcv_stash, &sk_key);
    if (!stash) return 0;

    void *iov_base = (void *)stash->iov_base;
    __u64 iov_len = stash->iov_len;
    __u64 cgroup_id = stash->cgroup_id;
    __u64 sock_cookie = stash->sock_cookie;
    struct sock *sk = (struct sock *)stash->sock_ptr;
    bpf_map_delete_elem(&kafka_rcv_stash, &sk_key);
    if (ret <= 0 || !iov_base || !sk) return 0;

    __u8 buf[MAX_PAYLOAD];
    __builtin_memset(buf, 0, sizeof(buf));
    __u32 avail = (__u32)ret;
    if (avail > iov_len) avail = (__u32)iov_len; /* data beyond the first segment is elsewhere */
    __u32 to_read;

    /* Header reassembly (L7_HDR_REASSEMBLY): this peer reads the 4-byte message header in its own
       recv and the body in the next one (Kafka NetworkReceive, broker and Java client: 4-byte size). Parsed one recv at a time, the header alone
       is too short and the body has no header, so these messages were never seen (no server-side
       metrics at all) or parsed misaligned. Keep the header per socket and prepend it. */
    struct sock_ptr_key hk = { .sock_ptr = (__u64)sk };
    struct l7_hdr_stash *hs = bpf_map_lookup_elem(&kafka_hdr_stash, &hk);
    if (hs) {
        __builtin_memcpy(buf, hs->hdr, 4);
        bpf_map_delete_elem(&kafka_hdr_stash, &hk);
        __u32 body = avail;
        if (body > 31) body = 31;
        body &= 31;  /* provable bound: 4 + 31 < MAX_PAYLOAD */
        if (body == 0) return 0;
        if (bpf_probe_read_user(buf + 4, body, iov_base) < 0) return 0;
        to_read = 4 + body;
    } else {
        if (avail == 4) {
            struct l7_hdr_stash h = {};
            if (bpf_probe_read_user(h.hdr, 4, iov_base) < 0) return 0;
            bpf_map_update_elem(&kafka_hdr_stash, &hk, &h, BPF_ANY);
            return 0;
        }
        if (avail < 12) return 0;
        to_read = avail;
        /* Clamp to MAX_PAYLOAD - 1, not MAX_PAYLOAD: the mask below is the verifier's bound, and
           MAX_PAYLOAD & (MAX_PAYLOAD - 1) == 0, so every payload >= MAX_PAYLOAD was read as 0 bytes. */
        if (to_read > MAX_PAYLOAD - 1) to_read = MAX_PAYLOAD - 1;
        to_read &= (MAX_PAYLOAD - 1);  /* provable bound for older verifiers */
        if (bpf_probe_read_user(buf, to_read, iov_base) < 0) return 0;
    }
    if (to_read < 12) return 0;

    struct kafka_inflight_key inf_key = {
        .cgroup_id = cgroup_id,
        .sock_cookie = sock_cookie,
    };

    /* A response starts with size + correlation_id; with correlation_id < 32 it also parses as a
       Produce request (api_key 0, api_version = id), so every new connection's first ~31
       responses were counted as phantom Produce requests and lost as responses (dogfood: 62
       Produce "sent" by the broker, JoinGroup MEMBER_ID_REQUIRED never seen). A buffer that echoes
       the pending request's correlation_id is that request's response. */
    struct kafka_inflight_val *pend = bpf_map_lookup_elem(&kafka_inflight, &inf_key);
    int role = kafka_role(sk);
    int is_reply = pend && pend->direction == DIR_CLIENT && kafka_be32(buf + 4) == pend->corr_id;
    /* Check for inbound Kafka request (we're the broker) */
    __u16 api_key_raw = 0;
    __u8 api_ver_raw = 0;
    if (role != KAFKA_ROLE_CLIENT && !is_reply && is_kafka_request(buf, to_read, &api_key_raw, &api_ver_raw)) {
        __u16 api_key = classify_api_key(api_key_raw);
        __u8 direction = DIR_SERVER;
        struct kafka_event_key ev_key = {
            .cgroup_id = cgroup_id,
            .api_key = api_key,
            .direction = direction,
        };
        inc_kafka_event(&kafka_events, &ev_key);
        struct kafka_inflight_val inf_val = {
            .ts = bpf_ktime_get_ns(),
            .api_key = api_key,
            .direction = direction,
            .api_version = api_ver_raw,
            .corr_id = kafka_be32(buf + 8),
        };
        /* BPF_ANY: the latest request wins; an unanswered one can't pin the socket, and a
           pipelined earlier response fails the correlation check instead of being misattributed. */
        bpf_map_update_elem(&kafka_inflight, &inf_key, &inf_val, BPF_ANY);
        return 0;
    }

    /* Check for inbound Kafka response (we're the client) */
    if (is_reply && is_kafka_response(buf, to_read)) {
        struct kafka_inflight_val *inf = pend;
        if (!inf) return 0;

        __u64 latency_ns = bpf_ktime_get_ns() - inf->ts;
        __u16 req_api_key = inf->api_key;
        __u8 req_api_ver = inf->api_version;
        __u8 req_dir = inf->direction;

        struct kafka_latency_key lat_key = {
            .cgroup_id = cgroup_id,
            .api_key = req_api_key,
            .direction = req_dir,
        };
        update_hist(&kafka_latency, &lat_key, latency_ns);

        __u16 err_code = extract_kafka_error(buf, to_read, req_api_key, req_api_ver);
        if (err_code != 0) {
            struct kafka_err_key ek = { .cgroup_id = cgroup_id, .err_code = err_code };
            inc_kafka_event(&kafka_errors, &ek);
        }
        {
            __u32 dst_ip = 0;
            bpf_probe_read(&dst_ip, sizeof(dst_ip), &sk->__sk_common.skc_daddr);
            __u16 dport, sport;
            read_sock_addr(sk, &dport, &sport);
            maybe_emit_span(&span_events, &tracing_config,
                inf->ts, latency_ns, cgroup_id,
                dst_ip, dport, sport,
                PROTO_KAFKA, (__u8)(req_api_key & 0xFF), err_code, req_dir,
                NULL, 0);
        }

        bpf_map_delete_elem(&kafka_inflight, &inf_key);
    }
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }
}
