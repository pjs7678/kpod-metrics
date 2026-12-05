package com.internal.kpodmetrics.bpf.programs

import dev.ebpf.dsl.api.ebpf
import dev.ebpf.dsl.ir.BpfExpr
import dev.ebpf.dsl.types.BpfScalar
import dev.ebpf.dsl.types.BpfStruct

// ── MySQL-specific structs ───────────────────────────────────────────

object MysqlPortKey : BpfStruct("mysql_port_key") {
    val port by u16()
    val pad1 by u16()
    val pad2 by u32()
}

object MysqlPortVal : BpfStruct("mysql_port_val") {
    val enabled by u8()
    val pad by array(BpfScalar.U8, 7)
}

object MysqlEventKey : BpfStruct("mysql_event_key") {
    val cgroupId by u64()
    val command by u8()    // COM_QUERY=0x03, COM_STMT_PREPARE=0x16, etc.
    val stmtType by u8()  // STMT_SELECT=1, STMT_INSERT=2, etc.
    val direction by u8()  // DIR_CLIENT=0, DIR_SERVER=1
    val pad1 by u8()
    val pad2 by u32()
}

object MysqlLatKey : BpfStruct("mysql_latency_key") {
    val cgroupId by u64()
    val command by u8()
    val stmtType by u8()
    val direction by u8()
    val pad1 by u8()
    val pad2 by u32()
}

object MysqlInflightKey : BpfStruct("mysql_inflight_key") {
    val cgroupId by u64()
    val sockCookie by u64()
}

object MysqlInflightVal : BpfStruct("mysql_inflight_val") {
    val ts by u64()
    val command by u8()
    val stmtType by u8()
    val direction by u8()
    val pad1 by u8()
    val pad2 by u32()
}

object MysqlErrKey : BpfStruct("mysql_err_key") {
    val cgroupId by u64()
    val errCode by u16()
    val pad1 by u16()
    val pad2 by u32()
}

object MysqlRecvStash : BpfStruct("mysql_rcv_stash") {
    val sockPtr by u64()
    val iovBase by u64()  // user buffer captured at tcp_recvmsg entry (msg_iter is advanced by return)
    val iovLen by u64()
    val cgroupId by u64()
    val sockCookie by u64()
}

// ── MySQL preamble ───────────────────────────────────────────────────

private val MYSQL_PREAMBLE = """
#define MAX_PAYLOAD 64

$COMMON_PREAMBLE


/* MySQL command types (from mysql_com.h) */
#define COM_QUERY          0x03
#define COM_STMT_PREPARE   0x16
#define COM_STMT_EXECUTE   0x17
#define COM_PING           0x0e
#define COM_QUIT           0x01
#define COM_INIT_DB        0x02

/* Statement types (for COM_QUERY) */
#define STMT_UNKNOWN  0
#define STMT_SELECT   1
#define STMT_INSERT   2
#define STMT_UPDATE   3
#define STMT_DELETE   4
#define STMT_BEGIN    5
#define STMT_COMMIT   6
#define STMT_OTHER    7

/* Direction */
#define DIR_CLIENT 0
#define DIR_SERVER 1

/* MySQL response types (first byte after header) */
#define MYSQL_OK     0x00
#define MYSQL_ERR    0xFF
#define MYSQL_EOF    0xFE

/*
 * MySQL wire protocol: 4-byte header (3-byte length LE + 1-byte seq)
 * followed by command byte at offset 4.
 *
 * For COM_QUERY, SQL text starts at offset 5.
 * Parse first keyword to determine statement type.
 */
static __always_inline __u8 detect_mysql_command(const __u8 *buf, __u32 len)
{
    /* Need at least 5 bytes: 4-byte header + 1-byte command */
    if (len < 5) return 0;
    return buf[4];
}

static __always_inline __u8 detect_stmt_type(const __u8 *buf, __u32 len)
{
    /* SQL starts at offset 5 (4-byte packet header + COM_QUERY byte). Match first keyword. */
    if (len < 11) return STMT_UNKNOWN;
    __u32 off = 5;
    /* CLIENT_QUERY_ATTRIBUTES (negotiated by default since MySQL 8.0.23 clients) prefixes the SQL
       with lenenc parameter_count and parameter_set_count: 0x00 0x01 when there are no
       attributes. SQL text never starts with NUL, so this is unambiguous. Without the skip every
       statement from a modern client was classified OTHER. With attributes present the values
       follow, of variable size: leave those as OTHER rather than guess. */
    if (buf[5] == 0x00) {
        if (buf[6] != 0x01) return STMT_OTHER;
        off = 7;
    }
    /* Optimization barrier: with off in {5, 7} and buf 8-aligned on the stack, clang turned
       buf + off into buf | off, which the verifier rejects ("bitwise operator |= on pointer"). */
    asm volatile("" : "+r"(off));
    /* Skip leading whitespace */
    #pragma unroll
    for (int i = 0; i < 4; i++) {
        if (off >= len) return STMT_UNKNOWN;
        if (buf[off] != ' ' && buf[off] != '\t' && buf[off] != '\n') break;
        off++;
    }
    if (off + 3 > len) return STMT_UNKNOWN;

    __u8 c0 = buf[off] | 0x20;
    __u8 c1 = (off + 1 < len) ? (buf[off + 1] | 0x20) : 0;
    __u8 c2 = (off + 2 < len) ? (buf[off + 2] | 0x20) : 0;
    __u8 c3 = (off + 3 < len) ? (buf[off + 3] | 0x20) : 0;
    __u8 c4 = (off + 4 < len) ? (buf[off + 4] | 0x20) : 0;
    __u8 c5 = (off + 5 < len) ? (buf[off + 5] | 0x20) : 0;

    /* SELECT */
    if (c0 == 's' && c1 == 'e' && c2 == 'l' && c3 == 'e' && c4 == 'c' && c5 == 't')
        return STMT_SELECT;
    /* INSERT */
    if (c0 == 'i' && c1 == 'n' && c2 == 's' && c3 == 'e' && c4 == 'r' && c5 == 't')
        return STMT_INSERT;
    /* UPDATE */
    if (c0 == 'u' && c1 == 'p' && c2 == 'd' && c3 == 'a' && c4 == 't' && c5 == 'e')
        return STMT_UPDATE;
    /* DELETE */
    if (c0 == 'd' && c1 == 'e' && c2 == 'l' && c3 == 'e' && c4 == 't' && c5 == 'e')
        return STMT_DELETE;
    /* BEGIN */
    if (c0 == 'b' && c1 == 'e' && c2 == 'g' && c3 == 'i' && c4 == 'n')
        return STMT_BEGIN;
    /* COMMIT */
    if (c0 == 'c' && c1 == 'o' && c2 == 'm' && c3 == 'm' && c4 == 'i' && c5 == 't')
        return STMT_COMMIT;

    return STMT_OTHER;
}

/*
 * Detect MySQL response packet.
 * Returns: 0 = not a valid response, MYSQL_OK/MYSQL_ERR/MYSQL_EOF/other.
 * For MYSQL_ERR, error code is at bytes 5-6 (LE u16).
 */
static __always_inline __u8 detect_mysql_response(const __u8 *buf, __u32 len)
{
    if (len < 5) return 0;
    /* Validate header: length field (3 bytes LE) should be > 0 and seq should be reasonable */
    __u32 pkt_len = buf[0] | (buf[1] << 8) | (buf[2] << 16);
    if (pkt_len == 0 || pkt_len > 0xFFFFFF) return 0;
    return buf[4];
}

/*
 * First packet of the server's reply to a command: sequence id 1, whatever its first byte (OK
 * 0x00, ERR 0xFF, EOF 0xFE, LOCAL INFILE 0xFB, or a result set's column count). Matching only
 * OK/ERR/EOF missed every result set (SELECT ... rows): its in-flight entry stayed open and the
 * next statement's OK was credited to it (dogfood: SELECT p50 ~200 ms, half the INSERTs unmatched).
 */
static __always_inline int is_mysql_reply_start(const __u8 *buf, __u32 len)
{
    if (len < 5) return 0;
    __u32 pkt_len = buf[0] | (buf[1] << 8) | (buf[2] << 16);
    return pkt_len != 0 && buf[3] == 1;
}

static __always_inline __u16 extract_mysql_error_code(const __u8 *buf, __u32 len)
{
    if (len < 7 || buf[4] != MYSQL_ERR) return 0;
    return (__u16)(buf[5]) | ((__u16)(buf[6]) << 8);
}

/*
 * Check if a packet looks like a MySQL command (not a response).
 * MySQL commands: seq_id is typically 0 for new commands from client.
 */
static __always_inline int is_mysql_command(const __u8 *buf, __u32 len)
{
    if (len < 5) return 0;
    __u8 seq = buf[3];
    __u8 cmd = buf[4];
    /* Client commands typically have seq_id = 0 */
    if (seq != 0) return 0;
    /* Valid command range */
    if (cmd == COM_QUERY || cmd == COM_STMT_PREPARE || cmd == COM_STMT_EXECUTE ||
        cmd == COM_PING || cmd == COM_QUIT || cmd == COM_INIT_DB)
        return 1;
    return 0;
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
""".trimIndent()

private val MYSQL_POSTAMBLE = """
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

static __always_inline int check_mysql_port(struct sock *sk)
{
    __u16 dport, sport;
    read_sock_addr(sk, &dport, &sport);
    struct mysql_port_key pk = { .port = dport };
    if (bpf_map_lookup_elem(&mysql_ports, &pk)) return 1;
    pk.port = sport;
    __builtin_memset(&pk.pad1, 0, sizeof(pk.pad1) + sizeof(pk.pad2));
    if (bpf_map_lookup_elem(&mysql_ports, &pk)) return 1;
    return 0;
}

static __always_inline void inc_mysql_event(void *map, void *key)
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

// ── MySQL program ────────────────────────────────────────────────────

@Suppress("DEPRECATION")
val mysqlProgram = ebpf("mysql") {
    license("GPL")
    targetKernel("5.8")

    preamble(MYSQL_PREAMBLE)
    postamble(MYSQL_POSTAMBLE)

    // ── Maps ─────────────────────────────────────────────────────────
    val mysqlPorts by hashMap(MysqlPortKey, MysqlPortVal, maxEntries = 8)
    val mysqlEvents by lruHashMap(MysqlEventKey, CounterValue, maxEntries = 10240)
    val mysqlLatency by lruHashMap(MysqlLatKey, HistValue, maxEntries = 10240)
    val mysqlInflight by lruHashMap(MysqlInflightKey, MysqlInflightVal, maxEntries = 8192)
    val mysqlErrors by lruHashMap(MysqlErrKey, CounterValue, maxEntries = 10240)
    val mysqlRcvStash by lruHashMap(PidTgidKey, MysqlRecvStash, maxEntries = 10240)
    val mysqlHdrStash by lruHashMap(SockPtrKey, L7HdrStash, maxEntries = 8192)
    val tracingConfig by array(TracingConfig, maxEntries = 1)
    val spanEvents by ringBuf(maxEntries = 262144) // 256KB

    // ── kprobe/tcp_sendmsg ───────────────────────────────────────────
    kprobe("tcp_sendmsg") {
        declareVar("_mysql_send", raw("""({
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);

    if (!check_mysql_port(sk)) return 0;

    struct iovec iov0;
    if (read_first_iov(msg, &iov0) < 0) return 0;
    if (iov0.iov_len < 5) return 0;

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

    struct mysql_inflight_key inf_key = {
        .cgroup_id = cgroup_id,
        .sock_cookie = sock_cookie,
    };

    /* Check if this is a MySQL command (client request) */
    if (is_mysql_command(buf, to_read)) {
        __u8 cmd = buf[4];
        __u8 stmt_type = STMT_UNKNOWN;
        if (cmd == COM_QUERY) stmt_type = detect_stmt_type(buf, to_read);

        __u8 direction = DIR_CLIENT;
        struct mysql_event_key ev_key = {
            .cgroup_id = cgroup_id,
            .command = cmd,
            .stmt_type = stmt_type,
            .direction = direction,
        };
        inc_mysql_event(&mysql_events, &ev_key);
        struct mysql_inflight_val inf_val = {
            .ts = bpf_ktime_get_ns(),
            .command = cmd,
            .stmt_type = stmt_type,
            .direction = direction,
        };
        bpf_map_update_elem(&mysql_inflight, &inf_key, &inf_val, BPF_ANY); /* one command at a time per connection: latest wins */
        return 0;
    }

    /* Check if this is a MySQL response (server reply) */
    __u8 resp = detect_mysql_response(buf, to_read);
    if (is_mysql_reply_start(buf, to_read)) {
        struct mysql_inflight_val *inf = bpf_map_lookup_elem(&mysql_inflight, &inf_key);
        if (!inf) return 0;

        __u64 latency_ns = bpf_ktime_get_ns() - inf->ts;
        __u8 req_cmd = inf->command;
        __u8 req_stmt = inf->stmt_type;
        __u8 req_dir = inf->direction;

        struct mysql_latency_key lat_key = {
            .cgroup_id = cgroup_id,
            .command = req_cmd,
            .stmt_type = req_stmt,
            .direction = req_dir,
        };
        update_hist(&mysql_latency, &lat_key, latency_ns);

        __u16 err_code = 0;
        if (resp == MYSQL_ERR) {
            err_code = extract_mysql_error_code(buf, to_read);
            struct mysql_err_key ek = { .cgroup_id = cgroup_id, .err_code = err_code };
            inc_mysql_event(&mysql_errors, &ek);
        }
        {
            __u32 dst_ip = 0;
            bpf_probe_read(&dst_ip, sizeof(dst_ip), &sk->__sk_common.skc_daddr);
            __u16 dport, sport;
            read_sock_addr(sk, &dport, &sport);
            maybe_emit_span(&span_events, &tracing_config,
                inf->ts, latency_ns, cgroup_id,
                dst_ip, dport, sport,
                PROTO_MYSQL, req_stmt, err_code, req_dir,
                NULL, 0);
        }

        bpf_map_delete_elem(&mysql_inflight, &inf_key);
    }
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }

    // ── kprobe/tcp_recvmsg ───────────────────────────────────────────
    kprobe("tcp_recvmsg") {
        declareVar("_mysql_recv", raw("""({
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (!check_mysql_port(sk)) return 0;

    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    struct iovec iov0;
    if (read_first_iov(msg, &iov0) < 0) return 0;

    /* Keyed by thread, not a per-CPU slot: a blocking recv sleeps between entry and return,
       and another task entering tcp_recvmsg on this CPU would overwrite a per-CPU stash. */
    struct pid_tgid_key sk_key = { .pid_tgid = bpf_get_current_pid_tgid() };
    struct mysql_rcv_stash st = {
        .sock_ptr = (__u64)sk,
        .iov_base = (__u64)iov0.iov_base,
        .iov_len = (__u64)iov0.iov_len,
        .cgroup_id = bpf_get_current_cgroup_id(),
        .sock_cookie = (__u64)sk,
    };
    bpf_map_update_elem(&mysql_rcv_stash, &sk_key, &st, BPF_ANY);
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }

    // ── kretprobe/tcp_recvmsg ────────────────────────────────────────
    kretprobe("tcp_recvmsg") {
        declareVar("_mysql_recv_exit", raw("""({
    /* tcp_recvmsg returns int. The upper half of the 64-bit return register is not sign-extended
       (arm64 and x86-64 both zero it on a 32-bit write), so (long) turned -EAGAIN into
       +4294967285: every failed recv parsed stale bytes left in the user buffer, e.g. mysqld's
       last response header, or a keep-alive server's previous request counted again. */
    int ret = (int)PT_REGS_RC(ctx);

    /* Consume the stash before any early return, or a later recv by this thread on a
       non-Mysql socket (no stash written) would pick up this stale one. */
    struct pid_tgid_key sk_key = { .pid_tgid = bpf_get_current_pid_tgid() };
    struct mysql_rcv_stash *stash = bpf_map_lookup_elem(&mysql_rcv_stash, &sk_key);
    if (!stash) return 0;

    void *iov_base = (void *)stash->iov_base;
    __u64 iov_len = stash->iov_len;
    __u64 cgroup_id = stash->cgroup_id;
    __u64 sock_cookie = stash->sock_cookie;
    struct sock *sk = (struct sock *)stash->sock_ptr;
    bpf_map_delete_elem(&mysql_rcv_stash, &sk_key);
    if (ret <= 0 || !iov_base || !sk) return 0;

    __u8 buf[MAX_PAYLOAD];
    __builtin_memset(buf, 0, sizeof(buf));
    __u32 avail = (__u32)ret;
    if (avail > iov_len) avail = (__u32)iov_len; /* data beyond the first segment is elsewhere */
    __u32 to_read;

    /* Header reassembly (L7_HDR_REASSEMBLY): this peer reads the 4-byte message header in its own
       recv and the body in the next one (mysqld: NET_HEADER_SIZE). Parsed one recv at a time, the header alone
       is too short and the body has no header, so these messages were never seen (no server-side
       metrics at all) or parsed misaligned. Keep the header per socket and prepend it. */
    struct sock_ptr_key hk = { .sock_ptr = (__u64)sk };
    struct l7_hdr_stash *hs = bpf_map_lookup_elem(&mysql_hdr_stash, &hk);
    if (hs) {
        __builtin_memcpy(buf, hs->hdr, 4);
        bpf_map_delete_elem(&mysql_hdr_stash, &hk);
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
            bpf_map_update_elem(&mysql_hdr_stash, &hk, &h, BPF_ANY);
            return 0;
        }
        if (avail < 5) return 0;
        to_read = avail;
        /* Clamp to MAX_PAYLOAD - 1, not MAX_PAYLOAD: the mask below is the verifier's bound, and
           MAX_PAYLOAD & (MAX_PAYLOAD - 1) == 0, so every payload >= MAX_PAYLOAD was read as 0 bytes. */
        if (to_read > MAX_PAYLOAD - 1) to_read = MAX_PAYLOAD - 1;
        to_read &= (MAX_PAYLOAD - 1);  /* provable bound for older verifiers */
        if (bpf_probe_read_user(buf, to_read, iov_base) < 0) return 0;
    }
    if (to_read < 5) return 0;

    struct mysql_inflight_key inf_key = {
        .cgroup_id = cgroup_id,
        .sock_cookie = sock_cookie,
    };

    /* Check for inbound MySQL command (we're the server) */
    if (is_mysql_command(buf, to_read)) {
        __u8 cmd = buf[4];
        __u8 stmt_type = STMT_UNKNOWN;
        if (cmd == COM_QUERY) stmt_type = detect_stmt_type(buf, to_read);

        __u8 direction = DIR_SERVER;
        struct mysql_event_key ev_key = {
            .cgroup_id = cgroup_id,
            .command = cmd,
            .stmt_type = stmt_type,
            .direction = direction,
        };
        inc_mysql_event(&mysql_events, &ev_key);
        struct mysql_inflight_val inf_val = {
            .ts = bpf_ktime_get_ns(),
            .command = cmd,
            .stmt_type = stmt_type,
            .direction = direction,
        };
        bpf_map_update_elem(&mysql_inflight, &inf_key, &inf_val, BPF_ANY); /* one command at a time per connection: latest wins */
        return 0;
    }

    /* Check for inbound MySQL response (we're the client) */
    __u8 resp = detect_mysql_response(buf, to_read);
    if (is_mysql_reply_start(buf, to_read)) {
        struct mysql_inflight_val *inf = bpf_map_lookup_elem(&mysql_inflight, &inf_key);
        if (!inf) return 0;

        __u64 latency_ns = bpf_ktime_get_ns() - inf->ts;
        __u8 req_cmd = inf->command;
        __u8 req_stmt = inf->stmt_type;
        __u8 req_dir = inf->direction;

        struct mysql_latency_key lat_key = {
            .cgroup_id = cgroup_id,
            .command = req_cmd,
            .stmt_type = req_stmt,
            .direction = req_dir,
        };
        update_hist(&mysql_latency, &lat_key, latency_ns);

        __u16 err_code = 0;
        if (resp == MYSQL_ERR) {
            err_code = extract_mysql_error_code(buf, to_read);
            struct mysql_err_key ek = { .cgroup_id = cgroup_id, .err_code = err_code };
            inc_mysql_event(&mysql_errors, &ek);
        }
        {
            __u32 dst_ip = 0;
            bpf_probe_read(&dst_ip, sizeof(dst_ip), &sk->__sk_common.skc_daddr);
            __u16 dport, sport;
            read_sock_addr(sk, &dport, &sport);
            maybe_emit_span(&span_events, &tracing_config,
                inf->ts, latency_ns, cgroup_id,
                dst_ip, dport, sport,
                PROTO_MYSQL, req_stmt, err_code, req_dir,
                NULL, 0);
        }

        bpf_map_delete_elem(&mysql_inflight, &inf_key);
    }
    (__s32)0;
})""", BpfScalar.S32))
        returnValue(literal(0, BpfScalar.S32))
    }
}
