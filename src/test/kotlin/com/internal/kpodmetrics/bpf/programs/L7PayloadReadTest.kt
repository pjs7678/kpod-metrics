package com.internal.kpodmetrics.bpf.programs

import dev.ebpf.dsl.api.generateC
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Regression tests for HTTP status codes never being recorded (dogfooding: every request had
 * status_code="0" and 400+ requests sat unmatched in http_inflight).
 */
class L7PayloadReadTest {
    private val programs = mapOf(
        "http" to httpProgram, "redis" to redisProgram, "mysql" to mysqlProgram,
        "kafka" to kafkaProgram, "mongo" to mongoProgram,
    )

    /** Mirrors the generated C: clamp, then mask with MAX_PAYLOAD - 1 (the verifier bound). */
    private fun bytesRead(len: Int, max: Int, clampTo: Int) = minOf(len, clampTo) and (max - 1)

    @Test
    fun `old clamp read zero bytes for any payload of at least MAX_PAYLOAD`() {
        // nginx response headers are ~150+ bytes; MAX_PAYLOAD for http is 128
        assertEquals(0, bytesRead(160, 128, clampTo = 128))
        assertEquals(127, bytesRead(160, 128, clampTo = 127))
    }

    @Test
    fun `no program clamps to MAX_PAYLOAD before masking`() {
        for ((name, prog) in programs) {
            val c = prog.generateC()
            assertFalse(c.contains("to_read = MAX_PAYLOAD;"), "$name still clamps to MAX_PAYLOAD (masked to 0)")
            assertTrue(c.contains("if (to_read > MAX_PAYLOAD - 1) to_read = MAX_PAYLOAD - 1;"), name)
        }
    }

    /** Stash map name and the kretprobe's minimum-length check, per program. */
    private val recvStash = mapOf(
        "http" to ("http_recv_stash" to "ret < 8"), "redis" to ("redis_rcv_stash" to "ret < 3"),
        // mysql/kafka/mongo check length after header reassembly; their first early return is ret <= 0
        "mysql" to ("mysql_rcv_stash" to "ret <= 0"), "kafka" to ("kafka_rcv_stash" to "ret <= 0"),
        "mongo" to ("mongo_rcv_stash" to "ret <= 0"),
    )

    @Test
    fun `recv reads the buffer captured at entry, keyed by thread`() {
        for ((name, prog) in programs) {
            val (stash, lenCheck) = recvStash.getValue(name)
            val c = prog.generateC()
            val exit = Regex("""int kretprobe_tcp_recvmsg\(.*?\n\}""", RegexOption.DOT_MATCHES_ALL).find(c)!!.value
            assertFalse(exit.contains("read_first_iov"), "$name: msg_iter has advanced by return; must not re-read it")
            assertTrue(exit.contains("bpf_probe_read_user(buf, to_read, iov_base)"), name)
            assertTrue(exit.contains("if (to_read > iov_len)") || exit.contains("if (avail > iov_len)"), "$name: read must stay within the first iovec")
            assertTrue(exit.contains("bpf_get_current_pid_tgid()"), "$name: stash keyed by thread, not per-CPU")
            val del = exit.indexOf("bpf_map_delete_elem(&$stash")
            assertTrue(del in 0 until exit.indexOf(lenCheck), "$name: stash consumed before the length check")
            assertFalse(
                Regex("""PERCPU_ARRAY\);[^}]*struct $stash\)""").containsMatchIn(c),
                "$name: per-CPU stash is overwritten while a recv sleeps",
            )
        }
    }

    @Test
    fun `L7 latency histograms bucket on ns shifted like the kernel histograms`() {
        // On raw ns, slot 26 clamped at 2^26 ns = 67 ms: every slower request shared one bucket.
        for ((name, prog) in programs) {
            val c = prog.generateC()
            assertTrue(c.contains("log2l(val_ns >> $HIST_SLOT_SHIFT)"), name)
            assertFalse(c.contains("log2l(val_ns);"), name)
        }
        assertEquals(com.internal.kpodmetrics.collector.Log2Histograms.SLOT_SHIFT, HIST_SLOT_SHIFT)
    }

    @Test
    fun `peers that read the message header in its own recv are reassembled per socket`() {
        // Dogfood: no server-side MySQL/Mongo/Kafka metrics at all, and Kafka client bodies parsed
        // 4 bytes off; mysqld, mongod and Kafka's NetworkReceive read the fixed header first.
        for ((name, hdr) in listOf("mysql" to 4, "kafka" to 4, "mongo" to 16)) {
            val exit = Regex("""int kretprobe_tcp_recvmsg\(.*?\n\}""", RegexOption.DOT_MATCHES_ALL)
                .find(programs.getValue(name).generateC())!!.value
            assertTrue(exit.contains("if (avail == $hdr) {"), "$name: header-only recv is stashed")
            assertTrue(exit.contains("__builtin_memcpy(buf, hs->hdr, $hdr);"), "$name: and prepended to the body")
            assertTrue(exit.contains("bpf_map_delete_elem(&${name}_hdr_stash, &hk)"), "$name: stash consumed once")
        }
    }

    @Test
    fun `kafka reads error codes only where the response defines one, by api version`() {
        val c = kafkaProgram.generateC()
        // Old: bytes 8..9 of every response; for Produce that is inside the topic name.
        assertFalse(c.contains("Most responses have error_code at bytes 8-9"))
        assertTrue(c.contains("case KAFKA_FETCH:            return ver >= 12 ? 13 : ver >= 7 ? 12 : -1;"))
        assertTrue(c.contains("extract_kafka_error(buf, to_read, req_api_key, req_api_ver)"))
        assertTrue(c.contains("if (api_ver > 31) return 0;"), "Fetch v16/v17 (Kafka 3.x) must not be rejected")
        assertTrue(c.contains(".api_version = api_ver_raw,"))
    }

    @Test
    fun `kafka matches responses by correlation id before trying the request parser`() {
        // Dogfood (consumer group): responses with correlation_id < 32 parse as Produce requests
        // (api_key 0, api_version = id) — 62 phantom Produce, JoinGroup MEMBER_ID_REQUIRED lost.
        val c = kafkaProgram.generateC()
        // The broker never sends requests; a client never receives them (Fetch continuation reads).
        assertTrue(c.contains("if (role != KAFKA_ROLE_SERVER && !is_reply && is_kafka_request("), "send path")
        assertTrue(c.contains("if (role != KAFKA_ROLE_CLIENT && !is_reply && is_kafka_request("), "recv path")
        assertEquals(2, Regex("""if \(is_reply && is_kafka_response\(""").findAll(c).count())
        assertTrue(c.contains("pend->direction == DIR_SERVER && kafka_be32(buf + 4) == pend->corr_id"), "send: we owe a reply")
        assertTrue(c.contains("pend->direction == DIR_CLIENT && kafka_be32(buf + 4) == pend->corr_id"), "recv: we await one")
        assertTrue(c.contains(".corr_id = kafka_be32(buf + 8),"))
        assertFalse(Regex("""bpf_map_update_elem\(&kafka_inflight, [^;]*BPF_NOEXIST""").containsMatchIn(c),
            "a stale entry must not pin the socket")
    }

    @Test
    fun `mysql statement type skips the query-attributes prefix of modern clients`() {
        val c = mysqlProgram.generateC()
        assertTrue(c.contains("if (buf[5] == 0x00) {") && c.contains("off = 7;"))
    }

    @Test
    fun `recv return value is read as the int tcp_recvmsg returns`() {
        // (long)PT_REGS_RC made -EAGAIN (-11) +4294967285: upper register half is zero, not sign.
        assertEquals(4294967285L, (-11).toLong() and 0xFFFFFFFFL)
        for ((name, prog) in programs) {
            val exit = Regex("""int kretprobe_tcp_recvmsg\(.*?\n\}""", RegexOption.DOT_MATCHES_ALL).find(prog.generateC())!!.value
            assertTrue(exit.contains("int ret = (int)PT_REGS_RC(ctx);"), name)
            assertFalse(exit.contains("(long)PT_REGS_RC"), name)
        }
    }

    @Test
    fun `mysql matches result-set replies, not only OK ERR EOF`() {
        val c = mysqlProgram.generateC()
        assertFalse(c.contains("if (resp == MYSQL_OK || resp == MYSQL_ERR || resp == MYSQL_EOF) {"))
        assertEquals(2, Regex("""if \(is_mysql_reply_start\(buf, to_read\)\) \{""").findAll(c).count())
        assertFalse(c.contains("&mysql_inflight, &inf_key, &inf_val, BPF_NOEXIST"), "a stale entry would capture later replies")
    }
}
