package com.internal.kpodmetrics.collector

import com.internal.kpodmetrics.bpf.BpfBridge
import com.internal.kpodmetrics.bpf.BpfProgramManager
import com.internal.kpodmetrics.bpf.CgroupResolver
import com.internal.kpodmetrics.bpf.PodInfo
import com.internal.kpodmetrics.config.*
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import io.mockk.every
import io.mockk.mockk
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.assertEquals
import kotlin.test.assertNull

class HttpCollectorTest {

    @Test
    fun `methodName returns correct names`() {
        assertEquals("GET", HttpCollector.methodName(1))
        assertEquals("POST", HttpCollector.methodName(2))
        assertEquals("PUT", HttpCollector.methodName(3))
        assertEquals("DELETE", HttpCollector.methodName(4))
        assertEquals("PATCH", HttpCollector.methodName(5))
        assertEquals("HEAD", HttpCollector.methodName(6))
        assertEquals("UNKNOWN", HttpCollector.methodName(0))
        assertEquals("UNKNOWN", HttpCollector.methodName(99))
    }

    @Test
    fun `directionLabel returns correct labels`() {
        assertEquals("outbound", HttpCollector.directionLabel(0))
        assertEquals("inbound", HttpCollector.directionLabel(1))
        assertEquals("unknown", HttpCollector.directionLabel(99))
    }

    private fun key(status: Int) = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        .putLong(42L).put(1).put(1).putShort(status.toShort()).putInt(0).array()

    private fun count(n: Long) = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(n).array()

    @Test
    fun `request-seen events do not inflate the requests total`() {
        val bridge = mockk<BpfBridge>(relaxed = true)
        val pm = mockk<BpfProgramManager>(relaxed = true)
        val resolver = mockk<CgroupResolver>()
        val registry = SimpleMeterRegistry()
        every { pm.isProgramLoaded("http") } returns true
        every { pm.getMapFd("http", "http_events") } returns 7
        every { pm.getMapFd("http", "http_latency") } returns 8
        every { resolver.resolve(42L) } returns PodInfo("uid", "cid", "ns", "web", "app")
        val keys = listOf(key(0), key(200), key(503))
        every { bridge.mapGetNextKey(7, null, 16) } returns keys[0]
        every { bridge.mapGetNextKey(7, keys[0], 16) } returns keys[1]
        every { bridge.mapGetNextKey(7, keys[1], 16) } returns keys[2]
        every { bridge.mapGetNextKey(7, keys[2], 16) } returns null
        every { bridge.mapGetNextKey(8, any(), 16) } returns null
        every { bridge.mapLookup(7, keys[0], 8) } returns count(45)
        every { bridge.mapLookup(7, keys[1], 8) } returns count(33)
        every { bridge.mapLookup(7, keys[2], 8) } returns count(12)

        HttpCollector(
            bridge, pm, resolver, registry,
            ResolvedConfig(
                cpu = CpuProperties(scheduling = SchedulingProperties(enabled = false)),
                network = NetworkProperties(tcp = TcpProperties(enabled = false)),
                syscall = SyscallProperties(enabled = false),
                cgroup = CgroupCollectorProperties(diskIO = false, interfaceNetwork = false, filesystem = false),
                extended = ExtendedProperties(http = true),
            ), "node1",
            mockk(relaxed = true)
        ).collect()

        assertEquals(45.0, registry.find("kpod.http.requests.started").tag("method", "GET").counter()?.count())
        assertNull(registry.find("kpod.http.requests").tag("status_code", "0").counter(), "status 0 is not a response")
        assertEquals(45.0, registry.find("kpod.http.requests").counters().sumOf { it.count() }, "one per response")
        assertEquals(12.0, registry.find("kpod.http.requests").tag("status_code", "503").counter()?.count())
    }
}
