package com.internal.kpodmetrics.collector

import com.internal.kpodmetrics.bpf.BpfBridge
import com.internal.kpodmetrics.bpf.BpfProgramManager
import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import io.mockk.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

class BpfMapStatsCollectorTest {

    private lateinit var bridge: BpfBridge
    private lateinit var programManager: BpfProgramManager
    private lateinit var registry: MeterRegistry
    private lateinit var collector: BpfMapStatsCollector

    @BeforeEach
    fun setup() {
        bridge = mockk(relaxed = true)
        programManager = mockk(relaxed = true)
        registry = SimpleMeterRegistry()
        collector = BpfMapStatsCollector(bridge, programManager, registry)
    }

    private fun gauge(name: String, program: String, map: String) =
        registry.find(name).tags("program", program, "map", map).gauge()?.value()

    @Test
    fun `exports counted entries and the kernel's real capacity per program and map`() {
        every { programManager.getLoadedProgramNames() } returns setOf("net", "http")
        every { programManager.getHandle("net") } returns 1L
        every { programManager.getHandle("http") } returns 2L
        every { bridge.mapUsage(1L) } returns listOf(
            BpfBridge.MapUsage("sock_owner", 9, 32768, 30000),   // LRU state map near capacity
            BpfBridge.MapUsage("rtt_hist", 9, 10240, 12),
            BpfBridge.MapUsage("net.rodata", 2, 1, -1),          // array: no entry count
        )
        every { bridge.mapUsage(2L) } returns listOf(BpfBridge.MapUsage("http_inflight", 9, 8192, 5))

        collector.collect()

        assertEquals(30000.0, gauge("kpod.bpf.map.entries", "net", "sock_owner"))
        assertEquals(32768.0, gauge("kpod.bpf.map.capacity", "net", "sock_owner"), "not the old hardcoded 10240")
        assertEquals(8192.0, gauge("kpod.bpf.map.capacity", "http", "http_inflight"))
        assertNull(gauge("kpod.bpf.map.entries", "net", "net.rodata"))
    }

    @Test
    fun `gauges follow the current value across cycles`() {
        every { programManager.getLoadedProgramNames() } returns setOf("net")
        every { programManager.getHandle("net") } returns 1L
        every { bridge.mapUsage(1L) } returnsMany listOf(
            listOf(BpfBridge.MapUsage("rtt_hist", 9, 10240, 100)),
            listOf(BpfBridge.MapUsage("rtt_hist", 9, 10240, 7)),
        )
        collector.collect()
        collector.collect()
        assertEquals(7.0, gauge("kpod.bpf.map.entries", "net", "rtt_hist"))
    }

    @Test
    fun `an old native library without mapUsage does not fail the cycle`() {
        every { programManager.getLoadedProgramNames() } returns setOf("net")
        every { programManager.getHandle("net") } returns 1L
        every { bridge.mapUsage(1L) } throws UnsatisfiedLinkError("nativeMapUsage")
        assertDoesNotThrow { collector.collect() }
    }
}
