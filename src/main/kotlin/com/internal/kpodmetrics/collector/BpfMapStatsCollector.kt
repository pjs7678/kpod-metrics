package com.internal.kpodmetrics.collector

import com.internal.kpodmetrics.bpf.BpfBridge
import com.internal.kpodmetrics.bpf.BpfProgramManager
import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.Tags
import org.slf4j.LoggerFactory

/**
 * Occupancy of every hash-type BPF map: `kpod_bpf_map_entries` and `kpod_bpf_map_capacity`
 * (the kernel's max_entries), labelled `program` and `map`.
 *
 * The previous design read per-map `*_stats` arrays that BPF code was supposed to inc/dec. No
 * program ever wrote them, so entries were always 0 and capacity was a hardcoded 10240 (wrong for
 * 8192/32768-entry maps). BPF-side counting cannot work anyway: LRU maps evict silently and the
 * collectors drain maps with lookup+delete from userspace. Entries are counted from userspace by
 * walking keys (in C, see nativeMapUsage).
 *
 * Run before the draining collectors in each cycle, so drained maps report their fill after a
 * full interval of accumulation, i.e. the per-cycle peak. An LRU map near capacity is evicting:
 * for drained maps that loses events, for state maps (in-flight requests, socket owners) it
 * loses attribution.
 */
class BpfMapStatsCollector(
    private val bridge: BpfBridge,
    private val programManager: BpfProgramManager,
    private val registry: MeterRegistry
) {
    private val log = LoggerFactory.getLogger(BpfMapStatsCollector::class.java)
    private val meters = CumulativeMeters(registry)

    fun collect() {
        for (program in programManager.getLoadedProgramNames()) {
            val handle = programManager.getHandle(program) ?: continue
            val usage = try {
                bridge.mapUsage(handle)
            } catch (e: Throwable) { // UnsatisfiedLinkError on an older native library
                log.debug("Failed to read map usage for {}: {}", program, e.message)
                continue
            }
            for (m in usage) {
                if (m.entries < 0) continue
                val tags = Tags.of("program", program, "map", m.name)
                meters.gauge("kpod.bpf.map.entries", tags, m.entries.toDouble())
                meters.gauge("kpod.bpf.map.capacity", tags, m.maxEntries.toDouble())
            }
        }
    }
}
