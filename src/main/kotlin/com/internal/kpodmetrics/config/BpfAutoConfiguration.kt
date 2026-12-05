package com.internal.kpodmetrics.config

import com.internal.kpodmetrics.bpf.BpfBridge
import com.internal.kpodmetrics.bpf.BpfProgramManager
import com.internal.kpodmetrics.bpf.CgroupResolver
import com.internal.kpodmetrics.cgroup.CgroupPathResolver
import com.internal.kpodmetrics.cgroup.CgroupReader
import com.internal.kpodmetrics.collector.*
import com.internal.kpodmetrics.profiling.ProfilingPipeline
import com.internal.kpodmetrics.discovery.KubeletPodProvider
import com.internal.kpodmetrics.discovery.PodCgroupMapper
import com.internal.kpodmetrics.discovery.PodProvider
import com.internal.kpodmetrics.health.BpfHealthIndicator
import com.internal.kpodmetrics.health.CollectionHealthIndicator
import com.internal.kpodmetrics.health.CollectorConfigHealthIndicator
import com.internal.kpodmetrics.health.DiagnosticsEndpoint
import com.internal.kpodmetrics.health.DiscoveryHealthIndicator
import com.internal.kpodmetrics.topology.TopologyAggregator
import com.internal.kpodmetrics.topology.TopologyEndpoint
import com.internal.kpodmetrics.tracing.TracingConfigManager
import com.internal.kpodmetrics.tracing.SpanCollector
import com.internal.kpodmetrics.tracing.TracingEndpoint
import com.internal.kpodmetrics.k8s.PodWatcher
import io.fabric8.kubernetes.client.KubernetesClient
import io.fabric8.kubernetes.client.KubernetesClientBuilder
import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.config.MeterFilter
import io.micrometer.registry.otlp.OtlpConfig
import io.micrometer.registry.otlp.OtlpMeterRegistry
import io.prometheus.metrics.model.registry.PrometheusRegistry
import org.springframework.beans.factory.ObjectProvider
import jakarta.annotation.PreDestroy
import org.slf4j.LoggerFactory
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.boot.actuate.autoconfigure.metrics.MeterRegistryCustomizer
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.event.ContextRefreshedEvent
import org.springframework.context.event.EventListener
import java.util.Optional

@Configuration
@EnableConfigurationProperties(MetricsProperties::class)
class BpfAutoConfiguration(private val props: MetricsProperties) {

    private val log = LoggerFactory.getLogger(BpfAutoConfiguration::class.java)
    private var programManager: BpfProgramManager? = null
    private var podWatcherInstance: PodWatcher? = null
    private var metricsCollectorServiceInstance: MetricsCollectorService? = null
    private var kubeletPodProviderInstance: KubeletPodProvider? = null
    private var registryInstance: MeterRegistry? = null
    private var log2HistogramsInstance: Log2Histograms? = null
    @Volatile private var bpfCleanedUp = false

    @Bean
    @ConditionalOnProperty("kpod.otlp.enabled", havingValue = "true")
    fun otlpMeterRegistry(): OtlpMeterRegistry {
        val otlpProps = props.otlp
        val config = object : OtlpConfig {
            override fun url(): String = otlpProps.endpoint
            override fun headers(): Map<String, String> = otlpProps.headers
            override fun step(): java.time.Duration = java.time.Duration.ofMillis(otlpProps.step)
            // Prevent unbounded payload growth (Alloy #3457, Beyla #1854):
            // default batchSize is unlimited, which can cause OOM when backend is slow
            override fun batchSize(): Int = 5000
            override fun get(key: String): String? = null
        }
        log.info("OTLP metrics export enabled → {} (batchSize=5000, step={}ms)", otlpProps.endpoint, otlpProps.step)
        return OtlpMeterRegistry(config, io.micrometer.core.instrument.Clock.SYSTEM)
    }

    @Bean
    fun resolvedConfig(): ResolvedConfig = props.resolveProfile()

    @Bean
    fun commonTagsCustomizer(): MeterRegistryCustomizer<MeterRegistry> {
        return MeterRegistryCustomizer { registry ->
            var tags = io.micrometer.core.instrument.Tags.of("node", props.nodeName)
            if (props.clusterName.isNotBlank()) {
                tags = tags.and("cluster", props.clusterName)
            }
            registry.config().meterFilter(MeterFilter.commonTags(tags))

            // No meters may be registered here: Spring adds its own MeterFilters after the
            // customizers, and a filter added after a meter does not apply to it (Micrometer
            // warns "A MeterFilter is being configured after a Meter has been registered").
            // The meter-count gauge is a MeterBinder (registryMeterCountBinder), which runs last.

            // Safety cap: deny new meters beyond threshold to prevent OOM from
            // unbounded cardinality growth (Kepler #2085, Coroot #195/#175)
            registry.config().meterFilter(object : MeterFilter {
                private val maxMeters = 50_000
                private var warned = false
                override fun accept(id: io.micrometer.core.instrument.Meter.Id): io.micrometer.core.instrument.config.MeterFilterReply {
                    if (registry.meters.size >= maxMeters) {
                        if (!warned) {
                            log.warn("Meter registry reached safety cap ({} meters). New meters will be denied. " +
                                "Consider reducing cardinality or switching to a less verbose profile.", maxMeters)
                            warned = true
                        }
                        return io.micrometer.core.instrument.config.MeterFilterReply.DENY
                    }
                    return io.micrometer.core.instrument.config.MeterFilterReply.NEUTRAL
                }
            })
        }
    }

    /** Self-monitoring: total meter count, for cardinality observability. */
    @Bean
    fun registryMeterCountBinder(): io.micrometer.core.instrument.binder.MeterBinder =
        io.micrometer.core.instrument.binder.MeterBinder { registry ->
            registry.gauge("kpod.registry.meters.total", registry) { it.meters.size.toDouble() }
        }

    @Bean
    fun kubernetesClient(): KubernetesClient = KubernetesClientBuilder().build()

    @Bean
    fun podWatcher(
        kubernetesClient: KubernetesClient, cgroupResolver: CgroupResolver, registry: MeterRegistry,
        pathResolver: org.springframework.beans.factory.ObjectProvider<com.internal.kpodmetrics.cgroup.CgroupPathResolver>
    ): PodWatcher {
        val watcher = PodWatcher(kubernetesClient, cgroupResolver, props, registry, pathResolver.ifAvailable)
        this.podWatcherInstance = watcher
        return watcher
    }

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun bpfBridge(): BpfBridge {
        BpfBridge.loadLibrary()
        return BpfBridge()
    }

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun bpfProgramManager(bridge: BpfBridge, config: ResolvedConfig, registry: MeterRegistry): BpfProgramManager {
        val manager = BpfProgramManager(bridge, props.bpf.programDir, config, registry)
        this.programManager = manager

        // Safety-net: JVM shutdown hook ensures BPF programs are detached even if
        // Spring's @PreDestroy doesn't run (e.g., SIGTERM during startup, OOM kill).
        // See: Coroot #290 — orphaned eBPF programs after SIGTERM
        Runtime.getRuntime().addShutdownHook(Thread({
            destroyBpfPrograms()
        }, "bpf-cleanup"))

        return manager
    }

    /**
     * Kernel log2 latency histograms, exported as native Prometheus histograms via the client
     * registry (Micrometer cannot ingest pre-bucketed data) and mirrored to OTLP as timers.
     */
    @Bean
    fun log2Histograms(
        prometheusRegistry: ObjectProvider<PrometheusRegistry>,
        otlpRegistry: ObjectProvider<OtlpMeterRegistry>
    ): Log2Histograms {
        val histograms = Log2Histograms(otlpRegistry.ifAvailable)
        prometheusRegistry.ifAvailable?.register(histograms)
            ?: log.warn("No Prometheus registry: BPF latency histograms will not be exposed on /actuator/prometheus")
        this.log2HistogramsInstance = histograms
        return histograms
    }

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun cpuSchedulingCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        histograms: Log2Histograms
    ) = CpuSchedulingCollector(bridge, manager, resolver, registry, config, props.nodeName, histograms)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun networkCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        histograms: Log2Histograms
    ) = NetworkCollector(bridge, manager, resolver, registry, config, props.nodeName, histograms)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun bpfMapStatsCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        registry: MeterRegistry
    ) = BpfMapStatsCollector(bridge, manager, registry)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun bpfOverheadCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        registry: MeterRegistry
    ) = BpfOverheadCollector(bridge, manager, registry)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun syscallCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        histograms: Log2Histograms
    ) = SyscallCollector(bridge, manager, resolver, registry, config, props.nodeName, histograms)

    // --- BCC-style tool collectors ---

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun biolatencyCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        histograms: Log2Histograms
    ) = BiolatencyCollector(bridge, manager, resolver, registry, config, props.nodeName, histograms)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun cachestatCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig
    ) = CachestatCollector(bridge, manager, resolver, registry, config, props.nodeName)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun tcpdropCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        topologyAggregator: java.util.Optional<TopologyAggregator>
    ) = TcpdropCollector(bridge, manager, resolver, registry, config, props.nodeName,
        topologyAggregator.orElse(null))

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun hardirqsCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig
    ) = HardirqsCollector(bridge, manager, resolver, registry, config, props.nodeName)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun softirqsCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig
    ) = SoftirqsCollector(bridge, manager, resolver, registry, config, props.nodeName)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun execsnoopCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig
    ) = ExecsnoopCollector(bridge, manager, resolver, registry, config, props.nodeName)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun dnsCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig
    ) = DnsCollector(bridge, manager, resolver, registry, config, props.nodeName)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun podIpResolver(kubernetesClient: KubernetesClient, registry: MeterRegistry) =
        // Start the informers now so they are synced before the first collection cycle; started
        // lazily, the first cycle's peers were unresolved and left stale empty-label series.
        PodIpResolver(kubernetesClient, registry = registry).also { it.refresh() }

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun tcpPeerCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        podIpResolver: PodIpResolver,
        topologyAggregator: Optional<TopologyAggregator>
    ) = TcpPeerCollector(bridge, manager, resolver, registry, config, props.nodeName, podIpResolver, topologyAggregator.orElse(null))

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun httpCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        podIpResolver: PodIpResolver,
        histograms: Log2Histograms
    ) = HttpCollector(bridge, manager, resolver, registry, config, props.nodeName, podIpResolver, histograms)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun redisCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        histograms: Log2Histograms
    ) = RedisCollector(bridge, manager, resolver, registry, config, props.nodeName, histograms = histograms)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun mysqlCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        histograms: Log2Histograms
    ) = MysqlCollector(bridge, manager, resolver, registry, config, props.nodeName, histograms = histograms)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun kafkaCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        histograms: Log2Histograms
    ) = KafkaCollector(bridge, manager, resolver, registry, config, props.nodeName, histograms = histograms)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun mongoCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        resolver: CgroupResolver,
        registry: MeterRegistry,
        config: ResolvedConfig,
        histograms: Log2Histograms
    ) = MongoCollector(bridge, manager, resolver, registry, config, props.nodeName, histograms = histograms)

    @Bean
    fun podProvider(podWatcher: PodWatcher): PodProvider {
        if (props.discovery.mode == "kubelet") {
            val provider = KubeletPodProvider(
                props.discovery.nodeIp,
                10250,
                props.discovery.kubeletPollInterval
            )
            this.kubeletPodProviderInstance = provider
            return provider
        }
        return podWatcher
    }

    @Bean
    fun podCgroupMapper(podProvider: PodProvider, resolver: CgroupPathResolver): PodCgroupMapper =
        PodCgroupMapper(
            podProvider, resolver, props.nodeName, props.filter.includeLabels,
            props.filter.scrubLabelValues.map { it.toRegex(RegexOption.IGNORE_CASE) }
        )

    // --- Cgroup-based collectors (conditionally created) ---

    @Bean
    fun diskIOCollector(reader: CgroupReader, registry: MeterRegistry, config: ResolvedConfig): DiskIOCollector? {
        if (!config.cgroup.diskIO) return null
        return DiskIOCollector(reader, registry)
    }

    @Bean
    fun interfaceNetworkCollector(reader: CgroupReader, registry: MeterRegistry, config: ResolvedConfig): InterfaceNetworkCollector? {
        if (!config.cgroup.interfaceNetwork) return null
        return InterfaceNetworkCollector(reader, props.cgroup.procRoot, registry)
    }

    @Bean
    fun filesystemCollector(reader: CgroupReader, registry: MeterRegistry, config: ResolvedConfig): FilesystemCollector? {
        if (!config.cgroup.filesystem) return null
        return FilesystemCollector(reader, props.cgroup.procRoot, registry)
    }

    @Bean
    fun memoryCgroupCollector(reader: CgroupReader, registry: MeterRegistry, config: ResolvedConfig): MemoryCgroupCollector? {
        if (!config.cgroup.memory) return null
        return MemoryCgroupCollector(reader, registry)
    }

    @Bean
    fun cpuCgroupCollector(reader: CgroupReader, registry: MeterRegistry, config: ResolvedConfig): CpuCgroupCollector? {
        if (!config.cgroup.cpu) return null
        return CpuCgroupCollector(reader, registry)
    }

    @Bean
    fun pressureCollector(reader: CgroupReader, registry: MeterRegistry, config: ResolvedConfig): PressureCollector? {
        if (!config.cgroup.pressure) return null
        return PressureCollector(reader, registry)
    }

    @Bean
    fun appTypeCollector(reader: CgroupReader, registry: MeterRegistry, config: ResolvedConfig): AppTypeCollector? {
        if (!config.cgroup.appType) return null
        return AppTypeCollector(reader, props.cgroup.procRoot, registry)
    }

    // --- Aggregated service ---

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun metricsCollectorService(
        cpuCollector: CpuSchedulingCollector,
        netCollector: NetworkCollector,
        syscallCollector: SyscallCollector,
        biolatencyCollector: BiolatencyCollector,
        cachestatCollector: CachestatCollector,
        tcpdropCollector: TcpdropCollector,
        hardirqsCollector: HardirqsCollector,
        softirqsCollector: SoftirqsCollector,
        execsnoopCollector: ExecsnoopCollector,
        dnsCollector: DnsCollector,
        tcpPeerCollector: TcpPeerCollector,
        httpCollector: HttpCollector,
        redisCollector: RedisCollector,
        mysqlCollector: MysqlCollector,
        kafkaCollector: KafkaCollector,
        mongoCollector: MongoCollector,
        diskIOCollector: Optional<DiskIOCollector>,
        ifaceNetCollector: Optional<InterfaceNetworkCollector>,
        fsCollector: Optional<FilesystemCollector>,
        memCollector: Optional<MemoryCgroupCollector>,
        cpuCgroupCollector: Optional<CpuCgroupCollector>,
        pressureCollector: Optional<PressureCollector>,
        appTypeCollector: Optional<AppTypeCollector>,
        podCgroupMapper: PodCgroupMapper,
        bridge: BpfBridge,
        manager: BpfProgramManager,
        cgroupResolver: CgroupResolver,
        bpfMapStatsCollector: BpfMapStatsCollector,
        bpfOverheadCollector: BpfOverheadCollector,
        registry: MeterRegistry,
        profilingPipeline: Optional<ProfilingPipeline>
    ): MetricsCollectorService {
        this.registryInstance = registry
        val service = MetricsCollectorService(
            cpuCollector, netCollector, syscallCollector,
            biolatencyCollector, cachestatCollector,
            tcpdropCollector, hardirqsCollector, softirqsCollector, execsnoopCollector, dnsCollector, tcpPeerCollector, httpCollector, redisCollector, mysqlCollector, kafkaCollector, mongoCollector,
            diskIOCollector.orElse(null),
            ifaceNetCollector.orElse(null),
            fsCollector.orElse(null),
            memCollector.orElse(null),
            podCgroupMapper,
            bridge,
            manager,
            cgroupResolver,
            bpfMapStatsCollector,
            bpfOverheadCollector,
            registry,
            props.collectionTimeout,
            props.collectors,
            props.collectorIntervals,
            props.pollInterval,
            props.startupJitter,
            profilingPipeline.orElse(null),
            cpuCgroupCollector.orElse(null),
            pressureCollector.orElse(null),
            appTypeCollector.orElse(null)
        )
        this.metricsCollectorServiceInstance = service
        return service
    }

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun bpfHealthIndicator(manager: BpfProgramManager) = BpfHealthIndicator(manager)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun collectionHealthIndicator(service: MetricsCollectorService) =
        CollectionHealthIndicator(service, props.pollInterval)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun collectorConfigHealthIndicator(service: MetricsCollectorService) =
        CollectorConfigHealthIndicator(service)

    @Bean
    fun discoveryHealthIndicator(podProvider: PodProvider) =
        DiscoveryHealthIndicator(podProvider)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun diagnosticsEndpoint(
        service: MetricsCollectorService,
        manager: Optional<BpfProgramManager>,
        config: ResolvedConfig,
        registry: MeterRegistry
    ) = DiagnosticsEndpoint(service, manager.orElse(null), config, registry)

    // --- Tracing ---

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun tracingConfigManager(bridge: BpfBridge, manager: BpfProgramManager): TracingConfigManager =
        TracingConfigManager(bridge, manager, props)

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun spanCollector(
        bridge: BpfBridge,
        manager: BpfProgramManager,
        cgroupResolver: CgroupResolver,
        tracingConfigManager: TracingConfigManager
    ): SpanCollector {
        val otlpEndpoint = if (props.tracing.otlpEndpoint.isNotBlank()) {
            props.tracing.otlpEndpoint
        } else if (props.otlp.endpoint.isNotBlank()) {
            props.otlp.endpoint.replace("/v1/metrics", "")
        } else {
            ""
        }
        return SpanCollector(bridge, manager, cgroupResolver, tracingConfigManager, props, otlpEndpoint)
    }

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun tracingEndpoint(tracingConfigManager: TracingConfigManager, spanCollector: SpanCollector): TracingEndpoint =
        TracingEndpoint(tracingConfigManager, spanCollector)

    // --- Service Topology ---

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun topologyAggregator(): TopologyAggregator? {
        if (!props.topology.enabled) return null
        val aggregator = TopologyAggregator(
            windowSize = props.topology.windowSize,
            maxExternalNodes = props.topology.maxExternalNodes
        )
        if (props.topology.demoData) {
            log.info("Loading topology demo data")
            aggregator.loadDemoData()
        }
        return aggregator
    }

    @Bean
    @ConditionalOnProperty("kpod.bpf.enabled", havingValue = "true", matchIfMissing = true)
    fun topologyEndpoint(topologyAggregator: Optional<TopologyAggregator>): TopologyEndpoint? {
        return topologyAggregator.map { TopologyEndpoint(it) }.orElse(null)
    }

    @EventListener(ContextRefreshedEvent::class)
    fun onStartup() {
        // Log cardinality estimate at startup
        val resolvedConfig = props.resolveProfile()
        CardinalityEstimator(resolvedConfig).estimateAndLog()

        // Emit kpod_config_info gauge (value=1) with configuration labels for debugging
        registryInstance?.let { reg ->
            val bpfVariant = programManager?.let {
                val btfPath = java.io.File("/sys/kernel/btf/vmlinux")
                if (btfPath.exists()) "core" else "legacy"
            } ?: "disabled"
            val kernelVersion = try {
                java.io.File("/proc/version").readText().split(" ").getOrElse(2) { "unknown" }
            } catch (_: Exception) { "unknown" }

            io.micrometer.core.instrument.Gauge.builder("kpod.config.info") { 1.0 }
                .tags(
                    "profile", props.profile,
                    "poll_interval_ms", props.pollInterval.toString(),
                    "bpf_variant", bpfVariant,
                    "kernel", kernelVersion,
                    "node", props.nodeName
                )
                .description("kpod-metrics configuration metadata")
                .register(reg)
        }

        programManager?.let {
            log.info("Loading BPF programs from {}", props.bpf.programDir)
            try {
                it.loadAll()
                log.info("BPF programs loaded successfully")

                // Configure DNS port filter
                val resolvedCfg = props.resolveProfile()
                if (resolvedCfg.syscall.enabled) {
                    // empty would track nothing: the BPF side filters on this list
                    it.configureTrackedSyscalls(resolvedCfg.syscall.trackedSyscalls.ifEmpty { com.internal.kpodmetrics.config.DEFAULT_TRACKED_SYSCALLS })
                }
                if (resolvedCfg.extended.dns) {
                    it.configureDnsPorts(resolvedCfg.extended.dnsPorts)
                }
                if (resolvedCfg.extended.http) {
                    it.configureHttpPorts(resolvedCfg.extended.httpPorts)
                }
                if (resolvedCfg.extended.redis) {
                    it.configureRedisPorts(resolvedCfg.extended.redisPorts)
                }
                if (resolvedCfg.extended.mysql) {
                    it.configureMysqlPorts(resolvedCfg.extended.mysqlPorts)
                }
                if (resolvedCfg.extended.kafka) {
                    it.configureKafkaPorts(resolvedCfg.extended.kafkaPorts)
                }
                if (resolvedCfg.extended.mongo) {
                    it.configureMongoPorts(resolvedCfg.extended.mongoPorts)
                }

                if (props.profiling.enabled && props.profiling.cpu.enabled) {
                    try {
                        it.loadCpuProfile(props.profiling.cpu.frequency)
                    } catch (e: Exception) {
                        log.warn("CPU profiling BPF program failed to load: {}", e.message)
                    }
                }
            } catch (e: Exception) {
                log.warn("BPF program loading failed (kernel may not support tracing); cgroup collectors will still run: {}", e.message)
            }
        }
        podWatcherInstance?.let { watcher ->
            metricsCollectorServiceInstance?.let { service ->
                watcher.setOnPodDeletedCallback { cgroupId ->
                    service.cleanupCgroupEntries(cgroupId)
                }
                watcher.setOnPodRemovedCallback { podName, namespace ->
                    service.cleanupPodMetrics(podName, namespace)
                    log2HistogramsInstance?.removePod(podName, namespace)
                }
            }
            try {
                watcher.start()
            } catch (e: Exception) {
                log.warn("Failed to start PodWatcher (K8s API may be unavailable): {}", e.message)
            }
        }
        kubeletPodProviderInstance?.let {
            try {
                it.start()
            } catch (e: Exception) {
                log.warn("Failed to start KubeletPodProvider: {}", e.message)
            }
        }
    }

    @PreDestroy
    fun onShutdown() {
        podWatcherInstance?.stop()
        kubeletPodProviderInstance?.stop()
        metricsCollectorServiceInstance?.close()
        destroyBpfPrograms()
    }

    @Synchronized
    private fun destroyBpfPrograms() {
        if (bpfCleanedUp) return
        programManager?.let {
            log.info("Destroying BPF programs")
            it.destroyAll()
        }
        bpfCleanedUp = true
    }
}
