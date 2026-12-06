# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- CPU cgroup collector (`cpuCgroup`): `kpod.cpu.usage.seconds`, `kpod.cpu.throttled.seconds`, `kpod.cpu.throttled.periods`, `kpod.cpu.periods`, `kpod.cpu.limit.cores` (cgroup v1 + v2)
- PSI collector (`pressure`): `kpod.pressure.stall.seconds{resource,kind}` from `cpu/memory/io.pressure` (cgroup v2)
- Application detection (`appType`): `kpod.container.application{application}` from process command lines
- Memory: `kpod.mem.cgroup.rss.bytes` and `kpod.mem.cgroup.limit.bytes`
- Alerts: `KpodCpuThrottled`, `KpodMemoryNearLimit`, `KpodResourceStall`
- `kpod-mcp`: MCP server so AI assistants (Claude Code, Claude Desktop, Cursor, ...) can query and diagnose kpod-metrics data — overview, pod report with trends, top-N, dependency graph (Mermaid), PromQL, agent health, plus `diagnose_pod` / `cluster_health` / `rightsize` prompts. Also usable as a terminal CLI.

### Fixed
- **Dogfooding on a real cluster (k3s, kernel 6.8, cgroup v2) found that BPF metrics never reached pods.** Fixed, each with a regression test and a check in `e2e/dogfood/verify.sh`:
  - Cgroup IDs were resolved from namespace-relative `/proc/<pid>/cgroup` paths under the agent's own `/sys/fs/cgroup`, so with a private cgroup namespace (containerd/Docker default on cgroup v2) **no container was registered** ("0 containers registered") and every BPF metric was dropped. Now resolved from the host cgroup tree (`kpod.cgroup.root`), with a warning when nothing resolves.
  - The JNI batch drain passed a NULL `out_batch`, which the kernel rejects with EFAULT for hash maps; the error was returned as "empty", so **maps were never drained**. Now uses a resume token, loops until ENOENT, and raises on errors.
  - The syscall program filters on `trk_syscalls`, which userspace never populated: syscall metrics were always empty. Now configured at startup (per-architecture numbers; `epoll_wait` maps to `epoll_pwait` on arm64).
  - TCP RTT, retransmits and state changes (softirq context) were attributed to whatever task was interrupted, e.g. CPU-bound pods with no network traffic. They are now attributed to the socket owner recorded in process context (4-tuple owner map); unknown flows are skipped.
  - TCP peer metrics: `remote_ip` was read from the sockaddr's family/port bytes, `remote_port` was the client's ephemeral port on the server side (one series per connection — unbounded cardinality), RTT was inflated 8x, and attribution had the same softirq problem.
  - `http` failed to compile (span_event layout drift + BPF stack overflow) and the build silently shipped without it; the build now fails if a program compiles in neither CO-RE nor legacy mode. Redis/MySQL/Kafka/Mongo emitted 40-byte span records decoded as 104.
- **HTTP status codes were never recorded** (every request `status_code="0"`, no latency): the L7 programs clamped the read length to `MAX_PAYLOAD` and then masked it with `MAX_PAYLOAD - 1`, so any payload of at least 128 bytes (HTTP) / 64 bytes (Redis, MySQL, Kafka, Mongo) — i.e. real response headers — was read as 0 bytes. All five recv paths also re-read the iovec from an already-advanced `msg_iter` at kretprobe and kept its entry state in a per-CPU slot that a sleeping `recv` could lose; they now capture the buffer at entry, keyed by thread. Dogfood: HTTP 56×200 + 18×503 of 74 requests matched on both client and server (was 0), client latency 150 ms on a 150 ms path; Redis 25 SET + 12 GET (200-byte replies) + 12 LPUSH with 12 `WRONGTYPE`, identical on client and server.
- **L7 request latency had no percentiles and a wrong `_count`**: the HTTP/Redis/MySQL/Kafka/Mongo collectors recorded one per-cycle *mean* into a Micrometer summary, so `kpod_<proto>_request_duration_seconds_count` counted collection cycles (1 next to 49 Redis requests) and the kernel histogram was discarded; the BPF side also bucketed raw nanoseconds, clamping at 67 ms. They are now exported as real histograms (`_bucket{le}`, x4 edges 4 µs .. 17 s, same name, `_count` = requests) with `kpod:<proto>_request_latency:p50/p90/p99` recording rules; the kpod-mcp `<proto>_latency` signals are now p99. Dogfood: Redis GET `_count` 49 of 49 requests; HTTP client on a 150 ms path: 40 of 40 requests above the old 67 ms clamp, p50 168 ms.
- **Dogfooding MySQL, MongoDB and Kafka** (new `e2e/dogfood` workloads) found:
  - All five L7 recv kretprobes read `tcp_recvmsg`'s `int` return as `long`, so `-EAGAIN` became 4294967285 and a non-blocking read that returned nothing re-parsed the previous buffer — phantom requests/responses on every keep-alive connection.
  - MySQL, MongoDB and Kafka servers read a protocol header (4 / 16 / 4 bytes) and the body in separate `recv` calls; the programs only parsed single reads, so **no server-side series existed**. Headers are now stashed per socket and joined with the next read.
  - MySQL: statements sent with `CLIENT_QUERY_ATTRIBUTES` (MySQL 8 clients) were all `stmt_type="OTHER"`; result sets (column-count first packet) were not recognised as replies, so SELECT latency was attributed to the next statement.
  - Kafka: error codes were read at a fixed offset for every API, so 100% of responses were errors (`error_code=28519` — bytes of a topic name). The offset now depends on API key, version and flexible header; APIs without a top-level error code report none.
  - Kafka responses whose correlation_id was < 32 also parse as Produce requests (`api_key` 0, `api_version` = id), and every buffer was tried as a request first: each new connection's first ~31 responses became phantom Produce requests "sent" by the broker and were lost as responses (JoinGroup `MEMBER_ID_REQUIRED` never seen); Fetch continuation reads became Produce requests "received" by consumers. Responses are now matched by correlation id, and the socket's role (Kafka port remote = client, local = server) decides which parser applies.
  - HTTP: the request event (`status_code="0"`) and the response were both counted in `kpod_http_requests_total`, doubling RPS and halving the 5xx ratio. Requests seen are now `kpod_http_requests_started_total` (no `status_code`).
- **`tcpdrop` blamed the interrupted task**: `kfree_skb` runs in softirq, so drops were attributed to whatever pod was on the CPU (CPU-only pods showed drops). Now attributed to the dropped skb's socket cgroup, TCP full sockets only, and socket-teardown queue purges (`SKB_DROP_REASON_QUEUE_PURGE`, resolved per kernel via CO-RE) are no longer counted as drops.
- **BPF map self-monitoring was fiction**: the `*_stats` maps behind `kpod_bpf_map_entries` were never written by any program (removed). Entries and capacity now come from the kernel for every hash/LRU map, labelled `program` and `map`; `kpod_bpf_map_update_errors_total` and `KpodBpfMapUpdateErrors` were removed.
- **Agent stability:** the JVM sized its heap from host RAM when the runtime shares the host cgroup namespace and was OOMKilled within minutes; it is now sized from the container limit (downward API), with heap at 45% because BPF map memory is charged to the container. The JVM now runs as PID 1 (`exec`) and receives SIGTERM.
- **Pod labels:** pods with different subsets of `includeLabels` produced different tag keys and Micrometer silently rejected their meters; every included key is now always present (empty when absent).
- **Kubernetes API:** peer IP resolution re-LISTed all pods and Services every cycle from every node (and blocked the collection cycle on API errors); now watch-based informers. Added `services` to the ClusterRole. `networkPolicy.apiServerPorts` makes the API server endpoint port configurable (non-443/6443 API servers were blocked, so discovery failed silently).
- **Self-monitoring:** `kpod_discovery_pods` (NaN), `kpod_bpf_map_entries`/`capacity` (never updated) and `kpod_bpf_map_update_errors_total` (re-added cumulative values) fixed; dashboards and alerts used a non-existent `map_name` label. Spring Boot no longer auto-exports OTLP to localhost:4318 when `otlp.enabled=false`. Fixed MeterFilters being configured after meters were registered.
- **Alerts:** new `KpodNoPodsDiscovered` and `KpodBpfProgramsFailed`; BPF attach "Permission denied" now logs an actionable diagnosis (Ubuntu/Debian `kernel.perf_event_paranoid` > 2 requires CAP_SYS_ADMIN). `KpodHighSyscallErrorRate` fired on nearly every pod (EAGAIN etc.); it now excludes syscalls whose errors are normal flow control, is per syscall, and is severity info.
- **Latency percentiles**: runqueue, TCP RTT, syscall and disk IO latency are now real Prometheus histograms built from the kernel's per-event log2 buckets (previously one aggregate sample per 30 s cycle and no `_bucket` series). The `kpod:*:p50/p90/p99` recording rules, `KpodHighRunqueueLatency` and the dashboard percentile panels now return data. `_count`/`_sum` now count events/seconds instead of collection cycles; `_max` is no longer exported for these four. OTLP receives them as timers (count + total time).
- **67 ms latency ceiling**: kernel histogram slots are now computed on `ns >> 10`, so the 27 log2 slots span ~2 µs … ~68.7 s instead of 1 ns … 67 ms; slow disks, long run-queue waits and WAN RTTs no longer collapse into one "≥ 67 ms" bucket. Exported top edges: runqueue 4.3 s, TCP RTT 8.6 s, syscall and disk IO 34 s (above that: `+Inf` only). Requires kotlin-ebpf-dsl with `biolatency(slotShift)`.
- Recording rules, dashboards and the e2e test referenced summary series without the `_seconds` unit suffix (e.g. `kpod_cpu_runqueue_latency_count`), leaving the dashboard's namespace/pod/node variables, disk/IRQ latency panels and DNS checks empty
- `KpodHighRunqueueLatency` compared seconds against `100000000` (never fired); now `> 0.05`
- TCP peer RTT panel queried a non-existent bare series; now `rate(_sum)/rate(_count)`
- `kpod.disk.*` and `kpod.net.iface.*` counters re-added the kernel's cumulative totals every cycle, inflating values ~N-fold after N cycles. They now export the cumulative value directly (FunctionCounter).
- cgroup v1: memory (and new CPU) stats are read from the matching controller hierarchy instead of the blkio path the pod target resolves to
- Disk and interface meters are now removed when a pod is deleted
- ServiceMonitor: `honorLabels: true`, so Prometheus Operator no longer replaces kpod's `namespace`/`pod`/`container` labels with the DaemonSet pod's own (they were renamed to `exported_*`)

## [1.11.0] - 2026-03-07

### Added
- Grafana dashboard: p90 percentile lines for CPU runqueue, TCP RTT, syscall, and disk I/O latency panels
- Grafana dashboard: p50/p90 queries added to syscall latency and block I/O latency panels
- Helm `_helpers.tpl`: centralized label/selector templates replacing 13 hardcoded blocks
- `.github/CODEOWNERS`: automatic reviewer assignment
- Dependabot: docker ecosystem for base image update tracking

### Changed
- All dashboard latency panels now use pre-computed recording rules for efficient rendering
- Dockerfile: added root requirement comment and `AS runtime` stage alias

## [1.10.0] - 2026-03-07

### Added
- p90 recording rules for CPU runqueue latency, TCP RTT, syscall latency, and disk I/O latency (recording rules: 13 → 17)
- `KpodHighForkRate` alert: fork bomb detection (> 100 forks/s for 5m)
- `KpodHighExecRate` alert: abnormal process spawning (> 50 execs/s for 5m)
- Schema: `cpuProfile` and `bpfMapStats` collector entries in `values.schema.json`

### Fixed
- NOTES.txt and README: corrected stale PrometheusRule alert/recording rule counts
- README: updated image tag reference from 1.6.0 to 1.10.0
- E2E workflow: fixed label selector `app=kpod-metrics` → `app.kubernetes.io/name=kpod-metrics`
- E2E workflow: expanded metric validation from 3 to 9 metrics with health status check

## [1.9.0] - 2026-03-07

### Added
- Helm test: second container verifies `/actuator/prometheus` returns kpod metrics
- emptyDir `/tmp` volume (tmpfs, 64Mi) for JVM temporary files, enabling `readOnlyRootFilesystem`
- SECURITY.md: "Why Root Is Required" section, writable paths, optional network egress documentation
- Spring context tests: conditional bean verification for BPF, OTLP, and discovery health indicator (5 tests across 2 classes)
- CI: strict Helm lint, template dry-runs (default/OTLP/profiling/secrets), schema validation

### Changed
- CI `helm-lint` job upgraded from basic `helm lint` to `--strict` mode with 5 additional validation steps

## [1.8.0] - 2026-03-07

### Added
- Unit tests for `AnomalyEndpoint` (4 tests: delegation, defaults, sensitivity validation)
- Unit tests for `RecommendEndpoint` (8 tests: delegation, defaults, confidence clamping, time expression parsing, label validation)
- README: OTLP Secret support documentation with `existingSecret` example
- README: Analysis Endpoints section documenting `/actuator/kpodAnomaly` and `/actuator/kpodRecommend` with curl examples
- Troubleshooting guide: OTLP export, analysis endpoints, NetworkPolicy sections
- CONTRIBUTING.md: step for updating `values.schema.json` when modifying Helm values

### Changed
- README: updated test count (201 → 293), image tag (1.6.0 → 1.8.0)

## [1.7.0] - 2026-03-07

### Added
- OTLP Secret support: `otlp.existingSecret` references a K8s Secret for OTLP headers instead of plaintext ConfigMap
- Pyroscope Secret support: `profiling.pyroscope.existingSecret` references a Secret for auth tokens
- NetworkPolicy conditional egress: OTLP (4317/4318) and Pyroscope (4040) egress rules auto-added when features are enabled
- `values.schema.json` for Helm chart validation, IDE autocomplete, and `helm lint` enforcement
  - Validates profile enum, interval minimums, URI formats, and required fields

### Fixed
- `config.pollInterval` default mismatch: values.yaml now defaults to 30000ms (was 29000ms)

## [1.6.0] - 2026-03-01

### Added
- README: OTLP export documentation with full configuration example
- README: `kpod.collector.skipped.total` and `kpod.bpf.program.load.duration` in Self-Monitoring metrics table
- README: OTLP properties (`kpod.otlp.*`) in Key Properties table
- Grafana dashboard: Collector Skip Rate panel (time series, ID 104)
- Grafana dashboard: BPF Program Load Duration panel (stat, ID 105)
- PrometheusRule: `kpod:collector_skip_rate:5m` recording rule
- PrometheusRule: `KpodHighCollectorSkipRate` alert (> 10% skip rate for 10m)
- `kpod.initial-delay` exposed as `initialDelay` property in MetricsProperties

### Changed
- Fixed `poll-interval` default mismatch: `application.yml` now defaults to 30000ms (was 15000ms), matching MetricsProperties and Helm values
- README: updated test count (140 → 201), image tag (1.3.0 → 1.6.0), architecture diagram
- README: added MemoryCgroupCollector to architecture diagram
- README: updated PrometheusRule counts (17 alerts + 13 recording rules)
- Grafana dashboard synced between standalone and Helm copies (49 panels total)

## [1.5.0] - 2026-03-01

### Added
- `kpod.collector.skipped.total` counter — tracks interval-based collector skips per collector
- `kpod.bpf.program.load.duration` timer — measures BPF program load time per program
- `lastCollectorErrors` in DiagnosticsEndpoint — shows last error message per collector
- `enabledCollectorCount` in DiagnosticsEndpoint — runtime count of active collectors
- Helm probe customization: `probes.startup`, `probes.liveness`, `probes.readiness` in values.yaml
  - Configurable `periodSeconds`, `failureThreshold`, `initialDelaySeconds`

### Changed
- `MetricsCollectorService` tracks last error per collector for diagnostics
- `BpfProgramManager.tryLoadProgram` records load duration via Micrometer timer
- DaemonSet template uses `{{ .Values.probes.* }}` instead of hardcoded probe intervals

## [1.4.0] - 2026-03-01

### Added
- OpenTelemetry/OTLP metrics export via `micrometer-registry-otlp`
  - Configurable via `kpod.otlp.enabled`, `kpod.otlp.endpoint`, `kpod.otlp.headers`, `kpod.otlp.step`
  - Push metrics to any OTLP-compatible collector alongside Prometheus scraping
- `CollectorConfigHealthIndicator`: health check reports DOWN when all collectors are disabled
  - `getEnabledCollectorCount()` on MetricsCollectorService for runtime inspection
- Enhanced Helm NOTES.txt: shows active profile, poll/timeout settings, conditional sections for
  ServiceMonitor, PrometheusRule, Grafana dashboard, and OTLP export
- Helm values: `otlp.enabled`, `otlp.endpoint`, `otlp.headers`, `otlp.step`

### Changed
- `BpfAutoConfiguration` conditionally creates `OtlpMeterRegistry` bean when `kpod.otlp.enabled=true`
- Helm ConfigMap renders OTLP configuration under `kpod.otlp` when enabled

## [1.3.0] - 2026-03-01

### Added
- Per-collector interval configuration (`kpod.collector-intervals.<name>`)
  - Heavy collectors (syscall, biolatency, hardirqs) can run at longer intervals
  - Default: all collectors run every cycle (backward compatible)
  - Tracks per-collector last-run timestamps; skips when interval hasn't elapsed
- PrometheusRule alerts: `KpodHighRestartRate` (> 3 restarts/15min) and `KpodPodCrashLooping` (> 5 restarts/30min)
- Helm DaemonSet: `affinity` and `topologySpreadConstraints` support
- README: comprehensive configuration reference (40+ properties documented)
- README: memory cgroup, pod lifecycle, and self-monitoring metric tables

### Changed
- `MetricsCollectorService` accepts `CollectorIntervals` for per-collector scheduling
- `BpfAutoConfiguration` passes `collectorIntervals` and `basePollInterval` to service
- Helm ConfigMap renders `collector-intervals` when configured
- README Prometheus Operator section updated to reflect 15 alert rules + 12 recording rules

## [1.2.0] - 2026-03-01

### Added
- Container restart tracking: `kpod.container.restarts` gauge per pod/container
  - Automatically updated from K8s container status `restartCount`
  - Cleaned up on pod deletion to prevent cardinality growth
- Grafana dashboard: Container Restarts panel in Process Activity row
- KubeletPodProvider now captures container restart counts

### Changed
- Dashboard histogram queries optimized to use precomputed recording rules
  - 6 queries replaced: runqueue latency p50/p99, TCP RTT p50/p99, syscall latency p99
  - Reduces Prometheus query load on large clusters
- Helm dashboard ConfigMap synced with standalone dashboard (fixes v1.1.0 panel gap)
- PodWatcher now accepts optional `MeterRegistry` for restart gauge registration

### Fixed
- Helm dashboards copy missing 5 panels added in v1.1.0 (interface errors/drops/packets, buffer dirty, fs available)

## [1.1.0] - 2026-03-01

### Added
- Service always created (decoupled from ServiceMonitor) — standalone Prometheus can now scrape without Operator
- DaemonSet `updateStrategy` with configurable `maxUnavailable` (default: 1) for controlled rollouts
- `extraEnv` support in Helm values for JVM tuning, proxy settings, etc.
- Grafana dashboard: Interface Errors, Interface Drops, Interface Packets panels (Network row)
- Grafana dashboard: Buffer Dirty Rate panel (Memory & Cache row)
- Grafana dashboard: Filesystem Available panel (Disk & Filesystem row)
- 12 Prometheus recording rules for precomputed aggregations (p50/p99 latencies, error ratios, rates)
- Chart.yaml metadata: home, sources, keywords, maintainers for chart discoverability

### Changed
- PrometheusRule now has two rule groups: `kpod-metrics.recording` and `kpod-metrics` (alerting)
- Helm chart version and appVersion bumped to 1.1.0

## [1.0.0] - 2026-03-01

### Added
- Spring graceful shutdown (`server.shutdown=graceful`, 30s timeout) for clean request draining
- `DiscoveryHealthIndicator`: readiness check that reports DOWN if no pods discovered after 60s grace period
- Initial collection delay (`kpod.initial-delay`, default 10s) to allow PodWatcher to discover pods before first cycle
- Collection overlap guard: skips cycle with warning if previous cycle is still running
- Helm test pod (`helm test`) for health endpoint validation
- Dockerfile `HEALTHCHECK` for non-Kubernetes environments

### Changed
- `MetricsCollectorService.collect()` uses `compareAndSet` for atomic overlap detection
- Helm ConfigMap includes graceful shutdown configuration
- `build.gradle.kts` version set to `1.0.0`

## [0.9.0] - 2026-03-01

### Added
- Pod label propagation to metrics: configurable `kpod.filter.include-labels` whitelist
  - Pod labels (e.g., `app=nginx`) appear as `label_app="nginx"` metric tags
  - Labels filtered at PodCgroupMapper level to control cardinality
- Metric staleness cleanup: Micrometer meters for deleted pods are automatically removed
  - Prevents cardinality growth from pod churn in long-running clusters
  - Cleans gauge stores in FilesystemCollector and MemoryCgroupCollector
- Label selector filtering: `kpod.filter.label-selector` now functional
  - Supports `key=value`, `key!=value`, and `key` (exists) selectors
  - Comma-separated for multiple terms (AND logic)
- `PodCgroupTarget.tags()` helper for consistent tag construction across cgroup collectors

### Changed
- `PodCgroupMapper` now accepts `includeLabels` to filter pod labels at discovery time
- `PodWatcher.shouldWatch()` now evaluates label selectors alongside namespace filters
- Cgroup collectors use `target.tags()` instead of manual tag construction
- Helm ConfigMap renders filter config (namespaces, excludeNamespaces, labelSelector, includeLabels)

## [0.8.0] - 2026-03-01

### Added
- Memory cgroup collector: `kpod.mem.cgroup.usage.bytes`, `kpod.mem.cgroup.peak.bytes`,
  `kpod.mem.cgroup.cache.bytes`, `kpod.mem.cgroup.swap.bytes` — supports cgroup v1 and v2
- Multi-cluster label injection via `kpod.cluster-name` — adds `cluster` common tag to all metrics
- `node` common tag automatically applied to all metrics via `MeterRegistryCustomizer`
- Grafana dashboard: Memory (Cgroup) row with usage, peak, cache, swap panels
- Grafana dashboard: Operational row with cgroup read error rate and collection timeout panels
- PrometheusRule alerts: `KpodCgroupReadErrors`, `KpodCollectionTimeouts`, `KpodMemoryPressure`

### Changed
- Helm values: added `config.clusterName` option
- Helm ConfigMap: renders `cluster-name` when set

## [0.7.0] - 2026-03-01

### Added
- Per-target error handling in cgroup collectors (DiskIO, InterfaceNetwork, Filesystem)
  - `kpod.cgroup.read.errors` counter per collector — one pod's failure no longer blocks others
- Graceful shutdown with drain timeout — waits for in-flight collection cycle to complete
- `/actuator/kpodDiagnostics` endpoint: uptime, collector states, BPF program status, profile summary
- Startup cardinality estimation with configurable warning threshold
  - Logs estimated metric series count per profile at boot
  - Warns if estimate exceeds 100k (configurable)

### Changed
- `MetricsCollectorService.close()` now drains in-flight cycles before shutting down executor
- Cgroup collector tests updated for error counter registration at construction

## [0.6.0] - 2026-03-01

### Added
- Collection cycle timeout (`kpod.collection-timeout`) with `kpod.collection.timeouts.total` counter
- Per-collector enable/disable overrides (`kpod.collectors.*`) on top of profiles
- E2E test CI workflow (`.github/workflows/e2e.yml`) with minikube, weekly schedule + manual dispatch

### Changed
- Collection cycle now wrapped in `withTimeoutOrNull` for bounded execution
- Helm ConfigMap template renders `collection-timeout` and `collectors` config
- Added `kotlin("test")` dependency for test assertions

## [0.5.0] - 2026-03-01

### Added
- Helm chart: `imagePullSecrets` support for private registries
- Helm chart: `priorityClassName` support for guaranteed scheduling
- Helm chart: `allowPrivilegeEscalation: false` and `drop: ALL` capabilities hardening
- Helm chart: optional `seccompProfile` configuration
- Helm chart: NetworkPolicy template (`networkPolicy.enabled`)
- Enhanced NOTES.txt with health check verification and feature status
- Troubleshooting guide (`docs/troubleshooting.md`)
- CONTRIBUTING.md with development setup and PR process
- SECURITY.md with security model and vulnerability reporting

## [0.4.0] - 2026-03-01

### Added
- Self-monitoring metrics for collection pipeline health:
  - `kpod.collection.cycle.duration` — timer for full collection cycle
  - `kpod.collector.duration` — timer per collector (tagged by collector name)
  - `kpod.collector.errors.total` — counter per collector for failure tracking
  - `kpod.discovery.pods.total` — gauge of discovered pods per cycle
  - `kpod.bpf.programs.loaded` / `kpod.bpf.programs.failed` — BPF program load status
- Custom Spring Boot health indicators for Kubernetes probes:
  - `BpfHealthIndicator` — reports DOWN when BPF programs fail to load
  - `CollectionHealthIndicator` — reports DOWN when collection is stale (3x poll interval)
- Per-program graceful BPF load failures (partial degradation instead of full failure)
- Grafana dashboard Row 10: Collection Health (7 panels)
- PrometheusRule alerts: KpodCollectorErrors, KpodNoBpfPrograms

## [0.3.0] - 2026-02-28

### Added
- Multi-arch Docker image builds (linux/amd64 + linux/arm64) via buildx
- Container image vulnerability scanning with Trivy (CRITICAL/HIGH)
- Automated release workflow triggered on version tag push
- Helm chart linting in CI pipeline

### Changed
- Dockerfile now auto-detects target architecture from buildx TARGETARCH
- Publish workflow uses docker/build-push-action with multi-platform support
- Trivy scan results uploaded to GitHub Security tab (SARIF format)

## [0.2.0] - 2026-02-28

### Added
- Grafana dashboard with 9 rows and 29 panels covering all kpod-metrics collectors
  - Auto-provisioned via Grafana sidecar ConfigMap (Helm-managed)
  - Standalone JSON available at `grafana/kpod-metrics-dashboard.json`
- Prometheus Operator integration (ServiceMonitor + PrometheusRule)
  - Headless Service for ServiceMonitor pod discovery
  - 8 production alerting rules (runqueue latency, TCP retransmits/drops, syscall errors, filesystem usage, BPF map capacity/errors, target down)
- BCC tool collectors: BiolatencyCollector, CachestatCollector, TcpdropCollector, HardirqsCollector, SoftirqsCollector, ExecsnoopCollector

### Fixed
- Dockerfile compatibility with legacy Docker builder (non-BuildKit)

## [0.1.0] - 2026-02-27

### Added
- Core eBPF collectors: CPU scheduling, network, memory, syscall
- Cgroup collectors: disk I/O, interface network, filesystem
- BPF map diagnostics collector
- Dual kernel support: CO-RE (5.2+ with BTF) and legacy (4.18-5.1)
- JNI bridge wrapping libbpf for BPF program lifecycle
- Kotlin DSL code generation for eBPF programs (via kotlin-ebpf-dsl)
- Spring Boot application with virtual threads and Micrometer/Prometheus export
- Pod discovery via K8s informer or Kubelet API
- Profile system: minimal, standard, comprehensive, custom
- Helm chart with DaemonSet, RBAC, ConfigMap, PDB
- Multi-stage Dockerfile (codegen, BPF compile, JNI build, app build, runtime)
- GitHub Actions CI/CD (unit tests, image publish)
- E2E and integration test scripts (minikube)
