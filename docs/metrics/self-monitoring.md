# Self-Monitoring Metrics

kpod-metrics exports metrics about its own health and performance.

## Collection Metrics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `kpod.collection.cycle.duration` | Timer | — | Full collection cycle duration |
| `kpod.collector.duration` | Timer | `collector` | Per-collector execution time |
| `kpod.collector.errors.total` | Counter | `collector` | Per-collector failure count |
| `kpod.collector.skipped.total` | Counter | `collector` | Interval-based collector skips |
| `kpod.collection.timeouts.total` | Counter | — | Collection timeout count |
| `kpod.discovery.pods.total` | Gauge | — | Discovered pods per cycle |
| `kpod.cgroup.read.errors` | Counter | `collector` | Cgroup read failures |
| `kpod.bpf.program.load.duration` | Timer | `program` | BPF program load time at startup |

## BPF Map Diagnostics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `kpod.bpf.map.entries` | Gauge | `program`, `map` | Entries in a hash/LRU map, counted at the start of each cycle (before collectors drain), so it is the per-cycle peak |
| `kpod.bpf.map.capacity` | Gauge | `program`, `map` | The map's kernel `max_entries` |

Arrays, per-CPU arrays and ring buffers have no meaningful entry count and are not exported. Near
capacity, LRU maps evict the oldest entries (state maps lose in-flight requests/connections) and
plain hash maps drop new keys; `KpodBpfMapNearCapacity` fires at 80%.

## Health Endpoint

The `/actuator/health` endpoint reports component status:

```bash
curl http://localhost:9090/actuator/health | python3 -m json.tool
```

Components reported:

- `bpf` — BPF program load status (which programs loaded/failed)
- `diskSpace` — Available disk space
- `ping` — Basic liveness
