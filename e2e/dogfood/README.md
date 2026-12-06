# Dogfood harness

Runs kpod-metrics against workloads with known ground truth on a real cluster and checks the
exported metrics. `minikube`/`kind` hide the host cgroup tree (Docker-in-Docker), so use a real
node — e.g. a colima VM with k3s (`colima start --kubernetes`).

```bash
# Monitoring stack + kpod-metrics (comprehensive profile exercises every BPF program)
helm upgrade --install kps prometheus-community/kube-prometheus-stack -n monitoring --create-namespace \
  --set prometheus.prometheusSpec.serviceMonitorSelectorNilUsesHelmValues=false \
  --set prometheus.prometheusSpec.ruleSelectorNilUsesHelmValues=false
helm upgrade --install kpod helm/kpod-metrics -n kpod-system --create-namespace \
  --set config.profile=comprehensive --set serviceMonitor.enabled=true --set prometheusRule.enabled=true
# If the API server endpoint is not on 443/6443:
#   --set networkPolicy.apiServerPorts='{443,<port>}'   (kubectl get endpointslices -l kubernetes.io/service-name=kubernetes)

kubectl apply -f e2e/dogfood/workloads.yaml
# wait ~3 collection cycles, then:
e2e/dogfood/verify.sh
```

| Workload | Ground truth | Signal checked |
|---|---|---|
| `cpu-throttled` | 2 spinners under a 100m quota | throttled periods > 50% |
| `cpu-hog` | 12 spinners, no network | run-queue data; **no** TCP metrics (attribution) |
| `mem-pressure` | ~100 MiB of a 128 MiB limit | memory, syscall (filter populated) |
| `disk-writer` | 4 × O_DIRECT writers, in place | disk IO latency |
| `web` / `client` | HTTP with 150 ms netem on client egress, 25% `/fail` → 503 | TCP RTT > 67 ms (old ceiling), peer RTT ≈ 150 ms, bounded peer cardinality, HTTP 200/503 matched on both sides |
| `lossy` | curl to `web` with 10% netem loss | `kpod_net_tcp_drops_total` on `lossy` only — **none** on the CPU-only pods (tcpdrop attribution) |
| `mysql` / `mysql-client` | `mysql` CLI, alternating SELECT / INSERT, every 4th statement on a missing table (1146) | client = server counts per `stmt_type`, errors, INSERT `_count` = INSERTs (multi-packet result sets matched) |
| `mongo` / `mongo-client` | `mongosh`, every 3rd command unknown | client = server counts, `cmd_failure` errors |
| `kafka` / `kafka-client` | KRaft broker, console producer | client = server Produce counts, no errors (version-aware error offsets) |
| `kafka-consumer` | consumer group, leaves and rejoins every ~60 s | client = server Fetch/Heartbeat/OffsetCommit/JoinGroup, JoinGroup `MEMBER_ID_REQUIRED` (79) on both sides, **no** phantom requests (responses matched by correlation id and socket role) |

On Ubuntu/Debian nodes with `kernel.perf_event_paranoid` > 2 the non-privileged chart cannot attach
kprobes/tracepoints; the agent logs the fix (`sysctl kernel.perf_event_paranoid=2` or
`securityContext.privileged=true`).

`kpod_bpf_map_entries`/`capacity` are read from the kernel (`program`, `map` labels) and checked for
the `net` program's maps.
