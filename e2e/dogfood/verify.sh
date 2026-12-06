#!/usr/bin/env bash
# verify.sh — checks kpod-metrics against the ground truth of e2e/dogfood/workloads.yaml.
#
# Needs a real (non-nested) cluster running kpod-metrics with the comprehensive profile and the
# dogfood workloads for at least ~3 collection cycles. Every check below is a regression test for
# a bug found while dogfooding; the comment names what it guards.
#
# Usage: e2e/dogfood/verify.sh [kpod-namespace]   (default: kpod-system)
set -uo pipefail
NS=${1:-kpod-system}
DOG=kpod-dogfood
fails=0
pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fails=$((fails + 1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }

POD=$(kubectl -n "$NS" get pod -l app.kubernetes.io/name=kpod-metrics -o jsonpath='{.items[0].metadata.name}')
[ -n "$POD" ] || { echo "no kpod-metrics pod in $NS"; exit 1; }
SCRAPE=$(mktemp); trap 'rm -f "$SCRAPE"' EXIT
kubectl get --raw "/api/v1/namespaces/$NS/pods/$POD:9090/proxy/actuator/prometheus" > "$SCRAPE"
val() { awk -v m="$1" '$0 ~ "^"m"[{ ]" {print $NF; exit}' "$SCRAPE"; }
has() { grep -qE "$1" "$SCRAPE"; }
count() { grep -cE "$1" "$SCRAPE"; }
# histogram_quantile over one pod's buckets (sums across other labels)
quantile() { # metric pod-prefix q
  python3 - "$SCRAPE" "$1" "$2" "$3" <<'PY'
import sys, re, collections
path, metric, pod, q = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
b = collections.Counter()
for l in open(path):
    m = re.match(rf'{metric}_bucket\{{(.*)\}} (\S+)', l)
    if m and re.search(rf'pod="{pod}', m[1]):
        le = re.search(r'le="([^"]+)"', m[1])[1]
        b[float('inf') if le == '+Inf' else float(le)] += float(m[2])
if not b: print('nan'); sys.exit()
e = sorted(b.items()); tot = e[-1][1]; r = q * tot; prev = (0.0, 0.0)
for le, c in e:
    if c >= r:
        if le == float('inf'): print(e[-2][0]); break
        lo, lc = prev; print(lo + (le - lo) * ((r - lc) / (c - lc) if c > lc else 0)); break
    prev = (le, c)
PY
}
gt() { python3 -c "import sys; sys.exit(0 if float('$1') > float('$2') else 1)" 2>/dev/null; }
lt() { python3 -c "import sys; sys.exit(0 if float('$1') < float('$2') else 1)" 2>/dev/null; }

echo "== agent health ($POD)"
check "no restarts (OOMKill: JVM sized from host RAM, heap+BPF maps over limit)" \
  '[ "$(kubectl -n "$NS" get pod "$POD" -o jsonpath="{.status.containerStatuses[0].restartCount}")" = 0 ]'
check "all BPF programs loaded (perf_event_paranoid, span_event layout, stack size)" '[ "$(val kpod_bpf_programs_failed)" = "0.0" ]'
check "pods discovered (NetworkPolicy API port, gauge on boxed Int)" 'gt "$(val kpod_discovery_pods)" 0'
check "no collection timeouts (API calls on the collection path)" '[ "$(val kpod_collection_timeouts_total)" = "0.0" ]'
check "peer resolver populated (informers, services RBAC)" 'gt "$(val kpod_peer_resolver_entries)" 0'

echo "== BPF data reaches pods (cgroup id resolution, batch drain out_batch)"
for m in kpod_cpu_context_switches_total kpod_cpu_runqueue_latency_seconds_bucket kpod_net_tcp_rtt_seconds_bucket \
         kpod_syscall_latency_seconds_bucket kpod_disk_io_latency_seconds_bucket; do
  check "$m has $DOG series" "has '^$m\\{.*namespace=\"$DOG\"'"
done
check "syscall filter populated (trk_syscalls was never written)" "has '^kpod_syscall_latency_seconds_count\\{.*pod=\"mem-pressure'"

echo "== attribution (softirq events used the interrupted task's cgroup)"
check "no TCP RTT on CPU-only pods" "! has '^kpod_net_tcp_rtt_seconds_count\\{.*pod=\"(cpu-hog|cpu-throttled)'"
check "no peer RTT on CPU-only pods" "! has '^kpod_net_tcp_peer_rtt_seconds_count\\{.*pod=\"(cpu-hog|cpu-throttled)'"
check "client has TCP RTT" "has '^kpod_net_tcp_rtt_seconds_count\\{.*pod=\"client'"

echo "== latency above the old 67 ms ceiling (150 ms netem on client egress)"
p=$(quantile kpod_net_tcp_rtt_seconds web 0.5);  check "web TCP RTT p50 > 100 ms (got ${p}s)" 'gt "$p" 0.1'
c=$(awk '/^kpod_net_tcp_peer_rtt_seconds_count\{.*pod="client.*remote_service="web"/ {s+=$NF} END {print s+0}' "$SCRAPE")
s=$(awk '/^kpod_net_tcp_peer_rtt_seconds_sum\{.*pod="client.*remote_service="web"/ {s+=$NF} END {print s+0}' "$SCRAPE")
m=$(python3 -c "print($s/$c if $c else 'nan')")
check "client->web peer RTT mean 120..300 ms, not 8x (got ${m}s)" 'gt "$m" 0.12 && lt "$m" 0.3'

echo "== cardinality bounded (remote_ip garbage + ephemeral remote_port)"
n=$(count "^kpod_net_tcp_peer_rtt_seconds_count\\{.*namespace=\"$DOG\"")
check "peer RTT series for $DOG < 20 (got $n)" '[ "$n" -lt 20 ]'
check "no peer series keyed by ephemeral server-side ports" \
  "! grep -E '^kpod_net_tcp_peer_connections_total\\{.*direction=\"server\"' \"$SCRAPE\" | grep -vq 'remote_port=\"0\"'"

echo "== HTTP status codes (payload clamp read 0 bytes; recv re-read an advanced iterator)"
started() { awk -v pod="$1" '$0 ~ "^kpod_http_requests_started_total\\{" && $0 ~ "pod=\""pod {s+=$NF} END {print s+0}' "$SCRAPE"; }
http() { awk -v pod="$1" -v st="$2" '$0 ~ "^kpod_http_requests_total\\{" && $0 ~ "pod=\""pod && $0 ~ "status_code=\""st"\"" {s+=$NF} END {print s+0}' "$SCRAPE"; }
for side in client web; do
  req=$(started "$side"); ok=$(http "$side" 200); err=$(http "$side" 503)
  check "$side: every request matched to a response ($ok+$err of $req)" '[ "$req" != 0 ] && gt "$(python3 -c "print(($ok+$err)/$req)")" 0.9'
  check "$side: request events not counted as responses" '! grep -qE "^kpod_http_requests_total\\{.*pod=\"$side.*status_code=\"0\"" "$SCRAPE"'
  check "$side: 503 share near the workload's 25% (got $err/$req)" 'gt "$(python3 -c "print($err/$req if $req else 0)")" 0.15 && lt "$(python3 -c "print($err/$req if $req else 1)")" 0.35'
done

echo "== Redis (persistent connection; 200-byte GET replies; every 4th command is -WRONGTYPE)"
rds() { awk -v pod="$1" -v pat="$2" '$0 ~ "^"pat"\\{" && $0 ~ "pod=\""pod {s+=$NF} END {print s+0}' "$SCRAPE"; }
for side in redis-client "redis-[0-9a-f]+-"; do
  all=$(rds "$side" kpod_redis_requests_total)
  lp=$(awk -v pod="$side" '/^kpod_redis_requests_total\{/ && $0 ~ "pod=\""pod && /command="LPUSH"/ {s+=$NF} END {print s+0}' "$SCRAPE")
  get=$(awk -v pod="$side" '/^kpod_redis_requests_total\{/ && $0 ~ "pod=\""pod && /command="GET"/ {s+=$NF} END {print s+0}' "$SCRAPE")
  wt=$(awk -v pod="$side" '/^kpod_redis_errors_total\{/ && $0 ~ "pod=\""pod && /error_type="WRONGTYPE"/ {s+=$NF} END {print s+0}' "$SCRAPE")
  check "$side: GET (200-byte reply) and LPUSH commands seen ($get, $lp of $all)" '[ "$get" != 0 ] && [ "$lp" != 0 ]'
  check "$side: every LPUSH answered -WRONGTYPE ($wt of $lp)" '[ "$lp" != 0 ] && gt "$(python3 -c "print($wt/$lp)")" 0.9'
done

# sum of a metric for pods matching a prefix regex, optionally filtered by one more label regex
psum() { awk -v pat="$1" -v pod="$2" -v extra="${3:-}" '$0 ~ "^"pat"\\{" && $0 ~ "pod=\""pod && (extra == "" || $0 ~ extra) {s+=$NF} END {print s+0}' "$SCRAPE"; }
# client and server counts within 10% of each other (they straddle a scrape at different points)
near() { [ "$1" != 0 ] && [ "$2" != 0 ] && lt "$(python3 -c "print(abs($1-$2)/max($1,$2))")" 0.1; }

echo "== MySQL (header/body in separate reads; query attributes; multi-packet result sets)"
for st in SELECT INSERT; do
  c=$(psum kpod_mysql_requests_total mysql-client "stmt_type=\"$st\""); s=$(psum kpod_mysql_requests_total "mysql-[0-9a-f]+-" "stmt_type=\"$st\"")
  check "MySQL $st seen on client and server alike ($c vs $s; server was 0, all OTHER)" 'near "$c" "$s"'
done
oth=$(psum kpod_mysql_requests_total mysql-client 'stmt_type="OTHER"'); all=$(psum kpod_mysql_requests_total mysql-client)
check "MySQL: few statements classified OTHER ($oth of $all)" '[ "$all" != 0 ] && lt "$(python3 -c "print($oth/$all)")" 0.1'
ic=$(psum kpod_mysql_request_duration_seconds_count mysql-client 'stmt_type="INSERT"'); ir=$(psum kpod_mysql_requests_total mysql-client 'stmt_type="INSERT"')
check "MySQL INSERT latency _count matches INSERTs ($ic of $ir; result sets were unmatched)" 'near "$ic" "$ir"'
for side in mysql-client "mysql-[0-9a-f]+-"; do
  e=$(psum kpod_mysql_errors_total "$side" 'error_code="1146"'); a=$(psum kpod_mysql_requests_total "$side")
  check "$side: ~1/4 of statements fail with 1146 ($e of $a)" '[ "$a" != 0 ] && gt "$(python3 -c "print($e/$a)")" 0.15 && lt "$(python3 -c "print($e/$a)")" 0.35'
done

echo "== MongoDB (16-byte header read first; every 3rd command unknown)"
c=$(psum kpod_mongo_requests_total mongo-client); s=$(psum kpod_mongo_requests_total "mongo-[0-9a-f]+-")
check "Mongo requests on client and server alike ($c vs $s; server was 0)" 'near "$c" "$s"'
ce=$(psum kpod_mongo_errors_total mongo-client); se=$(psum kpod_mongo_errors_total "mongo-[0-9a-f]+-")
check "Mongo command failures on both sides ($ce vs $se)" 'near "$ce" "$se"'

echo "== Kafka (4-byte size read first; version-aware error offsets; responses by correlation id)"
KB="kafka-[0-9a-f]+-"
c=$(psum kpod_kafka_requests_total kafka-client 'api_key="Produce"'); s=$(psum kpod_kafka_requests_total "$KB" 'api_key="Produce"')
check "Kafka Produce on client and server alike ($c vs $s; server was 0)" 'near "$c" "$s"'
for api in Fetch Heartbeat OffsetCommit JoinGroup; do
  c=$(psum kpod_kafka_requests_total kafka-consumer "api_key=\"$api\""); s=$(psum kpod_kafka_requests_total "$KB" "api_key=\"$api\"")
  check "Kafka consumer $api on client and server alike ($c vs $s)" 'near "$c" "$s"'
done
fc=$(psum kpod_kafka_request_duration_seconds_count kafka-consumer 'api_key="Fetch"'); fr=$(psum kpod_kafka_requests_total kafka-consumer 'api_key="Fetch"')
check "Kafka Fetch responses matched to requests ($fc of $fr)" 'near "$fc" "$fr"'
ph=$(psum kpod_kafka_requests_total kafka-consumer 'api_key="Produce"'); pb=$(psum kpod_kafka_requests_total "$KB" 'direction="client"')
check "no phantom requests: consumer receives none, broker sends none ($ph, $pb; were 6 and 62)" '[ "$ph" = 0 ] && [ "$pb" = 0 ]'
mc=$(psum kpod_kafka_errors_total kafka-consumer 'error_code="79"'); ms=$(psum kpod_kafka_errors_total "$KB" 'error_code="79"')
check "JoinGroup MEMBER_ID_REQUIRED (79) seen on both sides ($mc vs $ms; was lost)" '[ "$mc" != 0 ] && [ "$mc" = "$ms" ]'
ke=$(awk '/^kpod_kafka_errors_total\{/ && /pod="kafka/ && !/error_code="79"/ {s+=$NF} END {print s+0}' "$SCRAPE")
check "Kafka: no other errors on a healthy broker ($ke; was 100%, error_code=28519)" '[ "$ke" = 0 ]'

echo "== tcpdrop (softirq: was charged to whatever pod was on the CPU)"
d=$(psum kpod_net_tcp_drops_total lossy)
check "drops seen on the lossy pod ($d)" '[ "$d" != 0 ]'
for p in cpu-hog cpu-throttled mem-pressure; do
  check "no drops on network-idle $p (pod present)" 'has "pod=\"$p" && [ "$(psum kpod_net_tcp_drops_total "$p")" = 0 ]'
done

echo "== BPF map self-monitoring (the *_stats maps were never written: always 0)"
check "net program map entries exported" "has '^kpod_bpf_map_entries\\{.*map=\"sock_owner\".*program=\"net\"'"
check "capacity is the kernel's max_entries, not a constant" "[ \"\$(grep -E '^kpod_bpf_map_capacity\\{' \"\$SCRAPE\" | awk '{print \$NF}' | sort -u | wc -l)\" -gt 1 ]"

echo "== L7 latency histograms (were one per-cycle mean: _count = cycles, no buckets, 67 ms clamp)"
sumv() { awk -v pat="$1" '$0 ~ pat {s+=$NF} END {print s+0}' "$SCRAPE"; }
rq=$(sumv '^kpod_redis_requests_total\{.*command="GET".*pod="redis-client')
rc=$(sumv '^kpod_redis_request_duration_seconds_count\{.*command="GET".*pod="redis-client')
check "redis GET duration _count counts requests ($rc of $rq)" '[ "$rq" != 0 ] && gt "$(python3 -c "print($rc/$rq)")" 0.8'
hc=$(sumv '^kpod_http_request_duration_seconds_count\{.*pod="client-')
h67=$(sumv '^kpod_http_request_duration_seconds_bucket\{.*pod="client-.*le="0.067108864"')
h268=$(sumv '^kpod_http_request_duration_seconds_bucket\{.*pod="client-.*le="0.268435456"')
check "HTTP client (150 ms path): <10% at or below the old 67 ms clamp ($h67 of $hc)" '[ "$hc" != 0 ] && lt "$(python3 -c "print($h67/$hc)")" 0.1'
check "HTTP client: >90% within 268 ms ($h268 of $hc)" '[ "$hc" != 0 ] && gt "$(python3 -c "print($h268/$hc)")" 0.9'

echo "== cgroup signals"
t=$(awk '/^kpod_cpu_throttled_periods_total\{.*pod="cpu-throttled/ {print $NF; exit}' "$SCRAPE")
a=$(awk '/^kpod_cpu_periods_total\{.*pod="cpu-throttled/ {print $NF; exit}' "$SCRAPE")
check "cpu-throttled is throttled in >50% of periods" 'gt "$(python3 -c "print($t/$a if $a else 0)")" 0.5'
check "label tag keys consistent (meters were rejected per pod)" \
  '! kubectl -n "$NS" logs "$POD" | grep -q "Prometheus requires that all meters with the same name have the same set of tag keys"'

echo
if [ "$fails" -eq 0 ]; then echo "all checks passed"; else echo "$fails check(s) failed"; exit 1; fi
