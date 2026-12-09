#!/usr/bin/env bash
# Gate tests of the streaming path (Kafka -> Logstash -> Elasticsearch). About 6 minutes:
# Logstash is stopped and restarted twice. Needs the stack running and simulator/.venv.
#   1 Delivery     N events produced = N events indexed
#   2 Resilience   Logstash down while events are produced: none lost after it restarts
#   3 Idempotence  the whole topic is replayed: no duplicates
#   4 Bad data     malformed messages go to logs-errors, good ones are still indexed
set -uo pipefail
cd "$(dirname "$0")/.."
PY=simulator/.venv/bin/python
[ -x "$PY" ] || { echo "simulator/.venv is missing"; exit 2; }
trap 'docker compose start logstash >/dev/null 2>&1' EXIT   # always leave the stack running
KC="docker compose exec -T kafka /opt/kafka/bin"
PASS=0; FAIL=0
ok()    { echo "PASS  $1"; PASS=$((PASS+1)); }
bad()   { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
info()  { echo "INFO  $1"; }
check() { if [ "$2" = "$3" ]; then ok "$1 (got $2)"; else bad "$1 (expected $3, got $2)"; fi; }
count() { curl -s "localhost:9200/$1/_count?q=source_format:stream" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("count",0))'; }
lag()   { $KC/kafka-consumer-groups.sh --bootstrap-server kafka:9092 --describe --group logstash-indexer 2>/dev/null \
          | awk '$2=="logs.raw" && $6 ~ /^[0-9]+$/ {s+=$6; n++} END{print (n==3 ? s : -1)}'; }
wait_for() { local t=$1; shift; local i; for ((i=0;i<t;i+=2)); do "$@" && return 0; sleep 2; done; return 1; }
reached() { [ "$(count "$1")" -ge "$2" ]; }
drained() { [ "$(lag)" = "0" ]; }
field()   { python3 -c 'import sys,json;print(json.loads(sys.stdin.read().split(" ",1)[1]).get(sys.argv[1],0))' "$1"; }
produce() { $PY simulator/stream.py --truth /dev/null --attack-every 0 "$@" 2>/dev/null | grep '^SUMMARY'; }
SEC='logs-security-*'

curl -sf localhost:9200 >/dev/null || { echo "Elasticsearch is not reachable"; exit 2; }
wait_for 120 drained || { echo "start state: consumer lag is not 0 (is Logstash running?)"; exit 2; }

echo "== 1. Delivery"
B=$(count "$SEC")
OUT=$(produce --count 300 --rate 100 --seed 21)
wait_for 60 reached "$SEC" $((B+300)); sleep 3
check "300 produced = 300 indexed" "$(( $(count "$SEC") - B ))" 300
curl -s "localhost:9200/$SEC/_search?q=source_format:stream&size=300&sort=@timestamp:desc&_source=@timestamp,event.ingested" | python3 -c '
import sys, json
from datetime import datetime
P = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
d = sorted(P(h["_source"]["event"]["ingested"]) - P(h["_source"]["@timestamp"]) for h in json.load(sys.stdin)["hits"]["hits"])
print("INFO  latency producer to Logstash (warm): n=%d p50=%.2fs p95=%.2fs max=%.2fs" % (len(d), d[len(d)//2], d[int(len(d)*0.95)-1], d[-1]))'

echo "== 2. Resilience: Logstash stopped while 500 events are produced"
B=$(count "$SEC")
docker compose stop logstash >/dev/null 2>&1
OUT=$(produce --count 500 --rate 200 --seed 22)
if echo "$OUT" | grep -q '"failed"'; then bad "producer reported failed deliveries"; else ok "all 500 delivered to Kafka while Logstash was down"; fi
sleep 5
check "nothing indexed while Logstash is down" "$(( $(count "$SEC") - B ))" 0
docker compose start logstash >/dev/null 2>&1
wait_for 300 reached "$SEC" $((B+500)); sleep 8
check "500 indexed after Logstash restarted (no loss, no duplicates)" "$(( $(count "$SEC") - B ))" 500

echo "== 3. Idempotence: the whole topic is replayed"
wait_for 120 drained
B=$(count "$SEC")
docker compose stop logstash >/dev/null 2>&1; sleep 15
if $KC/kafka-consumer-groups.sh --bootstrap-server kafka:9092 --group logstash-indexer --reset-offsets --to-earliest --topic logs.raw --execute >/dev/null 2>&1; then
  L=$(lag); if [ "$L" -gt 0 ]; then ok "offsets rewound, $L messages will be read again"; else bad "rewind had no effect (lag $L)"; fi
else bad "could not rewind the consumer offsets"; fi
docker compose start logstash >/dev/null 2>&1
sleep 20
wait_for 300 drained; sleep 8
check "replay added no duplicates" "$(( $(count "$SEC") - B ))" 0
info "duplicate writes logged by Logstash: $(docker compose logs --since 15m logstash 2>/dev/null | grep -c -i -E 'already exists|version_conflict|409')"

echo "== 4. Bad data"
G=$(count "$SEC"); E=$(count logs-errors)
OUT=$(produce --count 200 --rate 100 --bad-rate 0.15 --seed 23)
GOOD=$(echo "$OUT" | field good); BADN=$(echo "$OUT" | field bad)
wait_for 90 reached "$SEC" $((G+GOOD)); wait_for 60 reached logs-errors $((E+BADN)); sleep 4
check "good messages indexed" "$(( $(count "$SEC") - G ))" "$GOOD"
check "malformed messages in logs-errors" "$(( $(count logs-errors) - E ))" "$BADN"
for r in json_parse_failure missing_fields; do
  info "$r: $(curl -s "localhost:9200/logs-errors/_count?q=source_format:stream+AND+error_reason:$r" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("count",0))')"
done

echo; echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
