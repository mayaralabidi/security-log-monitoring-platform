#!/usr/bin/env bash
# Creates the topic of the streaming path. Safe to run several times.
# Usage: scripts/kafka-init.sh [--reset]   (--reset deletes the topic first: queued events are lost)
set -euo pipefail
cd "$(dirname "$0")/.."
KT="docker compose exec -T kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka:9092"
if [ "${1:-}" = "--reset" ]; then
  $KT --delete --topic logs.raw 2>/dev/null || true
  sleep 3
fi
for i in 1 2 3 4 5; do
  if $KT --create --if-not-exists --topic logs.raw --partitions 3 --replication-factor 1; then break; fi
  sleep 3
done
$KT --describe --topic logs.raw | head -4
