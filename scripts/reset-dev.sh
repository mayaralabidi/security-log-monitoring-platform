#!/usr/bin/env bash
# Dev only: wipe test data (Elasticsearch indices, upload records, anomalies, staged and ingested files).
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
for i in $(curl -s "localhost:9200/_cat/indices/logs-*?h=index"); do curl -s -X DELETE "localhost:9200/$i" >/dev/null; done
docker compose exec -T mongodb mongosh -u "$MONGO_USER" -p "$MONGO_PASSWORD" --authenticationDatabase admin --quiet \
  --eval 'const d = db.getSiblingDB("logs_platform"); d.uploads.deleteMany({}); d.anomalies.deleteMany({})' >/dev/null
rm -f shared/staging/*__* shared/ingest/*__* shared/meta/*.json
echo "dev data cleared"
