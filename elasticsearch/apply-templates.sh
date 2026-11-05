#!/usr/bin/env bash
set -e
ES=${ES_URL:-http://localhost:9200}
for t in logs-security logs-errors; do
  curl -s -X PUT "$ES/_index_template/$t" \
    -H 'Content-Type: application/json' \
    -d @"$(dirname "$0")/$t-template.json"
  echo
done