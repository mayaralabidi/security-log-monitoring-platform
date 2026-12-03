#!/usr/bin/env bash
# Dev only: log in, then upload and confirm the three simulator files.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/dev-login.sh "${1:?usage: scripts/load-demo.sh <username>}"
for f in security_sim.csv security_sim.json security_sim.txt; do
  id=$(ac -F "file=@$HOME/test-files/$f" "$BASE/api/uploads" | python3 -c 'import sys,json;print(json.load(sys.stdin)["upload_id"])')
  ac -X POST -o /dev/null "$BASE/api/uploads/$id/confirm"
done
echo "demo data loaded"
