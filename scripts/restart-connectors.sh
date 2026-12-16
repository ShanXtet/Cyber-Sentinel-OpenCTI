#!/usr/bin/env bash
# Bring OpenCTI connectors back after the platform was recreated / data reset.
# Run on cyberVM from the project root:
#   cd /opt/Cyber-Sentinel-OpenCTI && bash scripts/restart-connectors.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

env_get() { grep -E "^$1=" .env 2>/dev/null | head -1 | cut -d= -f2-; }

PORT="$(env_get OPENCTI_PORT)"; PORT="${PORT:-9080}"
TOKEN="$(env_get OPENCTI_ADMIN_TOKEN)"
API="http://127.0.0.1:${PORT}/graphql"

echo "=== 1) Wait for OpenCTI health ==="
for i in $(seq 1 60); do
  st=$(docker inspect -f '{{.State.Health.Status}}' xtm-opencti-1 2>/dev/null || echo missing)
  [[ "$st" == "healthy" ]] && { echo "OpenCTI healthy"; break; }
  echo "  ($i/60) opencti: $st"
  sleep 5
done

# Never start: Incident FP loop, deprecated connector, paid companion
SKIP_RE='xtm-connector-elastic-security-incidents-1|xtm-connector-elastic-1$|xtm-xtm-'

echo
echo "=== 2) Restart connectors (skip incidents / deprecated / XTM) ==="
mapfile -t NAMES < <(docker ps -a --format '{{.Names}}' | grep '^xtm-connector-' | grep -Ev "$SKIP_RE" | sort)
for n in "${NAMES[@]}"; do
  state=$(docker inspect -f '{{.State.Status}}' "$n" 2>/dev/null)
  if [[ "$state" == "running" || "$state" == "restarting" ]]; then
    docker restart "$n" >/dev/null && echo "restarted  $n"
  else
    docker start "$n" >/dev/null && echo "started    $n"
  fi
done
docker stop xtm-connector-elastic-security-incidents-1 >/dev/null 2>&1 || true
docker update --restart=no xtm-connector-elastic-security-incidents-1 >/dev/null 2>&1 || true

echo
echo "=== 3) Elastic intel: live stream must exist ==="
STREAM_ID="$(env_get CONNECTOR_ELASTIC_LIVE_STREAM_ID)"
echo "CONNECTOR_ELASTIC_LIVE_STREAM_ID=${STREAM_ID:-<empty>}"
if [[ -n "$TOKEN" ]] && command -v python3 >/dev/null 2>&1; then
  curl -s "$API" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d '{"query":"{ streamCollections(first: 50) { edges { node { id name stream_live } } } }"}' \
  | STREAM_ID="$STREAM_ID" python3 -c '
import json, os, sys
try:
    data = json.load(sys.stdin)
except Exception as e:
    print("  could not read streams:", e); raise SystemExit
edges = (((data.get("data") or {}).get("streamCollections") or {}).get("edges")) or []
ids = [e["node"]["id"] for e in edges]
for e in edges:
    n = e["node"]
    print("  stream:", n["id"], n["name"], "live" if n.get("stream_live") else "")
sid = os.environ.get("STREAM_ID", "")
if not edges:
    print("  NO streams exist -> create one in UI (Data > Data sharing > Live streams), then set the ID in .env")
elif sid and sid not in ids:
    print("  .env stream ID NOT FOUND (stream was lost with the data reset) -> use an ID above")
elif sid:
    print("  stream ID OK")
'
else
  echo "  (skipped: no token or python3)"
fi

echo
echo "=== 4) Wait, then connector status ==="
sleep 45
docker ps -a --filter name=xtm-connector- --format 'table {{.Names}}\t{{.Status}}'

echo
echo "=== 5) Connectors registered in OpenCTI ==="
if [[ -n "$TOKEN" ]] && command -v python3 >/dev/null 2>&1; then
  curl -s "$API" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d '{"query":"{ connectors { name active connector_type } }"}' \
  | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception as e:
    print("  could not read connectors:", e); raise SystemExit
rows = (data.get("data") or {}).get("connectors") or []
for c in sorted(rows, key=lambda r: r["name"]):
    print(("  active   " if c.get("active") else "  inactive ") + c["name"] + "  [" + str(c.get("connector_type")) + "]")
print("  total:", len(rows))
'
fi

echo
echo "=== 6) Recent errors per connector ==="
for n in "${NAMES[@]}"; do
  err=$(docker logs --tail 40 "$n" 2>&1 | grep -iE 'error|exception|unauthorized|401|403|refused|not found' | tail -2)
  [[ -n "$err" ]] && { echo "--- $n"; echo "$err"; }
done
echo
echo "Done."
