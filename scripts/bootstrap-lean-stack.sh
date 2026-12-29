#!/usr/bin/env bash
# Cyber Sentinel — Community lean stack (no XTM One / paid companion)
# Run on cyberVM as root from /opt/opencti
#
# What this starts:
#   OpenCTI + workers + OpenSearch + Redis + MinIO + RabbitMQ
#   Feeds: MITRE, OpenCTI datasets, AlienVault (if key), AbuseIPDB, VirusTotal
#   Elastic: intel → logs-ti_*  +  alert-sightings → OpenCTI
# Does NOT start: xtm-one, xtm-composer, elastic-incidents (FP loop)
#
# Usage:
#   cd /opt/opencti && bash scripts/bootstrap-lean-stack.sh
#   RESET_OS_DATA=1 bash scripts/bootstrap-lean-stack.sh   # wipe broken OpenSearch data

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
COMPOSE_OS=(docker compose -f docker-compose.opensearch.yml)
COMPOSE_MAIN=(docker compose -f docker-compose.yml)

echo "=== Lean stack bootstrap @ $ROOT ==="

# Stop / disable XTM paid companion
docker stop xtm-xtm-one-1 xtm-xtm-one-worker-1 xtm-xtm-composer-1 xtm-pgsql-xtm-one-1 xtm-rsa-key-generator-1 2>/dev/null || true
docker update --restart=no xtm-xtm-one-1 xtm-xtm-one-worker-1 xtm-xtm-composer-1 2>/dev/null || true

# Prefer intel tag matching platform (override if needed)
if grep -q '^ELASTIC_SECURITY_INTEL_TAG=' .env 2>/dev/null; then
  # keep existing unless still "latest" and you want pin — leave as-is
  true
else
  echo 'ELASTIC_SECURITY_INTEL_TAG=latest' >> .env
fi
grep -q '^ELASTIC_INTEL_NO_DEPENDENCIES=' .env 2>/dev/null \
  || echo 'ELASTIC_INTEL_NO_DEPENDENCIES=true' >> .env

# Optional: fix OpenSearch volume when nodes/0 is not a directory
if [[ "${RESET_OS_DATA:-0}" == "1" ]]; then
  echo "=== RESET OpenSearch data volume (xtm_esdata) ==="
  docker stop xtm-opensearch-1 xtm-opencti-1 xtm-worker-1 xtm-worker-2 xtm-worker-3 2>/dev/null || true
  docker run --rm -v xtm_esdata:/data alpine:3.20 sh -c '
    mkdir -p /data/_broken
    for x in indices node.lock nodes snapshot_cache _state; do
      [ -e "/data/$x" ] && mv "/data/$x" /data/_broken/ || true
    done
    ls -la /data
  '
fi

echo "=== Core (no --profile xtm) ==="
"${COMPOSE_OS[@]}" up -d redis minio rabbitmq opensearch
echo "Waiting for OpenSearch..."
for i in $(seq 1 60); do
  if docker exec xtm-opensearch-1 curl -sf http://localhost:9200 >/dev/null 2>&1; then
    echo "OpenSearch OK"
    break
  fi
  sleep 3
  [[ $i -eq 60 ]] && echo "WARN: OpenSearch not ready yet"
done

"${COMPOSE_OS[@]}" up -d --no-deps opencti
echo "Waiting for OpenCTI health..."
sleep 20
"${COMPOSE_OS[@]}" up -d --no-deps worker

echo "=== Breach knowledge (HIBP catalog + VCDB) ==="
if [[ -d connectors/breach-knowledge ]]; then
  "${COMPOSE_OS[@]}" --profile breaches up -d --build --no-deps connector-breach-knowledge || true
else
  echo "WARN: connectors/breach-knowledge missing"
fi

echo "=== Sanctions knowledge (OFAC + UN + EU) ==="
if [[ -d connectors/sanctions-knowledge ]]; then
  "${COMPOSE_OS[@]}" --profile sanctions up -d --build --no-deps connector-sanctions-knowledge || true
else
  echo "WARN: connectors/sanctions-knowledge missing"
fi

# Built-in connectors already in opensearch compose (mitre, opencti datasets, …)
# AbuseIPDB / VT live in main compose (always-on when started)
echo "=== Threat feeds (AbuseIPDB + VirusTotal + AlienVault if present) ==="
"${COMPOSE_MAIN[@]}" up -d --no-deps connector-abuseipdb-ipblacklist connector-virustotal 2>/dev/null || true
docker start xtm-connector-abuseipdb-ipblacklist-1 xtm-connector-virustotal-1 xtm-connector-alienvault-1 \
  xtm-connector-mitre-1 xtm-connector-opencti-1 2>/dev/null || true

echo "=== Elastic intel (OpenCTI → logs-ti_*) ==="
# --no-deps avoids starting elasticsearch from main compose
"${COMPOSE_MAIN[@]}" --profile elastic up -d --no-deps connector-elastic-security-intel || true
NET=$(docker inspect xtm-opencti-1 -f '{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}' | head -1 || true)
if [[ -n "${NET:-}" ]]; then
  docker network connect "$NET" xtm-connector-elastic-security-intel-1 2>/dev/null || true
fi

echo "=== Elastic sightings (alerts → OpenCTI) — needs build once ==="
if [[ -d connectors/elastic-alert-sightings ]]; then
  "${COMPOSE_MAIN[@]}" --profile elastic-sightings up -d --build --no-deps connector-elastic-alert-sightings || true
  [[ -n "${NET:-}" ]] && docker network connect "$NET" xtm-connector-elastic-alert-sightings-1 2>/dev/null || true
else
  echo "WARN: connectors/elastic-alert-sightings missing — scp from Desktop project"
fi

# Do NOT start elastic-incidents (Incident FP loop)
docker stop xtm-connector-elastic-security-incidents-1 2>/dev/null || true
docker update --restart=no xtm-connector-elastic-security-incidents-1 2>/dev/null || true

echo
echo "=== Status ==="
docker ps --filter name=xtm-opencti --filter name=xtm-opensearch --filter name=xtm-worker \
  --filter name=elastic-security-intel --filter name=elastic-alert-sightings \
  --filter name=virustotal --filter name=abuseipdb \
  --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' || true
curl -s -o /dev/null -w 'UI http://127.0.0.1:9080 → %{http_code}\n' --connect-timeout 5 http://127.0.0.1:9080/ || true

cat <<'EOF'

Next (manual):
  1) OpenCTI → Data → Streams: Indicator-only + score filter; put ID in CONNECTOR_ELASTIC_LIVE_STREAM_ID
  2) Kibana Indicator Match: destination.ip↔threat.indicator.ip AND threat.indicator.domain↔dns.question.name
  3) Telegram: set TELEGRAM_* in .env → python3 scripts/setup_telegram_notifier.py
     → pm2 start scripts/ecosystem.config.cjs
  4) Docs: LEAN-STACK.md

EOF
