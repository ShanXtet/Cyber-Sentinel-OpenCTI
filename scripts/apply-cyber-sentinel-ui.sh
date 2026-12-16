#!/usr/bin/env bash
# Cyber Sentinel UI: custom platform (no paid upsells) + theme/logos
# Run on cyberVM from the compose project root, e.g.:
#   cd /opt/Cyber-Sentinel-OpenCTI && bash scripts/apply-cyber-sentinel-ui.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

COMPOSE_OS=(docker compose -f docker-compose.opensearch.yml)

echo "=== Stop paid XTM companion containers (if any) ==="
docker stop xtm-xtm-one-1 xtm-xtm-one-worker-1 xtm-xtm-composer-1 \
  xtm-pgsql-xtm-one-1 xtm-rsa-key-generator-1 2>/dev/null || true
docker update --restart=no xtm-xtm-one-1 xtm-xtm-one-worker-1 xtm-xtm-composer-1 \
  xtm-pgsql-xtm-one-1 xtm-rsa-key-generator-1 2>/dev/null || true

if [[ ! -d platform-custom ]]; then
  echo "ERROR: platform-custom/ missing — sync from Desktop project"
  exit 1
fi
if [[ ! -f branding/cyber-sentinel-source.png ]]; then
  echo "ERROR: branding/cyber-sentinel-source.png missing"
  exit 1
fi

echo "=== Build cyber-sentinel/platform:custom ==="
"${COMPOSE_OS[@]}" build opencti

echo "=== Recreate OpenCTI on custom image ==="
"${COMPOSE_OS[@]}" up -d --no-deps --force-recreate opencti
echo "Waiting for OpenCTI health..."
for i in $(seq 1 40); do
  if curl -sf -o /dev/null "http://127.0.0.1:${OPENCTI_PORT:-9080}/" 2>/dev/null \
    || curl -sf -o /dev/null "http://127.0.0.1:8080/" 2>/dev/null; then
    code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${OPENCTI_PORT:-9080}/" || true)
    [[ "$code" == "200" || "$code" == "302" ]] && break
  fi
  sleep 3
done

# Ensure GraphQL URL for branding script
if ! grep -q '^OPENCTI_PUBLIC_URL=' .env 2>/dev/null; then
  host_guess=$(grep -E '^OPENCTI_HOST=' .env | cut -d= -f2- || echo 127.0.0.1)
  port_guess=$(grep -E '^OPENCTI_PORT=' .env | cut -d= -f2- || echo 9080)
  echo "OPENCTI_PUBLIC_URL=http://${host_guess}:${port_guess}" >> .env
  echo "Added OPENCTI_PUBLIC_URL to .env"
fi

echo "=== Apply Cyber Sentinel title + logos + theme ==="
if command -v python3 >/dev/null 2>&1; then
  pip3 install -q pillow 2>/dev/null || pip install -q pillow 2>/dev/null || true
  python3 scripts/apply_cyber_sentinel_branding.py
else
  echo "WARN: python3 missing — run branding from Windows against OPENCTI_PUBLIC_URL"
fi

echo
echo "Done. Hard-refresh browser (Ctrl+F5)."
echo "UI: check platform title = Cyber Sentinel, no Filigran Experience / Ask Ariane / EE chips."
