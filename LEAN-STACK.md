# Cyber Sentinel — Lean Community stack (no XTM / paid)

Goal: run OpenCTI **without** XTM One, XTM Composer, or paid companion services, and keep:

| Pipeline | Components |
|----------|------------|
| Threat feeds | VirusTotal, AbuseIPDB, AlienVault OTX, MITRE, OpenCTI datasets, breach knowledge (HIBP + VCDB), sanctions knowledge (OFAC + UN + EU) |
| Myanmar news → Telegram | Notifier + `myanmar_news_telegram_watcher.py` (PM2) |
| IOC → Elastic | `elastic-security-intel` → `logs-ti_*` |
| Elastic alert → OpenCTI | `elastic-alert-sightings` (Sightings, **not** Incidents) |

**Do not start** `elastic-security-incidents` (creates Incident FP loop).

---

## Compose files

```bash
cd /opt/opencti

# Community core (OpenSearch backend) — XTM is now --profile xtm only
docker compose -f docker-compose.opensearch.yml up -d

# Elastic profiles from main compose (same Docker network project name: xtm)
docker compose -f docker-compose.yml --profile elastic up -d --no-deps connector-elastic-security-intel
docker compose -f docker-compose.yml --profile elastic-sightings up -d --build --no-deps connector-elastic-alert-sightings
```

XTM paid stack (only if you have license):

```bash
docker compose -f docker-compose.opensearch.yml --profile xtm up -d
```

---

## One-shot bootstrap (server)

```bash
cd /opt/opencti

# If OpenSearch fails with: nodes/0: Not a directory
RESET_OS_DATA=1 bash scripts/bootstrap-lean-stack.sh

# Normal (data volume already healthy)
bash scripts/bootstrap-lean-stack.sh
```

Sync from Windows first (do **not** overwrite `.env`):

```powershell
cd C:\Users\shane\Desktop\docker
scp docker-compose.yml docker-compose.opensearch.yml rabbitmq.conf root@192.168.11.56:/opt/opencti/
scp -r connectors\elastic-alert-sightings scripts root@192.168.11.56:/opt/opencti/
scp LEAN-STACK.md root@192.168.11.56:/opt/opencti/
```

---

## OpenSearch broken volume

Error: `FileSystemException .../nodes/0: Not a directory`

```bash
docker stop xtm-opensearch-1 xtm-opencti-1
docker run --rm -v xtm_esdata:/data alpine:3.20 sh -c \
  'mkdir -p /data/_broken && mv /data/indices /data/node.lock /data/nodes /data/snapshot_cache /data/_state /data/_broken/ 2>/dev/null; ls -la /data'
docker compose -f docker-compose.opensearch.yml up -d opensearch
# wait healthy, then:
docker compose -f docker-compose.opensearch.yml up -d --no-deps opencti worker
```

Fresh OpenSearch = empty knowledge base → feeds refill Indicators/Observables.

---

## Live stream (IOC → Elastic)

1. OpenCTI → **Data → Streams** → create/edit stream  
   - Entity: **Indicator** only  
   - Score: e.g. `x_opencti_score >= 70`  
2. Put stream UUID in `.env`:

```env
CONNECTOR_ELASTIC_LIVE_STREAM_ID=<uuid>
ELASTIC_INTEL_NO_DEPENDENCIES=true
ELASTIC_SECURITY_API_KEY=<key with write on logs-ti_*>
ELASTICSEARCH_EXTERNAL_HOSTS=http://192.168.11.227:9200
```

3. Restart intel (attach to OpenCTI network if DNS fails):

```bash
docker compose -f docker-compose.yml --profile elastic up -d --no-deps --force-recreate connector-elastic-security-intel
NET=$(docker inspect xtm-opencti-1 -f '{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}' | head -1)
docker network connect "$NET" xtm-connector-elastic-security-intel-1 2>/dev/null || true
```

---

## Kibana Indicator Match

Index: `filebeat-*` × `logs-ti_custom_opencti.indicator` (or `logs-ti_*`)

| Threat field | Event field |
|--------------|-------------|
| `threat.indicator.ip` | `destination.ip` (and/or `source.ip`) |
| `threat.indicator.domain` | `dns.question.name` |

Rule name should contain `OpenCTI TI match` (sightings filter default).

---

## Elastic alerts → OpenCTI Sightings

```bash
docker compose -f docker-compose.yml --profile elastic-sightings up -d --build --no-deps connector-elastic-alert-sightings
```

Keep **Incidents** connector **stopped**.

---

## Myanmar news → Telegram

```env
TELEGRAM_BOT_TOKEN=...
TELEGRAM_CHAT_ID=...
OPENCTI_PUBLIC_URL=http://192.168.11.56:9080
```

```bash
python3 scripts/setup_telegram_notifier.py
python3 -u scripts/myanmar_news_telegram_watcher.py --test
pm2 start scripts/ecosystem.config.cjs
pm2 save
```

See [MYANMAR_TELEGRAM.md](./MYANMAR_TELEGRAM.md).

---

## Branding (Cyber Sentinel + no paid UI)

Sync + apply on server:

```powershell
# Windows
scp -r platform-custom branding scripts\apply_cyber_sentinel_branding.py scripts\apply-cyber-sentinel-ui.sh `
  root@192.168.11.56:/opt/Cyber-Sentinel-OpenCTI/
# also refresh compose if needed:
scp docker-compose.opensearch.yml root@192.168.11.56:/opt/Cyber-Sentinel-OpenCTI/
```

```bash
cd /opt/Cyber-Sentinel-OpenCTI
# stop leftover paid containers
docker stop xtm-xtm-one-1 xtm-xtm-composer-1 xtm-pgsql-xtm-one-1 2>/dev/null || true
sed -i 's/\r$//' scripts/apply-cyber-sentinel-ui.sh
bash scripts/apply-cyber-sentinel-ui.sh
```

Sets **platform title** `Cyber Sentinel`, griffin logos, navy/cyan theme, and rebuilds
`cyber-sentinel/platform:custom` (Filigran Experience / EE chips / Ask Ariane hidden).

---

## Breach knowledge

Public worldwide breach events → OpenCTI Incidents / Reports.

```bash
docker compose -f docker-compose.opensearch.yml --profile breaches up -d --build --no-deps connector-breach-knowledge
python3 scripts/create_breaches_dashboard.py
```

See [BREACHES.md](./BREACHES.md).

---

## Sanctions knowledge

Official OFAC, UN, and EU lists → OpenCTI Organizations / Individuals.

```bash
docker compose -f docker-compose.opensearch.yml --profile sanctions up -d --build --no-deps connector-sanctions-knowledge
python3 scripts/create_sanctions_dashboard.py
```

See [SANCTIONS.md](./SANCTIONS.md).

---

## Knowledge board

Sanctions, Data Breaches, and Leak Site Claims:

```bash
docker compose -f docker-compose.opensearch.yml build opencti
docker compose -f docker-compose.opensearch.yml up -d opencti
docker compose -f docker-compose.opensearch.yml --profile knowledge up -d --build --no-deps connector-leak-site-claims knowledge-board
```

Open `http://SERVER_IP:9080/dashboard/knowledge/sanctions` (left menu: **Knowledge**, then a subtitle).
Home stays the OpenCTI dashboard. See [KNOWLEDGE.md](./KNOWLEDGE.md).

## OSINT

Built into the same `opencti` image, so no extra container is needed.
Set `VIRUSTOTAL_API_KEY` and `ABUSEIPDB_API_KEY` in `.env`, then rebuild `opencti` as above.
Open `http://SERVER_IP:9080/dashboard/osint/domain`, `/dashboard/osint/ip`, `/dashboard/osint/web`, or `/dashboard/osint/ioc`. See [OSINT.md](./OSINT.md).

---

## Verify checklist

```bash
curl -s -o /dev/null -w 'UI:%{http_code}\n' http://127.0.0.1:9080/
docker exec xtm-opensearch-1 curl -s 'http://localhost:9200/_cluster/health?pretty' | head -15
docker logs --tail 20 xtm-connector-elastic-security-intel-1 2>&1
# Elastic side:
# curl logs-ti_*/_count  and  .alerts-security.alerts-*/_search
```

| Check | OK when |
|-------|---------|
| UI | HTTP 200 |
| OpenSearch | status green/yellow, healthy |
| Intel | listens to stream, CREATE into logs-ti |
| Sightings | new Sighting after Indicator Match alert |
| Telegram | test message / Myanmar report ping |
| Breach knowledge | Incidents labeled `data-breach` after connector run |
| Sanctions knowledge | Organizations/Individuals labeled `sanctions` after connector run |
