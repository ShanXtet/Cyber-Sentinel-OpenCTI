# Breach knowledge (worldwide public events)

This feature loads **public data-breach events** into OpenCTI so analysts can
study what happened, which techniques were used, and how incidents correlate.

It stores knowledge objects, not stolen datasets.

| OpenCTI object | Role |
|---|---|
| **Incident** | One breach event (`HIBP: …` or `VCDB: …`) |
| **Report** | Learning write-up: victim, data classes, techniques, sources |
| **Organization** | Victim named in the public record |
| **Country** | Linked when VCDB provides an ISO country code |
| **Domain-Name** | Linked when HIBP publishes the breached site domain |
| **Attack Pattern** | MITRE ATT&CK techniques mapped from VERIS or public text |
| Label `data-breach` | Dashboard and list filters |

## Sources

1. **Have I Been Pwned catalog** — public breach names, dates, descriptions,
   record counts, and data classes. No API key. No email lookup.
2. **VCDB (VERIS Community Database)** — public incidents coded with actor,
   action, victim, and data attributes. Better for technique correlation.

Spam-list and fabricated HIBP entries are skipped by default.

## Deploy on the Ubuntu server

Copy or pull this repo onto the server. Do **not** overwrite `.env`.

Add the breach settings from [`.env.sample`](./.env.sample) if they are missing:

```env
BREACH_ENABLE_HIBP=true
BREACH_ENABLE_VCDB=true
BREACH_MAX_PER_RUN=400
VCDB_MIN_YEAR=2018
```

Then, from the OpenCTI project directory:

```bash
# Lean OpenSearch stack
docker compose -f docker-compose.opensearch.yml --profile breaches up -d --build --no-deps connector-breach-knowledge

# If this host still starts extra feeds from the main compose file:
# docker compose -f docker-compose.yml --profile breaches up -d --build --no-deps connector-breach-knowledge
# NET=$(docker inspect xtm-opencti-1 -f '{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}' | head -1)
# docker network connect "$NET" xtm-connector-breach-knowledge-1

docker logs -f --tail=80 xtm-connector-breach-knowledge-1
```

First sync writes up to `BREACH_MAX_PER_RUN` new events (default 400), then
continues every 12 hours until the catalogs are in. Raise the cap if you want
a faster backfill and the VM has spare CPU/RAM.

Create the dashboard after the first successful run:

```bash
python3 scripts/create_breaches_dashboard.py
```

## Where to look in OpenCTI

1. **Dashboards → Breach Knowledge**
2. **Events → Incidents**, filter label `data-breach`
3. **Analyses → Reports**, filter label `data-breach`
4. Open an ATT&CK technique (for example Phishing / `T1566`) and follow
   related incidents to compare victims and sectors

## Correlation workflow

- Same technique, different victims → recurring intrusion pattern
- Same sector label (`sector:healthcare`, `sector:finance`, …) → industry targeting
- Same data classes (passwords, health records, payment data) → impact pattern
- VCDB actor names are public reporting, not confirmed attribution

## Safety

- Public event metadata only
- No Have I Been Pwned account/email search
- No credential or dump ingestion
- TLP handling follows the rest of this OpenCTI instance
