# Elastic Alert → OpenCTI Sightings

Creates OpenCTI **Sightings** on IPv4 observables from Elastic Security
**Indicator Match** alerts (`threat_match`).

Uses `requests` + Elasticsearch only (no `pycti` / libmagic).

Sighting **description** is an L1 triage card (FortiGate traffic context + Kibana deep link).

## Deploy

Copy this folder + updated `docker-compose.yml` to the OpenCTI host, then:

```bash
cd /opt/opencti
docker compose --profile elastic-sightings up -d --build --force-recreate connector-elastic-alert-sightings
docker compose logs -f --tail=80 connector-elastic-alert-sightings
```

Required env (usually already set for incidents connector):

- `OPENCTI_ADMIN_TOKEN`
- `ELASTICSEARCH_EXTERNAL_HOSTS=http://192.168.11.227:9200`
- `ELASTIC_SECURITY_API_KEY` with `cluster: monitor` + read on `.alerts-security.alerts-*`
- `ELASTIC_SECURITY_KIBANA_URL` (for alert deep links in the Sighting)

## Expected Sighting body (L1 card)

OpenCTI → search matched IP → **Sightings** tab. Description looks like:

```text
## FortiGate traffic
From:   10.1.2.3 (NAT 203.0.113.10)
To:     77.223.215.140:443
Proto:  tcp/tcp
Action: accept
Matched IOC: 77.223.215.140
IOC name: Indicator — 77.223.215.140
Rule: OpenCTI TI match – FortiGate traffic
When: 2026-11-30T05:00:00Z
## Links
Kibana: http://192.168.11.227:5601/app/security/alerts/redirect/<alert-uuid>
OpenCTI: http://192.168.11.56:9080/dashboard/observations/indicators/...
Alert UUID: <kibana.alert.uuid>
## Elastic reason
...
```

Fields come from the Elastic alert document (`source.*`, `destination.*`, `network.*`,
`event.action` / `fortinet.firewall.action`, `threat.indicator.*`).

## Kibana rule (dual-surface)

Configure the Indicator Match rule (reason, investigation guide, highlighted fields) using:

[`scripts/kibana-opencti-fortigate-indicator-match.md`](../../scripts/kibana-opencti-fortigate-indicator-match.md)

## Verify

```bash
bash scripts/verify-ioc-alert.sh
```

OpenCTI → search IP → **Sightings** tab  
or **Events → Sightings**

Expected logs: `OpenCTI GraphQL OK`, `SIEM identity`, `Created sighting id=...`
