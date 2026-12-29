# Sanctions knowledge (OFAC, UN, EU)

This feature loads **official public sanctions lists** into OpenCTI so analysts
can screen names and correlate them with breach victims, vendors, and
investigations.

It is a knowledge / screening aid. A name match is a lead for review against
the official list.

| OpenCTI object | Role |
|---|---|
| **Organization** | Sanctioned company, vessel, aircraft, or entity |
| **Individual** | Sanctioned person |
| **Report** | One snapshot report per list (`Sanctions knowledge: OFAC SDN`, …) |
| Label `sanctions` | Dashboard and list filters |
| Labels `ofac-sdn`, `un-sanctions`, `eu-sanctions` | Source filters |

## Where titles appear

Sanctions titles are the **official listed names**, for example
`BANCO NACIONAL DE CUBA`.

1. **Entities → Organizations**
2. **Entities → Individuals**
3. **Analyses → Reports** → `Sanctions knowledge: OFAC SDN` / `UN Consolidated List` / `EU Financial Sanctions`
4. **Dashboards → Sanctions Knowledge**
5. Top search bar

## Deploy on the Ubuntu server

Pull the repo. Do **not** overwrite `.env`. Add:

```env
SANCTIONS_ENABLE_OFAC=true
SANCTIONS_ENABLE_UN=true
SANCTIONS_ENABLE_EU=true
SANCTIONS_MAX_PER_RUN=1500
```

```bash
docker compose -f docker-compose.opensearch.yml --profile sanctions up -d --build --no-deps connector-sanctions-knowledge
docker logs -f --tail=80 xtm-connector-sanctions-knowledge-1
python3 scripts/create_sanctions_dashboard.py
```

The connector writes up to `SANCTIONS_MAX_PER_RUN` new parties per run
(default 1500), starting with UN, then EU, then OFAC. While parties remain,
the next batch starts after 5 minutes. Once caught up, the connector checks
every 12 hours. A failed run is retried after 15 minutes.

## Correlation with breaches

If a breach victim organization already exists with the same name, the
connector reuses that Organization and adds the `sanctions` label. Search the
victim name and check labels before treating it as a confirmed match.

## Sources

- OFAC SDN CSV / ALT CSV from the US Treasury Sanctions List Service
- UN consolidated XML
- EU FSF consolidated CSV
