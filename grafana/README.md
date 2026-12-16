# Cyber Sentinel SOC dashboard (open source Grafana)

Grafana OSS (AGPLv3) dashboard that reads:

- FortiGate traffic from Elastic `filebeat-*` (192.168.11.227:9200)
- OpenCTI TI indicators from Elastic `logs-ti_*`
- Wazuh alerts from the Wazuh indexer `wazuh-alerts-*` (192.168.100.6:9200)

It does not write to any index. Kibana is not required for the dashboard.

## 1. Create a read-only Elastic API key (ELK host, Kibana > Stack Management > API keys)

Give it only:

- cluster: `monitor`
- indices: `filebeat-*` with `read` and `view_index_metadata`, and `logs-ti_*` with `read` and `view_index_metadata`

Put the key in `.env` as `GRAFANA_ELASTIC_API_KEY=`. Do not reuse the connector write key.

## 2. Create a read-only Wazuh indexer user

In the Wazuh indexer (OpenSearch security), create a role with `read` on `wazuh-alerts-*` and map a user to it. Put the credentials in `.env` as `GRAFANA_WAZUH_USER` and `GRAFANA_WAZUH_PASSWORD`.

## 3. Set `.env` values on cyberVM

Set at least `GRAFANA_ADMIN_PASSWORD`, `GRAFANA_ELASTIC_API_KEY`, `GRAFANA_WAZUH_USER`, and `GRAFANA_WAZUH_PASSWORD`. See `.env.sample` for all names.

## 4. Start (only this service, never with `down -v`)

```bash
cd /opt/Cyber-Sentinel-OpenCTI
docker compose -f docker-compose.yml --profile soc up -d --no-deps grafana
docker logs --tail=30 xtm-grafana-1
```

Open `http://192.168.11.56:3000`, log in with the admin user, then open **SOC > Cyber Sentinel - SOC Overview**.

## 5. Verify

- Each datasource: Connections > Data sources > **Save & test** shows green.
- Stat panels return numbers over the last 24 hours.
- Compare one IOC: pick an IP in the TI table and check the same IP in the Kibana Indicator Match alert list.

## Known assumptions to check (first run)

FortiGate field names differ between Filebeat versions. The dashboard uses ECS names plus FortiGate names. If a panel is empty, open Discover on `filebeat-*`, pick a FortiGate document, and update the field in `dashboards/soc-overview.json`:

- `event.action` or `fortinet.firewall.action` (allow/deny)
- `source.ip`, `destination.ip`, `destination.port`

The OpenCTI search link (`/dashboard/search/<ip>`) in the table is also an assumption. Confirm the path in your OpenCTI version.

Wazuh panels assume `rule.level`, `rule.description`, `agent.name`, and `timestamp`.

## Security

- Port 3000 is reachable on the LAN. Restrict it with the firewall to admin hosts, or bind to localhost and use SSH tunneling.
- Anonymous access and sign-up are disabled in compose.
