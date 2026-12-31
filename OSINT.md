# OSINT

The **OSINT** menu sits below **Knowledge** in the OpenCTI left menu.
Its first page is **Domain Intelligence**:

`http://192.168.11.56:9080/dashboard/osint/domain`

Enter a domain, a full URL, or a defanged indicator such as `example[.]com`.
You can also link straight to a result with `?q=example.com`.

## What it shows

| Card | Source |
|---|---|
| Reputation | VirusTotal (needs `VIRUSTOTAL_API_KEY`) |
| Registration | RDAP, or WHOIS for registries without RDAP (for example `.mm`) |
| DNS records | Google Public DNS, with Cloudflare as fallback. Includes SPF, DMARC, and DNSSEC |
| Threat reports | AlienVault OTX (works without a key) |
| Subdomains | Cert Spotter, with crt.sh as fallback |
| In OpenCTI | Matching observables, indicators, incidents, and reports |

Click a subdomain or name server to look it up. The buttons next to
**Look up** refresh the result and export it as JSON.

## Start on the Ubuntu server

Add the VirusTotal key to `/opt/Cyber-Sentinel-OpenCTI/.env` if it is missing,
then rebuild `opencti`:

```bash
cd /opt/Cyber-Sentinel-OpenCTI
git pull
docker compose build opencti
docker compose up -d opencti
docker compose logs opencti | grep osint
```

The log should contain `[osint] API enabled at /cs-osint/api/`.
Hard-refresh the browser with **Ctrl+F5**.

## Settings in `.env`

| Variable | Default | Purpose |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | empty | Enables the reputation card. The same key is used by `connector-virustotal` |
| `ALIENVAULT_API_KEY` | empty | Optional OTX key |
| `OSINT_CACHE_MINUTES` | `60` | How long results are reused |
| `OSINT_ENABLED` | `true` | `false` turns off lookups. The menu stays visible |

Run `docker compose up -d opencti` after changing these.

## Behavior and limits

- Lookups run inside the `opencti` container on the same port, under
  `/cs-osint/api/`. API keys stay on the server.
- Only signed-in OpenCTI users with knowledge access can run lookups.
- Lookups are passive. The domain itself is never contacted, and nothing is
  written to OpenCTI.
- The domain you enter is sent to the public sources listed above. Internal
  names such as `.local`, `.lan`, `.corp`, and `.internal` are rejected.
- The free VirusTotal key allows about 4 requests per minute and 500 per day.
  Each uncached lookup uses one. Refresh reuses results younger than one minute.
- Each user can start about 12 uncached lookups per minute.
- Subdomains come from current certificates only. Large domains show a partial
  list, marked with `+`.
- The server needs outbound HTTPS, plus outbound TCP 43 for WHOIS-only registries.

## Files

- `platform-custom/osint-embed.js` and `osint-embed.css`: menu and page
- `platform-custom/osint/domain.cjs`: lookups
- `platform-custom/osint/api.cjs`: session check, cache, and rate limit
- `platform-custom/osint/hook.cjs` and `install.cjs`: attach the API to OpenCTI
