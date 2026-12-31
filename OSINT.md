# OSINT

The **OSINT** menu sits below **Knowledge** in the OpenCTI left menu.
It has four pages: **Domain Intelligence**, **IP Intelligence**, **Website Fingerprint**,
and **IOC Intelligence**.

Click an IP address on the domain page, or a domain on the IP page, to open it
on the other page. Typing an IP address on the domain page (or a domain on the
IP page) also switches pages. Typing a full URL or a file hash on the domain
or IP page opens **IOC Intelligence**. Typing a domain or IP address on
**IOC Intelligence** opens the matching page.

## Domain Intelligence

`http://192.168.11.56:9080/dashboard/osint/domain`

Enter a domain, or a defanged indicator such as `example[.]com`.
A full URL opens **IOC Intelligence** instead.
You can also link straight to a result with `?q=example.com`.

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

## IP Intelligence

`http://192.168.11.56:9080/dashboard/osint/ip`

Enter one public IPv4 or IPv6 address. URLs, `1.2.3.4:443`, and defanged input
such as `1[.]2[.]3[.]4` also work. Private and reserved addresses are rejected.

| Card | Source |
|---|---|
| Abuse reports | AbuseIPDB, last 90 days (needs `ABUSEIPDB_API_KEY`) |
| Reputation | VirusTotal (needs `VIRUSTOTAL_API_KEY`) |
| Location and network | ipwho.is, with RIPEstat as fallback, plus reverse DNS |
| Registration | RDAP from the regional internet registry |
| Exposed services | Shodan InternetDB (no key needed) |
| Threat reports | AlienVault OTX (works without a key) |
| Hosted domains | HackerTarget, with VirusTotal as fallback and for IPv6 |
| In OpenCTI | Matching observables, indicators, incidents, and reports |

- IP geolocation is approximate and often points to the provider's city.
- Shodan InternetDB is updated about once a week. Its CVEs are often inferred
  from the software version, so treat them as leads.
- HackerTarget's free quota is small. When it runs out, hosted domains come
  from VirusTotal, which uses one more VirusTotal request.
- The free AbuseIPDB plan allows 1,000 checks per day.

## Website Fingerprint

`http://192.168.11.56:9080/dashboard/osint/web`

Enter a website or click **Fingerprint** on a Domain Intelligence result.
The page shows detected technologies (CMS, frameworks, web server, analytics),
redirects, security header checks, the SSL certificate, cookie flags,
third-party hosts, and response headers. No API key is needed.

**This lookup contacts the website directly from the OpenCTI server.** The
site owner can see the server's public IP address and the user agent
`Cyber-Sentinel-OSINT/1.0`.

- Only one page is fetched, following up to 5 redirects and reading up to 1 MB.
- Only ports 80 and 443 on public IPv4 addresses are allowed. Private and
  reserved addresses are refused, including after a redirect.
- Add your organisation's own public ranges to `OSINT_BLOCKED_RANGES` so they
  cannot be reached this way.
- JavaScript is not executed, so some technologies on single-page apps are
  missed. Sites with bot protection may return only an access-denied page.
- "Implied by" means the technology is assumed from another one, such as PHP
  from WordPress.
- Fingerprints are a trimmed copy of
  [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo) (MIT license,
  see `platform-custom/osint/fingerprints.LICENSE.txt`).

## IOC Intelligence

`http://192.168.11.56:9080/dashboard/osint/ioc`

Enter one http or https URL, or one MD5, SHA-1, or SHA-256 hash.
Defanged URLs such as `hxxps://example[.]com/path` also work.
You can link straight to a result with `?q=` and the URL or hash.

| Card | Source |
|---|---|
| Reputation | VirusTotal (needs `VIRUSTOTAL_API_KEY`) |
| URL details or File details | VirusTotal |
| Threat reports | AlienVault OTX (works without a key) |
| In OpenCTI | Matching URL or file observables, indicators, incidents, and reports |

- The URL is not opened, and the file is not uploaded. Only the URL or hash is
  sent to VirusTotal and AlienVault OTX.
- VirusTotal is asked only for a record it already has. A URL that nobody has
  submitted shows no VirusTotal result.
- A domain or IP address typed on this page opens Domain Intelligence or
  IP Intelligence. From a URL result, the host name opens that page too.
- Private, reserved, and internal addresses are rejected. URLs that contain a
  user name or password are rejected.
- No extra API key is required beyond `VIRUSTOTAL_API_KEY`.

## Start on the Ubuntu server

Add the VirusTotal and AbuseIPDB keys to `/opt/Cyber-Sentinel-OpenCTI/.env` if they are missing,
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
| `ABUSEIPDB_API_KEY` | empty | Enables the abuse reports card. The same key is used by `connector-abuseipdb-ipblacklist` |
| `ALIENVAULT_API_KEY` | empty | Optional OTX key |
| `OSINT_CACHE_MINUTES` | `60` | How long results are reused |
| `OSINT_WEB_ENABLED` | `true` | `false` turns off Website Fingerprint lookups |
| `OSINT_BLOCKED_RANGES` | empty | Comma-separated IPv4 ranges Website Fingerprint must not contact |
| `OSINT_ENABLED` | `true` | `false` turns off lookups. The menu stays visible |

Run `docker compose up -d opencti` after changing these.

## Behavior and limits

- Lookups run inside the `opencti` container on the same port, under
  `/cs-osint/api/`. API keys stay on the server.
- Only signed-in OpenCTI users with knowledge access can run lookups.
- Domain, IP, and IOC lookups are passive and never contact the target. Website
  Fingerprint does contact it. Nothing is written to OpenCTI.
- The domain, address, URL, or hash you enter is sent to the public sources
  listed above. Internal names such as `.local`, `.lan`, `.corp`, and
  `.internal` are rejected.
- The free VirusTotal key allows about 4 requests per minute and 500 per day.
  Each uncached lookup uses one, including one IOC lookup. Refresh reuses
  results younger than one minute.
- Each user can start about 12 uncached lookups per minute.
- Subdomains come from current certificates only. Large domains show a partial
  list, marked with `+`.
- The server needs outbound HTTPS, plus outbound TCP 43 for WHOIS-only registries.

## Files

- `platform-custom/osint-embed.js` and `osint-embed.css`: menu and pages
- `platform-custom/osint/domain.cjs`: domain lookups and shared helpers
- `platform-custom/osint/ip.cjs`: IP lookups
- `platform-custom/osint/web.cjs`: website fetching and checks
- `platform-custom/osint/ioc.cjs`: URL and file-hash lookups
- `platform-custom/osint/detect.cjs` and `fingerprints.json`: technology detection
- `platform-custom/osint/api.cjs`: session check, cache, and rate limit
- `platform-custom/osint/hook.cjs` and `install.cjs`: attach the API to OpenCTI
