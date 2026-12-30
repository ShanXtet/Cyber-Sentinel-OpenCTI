# Knowledge board

Open this page to browse three lists in one table:

`http://192.168.11.56:9094`

| Tab | What it shows |
|---|---|
| **Sanctions** | OFAC, UN, and EU listed parties |
| **Data Breaches** | HIBP and VCDB public breach events |
| **Leak Site Claims** | ransomware.live public victim claims |

Each row shows the title, a short line under the title, a summary, group or
source, industry, country, date, and links.

Leak Site Claims are unverified public claims by ransomware groups. The board
shows the ransomware.live claim page and group profile. It does not show
leak-site post links or screenshots.

## Start on the Ubuntu server

```bash
cd /opt/Cyber-Sentinel-OpenCTI
docker compose --profile knowledge up -d --build --no-deps connector-leak-site-claims knowledge-board
docker logs --tail 40 xtm-connector-leak-site-claims-1
```

Until the leak-site connector has written incidents, the Leak Site Claims tab
reads the live ransomware.live catalog so the table is not empty.

Sanctions and Data Breaches tabs read OpenCTI. If those connectors are still
importing, the lists grow as records arrive.
