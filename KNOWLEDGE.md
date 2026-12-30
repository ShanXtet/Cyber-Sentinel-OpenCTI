# Knowledge board

Open the lists on the Knowledge page inside OpenCTI:

`http://192.168.11.56:9080/dashboard/knowledge/sanctions`

The left menu item is **Knowledge**. Open it to choose a subtitle:
**Sanctions**, **Data Breaches**, or **Leak Site Claims**.
Home stays the normal OpenCTI dashboard.
The lists are read from OpenCTI records. Search these results, Add filter,
Clear filters, scrolling, and the page range follow the OpenCTI list layout.
Add filter opens the field list, then the value.

| List | What it shows |
|---|---|
| **Sanctions** | OFAC, UN, and EU listed parties |
| **Data Breaches** | HIBP and VCDB public breach events |
| **Leak Site Claims** | ransomware.live public victim claims |

Each row is one line, like the other OpenCTI lists: name, source, type or
industry, country, date, and links. Hover a name to see the alias or domain.

Leak Site Claims are unverified public claims by ransomware groups. The board
shows the ransomware.live claim page and group profile. It does not show
leak-site post links or screenshots.

## Start on the Ubuntu server

```bash
cd /opt/Cyber-Sentinel-OpenCTI
docker compose build opencti
docker compose up -d opencti
docker compose --profile knowledge up -d --build --no-deps connector-leak-site-claims knowledge-board
docker logs --tail 40 xtm-connector-leak-site-claims-1
```

Rebuild `opencti` so the Knowledge page is added.
Sanctions, Data Breaches, and Leak Site Claims under `/dashboard/knowledge` come
from OpenCTI. If those connectors are still importing, the lists grow as
records arrive.

Port `9094` is a separate table view of the same lists. Until the leak-site
connector has written incidents, that view reads the live ransomware.live
catalog so the table is not empty.
