# Breach knowledge connector

Imports **public breach-event metadata** into OpenCTI as Incidents, Reports,
victim Organizations, Domains, Countries, and ATT&CK `uses` links.

Sources:

- Have I Been Pwned public `/breaches` catalog
- VERIS Community Database (VCDB) joined JSON

This connector does **not** download leaked dumps, query breached email
addresses, or store credentials.

See [`BREACHES.md`](../../BREACHES.md) for deploy steps on the Ubuntu server.
