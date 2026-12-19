# Packet Studio — Project Status

**Version:** 0.9.5
**Commit line:** dynamic CVE lessons on the integration branch. Not merged. Not v1.0.

## In the repository

- Searching a CVE that is not one of the six reviewed identifiers builds a lesson from whichever authoritative sources answer.
- The picture uses existing device art. Packets stay empty unless a future reviewed lesson draws them. Dynamic lessons do not draw exploit bytes.
- Latest CVEs reads NVD’s publication window. Bookmarks and the six-hour cache live in the browser. One expired bookmark can refresh when Latest opens.
- `workers/intel.js` and `workers/nvd.js` are not deployed. No AI provider is configured.

## Not v1.0

Dynamic pictures are source-supported or information-only. They are not verified reconstructions. BGP, VPN, WireGuard, DNSSEC, RADIUS, Wi-Fi, SNMP, NTP, PrintNightmare, and Spring4Shell are still not reviewed lessons. MP4 depends on the browser. Spoken audio is not synthesized into the video. Cloudflare is not published.
