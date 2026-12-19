# Packet Studio — Project Status

**Version:** 0.9.4
**Commit line:** design integration on a branch, shared scene cache, measured routing speedup.

## In the repository

- Environment classification uses explicit phrases. A vendor name or the words Windows or Linux are not enough. Conflicting phrases stay generic.
- Export can cover a full lesson, the current stage, or a nearby range. Default speed is 1×. 1080p was measured at 1920×1080. A stage clip played.
- Live narration is browser speech. Imported audio can be mixed into the file. Synthesized speech is not inside the file.
- New reviewed lessons: SMB, IPsec, DNS over HTTPS, WebSocket, Zerologon.
- `workers/nvd.js` is ready to deploy and is not deployed.

## Tests

`npm test` — 37 passed. `npm run build` succeeded. Routing cache measurements are in PERFORMANCE.md. `npm run test:browser` checks six viewport sizes, SMB, language, playback, and a short WebM.

## Not v1.0

MP4 depends on the browser. 4K and 60 fps are offered, not separately measured. Spoken audio is not synthesized into the video. Cloudflare is not published. BGP, VPN, WireGuard, DNSSEC, RADIUS, Wi-Fi, SNMP, NTP, PrintNightmare, and Spring4Shell are not reviewed lessons yet.
