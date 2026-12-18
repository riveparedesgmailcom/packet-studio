# Packet Studio — Project Status

**Version:** 0.3.0
**Date:** 2026-12-18
**Status:** Fixed verified defects from review. Improved search, timelines, packet lifecycle, and inspector.

## Completed in v0.3
- Fixed search matching:
  - CVE-2017-0144 / EternalBlue now maps correctly
  - Kerberos maps to its own scenario
  - CVE-2021-44228 / Log4Shell requires proper match (no false positives)
  - Unsupported searches show a clear "no matching scenario" message instead of silently defaulting to TCP
- Dynamic scenario durations (no fixed 8-second timeline)
- Heartbleed and Log4Shell timelines extended so Impact stage is reached
- Packets disappear after delivery (no longer remain overlaid on destination)
- Longer packet labels (less aggressive truncation)
- Improved packet inspector with explanation text
- Added EternalBlue (CVE-2017-0144) and Kerberos scenarios
- Speed options include 0.25x
- Build verified

## Previous (v0.2)
- Six base scenarios, stage bar, sequence view, responsive UI

## Next Priorities
- Refactor into modules (engine, scenarios, services)
- Professional device icons and better routing
- Automatic CVE data retrieval (NVD)
- Full Wireshark-style inspector
- More protocols and CVEs
- Video export and Cloudflare deployment

## Known Limitations
- Scenarios still hardcoded in App.tsx
- Simple circle devices (not yet professional icons)
- No external APIs yet
- Sequence view is basic

## How to Run Locally
```bash
git pull
npm install
npm run dev
```

## GitHub
https://github.com/riveparedesgmailcom/packet-studio
