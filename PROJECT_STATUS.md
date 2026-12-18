# Packet Studio — Project Status

**Version:** 0.5.0
**Date:** 2026-12-18
**Status:** The studio engine is in this repository and is what `npm run dev` renders.

## In the repository

- `src/packet/search.ts` — exact CVE identifiers, exact aliases, ambiguous handshake, no silent substitution
- `src/packet/scenarios.ts` — reviewed lessons, including Heartbleed (66s), Log4Shell (56s), EternalBlue (52s), plus TCP, HTTP, DNS, TLS, SSH, and Kerberos
- `src/packet/routing.ts` — multi-hop paths and point-along interpolation
- `src/packet/timeline.ts` — packets visible only while in flight
- `src/packet/nvd.ts` — NVD 2.0 lookup used when a well-formed CVE is not in the reviewed library
- `src/packet/classify.ts` — weakness-class model, labeled as generated, not a reconstruction of that CVE's packets
- `src/components/packet/Studio.tsx` — playback, stages, English/Spanish, detail levels, inspector
- `src/components/packet/Topology.tsx` — device nodes, routed packets, memory and defender overlays
- `src/App.tsx` renders `Studio`

## Tests

`npm test` runs the search regressions and the routing/timeline checks.

## Not done

- Cloudflare deploy
- Video export
- A reviewed lesson for every CVE
- Zoom, pan, and fullscreen

## GitHub

https://github.com/riveparedesgmailcom/packet-studio
