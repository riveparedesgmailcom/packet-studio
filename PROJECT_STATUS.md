# Packet Studio — Project Status

**Version:** 0.6.0
**Date:** 2026-12-18
**Commit line:** `main` renders `src/components/packet/Studio.tsx`.

## In the repository

- `src/packet/search.ts` — exact CVE identifiers, exact aliases, ambiguous handshake, no silent substitution
- `src/packet/scenarios.ts` — reviewed lessons: Heartbleed (66s), Log4Shell (56s), EternalBlue (52s), TCP, HTTP, DNS, TLS, SSH, Kerberos
- `src/packet/routing.ts` — multi-hop paths and point-along interpolation
- `src/packet/timeline.ts` — packets visible only while in flight
- `src/packet/nvd.ts` — NVD 2.0 lookup for a well-formed CVE that is not in the reviewed library
- `src/packet/classify.ts` — weakness-class model, labeled as generated, not a reconstruction of that CVE's packets
- `src/packet/viewport.ts` — zoom scale clamped between 0.6 and 2.8
- `src/components/packet/Studio.tsx` — playback, stages, English/Spanish, detail levels, inspector
- `src/components/packet/Topology.tsx` — device nodes, routed packets, memory and defender overlays, zoom, pan, fullscreen

## Tests

`npm test` runs search regressions, routing/timeline checks, and the zoom clamp.

## Not done

- Cloudflare deploy
- Video export
- A reviewed lesson for every CVE
- ARP, DHCP, ICMP, and SMB as their own lessons

## GitHub

https://github.com/riveparedesgmailcom/packet-studio
