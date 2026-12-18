# Packet Studio — Project Status

**Version:** 0.7.0
**Date:** 2026-12-18
**Commit line:** dynamic class visualizations replace the single generic animation.

## In the repository

- Reviewed lessons unchanged: Heartbleed (66s), Log4Shell (56s), EternalBlue (52s), TCP, HTTP, DNS, TLS, SSH, Kerberos
- `src/packet/templates.ts` — 20 class models. Each has its own devices, stages, events, internal diagram, and duration
- Unknown or unmapped CVEs stay information-only. No invented packets
- Exact class names (`path traversal`, `memory corruption`, …) open that class picture without pretending it is a CVE
- NVD lookup still fills a class model only when a CWE maps to one
- Topology: device icons for browsers, processes, files, clouds, containers, and APIs; camera focus; selected-path highlight

## Tests

`npm test` — search regressions, routing, viewport, and the class-template suite (100 synthetic CVE records).

## Not done

- Cloudflare deploy
- Video export
- Reviewed lessons for the wider protocol and CVE catalog
- Narration
