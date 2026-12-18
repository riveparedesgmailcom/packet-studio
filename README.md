# Packet Studio

Interactive, defensive cybersecurity lessons. Each reviewed scenario is a timed sequence of stages: a topology with device icons, packets that travel real hops and disappear on arrival, a stage list, and a packet inspector. English and Spanish.

Version **0.7.0**. `npm run dev` renders `src/components/packet/Studio.tsx`. This is not the short prototype.

## What is in this tree

- Exact search (`src/packet/search.ts`): CVE identifiers must be `CVE-YEAR-` plus 4–7 digits. `CVE-2021-442280` is not Log4Shell. `CVE-2014-01600` is not Heartbleed. `SSH handshake` is not TCP. A bare `handshake` stays ambiguous.
- Reviewed lessons (`src/packet/scenarios.ts`): TCP, HTTP, DNS, TLS, SSH, Kerberos, Heartbleed (66s), Log4Shell (56s), EternalBlue (52s).
- Routing (`src/packet/routing.ts`) and timeline (`src/packet/timeline.ts`): multi-hop paths; a packet is visible only while it is in flight.
- NVD lookup (`src/packet/nvd.ts`) for a well-formed CVE that is not in the reviewed library. A mapped CWE selects one of 20 class pictures in `src/packet/templates.ts`. Those pictures differ in topology, stages, and events, and they are labeled Conceptual. An unmapped CVE stays information-only: no invented packets. Exact phrases such as `path traversal` open the class picture directly.
- Inspector, playback, stage seek, speeds, zoom, pan, and fullscreen in the topology.

## Run

```bash
npm install
npm test
npm run dev
```

## Not in this version

Cloudflare deploy, video export, a reviewed lesson for every CVE. See `PROJECT_STATUS.md`.


Educational visualizations only. Fields marked synthetic are not captures.
