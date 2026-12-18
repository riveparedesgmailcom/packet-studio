# Packet Studio

Interactive, defensive cybersecurity lessons. Each reviewed scenario is a timed sequence of stages: a topology with device icons, packets that travel real hops and disappear on arrival, a stage list, and a packet inspector. English and Spanish.

Version **0.5.0**. `npm run dev` renders `src/components/packet/Studio.tsx`. This is not the short prototype.

## What is in this tree

- Exact search (`src/packet/search.ts`): CVE identifiers must be `CVE-YEAR-` plus 4–7 digits. `CVE-2021-442280` is not Log4Shell. `CVE-2014-01600` is not Heartbleed. `SSH handshake` is not TCP. A bare `handshake` stays ambiguous.
- Reviewed lessons (`src/packet/scenarios.ts`): TCP, HTTP, DNS, TLS, SSH, Kerberos, Heartbleed (66s), Log4Shell (56s), EternalBlue (52s).
- Routing (`src/packet/routing.ts`) and timeline (`src/packet/timeline.ts`): multi-hop paths; a packet is visible only while it is in flight.
- NVD lookup (`src/packet/nvd.ts`) for a well-formed CVE that is not in the reviewed library. Unknown weaknesses become a labeled class model (`src/packet/classify.ts`) or an insufficient result. No invented packet capture and no exploit content.
- Inspector, playback, stage seek, and speeds in `Studio.tsx`.

## Run

```bash
npm install
npm test
npm run dev
```

## Not in this version

Cloudflare deploy, video export, a reviewed lesson for every CVE, zoom / pan / fullscreen. See `PROJECT_STATUS.md`.

Educational visualizations only. Fields marked synthetic are not captures.
