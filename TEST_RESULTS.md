# Test results

**Date:** 2026-12-18
**Command:** `npm test` (`node --experimental-strip-types --test src/search.test.ts src/packet/routing.test.ts src/packet/viewport.test.ts`)

| Suite | Checks |
| --- | --- |
| resolveQuery | exact CVE, extra digits rejected, SSH not TCP, ambiguous handshake, Kerberos not TCP, unknown phrase not TCP, CVE inside a sentence |
| routing | TCP path is client → router → server, midpoint stays on the router hop |
| timeline | packet gone at arrival, CVE lessons ≥ 45s, Heartbleed has no packet whose label contains "impact" |
| viewport | scale clamps to 0.6–2.8, step in and step out move away from 1 |

`npm run build` (`tsc -b && vite build`) passed on 0.6.0 after the topology change: 1624 modules, JS 291 kB, CSS 14 kB.

These tests do not drive a browser. Playback, NVD, and fullscreen still need a manual or Playwright pass.
