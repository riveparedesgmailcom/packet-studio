# Test results

**Version:** 1.0.0
**Command:** `npm test` and `npm run build` in the Vite tree.
**Result:** Previous checks still pass. Added SOC export checks, one rate-limit retry, shared in-flight lookup, and the Worker `/kev` parser. No live API calls inside `npm test`.

Of those 100 published records (2026-12-18 through 2026-12-19): 76 conceptual animations, 0 protocol examples, 24 information-only, 0 retrieval failures, 0 classification failures. Eighty synthetic fixtures cover reserved, rejected, empty, conflicting, and rate-limited records.

Browser widths checked by `scripts/anim-e2e.mjs`: 375, 390, 430, 768, 1366, and 1920. Playback must sit inside the viewport and the page must not scroll sideways.

Live `node --experimental-strip-types scripts/intel-live.mjs CVE-2026-155940` on 2026-12-19: CVE.org, the CVE list, and NVD returned the Starlette record. Ubuntu timed out. GitHub Advisory, Red Hat, MSRC, and Cisco had no record for it. The lesson animates a conceptual web path (checked path versus dispatched path) and names the 1.11.1 fix. It does not draw a payload. A browser search for CVE-2030-4242 stayed “source unavailable,” not “not found.”

Scene cache, same harness, warmed, one in-flight sample per packet plus every link:

| Devices | Uncached ms/frame | Cached ms/frame |
| --- | ---: | ---: |
| 5 | 0.144 | 0.014 |
| 20 | 0.751 | 0.035 |
| 50 | 1.320 | 0.061 |
| 100 | 1.593 | 0.037 |

Browser playback frame times are in PERFORMANCE.md. They were measured in this sandbox, not on a phone.

Imported audio, measured from real WebM files. A tone at 4.0s of a 1× narration, export window starting at lesson time 1.0s:

| Export speed | Expected tone | Measured |
| --- | ---: | ---: |
| 0.5× | 6.00s | 6.20s |
| 1× | 3.00s | 3.06s |
| 2× | 1.50s | 1.52s |
| 4× | 0.75s | 0.77s |

A full Heartbleed lesson at 1×, 1280×720, 24 fps, exported as a 4.7 MB WebM. Frames at 12s and 45s use the isometric scene.

Also checked earlier and still covered by tests:

- Exact CVE matching, including the printnightmare unsupported case
- Environment classification regressions
- A stage WebM was 1280×720 and playback advanced
- Full ICMP at 2× was 1920×1080 with no audio track when none was imported
