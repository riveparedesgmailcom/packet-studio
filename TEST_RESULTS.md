# Test results

**Version:** 0.9.4
**Command:** `npm test` and `npm run build` in the Vite tree.
**Result:** 38 passed, 0 failed. Production build succeeded. The browser check clicks Exportar by role and passes.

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
