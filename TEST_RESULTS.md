# Test results

**Version:** 0.9.4
**Command:** `npm test` and `npm run build` in the Vite tree.
**Result:** 37 passed, 0 failed. Production build succeeded. Main bundle 462.28 kB (gzip 142.92 kB). RecordClip is a separate 13.52 kB chunk.

Scene cache, same harness, warmed, one in-flight sample per packet plus every link:

| Devices | Uncached ms/frame | Cached ms/frame |
| --- | ---: | ---: |
| 5 | 0.144 | 0.014 |
| 20 | 0.751 | 0.035 |
| 50 | 1.320 | 0.061 |
| 100 | 1.593 | 0.037 |

Browser playback frame times are in PERFORMANCE.md. They were measured in this sandbox, not on a phone.

Also checked earlier and still covered by tests:

- Exact CVE matching, including the printnightmare unsupported case
- Environment classification regressions
- A stage WebM was 1280×720 and playback advanced
- Full ICMP at 2× was 1920×1080 with no audio track when none was imported
