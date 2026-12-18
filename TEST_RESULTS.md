# Test results

**Version:** 0.9.0
**Command:** `npm test` and `npm run build`
**Result:** 30 passed, 0 failed. `tsc -b && vite build` succeeded.

A separate live request to NVD for CVE-2014-0160 returned that CVE object. Unit tests do not call NVD.

A browser session recorded a WebM (1280×720). The element reached `readyState` 4 and `currentTime` advanced while playing. No MP4 and no audio track.

Included:

- The 0.8.0 suite (search, routing, 20 templates, 100 synthetic CVEs, pacing, levels, environments, lookup, catalog)
- WebVTT cues differ by reading level
