# Packet Studio — Project Status

**Version:** 0.9.0
**Date:** 2026-12-18
**Commit line:** a playable WebM clip and an undeployed NVD worker sketch, on top of the 0.8 lessons.

## In the repository

- Everything listed for 0.8.0, plus:
- WebM recorder: first 16 seconds of lesson time at 4×, 16:9 or 9:16, captions burned in, playback in the page
- WebVTT download for the selected level and language
- `workers/nvd.js` caches NVD responses. It has not been deployed

## Tests

`npm test` — 30 passed, including a WebVTT cue check.
`npm run build` — `tsc -b && vite build` succeeded.

A live NVD request for CVE-2014-0160 returned that record. Unit tests still use a mock.

A browser check played a recorded WebM (1280×720, `readyState` 4, `currentTime` advanced).

## Not done

- No spoken narration and no MP4
- The WebM is a sped-up slice, not a full-length master
- No Cloudflare deployment
- SMB, BGP, VPN, PrintNightmare, Spring4Shell, and Zerologon are not reviewed lessons
- Class pictures are not individually verified reconstructions
