# Packet Studio — Project Status

**Version:** 0.4.0
**Date:** 2026-12-18
**Status:** Exact search is in the repo. The long-form lesson player is the current studio build.

## v0.4
- `src/search.ts` matches a CVE only as a whole identifier. `CVE-2021-442280` is not Log4Shell. `CVE-2014-01600` is not Heartbleed.
- `handshake` alone is ambiguous (TCP, TLS, SSH). It does not open the TCP lesson.
- `SSH handshake` resolves to SSH, not TCP. `Kerberos` stays Kerberos.
- Unknown phrases return unsupported. Nothing is silently replaced with TCP.
- Regression tests live in `src/search.test.ts`. Run `npm test`.
- `package.json` version is 0.4.0.

## Still short in this Vite tree
The scenarios inside `src/App.tsx` are still the shorter reviewed set. The lesson player with 45–66 second Heartbleed, Log4Shell, and EternalBlue stories, multi-hop routing, NVD class lookup, English/Spanish, and the packet inspector is the studio build from this session. Those modules are not all copied into this repository yet.

## Not done
- Cloudflare deploy
- Video export
- Full protocol catalog
- Individually reviewed lessons for every CVE

## GitHub
https://github.com/riveparedesgmailcom/packet-studio
