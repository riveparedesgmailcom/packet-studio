# Changelog

## 0.6.0 — 2026-12-18

- Topology zoom (buttons, wheel, `+` / `-`), drag to pan, `0` to reset, `f` for fullscreen.
- Viewport scale is clamped. `npm test` covers that clamp.
- GitHub Actions runs `npm test` on push.

## 0.5.0 — 2026-12-18

- Replaced the short prototype with the studio player.
- Reviewed lessons: Heartbleed 66s, Log4Shell 56s, EternalBlue 52s, TCP, HTTP, DNS, TLS, SSH, Kerberos.
- Exact CVE matching. `CVE-2021-442280` is not Log4Shell. `CVE-2014-01600` is not Heartbleed. `SSH handshake` is not TCP. A bare `handshake` stays ambiguous.
- Multi-hop routing. Packets disappear on arrival. No "impact" packet on Heartbleed.
- English and Spanish. Packet inspector. NVD lookup for CVEs outside the reviewed library, labeled when the picture is only a class model.

## 0.4.0

- Exact search helper landed beside the short prototype. The player itself was still the short build.
