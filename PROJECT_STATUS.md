# Packet Studio — Project Status

**Version:** 0.8.0
**Date:** 2026-12-18
**Commit line:** source-supported environments, content-based pacing, and a larger reviewed catalog.

## In the repository

- Reviewed lessons: TCP, HTTP, DNS, TLS, SSH, Kerberos, Heartbleed, Log4Shell, EternalBlue, ICMP, ARP, DHCP, Shellshock, NAT, SMTP, IPv6, QUIC, FTP, LDAP, BlueKeep
- 20 conceptual class templates. A second pass relabels the environment only when the advisory text names one. Otherwise the picture is unchanged.
- Confidence labels: Verified, Source-supported, Conceptual, Information only
- Beginner, intermediate, and advanced text differ, in English and Spanish
- NVD: cache, one retry on rate limit, abort, and a client gate that ignores stale responses
- Studio: loop, clean canvas, synthetic defender notes, follow-camera with manual hold

## Tests

`npm test` — search, routing, viewport, class templates (including 100 synthetic CVEs), and the quality suite (pacing, levels, environments, lookup).

`npm run build` — `tsc -b && vite build`.

## Not done

- No video file export and no spoken narration
- No Cloudflare deployment
- SMB, RDP (apart from the BlueKeep lesson), BGP, VPN, PrintNightmare, Spring4Shell, and Zerologon are not reviewed lessons yet
- Class pictures are not individually verified reconstructions
