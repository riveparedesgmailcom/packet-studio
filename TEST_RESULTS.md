# Test results

**Version:** 0.8.0
**Command:** `npm test` and `npm run build`
**Result:** 29 passed, 0 failed. `tsc -b && vite build` succeeded (1633 modules).

A separate live request to NVD for CVE-2014-0160 returned that CVE object. The unit tests use a mock and do not call NVD.

Included:

- Exact CVE and alias search, including extra-digit regressions and an unknown name (`zerologon`) that must stay unsupported
- Multi-hop routing and viewport scale
- 20 class templates with distinct devices, stages, events, and diagrams
- 100 synthetic CVE records that must not collapse onto one animation
- Content-based durations and a maximum visual gap of 8 seconds
- Distinct beginner, intermediate, and advanced text
- Web-server versus local-application adaptation inside one class
- Lookup cancellation, rate-limit retry, and cache
- Reviewed lessons for ICMP, ARP, DHCP, Shellshock, NAT, SMTP, IPv6, QUIC, FTP, LDAP, and BlueKeep

Browser checks of the studio are not part of `npm test`. GitHub Actions runs install, `npm test`, and `npm run build`.
