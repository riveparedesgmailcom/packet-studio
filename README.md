# Packet Studio

Interactive, defensive cybersecurity lessons. Each reviewed scenario is a timed sequence of stages: a topology with device icons, packets that travel real hops and disappear on arrival, a stage list, and a packet inspector. English and Spanish. Beginner, intermediate, and advanced text are not the same.

Version **0.9.4**. `npm run dev` renders `src/components/packet/Studio.tsx`. This is not the short prototype.

## What is in this tree

- Exact search (`src/packet/search.ts`): CVE identifiers must be `CVE-YEAR-` plus 4–7 digits. `CVE-2021-442280` is not Log4Shell. `CVE-2014-01600` is not Heartbleed. `SSH handshake` is not TCP. A bare `handshake` stays ambiguous. An unknown name is not replaced with TCP.
- Reviewed lessons: TCP, HTTP, DNS, TLS, SSH, Kerberos, Heartbleed, Log4Shell, EternalBlue, ICMP, ARP, DHCP, Shellshock, NAT, SMTP, IPv6, QUIC, FTP, LDAP, BlueKeep, SMB, IPsec, DNS over HTTPS, WebSocket, and Zerologon (CVE-2020-1472). BlueKeep and Zerologon do not draw an attack.
- Routing and timeline: multi-hop curved paths; a packet is visible only while it is in flight.
- NVD lookup for a well-formed CVE that is not in the reviewed library. A mapped CWE selects one of 20 class pictures. Those pictures are Conceptual unless the advisory names an environment, in which case only that setting is labeled Source-supported. “Apache” alone is not a web server. An unmapped CVE stays information-only.
- Playback, loop, stage seek, zoom, pan, fullscreen, follow-camera, a clean canvas, and synthetic defender notes.
- Export records the full lesson, the current stage, or a nearby range. Default speed is 1×. Resolutions include 720p, 1080p, 1080×1920, and 3840×2160. WebM is the usual file. MP4 is listed only when the browser can encode it. Live narration uses the browser voice. An imported audio file is mixed into the recording.

## Run

```bash
npm install
npm test
npm run test:browser
npm run dev
```

## Not in this version

A synthesized voice inside the video file, and any Cloudflare deployment. `workers/nvd.js` is source only. See `KNOWN_ISSUES.md`.

Educational visualizations only. Fields marked synthetic are not captures.
