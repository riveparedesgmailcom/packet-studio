# Packet Studio

Interactive, defensive cybersecurity lessons. Each reviewed scenario is a timed sequence of stages: a topology with device icons, packets that travel real hops and disappear on arrival, a stage list, and a packet inspector. English and Spanish. Beginner, intermediate, and advanced text are not the same.

Version **0.9.0**. `npm run dev` renders `src/components/packet/Studio.tsx`. This is not the short prototype.

## What is in this tree

- Exact search (`src/packet/search.ts`): CVE identifiers must be `CVE-YEAR-` plus 4–7 digits. `CVE-2021-442280` is not Log4Shell. `CVE-2014-01600` is not Heartbleed. `SSH handshake` is not TCP. A bare `handshake` stays ambiguous. An unknown name is not replaced with TCP.
- Reviewed lessons: TCP, HTTP, DNS, TLS, SSH, Kerberos, Heartbleed, Log4Shell, EternalBlue, ICMP, ARP, DHCP, Shellshock (CVE-2014-6271), NAT, SMTP, IPv6, QUIC, FTP, LDAP, and BlueKeep (CVE-2019-0708). BlueKeep does not draw a request.
- Routing and timeline: multi-hop paths; a packet is visible only while it is in flight.
- NVD lookup for a well-formed CVE that is not in the reviewed library. A mapped CWE selects one of 20 class pictures. Those pictures are Conceptual unless the advisory names an environment, in which case only that setting is labeled Source-supported. An unmapped CVE stays information-only: no invented packets.
- Playback, loop, stage seek, speeds, zoom, pan, fullscreen, follow-camera with manual hold, a clean canvas, synthetic defender notes, a WebVTT download, and a WebM of the first 16 seconds at 4× (16:9 or 9:16). The clip has burned-in captions and no spoken audio.

## Run

```bash
npm install
npm test
npm run dev
```

## Not in this version

Spoken narration, MP4, and any Cloudflare deployment. `workers/nvd.js` is source only. See `PROJECT_STATUS.md`.

Educational visualizations only. Fields marked synthetic are not captures.
