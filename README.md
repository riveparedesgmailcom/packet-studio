# Packet Studio

Interactive, defensive cybersecurity lessons. Each reviewed scenario is a timed sequence of stages: a topology with device icons, packets that travel real hops and disappear on arrival, a stage list, and a packet inspector. English and Spanish. Beginner, intermediate, and advanced text are not the same.

Version **1.2.0**. `npm run dev` renders `src/components/packet/Studio.tsx`.

## What is in this tree

- Exact search (`src/packet/search.ts`): CVE identifiers must be `CVE-YEAR-` plus 4–7 digits. `CVE-2021-442280` is not Log4Shell. `CVE-2014-01600` is not Heartbleed. `SSH handshake` is not TCP. A bare `handshake` stays ambiguous. An unknown name is not replaced with TCP.
- Reviewed lessons: TCP, HTTP, DNS, TLS, SSH, Kerberos, Heartbleed, Log4Shell, EternalBlue, ICMP, ARP, DHCP, Shellshock, NAT, SMTP, IPv6, QUIC, FTP, LDAP, BlueKeep, SMB, IPsec, DNS over HTTPS, WebSocket, and Zerologon (CVE-2020-1472). BlueKeep and Zerologon do not draw an attack.
- Routing and timeline: multi-hop curved paths; a packet is visible only while it is in flight.
- NVD lookup for a well-formed CVE that is not in the reviewed library. A mapped CWE selects one of 20 class pictures. Those pictures are Conceptual unless the advisory names an environment, in which case only that setting is labeled Source-supported. “Apache” alone is not a web server. An unmapped CVE stays information-only.
- Playback, loop, stage seek, zoom, pan, fullscreen, follow-camera, a clean canvas, and synthetic defender notes.
- Protocols lists which log would see a normal exchange, and plays it on the Network tab: the packet starts in the app, crosses TCP/IP and the NIC, then the switch and the gateway.
- Terms holds the networking vocabulary. Each term has a short teaching motion. It is not a capture.
- Export records the full lesson, the current stage, or a nearby range. Default speed is 1×. Resolutions include 720p, 1080p, 1080×1920, and 3840×2160. WebM is the usual file. MP4 is listed only when the browser can encode it. Live narration uses the browser voice. An imported audio file is mixed into the recording.

## Follow a simulated incident

Open Heartbleed and press Play. The Network view counts observations as their lesson times pass. Logs lets you jump to a signal, inspect the possible impact, or reveal both with Show all logs. The SOC training desk filters Windows Security, Sysmon, Zeek, Suricata, firewall, DNS, web, authentication, and audit examples, then copies or downloads the visible rows as JSON or CSV. Restart resets the clock. Select Follow playback to leave preview mode.

Every SOC row is fictional. Suspicious activity, possible impact, evidence that exists only inside the scenario, and the defensive check are different labels. Nothing in those rows is an exploit procedure.

Seven CVEs have dedicated scenarios for simulated logs. Supported vulnerability classes use labeled examples. The additional sensor fields in selected lessons illustrate one fictional environment. No live telemetry is collected.

## Git Bash on Windows

Use Node.js 24 LTS. In the project folder run `bash start.sh`. The source checkout prepares dependencies, builds the app and opens http://127.0.0.1:4173. Stop it with Ctrl+C. The portable ZIP already contains the built application and requires only Node.js and Bash.

- `bash start.sh --offline` disables internet lookups. Use the portable ZIP or prepare dependencies online first.
- `bash start.sh --no-open` keeps the browser closed.
- `PORT=4190 bash start.sh` chooses another local port. Notes and cached lessons belong to the browser and port where they were saved.
- Select an event in Network or Sequence to pause and inspect it. Notes saves your current time and a comment. Choose a saved time to return to the animation or download the notes as text.

## Development

```bash
npm install
npm test
npm run build
npm run dev
```

## Private hosting

After a production build, run `node scripts/package-private.mjs` to create the private Worker module under `artifacts/worker`. It serves the static files and proxies fixed advisory sources under `/intel`, including the CISA KEV catalog at `/intel/kev`. The regular static build queries public sources directly and does not download KEV by itself. Optional browser AI selects an existing sentence from a source when a local model is already available. Nothing here is deployed. See `DEPLOYMENT.md` and `KNOWN_ISSUES.md`.

Educational visualizations only. Fields marked synthetic are not captures.

## Investigation lab and 3D

- Open Lab and use Next evidence. Compare the suspicious signal with the later outcome using trace IDs in the fictional records. Seeking backwards hides later evidence.
- Intel shows the lookup time, available advisory fields and sources. Local lessons show their reference links without implying a fresh lookup.
- Threat model provides six STRIDE questions per candidate boundary. Checkmarks track this exercise while the panel is open.
- On Network select 3D. Drag to orbit, adjust magnification or reset the camera. Select the moving arrow or its label to inspect a packet. Select 2D for the original diagram. Video export retains the 2D presentation.

