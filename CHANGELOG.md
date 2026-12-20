# Changelog

## 1.2.0

- Added a bilingual investigation lab for trace correlation, intelligence review and per-connection STRIDE exercises.
- Added an offline Three.js network projection synchronized to the existing lesson clock.
- Differentiated unverified catalog status from a checked negative. Corrected the Log4Shell DNS example and derived simulated log sources from the source field.


## 1.1.0

- Added a loopback-only Git Bash launcher and portable build with an offline mode.
- Added local timestamped lesson notes, text export and jump-to-event inspection.
- Corrected response direction labels, Windows asset paths and keyboard activation.

## 1.0.0

- The integration branch is the release candidate: design-preview studio, scene cache, synchronized simulated logs, generated CVE animation, responsive controls, and the private lookup bundle.
- The Logs view adds a SOC training desk. Windows Security, Sysmon, Zeek, Suricata, firewall, DNS, web, authentication, and audit rows are synthetic, filtered, searchable, and exportable as JSON or CSV. Suspicious activity, possible impact, fictional-scenario evidence, and defensive investigation stay labeled apart. No exploit text is included.
- A 403 or 429 from an advisory source is retried once. A second failure stays “source unavailable,” not “not found.”
- CISA KEV is checked only when a lookup can reach it: the private Worker route `/kev`, or a server that can download the public catalog. The static page does not call CISA directly. Unknown is still not the same as absent. NVD’s `cisaExploitAdd` field is still honored when that record arrives.
- Duplicate in-flight lookups for the same CVE share one request.

## 0.9.6

- A CVE outside the reviewed catalog now gets an educational animation when the advisory supports one. Mapped weaknesses reuse the existing class templates. Web, memory, authentication, operating-system, database, and library pictures are separate layouts. Normal TLS, HTTP, DNS, and SSH examples are used only when the advisory is about that protocol.
- Conceptual events are not drawn as network frames. Information-only, reserved, rejected, and unavailable records still have no invented motion.
- Optional storyboard assist validates a JSON draft and falls back to the deterministic lesson. No provider is configured, and none is required.
- `workers/intel.js` can be the browser’s source proxy. `wrangler.toml` is local-only and is not deployed.

## 0.9.5


- A dynamic lesson can be built from a CVE id that is not in the reviewed catalog. The pipeline reads public CVE.org, CVE list, NVD, GitHub Advisory, Red Hat, Ubuntu, MSRC, and Cisco records when each one answers.
- A failed or rate-limited source stays “source unavailable.” It is not treated as “not found,” and it does not wipe facts from a source that did answer.
- Generated lessons draw named architecture only. They do not invent packets, payloads, or a reviewed-lesson label. Catalog lessons are unchanged.
- Latest CVEs browses an NVD publication window (today, yesterday, 7 days, 30 days, or a custom range up to 120 days), with filters, pagination, and local bookmarks.
- Cached lessons expire after six hours. A changed fingerprint keeps the previous score and product in a short history. No model provider is called.
- `workers/intel.js` is an allowlisted proxy sketch. It is not deployed.

## 0.9.4

- The production studio uses the design-preview system: navy panels, dotted stage, isometric device art, mint / lilac / coral traffic, four views, caption, transport, and a chapter rail.
- Live playback and the recorder share one scene cache. Routes, curves, and cumulative distances are computed when the lesson changes, not on every frame.
- The playback clock updates the stage and the transport without re-rendering the rest of the page on each frame.
- Subtitle cues are media timestamps: a partial range is rebased to the export window, then divided by the export speed (0.5×, 1×, 2×, 4×). Imported audio uses that same speed and starts at the lesson time of the window, so a sample at lesson time T is heard when the picture shows T. A range that is inverted, outside the lesson, or shorter than 0.2s is rejected.
- Recording still does not synthesize speech into the file. The design prototype is not embedded.

## 0.9.3

- Links bend, and the same curve is used by the live topology and the video frame.
- Export covers the full lesson, the current stage, or a nearby range. Speed defaults to 1×. Resolutions include 720p, 1080p, portrait 1080×1920, and 4K. Frame rates are 24, 30, and 60. Progress and cancel are in the export panel.
- MP4 is offered only when the browser can encode it. WebM is never renamed.
- Live narration uses the browser’s own voices. A narration script can be downloaded. An imported audio file is mixed into the recording. Speech synthesis is not captured into the file.
- Reviewed lessons added: SMB, IPsec, DNS over HTTPS, WebSocket, and Zerologon (CVE-2020-1472).
- NVD lookup can use `NVD_PROXY` or `VITE_NVD_PROXY`. `workers/nvd.js` adds a health check, CORS, a short rate limit, and one retry. It is not deployed.

## 0.9.1

- Environment labels require an explicit component phrase. “Apache Log4j library” is a library, “Windows kernel driver” is a driver, “Linux kernel” is a kernel, and “Apache desktop application” is a desktop application. A tie between two environments stays generic.

## 0.9.0


- WebM export of the first 16 seconds of the lesson at 4×, in 16:9 or 9:16, with burned-in captions. The page plays the file back. There is no spoken track and no MP4. The record controls appear after load so server HTML matches the client.
- A WebVTT download uses the selected reading level and language.
- `workers/nvd.js` is an undeployed Cloudflare Worker sketch for caching NVD. Nothing was published.

## 0.8.0

- Class pictures stay conceptual. When an advisory names an environment (web server, local application, Windows, or Linux), labels, the first event, and the confidence change to source-supported. Generic advisories stay identical, so the 100-CVE fingerprint check still holds.
- Template timing follows the text and the events. Durations are no longer a four-second ladder, and a test fails if a class sits idle longer than eight seconds.
- Beginner, intermediate, and advanced explanations differ in English and Spanish.
- Reviewed lessons added: ICMP, ARP, DHCP, Shellshock, NAT, SMTP, IPv6 neighbor discovery, QUIC, FTP, LDAP, and BlueKeep. BlueKeep does not show a request.
- NVD lookups cache successes, retry one rate limit, ignore an aborted call, and drop a stale response when a newer search has started.
- The camera follows the stage until the viewer pans or zooms. Reset turns follow back on. Loop, a clean canvas, and synthetic defender notes are in the studio.

## 0.7.0

- Replaced the one-packet “Untrusted input” class animation with 20 distinct educational templates.
- Unmapped CVEs no longer keep the previous lesson or invent traffic. They show the advisory as information only.
- Class names open the matching conceptual picture. The label stays Conceptual, not Verified.
- Camera focus, an internal diagram, and a highlighted path follow the active stage.
- Tests cover 100 synthetic CVE records and fail if two classes share a topology, stage list, or event sequence.

## 0.6.0

- Zoom, pan, and fullscreen on the topology.
- Added CHANGELOG, ROADMAP, TEST_RESULTS, KNOWN_ISSUES, and a GitHub Actions test workflow.

## 0.5.0

- Committed the studio engine: long reviewed lessons, exact search, routing, bilingual inspector, and NVD lookup.
