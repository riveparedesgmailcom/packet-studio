# Known issues

- Class pictures and generated lessons are educational models, not reconstructions of a CVE’s packets. Conceptual events are not network captures.
- Chrome’s MediaRecorder writes WebM. MP4 appears only if `isTypeSupported("video/webm")` is false and MP4 is supported. Files are not renamed.
- WebM files from MediaRecorder sometimes omit a duration in the header. Playback still advances.
- Live narration uses `speechSynthesis`. It is not mixed into the recording. Import an audio file when the video needs a soundtrack.
- 3840×2160 and 60 fps are selectable. They were not measured separately from 1080p and 24 fps.
- `workers/nvd.js` and `workers/intel.js` are not deployed. `wrangler.toml` is local-only. No DNS change was made.
- The CISA KEV catalog is not downloaded by default, so “not checked” is not “not listed.”
- No AI provider is configured. A bad or missing model falls back to the deterministic lesson. Do not put an API key in the browser. A Grok subscription is not an API credential.
- None of the 100 cached NVD rows from 18–19 Dec 2026 described TLS, DNS, SSH, or HTTP as the subject, so that sample produced no protocol-mode lesson. A synthetic TLS advisory does.
- Not yet reviewed: BGP, VPN, WireGuard, DNSSEC, RADIUS, Wi-Fi, SNMP, NTP, PrintNightmare, Spring4Shell.
