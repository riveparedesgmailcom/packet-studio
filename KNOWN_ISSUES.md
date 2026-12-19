# Known issues

- Class pictures and generated lessons are educational models, not reconstructions of a CVE’s packets. Conceptual events are not network captures.
- Chrome’s MediaRecorder writes WebM. MP4 appears only if `isTypeSupported("video/webm")` is false and MP4 is supported. Files are not renamed.
- WebM files from MediaRecorder sometimes omit a duration in the header. Playback still advances.
- Live narration uses `speechSynthesis`. It is not mixed into the recording. Import an audio file when the video needs a soundtrack.
- 3840×2160 and 60 fps are selectable. They were not measured separately from 1080p and 24 fps.
- The private build bundles workers/intel.js and can read the CISA KEV catalog at `/kev`. The default static build does not call CISA, so “not checked” is not “not listed.” NVD’s own KEV timestamp is used when that record is present. External source availability, rate limits and publication delays can affect results.
- Advisory highlighting requires a locally available browser LanguageModel. Without one the original text stays visible. No paid model service is configured.
- Sensor records use selected simulated fields. Log times are teaching offsets. The video export shows the network canvas and narration captions only.
- None of the 100 cached NVD rows from 18–19 Dec 2026 described TLS, DNS, SSH, or HTTP as the subject, so that sample produced no protocol-mode lesson. A synthetic TLS advisory does.
- Not yet reviewed: BGP, VPN, WireGuard, DNSSEC, RADIUS, Wi-Fi, SNMP, NTP, PrintNightmare, Spring4Shell.
