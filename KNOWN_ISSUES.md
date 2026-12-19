# Known issues

- Class pictures are conceptual models of a weakness, not reconstructions of a CVE’s packets. An environment label is added only when the advisory names that environment.
- Chrome’s MediaRecorder writes WebM. MP4 appears only if `isTypeSupported("video/webm")` is false and MP4 is supported. Files are not renamed.
- WebM files from MediaRecorder sometimes omit a duration in the header. Playback still advances.
- Live narration uses `speechSynthesis`. It is not mixed into the recording. Import an audio file when the video needs a soundtrack.
- 3840×2160 and 60 fps are selectable. They were not measured separately from 1080p and 24 fps.
- `workers/nvd.js` and `workers/intel.js` are not deployed. Set `VITE_NVD_PROXY` or `NVD_PROXY` to use the NVD proxy.
- Dynamic lessons are not verified reconstructions. They omit packets when the advisory does not publish a packet sequence. The CISA KEV catalog is not downloaded by default, so “not checked” is not “not listed.”
- No AI provider is configured. Storyboards fall back to deterministic component selection. Instruction-like text inside an advisory is ignored.
- Not yet reviewed: BGP, VPN, WireGuard, DNSSEC, RADIUS, Wi-Fi, SNMP, NTP, PrintNightmare, Spring4Shell.
