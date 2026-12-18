# Known issues

- NVD lookup runs in the browser against `services.nvd.nist.gov`. A missing CORS header or a rate limit shows the error string and leaves the current lesson on screen. It does not invent a scenario.
- Generated CVE pictures are class models. They are not a packet-by-packet reconstruction, and the UI says so.
- The sequence view lists stages and packets. It is not yet a time-scaled ladder.
- Fullscreen targets the topology frame, not the inspector.
- Zoom and pan are not in the automated tests beyond the scale clamp. Drag math is not unit-tested.
- ARP, DHCP, ICMP, and a standalone SMB lesson are not in the library.
- Cloudflare and video export are not implemented.
