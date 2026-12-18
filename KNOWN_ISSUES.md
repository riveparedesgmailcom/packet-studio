# Known issues

- Class pictures are conceptual models of a CWE, not reconstructions of a CVE’s packets. The source-supported label applies only to an environment the advisory actually names.
- NVD is called from the browser in this Vite app. `workers/nvd.js` is not deployed, so a rate limit still fails in the browser.
- WebM export covers the first 16 seconds of lesson time at 4×. It has burned-in captions and no spoken audio. MP4 is not offered.
- SMB, BGP, VPN, PrintNightmare, Spring4Shell, and Zerologon are not in the reviewed catalog.
- GitHub Actions runs install, unit tests, and the production build. It does not drive a browser.
