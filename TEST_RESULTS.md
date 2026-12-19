# Test results

**Version:** 0.9.3
**Command:** `npm test` and `npm run build` in the Vite tree. A Playwright script against the running studio.
**Result:** 33 passed, 0 failed. Production build succeeded.

Also checked:

- `settingOf("Apache Log4j library")` is `library`, not a web server
- `settingOf("Windows kernel driver")` is `driver`
- `settingOf("Linux kernel")` is `kernel`
- `settingOf("Apache desktop application")` is `desktop`
- A stage WebM was 1280×720, duration about 2.1s, and playback advanced
- A full ICMP lesson exported at 2× was 1920×1080
- That full file reported no audio track, which is correct when no file is imported
- Live NVD for CVE-2014-0160 still returns that record (checked earlier this session)

Browser script covers 1920×1080, 1366×768, 1024×768, 768×1024, 390×844, and 375×812.
