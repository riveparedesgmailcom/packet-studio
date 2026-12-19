## Playback frames after the clock split

Same Chromium, same 1366×768, Heartbleed playing, 90 animation frames:

- average 19.63 ms (about 50.9 fps)
- p50 16.7 ms
- p95 33.4 ms
- max 66.6 ms
- 12 frames slower than 18.2 ms

The p95 did not move. This sandbox's Chromium is not a 60 fps desktop, so the routing speedup above is the reliable gain. Phone CPU and heap were not measured.