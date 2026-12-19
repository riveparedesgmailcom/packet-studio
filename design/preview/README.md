# Packet Studio visual handoff

Open index.html locally. The opening frame is Heartbleed at 45 seconds. Press play, scrub back to 18 seconds, then jump to Patched. Try Library for TCP and DNS, Design kit for symbols, and Export for both video compositions.

## Grok Build Mode implementation brief

Use this package as the visual reference for the existing Packet Studio React application. Keep its scenario library, search, NVD handling, recorder, narration and tests. The HTML demonstrates layout and interaction with three synthetic samples. Keep the production data and clock. Port the visuals as components rather than embedding the prototype.

| Surface | Implementation |
| --- | --- |
| Studio.tsx | Use the header, lesson title, four tabs, caption and transport bar. At 970px stack the chapter rail below playback. At 620px put the seek bar on its own line. Preserve keyboard focus across frames. |
| Topology.tsx | Use the supplied SVG artwork, center routes on devices and move packets along actual intermediate hops. Keep all labels outside the illustrations. Show a short destination pulse on arrival. |
| Sequence | Show sender, receiver, timing and direction. Represent internal events as local markers. Add timestamps and keyboard selection. |
| Inspector | Reuse paired label and value rows for decoded fields. Preserve protocol layers and byte selections. Distinguish endpoint illustrations from passive observations. |
| Analyst | Align synthetic log rows with lesson time. Selecting a row should seek to the matching stage. Keep observation points visible. |
| RecordClip.tsx and paint.ts | Match the same device art, colors and timeline. Landscape uses the wide scene. Portrait rearranges content and wraps captions. Keep captions inside a 10% safe area. Preserve all recording settings. |
| Search and library | Populate cards from the full catalog. Include loading, ambiguous results, information-only, offline and retry states. Keep evidence labels visible. |

## Visual rules

Use theme.css variables. Mint marks outbound traffic, lilac marks responses and coral overrides either for exposure. Pair colors with explicit direction and event labels. Use white headings, muted supporting copy and tabular timing. Body size 14–16px. Aim for 44px touch targets. Use the system font stack for offline rendering.

Use one source of time for live and recorded frames. On pause, freeze the packet and any camera animation. On seek, reconstruct the frame directly. Reduced motion should show static arrows and destination emphasis. Keep the patched discard local. Never show a packet carrying a conceptual impact.

For other templates use memory blocks for memory boundaries, labeled process lanes for local events, nested boundaries for containers, permission matrices for identity, folder branches for storage and utilization plots for availability. Show only source-supported relationships. Label conceptual models and synthetic telemetry in both languages.

Test at 375, 390, 768, 1366 and 1920 pixels. Check long Spanish text, keyboard navigation, full-screen exit, pause, seek, lesson changes and 16:9 and 9:16 output. Deliver screenshots and playable exports for review. Keep deployment separate.
