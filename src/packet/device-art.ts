import type { DeviceKind } from "./types.ts";

/** Isometric illustrations from design/preview, plus matching glyphs for the other device kinds. */
const BASE =
  '<ellipse cy="45" rx="60" ry="14" fill="#061021" opacity=".65"/><path d="M-65 27 0 6 65 27 65 35 0 57 -65 35Z" fill="#132840" stroke="#365477"/><path d="M-65 27 0 49 65 27" fill="none" stroke="ACCENT"/>';

const RACK =
  '<g transform="translate(0 Y)"><path d="M-40 -8 10 -18 40 -8 -10 4Z" fill="#6585ab"/><path d="M-40 -8 -10 4V24L-40 12Z" fill="#294467"/><path d="M-10 4 40 -8V12L-10 24Z" fill="#344f72"/><path d="M-3 10 20 5" stroke="#111f37" stroke-width="4"/><circle cx="31" cy="3" r="2.5" fill="ACCENT"/></g>';

const GLYPH: Record<DeviceKind, string> = {
  client:
    '<path d="M-36 -36 35 -50 35 7 -36 22Z" fill="#122643" stroke="#9bb8de" stroke-width="3"/><path d="M-36 22 35 7 54 18 -18 34 -38 25Z" fill="#9cb7d6"/><path d="M-24 22 31 11 40 16 -14 28Z" fill="#385777"/><path d="M-22 -19 -13 -14 -22 -6 M-8 -8 9 -12" stroke="ACCENT" stroke-width="3" fill="none"/>',
  browser:
    '<path d="M-36 -36 35 -50 35 7 -36 22Z" fill="#122643" stroke="#9bb8de" stroke-width="3"/><path d="M-36 22 35 7 54 18 -18 34 -38 25Z" fill="#9cb7d6"/><path d="M-24 22 31 11 40 16 -14 28Z" fill="#385777"/><circle cx="0" cy="-14" r="12" fill="none" stroke="ACCENT" stroke-width="3"/>',
  server: RACK.replace("Y", "11") + RACK.replace("Y", "-11") + RACK.replace("Y", "-33"),
  router:
    RACK.replace("Y", "6") +
    '<path d="M-24 -28V3M22 -37V-4" stroke="#99b8dd" stroke-width="4" stroke-linecap="round"/><path d="M-15 -24 Q0 -39 15 -24 M-9 -17 Q0 -26 9 -17" stroke="ACCENT" fill="none" stroke-width="3"/>',
  firewall:
    '<path d="M0 -49 37 -34Q36 14 0 32Q-36 14 -37 -34Z" fill="#2b4669" stroke="ACCENT" stroke-width="3"/><path d="M-17 -9 -4 4 18 -21" fill="none" stroke="ACCENT" stroke-width="5"/>',
  dns:
    RACK.replace("Y", "6") +
    '<circle cy="-28" r="16" fill="#1c3452" stroke="ACCENT" stroke-width="3"/><path d="M-16 -28H16M0 -44V-12M-11 -40c8 8 8 16 0 24M11 -40c-8 8 -8 16 0 24" fill="none" stroke="ACCENT" stroke-width="2"/>',
  directory:
    '<path d="M-32 -31V17A32 12 0 0 0 32 17V-31" fill="#29476b" stroke="#9cb6d4"/><ellipse cy="-31" rx="32" ry="12" fill="#547ca4" stroke="#b2cae8"/><path d="M-32 -15a32 12 0 0 0 64 0M-32 1a32 12 0 0 0 64 0" fill="none" stroke="ACCENT" stroke-width="2"/><circle cx="34" cy="-42" r="7" fill="none" stroke="ACCENT" stroke-width="3"/><path d="M40 -38 h12 v-6 h6" fill="none" stroke="ACCENT" stroke-width="3"/>',
  database:
    '<path d="M-32 -31V17A32 12 0 0 0 32 17V-31" fill="#29476b" stroke="#9cb6d4"/><ellipse cy="-31" rx="32" ry="12" fill="#547ca4" stroke="#b2cae8"/><path d="M-32 -15a32 12 0 0 0 64 0M-32 1a32 12 0 0 0 64 0" fill="none" stroke="ACCENT" stroke-width="2"/>',
  process:
    '<path d="M-48 -30 H46" stroke="#9bb8de" stroke-width="8" stroke-linecap="round"/><path d="M-48 -8 H22" stroke="ACCENT" stroke-width="8" stroke-linecap="round"/><path d="M-48 14 H6" stroke="#6585ab" stroke-width="8" stroke-linecap="round"/>',
  cloud:
    '<path d="M-32 17C-65 14 -55 -24 -30 -22C-20 -59 30 -57 32 -20C63 -18 59 18 36 17Z" fill="#38577d" stroke="ACCENT" stroke-width="3"/>',
  container:
    '<path d="M-44 -30 24 -46 48 -32 48 14 -20 30 -44 14Z" fill="#1a314c" stroke="#9bb8de" stroke-width="3"/><path d="M-26 -12 14 -24 30 -14 30 10 -10 20 -26 10Z" fill="#2b4669" stroke="ACCENT" stroke-width="3"/>',
  file: '<path d="M-42 -18 H-6 L4 -32 H42 V24 H-42Z" fill="#2b4669" stroke="#9cb6d4" stroke-width="3"/><path d="M-42 -2 H42" stroke="ACCENT" stroke-width="3"/>',
  api: '<circle cx="-26" cy="-6" r="11" fill="#2b4669" stroke="ACCENT" stroke-width="3"/><circle cx="22" cy="-22" r="11" fill="#2b4669" stroke="#9cb6d4" stroke-width="3"/><circle cx="10" cy="16" r="11" fill="#2b4669" stroke="ACCENT" stroke-width="3"/><path d="M-15 -10 12 -18 M-18 2 2 12 M14 -12 12 6" stroke="ACCENT" stroke-width="2" fill="none"/>',
  dependency:
    '<path d="M-34 -6 0 -22 34 -6 34 18 0 34 -34 18Z" fill="#2b4669" stroke="#9cb6d4" stroke-width="3"/><path d="M-34 -6 0 10 34 -6 M0 10 V34" stroke="ACCENT" fill="none" stroke-width="2"/>',
};

export const DEVICE_KINDS = Object.keys(GLYPH) as DeviceKind[];

export function deviceSvg(kind: DeviceKind, accent = "#62eccb"): string {
  const glyph = GLYPH[kind] ?? GLYPH.server;
  const body = (BASE + glyph).replaceAll("ACCENT", accent);
  return `<svg viewBox="0 0 180 140" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><g transform="translate(90 69)">${body}</g></svg>`;
}

const images = new Map<string, HTMLImageElement>();

/** Decode the shared SVG artwork once so the recorder can draw the same illustrations. */
export function preloadDeviceArt(accents: string[]): Promise<void> {
  if (typeof Image === "undefined") return Promise.resolve();
  const jobs: Promise<void>[] = [];
  for (const kind of DEVICE_KINDS) {
    for (const accent of accents) {
      const key = `${kind}|${accent}`;
      if (images.has(key)) continue;
      const img = new Image();
      images.set(key, img);
      jobs.push(
        new Promise((resolve) => {
          img.onload = () => resolve();
          img.onerror = () => resolve();
          img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(deviceSvg(kind, accent))}`;
        }),
      );
    }
  }
  return Promise.all(jobs).then(() => undefined);
}

export function deviceImage(kind: DeviceKind, accent: string): HTMLImageElement | undefined {
  const img = images.get(`${kind}|${accent}`);
  if (!img || !img.complete || img.naturalWidth === 0) return undefined;
  return img;
}
