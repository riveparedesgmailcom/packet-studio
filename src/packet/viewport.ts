export const SCALE_MIN = 0.6;
export const SCALE_MAX = 2.8;

export function clampScale(value: number): number {
  if (!Number.isFinite(value)) return 1;
  return Math.min(SCALE_MAX, Math.max(SCALE_MIN, value));
}

export function stepScale(current: number, direction: -1 | 1): number {
  const factor = direction < 0 ? 1 / 1.12 : 1.12;
  return Math.round(clampScale(current * factor) * 100) / 100;
}
