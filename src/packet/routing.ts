export interface Point {
  x: number;
  y: number;
}

export function shortestPath(links: [string, string][], from: string, to: string): string[] | null {
  if (from === to) return [from];
  const adj = new Map<string, string[]>();
  for (const [a, b] of links) {
    if (!adj.has(a)) adj.set(a, []);
    if (!adj.has(b)) adj.set(b, []);
    adj.get(a)!.push(b);
    adj.get(b)!.push(a);
  }
  const queue = [from];
  const prev = new Map<string, string | null>([[from, null]]);
  while (queue.length) {
    const cur = queue.shift()!;
    if (cur === to) break;
    for (const next of adj.get(cur) ?? []) {
      if (prev.has(next)) continue;
      prev.set(next, cur);
      queue.push(next);
    }
  }
  if (!prev.has(to)) return null;
  const path: string[] = [];
  let cursor: string | null = to;
  while (cursor) {
    path.push(cursor);
    cursor = prev.get(cursor) ?? null;
  }
  return path.reverse();
}

export function pointAlong(points: Point[], t: number): Point {
  if (points.length === 0) return { x: 0, y: 0 };
  if (points.length === 1 || t <= 0) return points[0]!;
  if (t >= 1) return points[points.length - 1]!;
  const lengths: number[] = [];
  let total = 0;
  for (let i = 1; i < points.length; i++) {
    const len = Math.hypot(points[i]!.x - points[i - 1]!.x, points[i]!.y - points[i - 1]!.y);
    lengths.push(len);
    total += len;
  }
  if (total === 0) return points[0]!;
  let remain = Math.min(1, Math.max(0, t)) * total;
  for (let i = 0; i < lengths.length; i++) {
    const len = lengths[i]!;
    if (remain <= len || i === lengths.length - 1) {
      const u = len === 0 ? 0 : remain / len;
      const a = points[i]!;
      const b = points[i + 1]!;
      return { x: a.x + (b.x - a.x) * u, y: a.y + (b.y - a.y) * u };
    }
    remain -= len;
  }
  return points[points.length - 1]!;
}

export function heading(points: Point[], t: number): number {
  const a = pointAlong(points, Math.max(0, t - 0.02));
  const b = pointAlong(points, Math.min(1, t + 0.02));
  return (Math.atan2(b.y - a.y, b.x - a.x) * 180) / Math.PI;
}

/** Quadratic bend so a link is not a straight chord. Samples are shared by the canvas and the export. */
export function curveBetween(a: Point, b: Point): Point[] {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const len = Math.hypot(dx, dy) || 1;
  const sign = a.x + a.y <= b.x + b.y ? 1 : -1;
  const bend = 14 * sign;
  const cx = (a.x + b.x) / 2 + (-dy / len) * bend;
  const cy = (a.y + b.y) / 2 + (dx / len) * bend;
  const steps = 10;
  const points: Point[] = [];
  for (let i = 0; i <= steps; i += 1) {
    const t = i / steps;
    const u = 1 - t;
    points.push({
      x: u * u * a.x + 2 * u * t * cx + t * t * b.x,
      y: u * u * a.y + 2 * u * t * cy + t * t * b.y,
    });
  }
  return points;
}

export function pathPoints(anchors: Point[]): Point[] {
  if (anchors.length < 2) return anchors;
  const out: Point[] = [];
  for (let i = 1; i < anchors.length; i += 1) {
    const part = curveBetween(anchors[i - 1]!, anchors[i]!);
    if (out.length > 0) part.shift();
    out.push(...part);
  }
  return out;
}

/** Index of the segment that contains progress t, in path order. */
export function segmentIndex(points: Point[], t: number): number {
  if (points.length < 2) return 0;
  if (t <= 0) return 0;
  if (t >= 1) return points.length - 2;
  const lengths: number[] = [];
  let total = 0;
  for (let i = 1; i < points.length; i++) {
    const len = Math.hypot(points[i]!.x - points[i - 1]!.x, points[i]!.y - points[i - 1]!.y);
    lengths.push(len);
    total += len;
  }
  if (total === 0) return 0;
  let remain = Math.min(1, Math.max(0, t)) * total;
  for (let i = 0; i < lengths.length; i++) {
    const len = lengths[i]!;
    if (remain <= len || i === lengths.length - 1) return i;
    remain -= len;
  }
  return 0;
}
