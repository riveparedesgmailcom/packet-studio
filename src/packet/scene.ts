import { curveBetween, pathPoints, shortestPath, type Point } from "./routing.ts";
import { beatIndex } from "./timeline.ts";
import type { Device, PacketSpec, Scenario } from "./types.ts";

export const COLORS = {
  bg: "#090e19",
  stage: "#0b1423",
  panel: "#101929",
  line: "#253348",
  text: "#eff5ff",
  muted: "#a0b1c9",
  mint: "#62eccb",
  violet: "#b09bff",
  risk: "#ff897f",
  ink: "#092421",
} as const;

export interface CumPath {
  points: Point[];
  cum: number[];
  total: number;
}

export interface SceneLink {
  a: string;
  b: string;
  key: string;
  curve: CumPath;
  points: string;
}

export interface SceneRoute {
  ids: string[];
  hops: CumPath;
  curve: CumPath;
}

export interface SceneIndex {
  byId: Map<string, Device>;
  links: SceneLink[];
  routes: Map<string, SceneRoute>;
}

export interface FlightDraw {
  id: string;
  label: string;
  x: number;
  y: number;
  angle: number;
  color: string;
  u: number;
  packet: PacketSpec;
}

export interface PulseDraw {
  id: string;
  x: number;
  y: number;
  color: string;
}

export interface FrameScene {
  flights: FlightDraw[];
  pulses: PulseDraw[];
  hot: Set<string>;
  hotEdges: Set<string>;
  beatIndex: number;
}

const scenes = new WeakMap<Scenario, SceneIndex>();
const PULSE = 0.45;

export function edgeKey(a: string, b: string): string {
  return a < b ? `${a}|${b}` : `${b}|${a}`;
}

function cumulate(points: Point[]): CumPath {
  const cum = [0];
  let total = 0;
  for (let i = 1; i < points.length; i += 1) {
    total += Math.hypot(points[i]!.x - points[i - 1]!.x, points[i]!.y - points[i - 1]!.y);
    cum.push(total);
  }
  return { points, cum, total };
}

/** Same sample as pointAlong, using precomputed lengths. */
export function pointOn(path: CumPath, t: number): Point {
  const points = path.points;
  if (points.length === 0) return { x: 0, y: 0 };
  if (points.length === 1 || t <= 0 || path.total === 0) return points[0]!;
  if (t >= 1) return points[points.length - 1]!;
  const target = t * path.total;
  let lo = 1;
  let hi = path.cum.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (path.cum[mid]! < target) lo = mid + 1;
    else hi = mid;
  }
  const prev = path.cum[lo - 1]!;
  const len = path.cum[lo]! - prev;
  const u = len === 0 ? 0 : (target - prev) / len;
  const a = points[lo - 1]!;
  const b = points[lo]!;
  return { x: a.x + (b.x - a.x) * u, y: a.y + (b.y - a.y) * u };
}

/** Hop index along device anchors, matching segmentIndex. */
export function hopIndex(path: CumPath, t: number): number {
  if (path.points.length < 2 || t <= 0 || path.total === 0) return 0;
  if (t >= 1) return path.points.length - 2;
  const target = t * path.total;
  let lo = 1;
  let hi = path.cum.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (path.cum[mid]! < target) lo = mid + 1;
    else hi = mid;
  }
  return lo - 1;
}

export function flightColor(packet: PacketSpec, toKind: string | undefined): string {
  if (packet.tone === "danger" || packet.tone === "warn") return COLORS.risk;
  if (toKind === "client" || toKind === "browser") return COLORS.violet;
  return COLORS.mint;
}

function buildRoute(index: SceneIndex, scenario: Scenario, from: string, to: string): SceneRoute {
  const key = `${from}>${to}`;
  const cached = index.routes.get(key);
  if (cached) return cached;
  const ids = shortestPath(scenario.links, from, to) ?? [from, to];
  const anchors = ids.map((id) => {
    const device = index.byId.get(id);
    return { x: device?.x ?? 50, y: device?.y ?? 50 };
  });
  const route: SceneRoute = { ids, hops: cumulate(anchors), curve: cumulate(pathPoints(anchors)) };
  index.routes.set(key, route);
  return route;
}

export function indexScene(scenario: Scenario): SceneIndex {
  const cached = scenes.get(scenario);
  if (cached) return cached;
  const byId = new Map(scenario.devices.map((device) => [device.id, device]));
  const links = scenario.links.flatMap(([a, b]) => {
    const da = byId.get(a);
    const db = byId.get(b);
    if (!da || !db) return [];
    const curve = cumulate(curveBetween(da, db));
    return [
      {
        a,
        b,
        key: edgeKey(a, b),
        curve,
        points: curve.points.map((point) => `${point.x},${point.y}`).join(" "),
      },
    ];
  });
  const index: SceneIndex = { byId, links, routes: new Map() };
  for (const packet of scenario.packets) buildRoute(index, scenario, packet.from, packet.to);
  scenes.set(scenario, index);
  return index;
}

export function routeFor(scenario: Scenario, from: string, to: string): SceneRoute {
  return buildRoute(indexScene(scenario), scenario, from, to);
}

export function frameScene(scenario: Scenario, time: number, reduced = false): FrameScene {
  const index = indexScene(scenario);
  const flights: FlightDraw[] = [];
  const pulses: PulseDraw[] = [];
  const hot = new Set<string>();
  const hotEdges = new Set<string>();
  for (const packet of scenario.packets) {
    const travel = packet.travel || 0.001;
    const u = (time - packet.start) / travel;
    const route = buildRoute(index, scenario, packet.from, packet.to);
    const dest = index.byId.get(packet.to);
    const color = flightColor(packet, dest?.kind);
    if (u >= 0 && u < 1) {
      const shown = reduced ? 0.55 : u;
      const point = pointOn(route.curve, shown);
      const ahead = pointOn(route.curve, Math.min(0.98, shown + 0.04));
      const behind = pointOn(route.curve, Math.max(0.02, shown - 0.04));
      const angle = (Math.atan2(ahead.y - behind.y, ahead.x - behind.x) * 180) / Math.PI;
      flights.push({ id: packet.id, label: packet.label, x: point.x, y: point.y, angle, color, u, packet });
      if (u < 0.18) hot.add(packet.from);
      if (u > 0.82) hot.add(packet.to);
      const hop = hopIndex(route.hops, u);
      const a = route.ids[hop];
      const b = route.ids[Math.min(route.ids.length - 1, hop + 1)];
      if (a && b && a !== b) hotEdges.add(edgeKey(a, b));
      if (reduced && dest) hot.add(packet.to);
    } else if (u >= 1 && time < packet.start + travel + PULSE && dest) {
      pulses.push({ id: packet.id, x: dest.x, y: dest.y, color });
      hot.add(packet.to);
    }
  }
  return { flights, pulses, hot, hotEdges, beatIndex: beatIndex(scenario, time) };
}
