import { explanation, type Level } from "./levels.ts";
import { curveBetween, pathPoints, pointAlong, shortestPath, type Point } from "./routing.ts";
import { activeBeat, progressOf } from "./timeline.ts";
import type { Scenario } from "./types.ts";

const TONE: Record<string, string> = {
  info: "#6cb6e0",
  ok: "#2fbf9b",
  warn: "#e0ae62",
  danger: "#e07070",
};

/** Draws one lesson frame. Used by the WebM recorder. Not a packet capture. */
export function paintFrame(
  ctx: CanvasRenderingContext2D,
  scenario: Scenario,
  time: number,
  level: Level,
  es: boolean,
  width: number,
  height: number,
) {
  ctx.fillStyle = "#071018";
  ctx.fillRect(0, 0, width, height);
  const beat = activeBeat(scenario.beats, time);
  ctx.fillStyle = "#2fbf9b";
  ctx.font = "600 14px sans-serif";
  ctx.fillText("PACKET STUDIO", 28, 36);
  ctx.fillStyle = "#e7eef6";
  ctx.font = "600 22px sans-serif";
  const title = es ? scenario.titleEs : scenario.title;
  ctx.fillText(title.slice(0, 64), 28, 68);
  ctx.fillStyle = "#8ea0b3";
  ctx.font = "14px sans-serif";
  ctx.fillText(beat ? (es ? beat.titleEs : beat.title) : "", 28, 94);

  const left = 48;
  const top = 120;
  const boxW = width - 96;
  const boxH = height - 280;
  const at = (point: Point) => ({ x: left + (point.x / 100) * boxW, y: top + (point.y / 100) * boxH });

  ctx.strokeStyle = "#243444";
  ctx.lineWidth = 2;
  ctx.lineJoin = "round";
  for (const [a, b] of scenario.links) {
    const da = scenario.devices.find((device) => device.id === a);
    const db = scenario.devices.find((device) => device.id === b);
    if (!da || !db) continue;
    const samples = curveBetween(da, db);
    ctx.beginPath();
    samples.forEach((point, index) => {
      const p = at(point);
      if (index === 0) ctx.moveTo(p.x, p.y);
      else ctx.lineTo(p.x, p.y);
    });
    ctx.stroke();
  }

  const flying = scenario.packets.filter((packet) => {
    const u = progressOf(packet, time);
    return u >= 0 && u < 1;
  });
  const hot = new Set<string>();
  for (const packet of flying) {
    const u = progressOf(packet, time);
    if (u < 0.18) hot.add(packet.from);
    if (u > 0.82) hot.add(packet.to);
  }

  for (const device of scenario.devices) {
    const p = at(device);
    ctx.fillStyle = hot.has(device.id) ? "#172433" : "#101a24";
    ctx.strokeStyle = hot.has(device.id) ? "#2fbf9b" : "#243444";
    ctx.lineWidth = hot.has(device.id) ? 3 : 2;
    ctx.beginPath();
    ctx.roundRect(p.x - 18, p.y - 18, 36, 36, 10);
    ctx.fill();
    ctx.stroke();
    drawGlyph(ctx, device.kind, p.x, p.y, hot.has(device.id) ? "#2fbf9b" : "#8ea0b3");
    ctx.fillStyle = "#e7eef6";
    ctx.font = "13px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(device.label, p.x, p.y + 40);
    ctx.fillStyle = "#8ea0b3";
    ctx.font = "11px sans-serif";
    ctx.fillText(device.ip, p.x, p.y + 56);
    ctx.textAlign = "left";
  }

  for (const packet of flying) {
    const u = progressOf(packet, time);
    const ids = shortestPath(scenario.links, packet.from, packet.to) ?? [packet.from, packet.to];
    const anchors = ids.map((id) => {
      const device = scenario.devices.find((item) => item.id === id);
      return { x: device?.x ?? 50, y: device?.y ?? 50 };
    });
    const pos = at(pointAlong(pathPoints(anchors), u));
    ctx.fillStyle = TONE[packet.tone] ?? "#6cb6e0";
    ctx.beginPath();
    ctx.arc(pos.x, pos.y, 8, 0, Math.PI * 2);
    ctx.fill();
    ctx.font = "12px sans-serif";
    ctx.fillText(packet.label.slice(0, 48), pos.x + 12, pos.y - 12);
  }

  const caption = beat ? explanation(beat, level, es) : "";
  ctx.fillStyle = "#101a24";
  ctx.fillRect(24, height - 140, width - 48, 100);
  ctx.strokeStyle = "#243444";
  ctx.strokeRect(24, height - 140, width - 48, 100);
  ctx.fillStyle = "#e7eef6";
  ctx.font = "16px sans-serif";
  wrap(ctx, caption, 40, height - 108, width - 80, 22);
  ctx.fillStyle = "#8ea0b3";
  ctx.font = "12px sans-serif";
  ctx.fillText(es ? "Subtítulos en imagen · el audio se añade aparte" : "Burned-in captions · audio is added separately", 40, height - 52);
}

function drawGlyph(ctx: CanvasRenderingContext2D, kind: string, x: number, y: number, color: string) {
  ctx.save();
  ctx.strokeStyle = color;
  ctx.fillStyle = color;
  ctx.lineWidth = 1.6;
  ctx.beginPath();
  if (kind === "server" || kind === "database") {
    ctx.strokeRect(x - 8, y - 8, 16, 5);
    ctx.strokeRect(x - 8, y - 1, 16, 5);
    ctx.strokeRect(x - 8, y + 6, 16, 5);
  } else if (kind === "router" || kind === "firewall" || kind === "dns") {
    ctx.arc(x, y, 7, 0, Math.PI * 2);
    ctx.stroke();
  } else if (kind === "directory") {
    ctx.moveTo(x, y - 8);
    ctx.lineTo(x + 8, y);
    ctx.lineTo(x, y + 8);
    ctx.lineTo(x - 8, y);
    ctx.closePath();
    ctx.stroke();
  } else {
    ctx.strokeRect(x - 9, y - 6, 18, 12);
    ctx.moveTo(x - 4, y + 6);
    ctx.lineTo(x - 7, y + 10);
    ctx.lineTo(x + 7, y + 10);
    ctx.lineTo(x + 4, y + 6);
    ctx.stroke();
  }
  ctx.restore();
}

function wrap(ctx: CanvasRenderingContext2D, text: string, x: number, y: number, max: number, line: number) {
  const words = text.split(/\s+/);
  let row = "";
  let cursor = y;
  let rows = 0;
  for (const word of words) {
    const next = row ? `${row} ${word}` : word;
    if (ctx.measureText(next).width > max && row) {
      ctx.fillText(row, x, cursor);
      row = word;
      cursor += line;
      rows += 1;
      if (rows === 3) return;
    } else row = next;
  }
  if (row && rows < 3) ctx.fillText(row, x, cursor);
}
