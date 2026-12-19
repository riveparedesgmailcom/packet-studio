import { deviceImage, preloadDeviceArt } from "./device-art.ts";
import { explanation, type Level } from "./levels.ts";
import { COLORS, frameScene, indexScene } from "./scene.ts";
import { activeBeat } from "./timeline.ts";
import type { Scenario } from "./types.ts";

const ACCENTS = [COLORS.mint, COLORS.muted, COLORS.risk];
let grid: CanvasPattern | null = null;

export function preparePaint(): Promise<void> {
  return preloadDeviceArt(ACCENTS);
}

function dotGrid(ctx: CanvasRenderingContext2D): CanvasPattern | null {
  if (grid) return grid;
  if (typeof document === "undefined") return null;
  const tile = document.createElement("canvas");
  tile.width = 19;
  tile.height = 19;
  const ink = tile.getContext("2d");
  if (!ink) return null;
  ink.fillStyle = "#24344a";
  ink.fillRect(0, 0, 1.4, 1.4);
  grid = ctx.createPattern(tile, "repeat");
  return grid;
}

/** Draws one lesson frame. Used by the WebM recorder. Same scene model as the live view. */
export function paintFrame(
  ctx: CanvasRenderingContext2D,
  scenario: Scenario,
  time: number,
  level: Level,
  es: boolean,
  width: number,
  height: number,
) {
  const portrait = height > width;
  ctx.save();
  const scale = Math.min(width, height) / 720;
  ctx.scale(scale, scale);
  width /= scale;
  height /= scale;
  const safeX = width * 0.06;
  const safeY = height * 0.055;
  const usable = width - 2 * safeX;
  ctx.textAlign = "left";
  ctx.fillStyle = COLORS.bg;
  ctx.fillRect(0, 0, width, height);
  const pattern = dotGrid(ctx);
  if (pattern) {
    ctx.fillStyle = pattern;
    ctx.fillRect(0, 0, width, height);
  }
  const beat = activeBeat(scenario.beats, time);
  const frame = frameScene(scenario, time);
  const scene = indexScene(scenario);

  ctx.fillStyle = COLORS.mint;
  ctx.font = "700 15px system-ui, sans-serif";
  ctx.fillText("PACKET STUDIO", safeX, safeY + 18);
  ctx.fillStyle = COLORS.text;
  const title = es ? scenario.titleEs : scenario.title;
  const headingSize = portrait ? 28 : 32;
  ctx.font = `700 ${headingSize}px system-ui, sans-serif`;
  drawLines(ctx, title, safeX, safeY + 59, usable, headingSize + 5, 2);
  ctx.fillStyle = COLORS.muted;
  ctx.font = "19px system-ui, sans-serif";
  const stageTitle = beat ? (es ? beat.titleEs : beat.title) : "";
  drawLines(ctx, stageTitle, safeX, safeY + 128, usable, 24, 2);

  const top = safeY + 162;
  const captionTop = height * (portrait ? 0.66 : 0.72);
  const left = safeX;
  const boxW = width - safeX * 2;
  const boxH = captionTop - top - 52;
  const at = (x: number, y: number) => ({ x: left + 60 + (x / 100) * (boxW - 120), y: top + 42 + (y / 100) * (boxH - 130) });

  ctx.lineJoin = "round";
  ctx.lineCap = "round";
  for (const link of scene.links) {
    const hot = frame.hotEdges.has(link.key);
    ctx.beginPath();
    link.curve.points.forEach((point, index) => {
      const p = at(point.x, point.y);
      if (index === 0) ctx.moveTo(p.x, p.y);
      else ctx.lineTo(p.x, p.y);
    });
    ctx.strokeStyle = hot ? COLORS.mint : "#39546d";
    ctx.lineWidth = hot ? 3 : 2;
    ctx.setLineDash(hot ? [] : [6, 6]);
    ctx.stroke();
  }
  ctx.setLineDash([]);

  const artW = Math.max(portrait ? 64 : 78, Math.min(portrait ? 108 : 150, boxW / Math.max(3, scenario.devices.length)));
  const artH = artW * (140 / 180);
  for (const device of scenario.devices) {
    const p = at(device.x, device.y);
    const accent = frame.hot.has(device.id) ? COLORS.mint : COLORS.muted;
    const img = deviceImage(device.kind, accent);
    if (img) ctx.drawImage(img, p.x - artW / 2, p.y - artH / 2, artW, artH);
    else {
      ctx.strokeStyle = accent;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.ellipse(p.x, p.y + artH * 0.22, artW * 0.28, artH * 0.08, 0, 0, Math.PI * 2);
      ctx.stroke();
    }
    ctx.fillStyle = COLORS.text;
    ctx.font = "650 18px system-ui, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(device.label, p.x, p.y + artH / 2 + 17, portrait ? 128 : 180);
    ctx.fillStyle = COLORS.muted;
    ctx.font = "14px ui-monospace, monospace";
    ctx.fillText(device.ip, p.x, p.y + artH / 2 + 37, portrait ? 128 : 180);
    ctx.textAlign = "left";
  }

  for (const pulse of frame.pulses) {
    const p = at(pulse.x, pulse.y);
    ctx.strokeStyle = pulse.color;
    ctx.lineWidth = 3;
    ctx.beginPath();
    ctx.arc(p.x, p.y, 22, 0, Math.PI * 2);
    ctx.stroke();
  }

  for (const [i, flight] of frame.flights.entries()) {
    const p = at(flight.x, flight.y);
    ctx.save();
    ctx.translate(p.x, p.y);
    ctx.rotate((flight.angle * Math.PI) / 180);
    ctx.fillStyle = flight.color;
    ctx.beginPath();
    ctx.roundRect(-16, -10, 32, 20, 5);
    ctx.fill();
    ctx.restore();
    const slot = boxW / frame.flights.length;
    const label = flight.label;
    ctx.font = "600 18px system-ui, sans-serif";
    ctx.fillStyle = flight.color;
    ctx.textAlign = "center";
    ctx.fillText(label, left + slot * (i + 0.5), captionTop - 20, slot - 12);
    ctx.textAlign = "left";
  }

  const caption = beat ? explanation(beat, level, es) : "";
  const capX = safeX;
  const capY = captionTop;
  const capW = width - safeX * 2;
  const capH = height - capY - safeY;
  ctx.fillStyle = COLORS.panel;
  ctx.fillRect(capX, capY, capW, capH);
  ctx.strokeStyle = COLORS.line;
  ctx.strokeRect(capX, capY, capW, capH);
  ctx.fillStyle = COLORS.text;
  ctx.font = `${portrait ? 25 : 21}px system-ui, sans-serif`;
  const lineHeight = portrait ? 34 : 27;
  const next = scenario.beats.find(item => item.t > time)?.t ?? scenario.duration;
  const progress = beat ? (time - beat.t) / Math.max(0.01, next - beat.t) : 0;
  drawLines(ctx, caption, capX + 22, capY + 34, capW - 44, lineHeight,
    Math.max(1, Math.floor((capH - 32) / lineHeight)), progress);
  ctx.restore();
}

function drawLines(ctx: CanvasRenderingContext2D, value: string, x: number, y: number,
  width: number, step: number, rows: number, progress?: number) {
  const lines: string[] = [];
  let row = "";
  for (const word of value.trim().split(/\s+/)) {
    const next = row ? row + " " + word : word;
    if (row && ctx.measureText(next).width > width) {
      lines.push(row);
      row = word;
    } else row = next;
  }
  if (row) lines.push(row);
  const pages = Math.ceil(lines.length / rows);
  const start = progress === undefined ? 0 : Math.max(0, Math.min(pages - 1, Math.floor(progress * pages))) * rows;
  lines.slice(start, start + rows).forEach((line, i) => {
    if (progress === undefined && i === rows - 1 && lines.length > rows) {
      while (line && ctx.measureText(line + "…").width > width) line = line.slice(0, -1);
      line = line.trimEnd() + "…";
    }
    ctx.fillText(line, x, y + step * i, width);
  });
}
