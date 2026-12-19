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
  const safeX = width * 0.1;
  const safeY = height * 0.1;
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
  ctx.font = `700 ${portrait ? 22 : 28}px system-ui, sans-serif`;
  const title = es ? scenario.titleEs : scenario.title;
  ctx.fillText(title.slice(0, portrait ? 42 : 72), safeX, safeY + (portrait ? 48 : 54));
  ctx.fillStyle = COLORS.muted;
  ctx.font = "15px system-ui, sans-serif";
  const stageTitle = beat ? (es ? beat.titleEs : beat.title) : "";
  ctx.fillText(stageTitle.slice(0, portrait ? 48 : 90), safeX, safeY + (portrait ? 74 : 82));

  const top = safeY + (portrait ? 96 : 108);
  const captionTop = height * (portrait ? 0.68 : 0.74);
  const left = safeX;
  const boxW = width - safeX * 2;
  const boxH = Math.max(80, captionTop - top - 12);
  const at = (x: number, y: number) => ({ x: left + (x / 100) * boxW, y: top + (y / 100) * boxH });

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

  const artW = Math.max(portrait ? 64 : 78, Math.min(portrait ? 96 : 128, boxW / Math.max(3, scenario.devices.length)));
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
    ctx.font = `${portrait ? 13 : 15}px system-ui, sans-serif`;
    ctx.textAlign = "center";
    ctx.fillText(device.label, p.x, p.y + artH / 2 + 16);
    ctx.fillStyle = COLORS.muted;
    ctx.font = "12px ui-monospace, monospace";
    ctx.fillText(device.ip, p.x, p.y + artH / 2 + 32);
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

  for (const flight of frame.flights) {
    const p = at(flight.x, flight.y);
    ctx.save();
    ctx.translate(p.x, p.y);
    ctx.rotate((flight.angle * Math.PI) / 180);
    ctx.fillStyle = flight.color;
    ctx.beginPath();
    ctx.roundRect(-16, -10, 32, 20, 5);
    ctx.fill();
    ctx.restore();
    ctx.font = "13px system-ui, sans-serif";
    const label = flight.label;
    const chipW = Math.min(boxW * 0.46, ctx.measureText(label).width + 16);
    const chipX = Math.min(left + boxW - chipW, Math.max(left, p.x + 14));
    const chipY = Math.max(top, p.y - 36);
    ctx.fillStyle = "#121e30";
    ctx.fillRect(chipX, chipY, chipW, 22);
    ctx.fillStyle = flight.color;
    ctx.fillText(label, chipX + 8, chipY + 15, chipW - 12);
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
  ctx.font = `${portrait ? 15 : 17}px system-ui, sans-serif`;
  const maxRows = Math.max(2, Math.floor((capH - 36) / 22));
  wrap(ctx, caption, capX + 16, capY + 28, capW - 32, 22, maxRows);
  ctx.fillStyle = COLORS.muted;
  ctx.font = "12px system-ui, sans-serif";
  const footer = es ? "Subtítulos en imagen · el audio se añade aparte" : "Burned-in captions · audio is added separately";
  ctx.fillText(footer, capX + 16, capY + capH - 12);
}

function wrap(
  ctx: CanvasRenderingContext2D,
  text: string,
  x: number,
  y: number,
  max: number,
  line: number,
  rows: number,
) {
  const words = text.split(/\s+/);
  let row = "";
  let cursor = y;
  let count = 0;
  for (const word of words) {
    const next = row ? `${row} ${word}` : word;
    if (ctx.measureText(next).width > max && row) {
      ctx.fillText(row, x, cursor);
      row = word;
      cursor += line;
      count += 1;
      if (count >= rows) return;
    } else row = next;
  }
  if (row && count < rows) ctx.fillText(row, x, cursor);
}
