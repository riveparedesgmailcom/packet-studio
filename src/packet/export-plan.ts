import type { Level } from "./levels.ts";
import { explanation } from "./levels.ts";
import type { Scenario } from "./types.ts";

export type ExportScope = "lesson" | "stage" | "range";

export interface ExportRequest {
  scope: ExportScope;
  stage?: string;
  rangeStart?: number;
  rangeEnd?: number;
  speed: number;
  fps: number;
}

export function exportWindow(scenario: Scenario, request: ExportRequest): { start: number; end: number } {
  if (request.scope === "stage") {
    const index = scenario.beats.findIndex((beat) => beat.stage === request.stage);
    const beat = scenario.beats[index];
    if (!beat) return { start: 0, end: scenario.duration };
    const end = scenario.beats[index + 1]?.t ?? scenario.duration;
    return { start: beat.t, end: Math.max(beat.t + 0.2, end) };
  }
  if (request.scope === "range") {
    const start = clamp(request.rangeStart ?? 0, 0, scenario.duration);
    const end = clamp(request.rangeEnd ?? scenario.duration, start + 0.2, scenario.duration);
    return { start, end };
  }
  return { start: 0, end: scenario.duration };
}

export function frameCount(span: { start: number; end: number }, fps: number, speed: number): number {
  const seconds = (span.end - span.start) / Math.max(0.25, speed);
  return Math.max(1, Math.ceil(seconds * fps));
}

export interface AudioAlign {
  /** playbackRate on the imported buffer. Equals the export speed. */
  rate: number;
  /** Seconds into the 1× narration. Equals the lesson time where the export starts. */
  offset: number;
  /** How long the picture runs. Lesson span divided by speed. */
  mediaSeconds: number;
  /** Seconds of the source buffer that are heard. */
  consumed: number;
}

/**
 * Places a 1× imported narration on an export.
 * At media time m the video shows lesson time start + m*speed,
 * and the buffer plays offset + m*rate. Those are the same sample when rate = speed and offset = start.
 */
export function alignImportedAudio(
  span: { start: number; end: number },
  speed: number,
  bufferDuration: number,
): { ok: true; align: AudioAlign } | { ok: false; reason: string } {
  if (!Number.isFinite(speed) || speed <= 0) return { ok: false, reason: "Export speed must be positive." };
  if (!Number.isFinite(bufferDuration) || bufferDuration <= 0) return { ok: false, reason: "Imported audio is empty." };
  if (!Number.isFinite(span.start) || !Number.isFinite(span.end) || !(span.end > span.start)) {
    return { ok: false, reason: "Export window is empty." };
  }
  if (span.start >= bufferDuration - 0.001) {
    return { ok: false, reason: "Imported audio ends before this export starts." };
  }
  const mediaSeconds = (span.end - span.start) / speed;
  const consumed = Math.min(span.end - span.start, bufferDuration - span.start);
  return {
    ok: true,
    align: {
      rate: speed,
      offset: span.start,
      mediaSeconds,
      consumed,
    },
  };
}

/** Reject a caller-supplied range that cannot be a real export window. */
export function invalidExportRange(duration: number, start: number, end: number): string | null {
  if (!Number.isFinite(start) || !Number.isFinite(end)) return "Range must be finite numbers.";
  if (start < -0.001 || end > duration + 0.001) return "Range is outside the lesson.";
  if (!(end > start)) return "Range end must be after the start.";
  if (end - start < 0.2) return "Range is too short to export.";
  return null;
}

export function narrationScript(scenario: Scenario, level: Level, es: boolean): string {
  const lines = [
    "Packet Studio narration script",
    "Plain text for a local voice or an external studio. This app does not call a paid voice service.",
    `Lesson: ${es ? scenario.titleEs : scenario.title}`,
    `Level: ${level}`,
    `Language: ${es ? "es" : "en"}`,
    "",
  ];
  scenario.beats.forEach((beat, index) => {
    const end = scenario.beats[index + 1]?.t ?? scenario.duration;
    lines.push(`[${beat.t.toFixed(1)}s–${end.toFixed(1)}s] ${es ? beat.titleEs : beat.title}`);
    lines.push(explanation(beat, level, es));
    lines.push("");
  });
  return lines.join("\n");
}

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, value));
}
