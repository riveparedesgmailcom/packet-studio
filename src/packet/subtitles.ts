import type { Level } from "./levels.ts";
import { explanation } from "./levels.ts";
import type { Scenario } from "./types.ts";

function stamp(seconds: number): string {
  const ms = Math.max(0, Math.round(seconds * 1000));
  const h = Math.floor(ms / 3600000);
  const m = Math.floor((ms % 3600000) / 60000);
  const s = Math.floor((ms % 60000) / 1000);
  const milli = ms % 1000;
  const pad = (value: number, width = 2) => String(value).padStart(width, "0");
  return `${pad(h)}:${pad(m)}:${pad(s)}.${pad(milli, 3)}`;
}

/** Burn-in source and a downloadable track. Cues are the lesson text, not a transcript of a recording. */
export function webvtt(
  scenario: Scenario,
  level: Level,
  es: boolean,
  window?: { start: number; end: number },
): string {
  const start = window?.start ?? 0;
  const end = window?.end ?? scenario.duration;
  const lines = ["WEBVTT", ""];
  let cue = 1;
  scenario.beats.forEach((beat, index) => {
    const beatEnd = scenario.beats[index + 1]?.t ?? scenario.duration;
    const from = Math.max(beat.t, start);
    const to = Math.min(beatEnd, end);
    if (to - from < 0.05) return;
    lines.push(String(cue));
    cue += 1;
    lines.push(`${stamp(from - start)} --> ${stamp(Math.max(to - start, from - start + 0.4))}`);
    lines.push(explanation(beat, level, es).replace(/\s+/g, " ").trim());
    lines.push("");
  });
  return lines.join("\n");
}
