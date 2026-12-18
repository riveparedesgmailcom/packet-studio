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
export function webvtt(scenario: Scenario, level: Level, es: boolean): string {
  const lines = ["WEBVTT", ""];
  scenario.beats.forEach((beat, index) => {
    const end = scenario.beats[index + 1]?.t ?? scenario.duration;
    lines.push(String(index + 1));
    lines.push(`${stamp(beat.t)} --> ${stamp(Math.max(end, beat.t + 0.4))}`);
    lines.push(explanation(beat, level, es).replace(/\s+/g, " ").trim());
    lines.push("");
  });
  return lines.join("\n");
}
