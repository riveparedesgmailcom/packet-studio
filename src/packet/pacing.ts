import type { Scenario } from "./types.ts";

/** Longest stretch with no stage change and no packet in flight. */
export function maxVisualGap(scenario: Scenario): number {
  const step = 0.2;
  let quiet = 0;
  let worst = 0;
  for (let time = 0; time <= scenario.duration + 0.001; time += step) {
    const flying = scenario.packets.some((packet) => {
      const progress = (time - packet.start) / packet.travel;
      return progress >= 0 && progress < 1;
    });
    const stage = scenario.beats.some((beat) => time >= beat.t && time < beat.t + 1);
    if (flying || stage) quiet = 0;
    else {
      quiet += step;
      worst = Math.max(worst, quiet);
    }
  }
  return Math.round(worst * 10) / 10;
}
