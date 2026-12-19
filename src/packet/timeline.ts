import type { Beat, PacketSpec, Scenario } from "./types";

export function progressOf(packet: PacketSpec, time: number): number {
  return (time - packet.start) / packet.travel;
}

/** In flight only. Arrived packets are gone — they must not sit on the destination. */
export function visiblePackets(packets: PacketSpec[], time: number): PacketSpec[] {
  return packets.filter((packet) => {
    const u = progressOf(packet, time);
    return u >= 0 && u < 1;
  });
}

export function activeBeat(beats: Beat[], time: number): Beat | undefined {
  if (beats.length === 0) return undefined;
  let lo = 0;
  let hi = beats.length - 1;
  let found: Beat | undefined;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const beat = beats[mid]!;
    if (beat.t <= time) {
      found = beat;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  return found;
}

export function beatIndex(scenario: Scenario, time: number): number {
  const beats = scenario.beats;
  if (beats.length === 0) return 0;
  let lo = 0;
  let hi = beats.length - 1;
  let index = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (beats[mid]!.t <= time) {
      index = mid;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  return index;
}

export function stageNames(scenario: Scenario): string[] {
  const seen: string[] = [];
  for (const beat of scenario.beats) {
    if (!seen.includes(beat.stage)) seen.push(beat.stage);
  }
  return seen;
}
