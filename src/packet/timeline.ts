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
  let current: Beat | undefined;
  for (const beat of beats) {
    if (beat.t <= time) current = beat;
  }
  return current;
}

export function beatIndex(scenario: Scenario, time: number): number {
  let index = 0;
  scenario.beats.forEach((beat, i) => {
    if (beat.t <= time) index = i;
  });
  return index;
}

export function stageNames(scenario: Scenario): string[] {
  const seen: string[] = [];
  for (const beat of scenario.beats) {
    if (!seen.includes(beat.stage)) seen.push(beat.stage);
  }
  return seen;
}
