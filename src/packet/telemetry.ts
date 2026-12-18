import type { Scenario } from "./types.ts";

export interface SyntheticEvent {
  id: string;
  t: number;
  title: string;
  titleEs: string;
  detail: string;
  detailEs: string;
}

/** Teaching telemetry derived from the lesson. Every line is synthetic. */
export function syntheticEvents(scenario: Scenario): SyntheticEvent[] {
  const events: SyntheticEvent[] = [];
  scenario.packets.forEach((packet, index) => {
    events.push({
      id: `${packet.id}-send`,
      t: packet.start,
      title: `Synthetic network note ${index + 1}`,
      titleEs: `Nota de red sintética ${index + 1}`,
      detail: `${packet.from} → ${packet.to}: ${packet.label}. ${packet.defender}`,
      detailEs: `${packet.from} → ${packet.to}: ${packet.label}. ${packet.defender}`,
    });
    events.push({
      id: `${packet.id}-arrive`,
      t: Math.min(scenario.duration, packet.start + packet.travel),
      title: "Synthetic arrival",
      titleEs: "Llegada sintética",
      detail: `${packet.label} is no longer on the path. This is not a log line from a sensor.`,
      detailEs: `${packet.label} ya no está en la ruta. No es una línea de un sensor.`,
    });
  });
  return events.sort((a, b) => a.t - b.t);
}
