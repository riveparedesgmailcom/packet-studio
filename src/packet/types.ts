export type Tone = "info" | "ok" | "warn" | "danger";

export type DeviceKind =
  | "client"
  | "server"
  | "router"
  | "firewall"
  | "dns"
  | "directory"
  | "database"
  | "browser"
  | "process"
  | "cloud"
  | "container"
  | "file"
  | "api"
  | "dependency";

export type Overlay = "none" | "memory-ok" | "memory-leak" | "defender" | "patched";

export type Confidence = "reviewed" | "generated" | "conceptual" | "insufficient";

export type DiagramState = "ok" | "bad" | "idle" | "hot";

export interface DiagramCell {
  label: string;
  state: DiagramState;
}

export interface Diagram {
  kind: string;
  title: string;
  titleEs: string;
  note: string;
  noteEs: string;
  cells: DiagramCell[];
}

export interface Device {
  id: string;
  label: string;
  kind: DeviceKind;
  ip: string;
  x: number;
  y: number;
}

export interface LayerRow {
  name: string;
  rows: [string, string][];
}

export interface PacketSpec {
  id: string;
  from: string;
  to: string;
  label: string;
  tone: Tone;
  start: number;
  travel: number;
  protocol: string;
  srcPort: string;
  dstPort: string;
  length: string;
  flags?: string;
  purpose: string;
  purposeEs: string;
  defender: string;
  layers: LayerRow[];
  hex: string;
}

export interface Beat {
  t: number;
  stage: string;
  title: string;
  titleEs: string;
  body: string;
  bodyEs: string;
  advanced?: string;
  advancedEs?: string;
  beginner?: string;
  beginnerEs?: string;
  overlay?: Overlay;
  focus?: string;
  diagram?: Diagram;
}

export type AnimationMode = "protocol" | "conceptual" | "information";

export interface VisualEvent {
  id: string;
  kind: string;
  network: boolean;
  t: number;
  dur: number;
  label: string;
}

export interface Citation {
  label: string;
  href: string;
}

export interface Scenario {
  id: string;
  title: string;
  titleEs: string;
  summary: string;
  summaryEs: string;
  confidence: Confidence;
  citations: Citation[];
  duration: number;
  devices: Device[];
  links: [string, string][];
  beats: Beat[];
  packets: PacketSpec[];
  /** How a generated lesson should be read. Reviewed lessons omit this. */
  animationMode?: AnimationMode;
  /** Teaching events. Network is true only for a labeled normal protocol example. */
  visuals?: VisualEvent[];
  templateId?: string;
  limits?: string;
  limitsEs?: string;
}

export interface CveRecord {
  id: string;
  description: string;
  cvss?: string;
  severity?: string;
  cwes: string[];
  kev: boolean;
  kevChecked?: boolean;
  kevName?: string;
  published?: string;
  references: { url: string; source?: string }[];
  products?: string[];
}
