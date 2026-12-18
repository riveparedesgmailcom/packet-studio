import type { CveRecord, DeviceKind, Scenario } from "./types.ts";

export type EnvironmentKind =
  | "web-server"
  | "web-app"
  | "library"
  | "desktop"
  | "kernel"
  | "driver"
  | "service"
  | "appliance"
  | "database"
  | "cloud"
  | "container"
  | "mobile"
  | "embedded"
  | "firmware"
  | "authentication"
  | "browser"
  | "unknown";

export type EnvironmentConfidence = "high" | "low" | "insufficient";

export interface EnvironmentJudgement {
  kind: EnvironmentKind;
  confidence: EnvironmentConfidence;
  reason: string;
  conflicts: EnvironmentKind[];
}

interface Rule {
  kind: EnvironmentKind;
  pattern: RegExp;
  weight: number;
  why: string;
}

/** Explicit phrases only. A vendor name is not an environment. */
const RULES: Rule[] = [
  { kind: "driver", pattern: /\b(kernel driver|device driver|drivers?)\b/i, weight: 6, why: "The text names a driver." },
  { kind: "firmware", pattern: /\bfirmware\b/i, weight: 6, why: "The text names firmware." },
  { kind: "library", pattern: /\b(software library|shared library|library|log4j|sdk)\b/i, weight: 5, why: "The text names a library or SDK." },
  { kind: "desktop", pattern: /\b(desktop application|desktop app|local application|local privilege|local user)\b/i, weight: 5, why: "The text names a desktop or local application." },
  { kind: "web-server", pattern: /\b(apache http server|apache httpd|httpd|nginx|microsoft iis|\biis\b|web server|http server)\b/i, weight: 5, why: "The text names a web server." },
  { kind: "web-app", pattern: /\b(web application|web app)\b/i, weight: 5, why: "The text names a web application." },
  { kind: "kernel", pattern: /\b(linux kernel|windows kernel|operating system kernel|kernel)\b/i, weight: 5, why: "The text names a kernel." },
  { kind: "service", pattern: /\b(windows service|linux daemon|systemd service|background service|system service)\b/i, weight: 5, why: "The text names a background service." },
  { kind: "appliance", pattern: /\b(network appliance|firewall appliance|security appliance)\b/i, weight: 5, why: "The text names a network appliance." },
  { kind: "database", pattern: /\b(database server|mysql|postgresql|mongodb|sql server)\b/i, weight: 5, why: "The text names a database." },
  { kind: "cloud", pattern: /\b(cloud infrastructure|cloud service|amazon s3|s3 bucket)\b/i, weight: 5, why: "The text names cloud infrastructure." },
  { kind: "container", pattern: /\b(docker|kubernetes|container image|container)\b/i, weight: 4, why: "The text names a container." },
  { kind: "mobile", pattern: /\b(mobile application|mobile app|android application|ios application)\b/i, weight: 5, why: "The text names a mobile application." },
  { kind: "embedded", pattern: /\b(embedded device|embedded system|iot device)\b/i, weight: 5, why: "The text names an embedded device." },
  { kind: "authentication", pattern: /\b(active directory|identity provider|authentication server|kerberos kdc)\b/i, weight: 5, why: "The text names authentication infrastructure." },
  { kind: "browser", pattern: /\b(web browser|browser component|chromium|firefox|webkit)\b/i, weight: 5, why: "The text names a browser component." },
];

const NOUN: Record<Exclude<EnvironmentKind, "unknown">, string> = {
  "web-server": "web server",
  "web-app": "web application",
  library: "software library",
  desktop: "local application",
  kernel: "operating-system kernel",
  driver: "device driver",
  service: "background service",
  appliance: "network appliance",
  database: "database service",
  cloud: "cloud infrastructure",
  container: "container",
  mobile: "mobile application",
  embedded: "embedded device",
  firmware: "firmware",
  authentication: "authentication service",
  browser: "browser component",
};

const NOUN_ES: Record<Exclude<EnvironmentKind, "unknown">, string> = {
  "web-server": "servidor web",
  "web-app": "aplicación web",
  library: "biblioteca de software",
  desktop: "aplicación local",
  kernel: "kernel del sistema",
  driver: "controlador de dispositivo",
  service: "servicio en segundo plano",
  appliance: "equipo de red",
  database: "servicio de base de datos",
  cloud: "infraestructura en la nube",
  container: "contenedor",
  mobile: "aplicación móvil",
  embedded: "dispositivo embebido",
  firmware: "firmware",
  authentication: "servicio de autenticación",
  browser: "componente del navegador",
};

const LABEL: Record<Exclude<EnvironmentKind, "unknown">, string> = {
  "web-server": "Web server",
  "web-app": "Web application",
  library: "Library",
  desktop: "Local application",
  kernel: "Kernel",
  driver: "Device driver",
  service: "Background service",
  appliance: "Network appliance",
  database: "Database",
  cloud: "Cloud service",
  container: "Container",
  mobile: "Mobile application",
  embedded: "Embedded device",
  firmware: "Firmware",
  authentication: "Authentication service",
  browser: "Browser",
};

const KIND: Partial<Record<EnvironmentKind, DeviceKind>> = {
  library: "dependency",
  database: "database",
  cloud: "cloud",
  container: "container",
  browser: "browser",
  kernel: "process",
  driver: "process",
  firmware: "process",
};

export function classifyEnvironment(text: string): EnvironmentJudgement {
  const hits = new Map<EnvironmentKind, { weight: number; why: string }>();
  for (const rule of RULES) {
    if (!rule.pattern.test(text)) continue;
    const prev = hits.get(rule.kind);
    if (!prev || rule.weight > prev.weight) hits.set(rule.kind, { weight: rule.weight, why: rule.why });
  }
  const ranked = [...hits.entries()].sort((a, b) => b[1].weight - a[1].weight);
  if (ranked.length === 0) {
    return {
      kind: "unknown",
      confidence: "insufficient",
      reason: "The advisory does not name an environment clearly enough to relabel the picture.",
      conflicts: [],
    };
  }
  const [top, second] = ranked;
  if (second && second[1].weight === top![1].weight) {
    return {
      kind: "unknown",
      confidence: "insufficient",
      reason: "The advisory supports more than one environment, so the picture stays generic.",
      conflicts: ranked.filter((hit) => hit[1].weight === top![1].weight).map((hit) => hit[0]),
    };
  }
  return {
    kind: top![0],
    confidence: top![1].weight >= 5 ? "high" : "low",
    reason: top![1].why,
    conflicts: [],
  };
}

/** Legacy probe used by tests. Unknown stays generic. A vendor name alone is not a web server. */
export function settingOf(text: string): EnvironmentKind | "generic" {
  const judgement = classifyEnvironment(text);
  return judgement.kind === "unknown" ? "generic" : judgement.kind;
}

function impactNote(text: string): string | null {
  const found: string[] = [];
  if (/\b(remote code execution|code execution)\b/i.test(text)) found.push("code execution");
  if (/\bdenial of service\b/i.test(text)) found.push("denial of service");
  if (/\b(information disclosure|information leak)\b/i.test(text)) found.push("information disclosure");
  if (/\bprivilege escalation\b/i.test(text)) found.push("privilege escalation");
  if (found.length !== 1) return null;
  return found[0]!;
}

export function adaptScenario(scenario: Scenario, record: CveRecord): Scenario {
  const text = `${record.description} ${(record.products ?? []).join(" ")}`;
  const judgement = classifyEnvironment(text);
  const impact = impactNote(text);
  if (judgement.kind === "unknown" && !impact) {
    if (judgement.conflicts.length === 0) return scenario;
    const next = structuredClone(scenario);
    next.limits = `Not enough agreement to name an environment (${judgement.conflicts.join(" vs ")}). ${scenario.limits ?? "The picture stays a class model."}`;
    next.limitsEs = `No hay acuerdo para nombrar el entorno (${judgement.conflicts.join(" vs ")}). La imagen sigue siendo un modelo de clase.`;
    return next;
  }
  if (judgement.kind === "unknown") {
    const next = structuredClone(scenario);
    next.summary = `${record.description.trim()} The advisory names ${impact}. That impact is not animated.`;
    next.summaryEs = `El aviso nombra este efecto: ${impact}. No está animado.`;
    next.limits = `Only the named impact (“${impact}”) is taken from the advisory. The environment was not clear, so device roles stay generic. This is not a capture and not a procedure.`;
    next.limitsEs = `Solo el efecto nombrado (“${impact}”) sale del aviso. El entorno no estaba claro, así que los roles siguen siendo genéricos.`;
    const first = next.packets[0];
    if (first) first.label = `${first.label} — ${impact}`;
    return next;
  }
  const noun = NOUN[judgement.kind];
  const nounEs = NOUN_ES[judgement.kind];
  const next: Scenario = structuredClone(scenario);
  next.confidence = "generated";
  const caution = judgement.confidence === "low" ? " The match is a weak phrase, not a full product identity." : "";
  next.summary = `${record.description.trim()} Environment taken from the advisory: ${noun}.${impact ? ` Named impact: ${impact}, not animated as traffic.` : ""}${caution}`;
  next.summaryEs = `Entorno tomado del aviso: ${nounEs}.${impact ? ` Efecto nombrado: ${impact}.` : ""}`;
  next.limits = `Source-supported only for the environment (“${noun}”), which is named in the advisory. ${judgement.reason} The messages and addresses are still a class model, not a capture, and not a procedure.`;
  next.limitsEs = `Solo el entorno (“${nounEs}”) está apoyado en el aviso. Los mensajes y las direcciones siguen siendo un modelo de clase, no una captura ni un procedimiento.`;
  const kind = KIND[judgement.kind];
  let labeled = false;
  for (const device of next.devices) {
    if (!labeled && (device.kind === "server" || device.kind === "process")) {
      device.label = LABEL[judgement.kind];
      if (kind && judgement.kind !== "desktop" && judgement.kind !== "web-server" && judgement.kind !== "web-app") {
        device.kind = kind;
      }
      labeled = true;
    }
    if (judgement.kind === "desktop" && (device.kind === "client" || device.kind === "browser")) {
      device.label = "Local user";
    }
    if ((judgement.kind === "web-server" || judgement.kind === "web-app") && (device.kind === "client" || device.kind === "browser")) {
      device.label = "Remote client";
    }
  }
  const first = next.packets[0];
  if (first) {
    first.label = `${first.label} — ${noun}${impact ? ` — ${impact}` : ""}`;
    first.defender = `${first.defender} The advisory names a ${noun}. Do not treat this label as a signature.`;
  }
  if (next.beats[0]) {
    next.beats[0].body = `${next.beats[0].body} The advisory places the component in a ${noun}.`;
    next.beats[0].bodyEs = `${next.beats[0].bodyEs} El aviso sitúa el componente en un ${nounEs}.`;
    next.beats[0].beginner = `This is about a ${noun}. The picture shows the class of mistake, using the setting named in the advisory. It is not that product’s packets.`;
    next.beats[0].beginnerEs = `Se trata de un ${nounEs}. La imagen muestra la clase de fallo, con el entorno que nombra el aviso. No son los paquetes de ese producto.`;
  }
  return next;
}
