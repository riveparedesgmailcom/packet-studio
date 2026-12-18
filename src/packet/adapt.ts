import type { CveRecord, Scenario } from "./types.ts";

export type Setting = "remote-web" | "local" | "windows-service" | "linux-service" | "generic";

const NOUN: Record<Exclude<Setting, "generic">, string> = {
  "remote-web": "web server",
  local: "local application",
  "windows-service": "Windows service",
  "linux-service": "Linux service",
};

const NOUN_ES: Record<Exclude<Setting, "generic">, string> = {
  "remote-web": "servidor web",
  local: "aplicación local",
  "windows-service": "servicio de Windows",
  "linux-service": "servicio de Linux",
};

/** Uses only words that appear in the advisory. No guessed product. */
export function settingOf(text: string): Setting {
  const value = text.toLowerCase();
  if (/\b(apache|nginx|httpd|microsoft iis|\biis\b|web server|http server)\b/.test(value)) return "remote-web";
  if (/\b(desktop application|local application|local user|local privilege)\b/.test(value)) return "local";
  if (/\bwindows\b/.test(value)) return "windows-service";
  if (/\blinux\b/.test(value)) return "linux-service";
  return "generic";
}

export function adaptScenario(scenario: Scenario, record: CveRecord): Scenario {
  const setting = settingOf(`${record.description} ${(record.products ?? []).join(" ")}`);
  if (setting === "generic") return scenario;
  const noun = NOUN[setting];
  const nounEs = NOUN_ES[setting];
  const next: Scenario = structuredClone(scenario);
  next.confidence = "generated";
  next.summary = `${record.description.trim()} Environment taken from the advisory: ${noun}.`;
  next.summaryEs = `Entorno tomado del aviso: ${nounEs}. ${record.description.trim()}`;
  next.limits = `Source-supported only for the environment (“${noun}”), which is named in the advisory. The messages and addresses are still a class model, not a capture, and not a procedure.`;
  next.limitsEs = `Solo el entorno (“${nounEs}”) está apoyado en el aviso. Los mensajes y las direcciones siguen siendo un modelo de clase, no una captura ni un procedimiento.`;
  let labeled = false;
  for (const device of next.devices) {
    if (!labeled && (device.kind === "server" || device.kind === "process")) {
      device.label =
        setting === "remote-web"
          ? "Web server"
          : setting === "local"
            ? "Local application"
            : setting === "windows-service"
              ? "Windows service"
              : "Linux service";
      labeled = true;
    }
    if (setting === "local" && (device.kind === "client" || device.kind === "browser")) {
      device.label = "Local user";
    }
    if (setting === "remote-web" && (device.kind === "client" || device.kind === "browser")) {
      device.label = "Remote client";
    }
  }
  const first = next.packets[0];
  if (first) {
    first.label = `${first.label} — ${noun}`;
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
