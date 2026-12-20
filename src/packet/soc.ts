import type { Scenario } from "./types.ts";
import { incidentExample } from "./telemetry.ts";

export const SOC_SENSORS = [
  "windows-security",
  "sysmon",
  "zeek",
  "suricata",
  "firewall",
  "dns",
  "web",
  "tls-debug",
  "auth",
  "audit",
] as const;

export type SocSensor = (typeof SOC_SENSORS)[number];
export type SocRole = "suspicious" | "impact" | "scenario-evidence" | "investigation";

export interface SocRecord {
  id: string;
  t: number;
  role: SocRole;
  sensor: SocSensor;
  summary: string;
  summaryEs: string;
  fields: string;
}

const LAB = "192.0.2.14";
const HOST = "192.0.2.21";

function sensorFromName(name: string): SocSensor {
  const lower = (name.match(/\bsource=([^\s]+)/)?.[1] ?? name).toLowerCase();
  if (lower.includes("sysmon")) return "sysmon";
  if (lower.includes("zeek")) return "zeek";
  if (lower.includes("suricata")) return "suricata";
  if (lower.includes("firewall")) return "firewall";
  if (lower.includes("windows")) return "windows-security";
  if (lower.includes("dns")) return "dns";
  if (lower.includes("tls.debug")) return "tls-debug";
  if (lower.includes("proxy") || lower.includes("web")) return "web";
  if (lower.includes("identity") || lower.includes("directory") || lower.includes("auth") || lower.includes("netlogon")) return "auth";
  return "audit";
}

function add(
  out: SocRecord[],
  sensor: SocSensor,
  role: SocRole,
  t: number,
  fields: string,
  summary: string,
  summaryEs: string,
) {
  out.push({ id: `${sensor}-${role}-${out.length}`, t, role, sensor, fields, summary, summaryEs });
}

function extras(id: string, template: string | undefined, t0: number, t1: number): SocRecord[] {
  const out: SocRecord[] = [];
  if (id === "CVE-2014-0160") {
    add(out, "firewall", "suspicious", t0, `action=allow proto=tcp src=${LAB} dst=${HOST} dpt=443`, "Allowed connection. Does not show heartbeat contents.", "Conexión permitida. No muestra el contenido del heartbeat.");
  } else if (id === "CVE-2021-44228") {
    add(out, "dns", "suspicious", t0, "query=lookup.example.invalid qtype=A rcode=NOERROR answer=198.51.100.7", "Outbound name from the lab host. The name is not a payload.", "Nombre saliente del equipo de laboratorio. El nombre no es una carga.");
    add(out, "firewall", "suspicious", t0, `action=allow proto=tcp src=${HOST} dst=198.51.100.7 dpt=389`, "Egress allowed. A destination is not proof of a payload.", "Salida permitida. Un destino no demuestra una carga.");
  } else if (id === "CVE-2017-0144") {
    add(out, "firewall", "suspicious", t0, `action=allow proto=tcp src=${LAB} dst=${HOST} dpt=445`, "SMB port allowed by lab policy.", "El puerto SMB está permitido en el laboratorio.");
    add(out, "windows-security", "suspicious", t1, "EventID=5145 Computer=lab-01 ShareName=IPC$ SubjectUserName=ANONYMOUS LOGON", "Share access check. Verify the outcome separately.", "Comprobación de acceso. Verifica el resultado por separado.");
  } else if (id === "CVE-2019-0708") {
    add(out, "windows-security", "suspicious", t0, "EventID=4625 Computer=lab-01 LogonType=10 Status=0xC000006D", "Failed sign-in. It does not describe a pre-auth channel.", "Inicio de sesión fallido. No describe un canal previo a la autenticación.");
  } else if (id === "CVE-2020-1472") {
    add(out, "auth", "suspicious", t0, "service=Netlogon result=failure count=8 source=192.0.2.40", "Repeated authentication failures before the machine-account change.", "Fallos de autenticación repetidos antes del cambio de la cuenta de equipo.");
  } else if (id === "CVE-2014-6271") {
    add(out, "web", "suspicious", t0, "method=GET path=/cgi-bin/lab status=500", "The lab CGI returned an error. The request line has no exploit text.", "El CGI del laboratorio devolvió un error. La línea no contiene texto de explotación.");
  } else if (id === "CVE-2026-155940" || template === "authorization" || template === "authentication" || template === "session" || template === "env-auth") {
    add(out, "web", "suspicious", t0, "method=GET path=/lab/resource status=200 auth=absent", "The lab app answered without a session.", "La aplicación del laboratorio respondió sin sesión.");
    add(out, "auth", "impact", t1, "result=anonymous resource=restricted action=read", "Identity store has no session for this read.", "El almacén de identidad no tiene sesión para esta lectura.");
  } else if (template === "memory-corruption" || template === "denial-of-service") {
    add(out, "firewall", "suspicious", t0, `action=allow proto=tcp src=${LAB} dst=${HOST} dpt=443`, "Traffic was allowed. Check availability on the host.", "El tráfico fue permitido. Comprueba la disponibilidad en el equipo.");
  } else if (template === "database" || template === "env-database") {
    add(out, "audit", "suspicious", t0, "db=lab role=app statement=summarized rows=350", "Summarized query audit. The statement text is not reproduced.", "Auditoría resumida. El texto de la consulta no se reproduce.");
  } else if (template === "path-traversal" || template === "information-disclosure" || template === "memory-disclosure") {
    add(out, "web", "suspicious", t0, "method=GET path=/lab/resource status=200", "An HTTP status is not proof a file left the host.", "Un estado HTTP no demuestra que un archivo salió del equipo.");
  } else if (template === "privilege" || template === "env-os") {
    add(out, "windows-security", "impact", t1, "EventID=4672 Computer=lab-01 SubjectUserName=lab-user Privilege=SeDebugPrivilege", "A privilege was present. Check whether elevation was approved.", "Había un privilegio. Comprueba si la elevación estaba aprobada.");
  } else if (template === "supply-chain") {
    add(out, "audit", "impact", t1, "package=lab-dep digest=sha256:demo installed=true provenance=unverified", "Compare the digest with the approved release.", "Compara el resumen con la versión aprobada.");
  }
  return out;
}

/** Timeline-aligned fictional SOC rows. Null when the lesson has no incident example. */
export function socTimeline(scenario: Scenario): SocRecord[] | null {
  const example = incidentExample(scenario);
  if (!example) return null;
  const [t0, t1] = example.times;
  const records: SocRecord[] = [
    {
      id: "signal",
      t: t0,
      role: "suspicious",
      sensor: sensorFromName(example.lines[0] ?? ""),
      summary: "Suspicious activity in the fictional lab",
      summaryEs: "Actividad sospechosa en el laboratorio ficticio",
      fields: example.lines[0] ?? "",
    },
    {
      id: "effect",
      t: t1,
      role: "impact",
      sensor: sensorFromName(example.lines[1] ?? ""),
      summary: "Possible impact in the fictional lab",
      summaryEs: "Posible impacto en el laboratorio ficticio",
      fields: example.lines[1] ?? "",
    },
  ];
  for (const extra of extras(example.id, scenario.templateId, t0, t1)) records.push(extra);
  for (const item of example.supplemental) {
    records.push({
      id: `sup-${item.name}`,
      t: item.t,
      role: item.t <= t0 ? "suspicious" : "impact",
      sensor: sensorFromName(item.name),
      summary: `${item.name}. Selected simulated fields.`,
      summaryEs: `${item.name}. Campos simulados.`,
      fields: item.fields,
    });
  }
  if (example.exact) {
    records.push({
      id: "scenario",
      t: t1,
      role: "scenario-evidence",
      sensor: "audit",
      summary: "Confirmed only inside this fictional scenario. Not a real incident finding.",
      summaryEs: "Confirmado solo en este escenario ficticio. No es un hallazgo de un incidente real.",
      fields: `scenario=fictional cve=${example.id} trace_id=demo-42 determination=teaching_only`,
    });
  }
  records.push({
    id: "investigate",
    t: t1,
    role: "investigation",
    sensor: "audit",
    summary: example.en,
    summaryEs: example.es,
    fields: "action=review_correlated_evidence synthetic=true live_collection=false",
  });
  return records.sort((a, b) => a.t - b.t || a.id.localeCompare(b.id));
}

export function filterSoc(
  records: SocRecord[],
  options: { sensor?: SocSensor | "all"; query?: string; time?: number; revealAll?: boolean },
): SocRecord[] {
  const query = options.query?.trim().toLowerCase() ?? "";
  return records.filter((row) => {
    if (!options.revealAll && options.time != null && row.t > options.time) return false;
    if (options.sensor && options.sensor !== "all" && row.sensor !== options.sensor) return false;
    if (!query) return true;
    return `${row.sensor} ${row.role} ${row.summary} ${row.summaryEs} ${row.fields}`.toLowerCase().includes(query);
  });
}

export function socJson(records: SocRecord[]): string {
  return JSON.stringify(
    {
      synthetic: true,
      liveCollection: false,
      note: "Fictional teaching records. Not a capture and not an incident determination.",
      records,
    },
    null,
    2,
  );
}

function csvCell(value: string | number): string {
  return `"${String(value).replaceAll('"', '""')}"`;
}

export function socCsv(records: SocRecord[]): string {
  const lines = ["t,role,sensor,summary,fields"];
  for (const row of records) lines.push([row.t, row.role, row.sensor, csvCell(row.summary), csvCell(row.fields)].join(","));
  return lines.join("\n");
}
