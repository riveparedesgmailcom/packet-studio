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

type Profile = [signal: string, effect: string, en: string, es: string];

// Normalized lab fields. Never treat a sensor alert as proof of success.
const route: Profile = [
  "proxy path_class=public normalization=trailing_newline action=forward",
  "app.audit principal=anonymous route=restricted action=read result=success records=1",
  "The proxy and app disagree about the route. Verify the resource required authentication and the response contained protected data.",
  "El proxy y la aplicación clasifican la ruta de forma distinta. Confirma que requería autenticación y que la respuesta contenía datos protegidos.",
];
const access: Profile = [
  "policy expected=deny subject=guest resource=private",
  "audit subject=guest resource=private action=read result=success records=1",
  "Match the identity and resource against the policy in force. A successful HTTP status alone cannot establish unauthorized access.",
  "Compara la identidad y el recurso con la política vigente. Un estado HTTP exitoso por sí solo no demuestra acceso indebido.",
];
const leak: Profile = [
  "app.trace boundary_check=failed",
  "data.audit response_sent=true restricted_fields=1 recipient=guest",
  "Confirm the recipient lacked permission. This example requires data classification and response auditing.",
  "Confirma que el destinatario no tenía permiso. Este ejemplo requiere clasificación de datos y auditoría de respuestas.",
];
function execution(service: string, signal: string): Profile {
  return [signal, "endpoint.process service=" + service + " child=unexpected_process action=start result=success",
    "Check process ancestry and approved tasks on this host. An unexpected process supports execution but does not identify the CVE by itself.",
    "Revisa la cadena de procesos y las tareas autorizadas. Un proceso inesperado sugiere ejecución, pero no identifica por sí solo el CVE."];
}
const specific: Record<string, Profile> = {
  "CVE-2026-155940": route,
  "CVE-2014-0160": [
    "tls.debug heartbeat=received length_check=mismatch",
    "tls.debug heartbeat=sent extra_memory_bytes=present",
    "Only an instrumented TLS endpoint sees these example fields. The extra bytes indicate disclosure. Ordinary access logs may show nothing.",
    "Estos campos requieren instrumentación del servidor TLS. Los bytes adicionales indican exposición. Los registros habituales pueden no mostrar nada.",
  ],
  "CVE-2021-44228": execution("java", "egress process=java destination=lookup.example.invalid action=allowed"),
  "CVE-2014-6271": execution("cgi", "web.alert component=cgi input=unexpected_environment_data"),
  "CVE-2017-0144": execution("SMB", "network.alert protocol=SMBv1 event=transaction_anomaly"),
  "CVE-2019-0708": execution("RDP", "network.alert protocol=RDP phase=pre_auth event=channel_anomaly"),
  "CVE-2020-1472": [
    "identity.alert service=Netlogon event=repeated_auth_failures",
    "directory.audit account=DC01$ action=password_change result=success source=workstation",
    "Check whether the machine account change was authorized and correlate the originating host with the authentication failures.",
    "Confirma si el cambio de la cuenta de equipo estaba autorizado y compara el origen con los fallos de autenticación.",
  ],
};
const crash: Profile = [
  "runtime.alert check=memory_boundary result=failed",
  "endpoint.audit process=lab_service outcome=terminated reason=access_violation",
  "A crash is one possible outcome. Correlate crash reports and service restarts. This does not show execution or data loss.",
  "Un cierre inesperado es un resultado posible. Revisa los informes y reinicios. Esto no demuestra ejecución ni pérdida de datos.",
];
const query: Profile = [
  "database.audit role=app query_shape=unusual",
  "database.audit role=app rows_returned=350 expected_max=1",
  "Check the query audit against application permissions and response size. Large results may be legitimate.",
  "Compara la consulta con los permisos y el tamaño de la respuesta. Un resultado grande puede ser legítimo.",
];
const classes: Record<string, Profile> = {
  "memory-corruption": crash, database: query, "env-database": query,
  "env-os": [
    "os.audit operation=access_check expected=deny",
    "os.audit action=protected_write result=success",
    "Check the effective identity, privileges and approved changes.",
    "Comprueba la identidad efectiva, los privilegios y los cambios autorizados.",
  ],
  "supply-chain": [
    "package.audit provenance=unverified",
    "build.audit dependency_digest=unexpected result=installed",
    "Compare the installed digest to the approved release and deployment history.",
    "Compara el resumen instalado con la versión aprobada y el historial de despliegue.",
  ],
  authorization: access, authentication: access, session: access, "env-auth": access,
  "information-disclosure": leak, "memory-disclosure": leak,
  "path-traversal": [
    "app.trace path_scope=outside_allowed_root",
    "file.audit actor=web_service object=restricted_file operation=read result=success",
    "Check the resolved file and response. A local read alone does not establish delivery to the requester.",
    "Revisa el archivo resuelto y la respuesta. Una lectura local no demuestra que el solicitante recibió el archivo.",
  ],
  privilege: [
    "identity.alert actor=standard_user requested_role=admin",
    "audit actor=standard_user effective_role=admin operation=policy_change result=success",
    "Check the role history for an authorized elevation.",
    "Revisa el historial de roles para descartar una elevación autorizada.",
  ],
  "denial-of-service": [
    "metrics queue_depth=920 baseline=12",
    "health status=unavailable failed_probes=5",
    "Confirm the outage and rule out normal load or maintenance before attributing a cause.",
    "Confirma la interrupción y descarta carga normal o mantenimiento antes de atribuir la causa.",
  ],
};
const reviewed: Record<string, string> = {
  heartbleed: "CVE-2014-0160", log4shell: "CVE-2021-44228", eternalblue: "CVE-2017-0144",
  shellshock: "CVE-2014-6271", bluekeep: "CVE-2019-0708", zerologon: "CVE-2020-1472",
};

// Lesson time, independent of playback speed. Keep signals out of the patch stage.
function incidentTimes(s: Scenario, id: string) {
  if (s.id === "heartbleed") {
    const request = s.packets.find(p => p.start >= (s.beats[3]?.t ?? 30));
    const reply = s.packets.find(p => p.start >= (s.beats[4]?.t ?? 42));
    if (request && reply) return [request.start + request.travel, reply.start];
  }
  if (s.id === "log4shell") {
    const lookup = s.packets.find(p => p.label === "Outbound lookup");
    if (lookup) return [lookup.start, lookup.start + lookup.travel + 1];
  }
  const stages = s.beats.filter(b => !/^(corrected|patched|remediation|defenders)$/i.test(b.stage));
  const offsets: Record<string, number[]> = {
    "CVE-2014-0160": [3, 4], "CVE-2021-44228": [3, 3], "CVE-2014-6271": [2, 3],
    "CVE-2017-0144": [2, 3], "CVE-2019-0708": [2, 3], "CVE-2020-1472": [1, 2],
  };
  const end = Math.max(0, stages.length - 1);
  const [first, last] = offsets[id] ?? [Math.max(0, end - 1), end];
  const start = stages[Math.min(first, end)]?.t ?? 0;
  const impact = stages[Math.min(last, end)]?.t ?? start;
  const limit = s.beats.find(b => b.t > impact)?.t ?? s.duration;
  return [start, Math.min(impact + (impact === start ? 3 : 1), (impact + limit) / 2)];
}

export function incidentExample(s: Scenario) {
  const id = s.id.toUpperCase().match(/CVE-\d{4}-\d{4,}$/)?.[0] ?? reviewed[s.id];
  if (!id || s.confidence === "insufficient" || s.animationMode === "information") return null;
  const exact = specific[id];
  const profile = exact ?? classes[s.templateId ?? ""];
  if (!profile) return null;
  const [signal, effect, en, es] = profile;
  const times = incidentTimes(s, id);
  const stamp = (i: number) => new Date(Date.UTC(2026, 0, 1, 12) + times[i] * 1000).toISOString();
  // Selected fields from a fictional lab. Vendor schemas do not share a trace ID.
  const sensor: Record<string, string[]> = {
    "CVE-2017-0144": ["Suricata EVE", "event_type=alert proto=TCP src_ip=192.0.2.14 dest_ip=192.0.2.21 dest_port=445 alert.signature=LAB_SMB_ANOMALY"],
    "CVE-2019-0708": ["Firewall", "action=allow proto=tcp src=192.0.2.14 dst=192.0.2.21 dpt=3389"],
    "CVE-2021-44228": ["Zeek conn.log", "id.orig_h=192.0.2.21 id.resp_h=198.51.100.7 id.resp_p=389 proto=tcp conn_state=SF"],
    "CVE-2020-1472": ["Windows Security", "EventID=4742 Computer=lab-01 TargetUserName=DC01$ SubjectUserName=LAB-ADMIN"],
  };
  const extra = sensor[id];
  const supplemental = extra ? [{ t: times[id === "CVE-2020-1472" ? 1 : 0], name: extra[0], fields: extra[1] }] : [];
  if (id === "CVE-2021-44228") supplemental.push({ t: times[1], name: "Sysmon", fields: "EventID=1 Computer=lab-01 ParentImage=java.exe Image=lab-child.exe ProcessId=4820" });

  return {
    id, exact: Boolean(exact), en, es, times, supplemental,
    lines: [signal, effect].map((entry, i) => {
      const [source, ...fields] = entry.split(" ");
      return `${stamp(i)} host=lab-01 trace_id=demo-42 source=${source} ${fields.join(" ")}`;
    }),
  };
}
