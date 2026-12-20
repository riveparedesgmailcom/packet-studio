import type { Scenario } from "./types.ts";
import type { SocRecord } from "./soc.ts";

export const risks = [
  ["S","Spoofing","Suplantación","Who verified the identity?","¿Quién verificó la identidad?","Verify the caller and session.","Verifica la identidad y la sesión."],
  ["T","Tampering","Manipulación","Could data change in transit or at rest?","¿Pueden alterarse los datos?","Validate integrity before processing.","Valida la integridad antes de procesar."],
  ["R","Repudiation","Repudio","Can this action be attributed?","¿Se puede atribuir esta acción?","Keep protected identity and audit records.","Protege los registros de identidad y auditoría."],
  ["I","Information disclosure","Exposición","What information could leave the trusted side?","¿Qué datos podrían salir del lado de confianza?","Limit returned fields and check response sizes.","Limita los campos y comprueba el tamaño de respuesta."],
  ["D","Denial of service","Denegación de servicio","Which dependency could stop responding?","¿Qué dependencia podría dejar de responder?","Set resource limits and monitor availability.","Limita los recursos y vigila la disponibilidad."],
  ["E","Elevation of privilege","Elevación de privilegios","Could the receiver act with excessive rights?","¿El receptor podría actuar con permisos excesivos?","Check permissions at the receiver and apply least privilege.","Verifica permisos en el receptor y aplica privilegios mínimos."],
] as const;

export function boundaries(s: Scenario) {
  const devices = new Map(s.devices.map(d => [d.id, d]));
  return s.links.flatMap(([a,b]) => {
    const from = devices.get(a), to = devices.get(b);
    if (!from || !to || a === b) return [];
    const events = s.packets.filter(p => (p.from===a && p.to===b) || (p.from===b && p.to===a));
    return [{from, to, events}];
  });
}

export function huntResult(rows: SocRecord[], selected: Set<string>, time: number) {
  const seen = rows.filter(row => row.t <= time && selected.has(row.id));
  const signal = seen.find(row => row.id === "signal");
  const effect = seen.find(row => row.id === "effect");
  if (!signal || !effect) return false;
  const trace = (s: string) => s.match(/\btrace_id=(\S+)/)?.[1];
  return signal.t <= effect.t && Boolean(trace(signal.fields)) && trace(signal.fields) === trace(effect.fields);
}
