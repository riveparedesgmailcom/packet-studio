import { adaptScenario } from "../adapt.ts";
import { classifyTemplate, scenarioFromTemplate } from "../templates.ts";
import type { Beat, Device, DeviceKind, Diagram, Overlay, PacketSpec, Scenario, Tone } from "../types.ts";
import type { Evidence } from "./model.ts";

const QUIET = new Set(["rejected", "reserved", "not-found", "source-unavailable", "awaiting-enrichment"]);

function recordOf(evidence: Evidence) {
  return {
    id: evidence.id,
    description: evidence.description,
    cvss: evidence.cvss,
    severity: evidence.severity,
    cwes: evidence.cwes,
    kev: evidence.kev === true,
    published: evidence.published,
    references: evidence.references,
    products: evidence.products,
  };
}

function conceptualPacket(id: string, from: string, to: string, label: string, tone: Tone, start: number): PacketSpec {
  return {
    id,
    from,
    to,
    label,
    tone,
    start,
    travel: 3.4,
    protocol: "Conceptual",
    srcPort: "—",
    dstPort: "—",
    length: "—",
    purpose: `${label}. This is an internal teaching marker, not a network frame and not a capture.`,
    purposeEs: `${label}. Es una marca didáctica interna, no una trama de red ni una captura.`,
    defender: "Do not signature this label. Nothing here is an exploit or a payload.",
    layers: [{ name: "Conceptual", rows: [["Class", "Educational model"], ["Event", label]] }],
    hex: "conceptual — no byte reconstruction",
  };
}

function protocolPacket(id: string, from: string, to: string, label: string, protocol: string, start: number): PacketSpec {
  return {
    id,
    from,
    to,
    label: `Normal example: ${label}`,
    tone: "ok",
    start,
    travel: 3.2,
    protocol,
    srcPort: "—",
    dstPort: "—",
    length: "—",
    purpose: `Normal ${protocol} example. It is not this vulnerability’s traffic and not a procedure.`,
    purposeEs: `Ejemplo normal de ${protocol}. No es el tráfico de esta vulnerabilidad ni un procedimiento.`,
    defender: "A normal exchange is context only. It does not prove this CVE was used.",
    layers: [{ name: protocol, rows: [["Example", "Public protocol behavior"], ["Not", "A capture or an exploit"]] }],
    hex: "example — not a capture",
  };
}

function visualsFrom(packets: PacketSpec[], network: boolean) {
  return packets.map((packet) => ({
    id: packet.id,
    kind: network ? "protocol" : packet.tone === "warn" || packet.tone === "danger" ? "impact" : "process",
    network,
    t: packet.start,
    dur: packet.travel,
    label: packet.label,
  }));
}

function beat(
  stage: string,
  title: string,
  titleEs: string,
  body: string,
  bodyEs: string,
  extra?: { focus?: string; overlay?: Overlay; diagram?: Diagram },
): Omit<Beat, "t"> {
  return {
    stage,
    title,
    titleEs,
    body,
    bodyEs,
    beginner: `Main idea: ${body.split(". ")[0]}. The motion is a model, not a capture.`,
    beginnerEs: `Idea principal: ${bodyEs.split(". ")[0]}. El movimiento es un modelo, no una captura.`,
    advanced: `${body} No exploit, payload, or command is shown.`,
    advancedEs: `${bodyEs} No se muestra ningún exploit, carga ni comando.`,
    ...extra,
  };
}

function layout(rows: { id: string; label: string; kind: DeviceKind; ip: string }[]): Device[] {
  return rows.map((row, index) => ({
    ...row,
    x: rows.length === 1 ? 50 : 14 + (index * 72) / (rows.length - 1),
    y: index % 2 === 0 ? 36 : 66,
  }));
}

function chain(devices: Device[]): [string, string][] {
  const links: [string, string][] = [];
  for (let index = 1; index < devices.length; index += 1) {
    const left = devices[index - 1];
    const right = devices[index];
    if (left && right) links.push([left.id, right.id]);
  }
  return links;
}

interface Profile {
  id: string;
  devices: { id: string; label: string; kind: DeviceKind; ip: string }[];
  steps: { stage: string; title: string; titleEs: string; body: string; bodyEs: string; from: string; to: string; label: string; tone: Tone; focus: string; overlay?: Overlay; diagram?: Diagram }[];
}

function webProfile(product?: string): Profile {
  const name = product && product.length < 28 ? product : "Application";
  return {
    id: "web",
    devices: [
      { id: "browser", label: "Browser", kind: "browser", ip: "caller" },
      { id: "proxy", label: "Reverse proxy", kind: "router", ip: "front" },
      { id: "check", label: "Route check", kind: "api", ip: "check" },
      { id: "app", label: name, kind: "server", ip: "app" },
    ],
    steps: [
      {
        stage: "Normal",
        title: "A request the front layer accepts",
        titleEs: "Una petición que el frente acepta",
        body: "The browser hands the request to the reverse proxy. This is a normal handoff, not a captured request.",
        bodyEs: "El navegador entrega la petición al proxy inverso. Es un paso normal, no una petición capturada.",
        from: "browser",
        to: "proxy",
        label: "Normal handoff",
        tone: "ok",
        focus: "proxy",
      },
      {
        stage: "Check",
        title: "The path is checked",
        titleEs: "La ruta se comprueba",
        body: "The check and the application should agree on which route was requested. The picture does not show the request text.",
        bodyEs: "La comprobación y la aplicación deberían coincidir en la ruta pedida. El dibujo no muestra el texto de la petición.",
        from: "proxy",
        to: "check",
        label: "Checked path",
        tone: "ok",
        focus: "check",
        diagram: {
          kind: "compare",
          title: "Path check versus dispatch",
          titleEs: "Comprobación frente a despacho",
          note: "Conceptual. No request bytes are drawn.",
          noteEs: "Conceptual. No se dibujan bytes de la petición.",
          cells: [
            { label: "Checked path", state: "ok" },
            { label: "Dispatched path", state: "idle" },
          ],
        },
      },
      {
        stage: "Weakness",
        title: "The check and the dispatch disagree",
        titleEs: "La comprobación y el despacho no coinciden",
        body: "If the front layer and the application interpret the path differently, a rule at the front can miss the route that actually runs.",
        bodyEs: "Si el frente y la aplicación interpretan la ruta de forma distinta, una regla del frente puede no ver la ruta que sí se ejecuta.",
        from: "check",
        to: "app",
        label: "Dispatched path",
        tone: "warn",
        focus: "app",
        diagram: {
          kind: "compare",
          title: "Path check versus dispatch",
          titleEs: "Comprobación frente a despacho",
          note: "Conceptual contrast. Not a payload.",
          noteEs: "Contraste conceptual. No es una carga.",
          cells: [
            { label: "Checked path", state: "ok" },
            { label: "Dispatched path", state: "bad" },
          ],
        },
      },
    ],
  };
}

function memoryProfile(): Profile {
  return {
    id: "memory",
    devices: [
      { id: "process", label: "Process", kind: "process", ip: "task" },
      { id: "region", label: "Expected region", kind: "process", ip: "bounds" },
      { id: "adjacent", label: "Adjacent region", kind: "process", ip: "next" },
    ],
    steps: [
      {
        stage: "Normal",
        title: "The read stays in range",
        titleEs: "La lectura se queda en el rango",
        body: "A correct bounds check keeps the operation inside the expected region. No bytes are shown.",
        bodyEs: "Una comprobación correcta mantiene la operación dentro de la región esperada. No se muestran bytes.",
        from: "process",
        to: "region",
        label: "In-range access",
        tone: "ok",
        focus: "region",
        overlay: "memory-ok",
      },
      {
        stage: "Boundary",
        title: "The range is not held",
        titleEs: "El rango no se sostiene",
        body: "If the check fails, the same operation can reach an adjacent region. This is a boundary picture, not an overflow string.",
        bodyEs: "Si la comprobación falla, la misma operación puede alcanzar una región vecina. Es un límite, no una cadena de desbordamiento.",
        from: "region",
        to: "adjacent",
        label: "Crosses the boundary",
        tone: "warn",
        focus: "adjacent",
        overlay: "memory-leak",
        diagram: {
          kind: "memory",
          title: "Memory boundary",
          titleEs: "Límite de memoria",
          note: "Abstract regions. No exploit bytes.",
          noteEs: "Regiones abstractas. Sin bytes de explotación.",
          cells: [
            { label: "Expected region", state: "ok" },
            { label: "Adjacent region", state: "bad" },
          ],
        },
      },
      {
        stage: "Corrected",
        title: "The check holds the range",
        titleEs: "La comprobación sostiene el rango",
        body: "After the published fix, an out-of-range operation is refused before it touches the adjacent region.",
        bodyEs: "Tras la corrección publicada, una operación fuera de rango se rechaza antes de tocar la región vecina.",
        from: "adjacent",
        to: "region",
        label: "Range refused",
        tone: "ok",
        focus: "region",
        overlay: "patched",
      },
    ],
  };
}

function authProfile(): Profile {
  return {
    id: "auth",
    devices: [
      { id: "caller", label: "Caller", kind: "client", ip: "caller" },
      { id: "check", label: "Identity check", kind: "api", ip: "authn" },
      { id: "session", label: "Session", kind: "api", ip: "session" },
    ],
    steps: [
      {
        stage: "Normal",
        title: "Identity is checked first",
        titleEs: "La identidad se comprueba primero",
        body: "A normal sign-in asks the identity check before a session exists. No password is drawn.",
        bodyEs: "Un acceso normal pregunta a la comprobación de identidad antes de que exista una sesión. No se dibuja ninguna contraseña.",
        from: "caller",
        to: "check",
        label: "Identity check",
        tone: "ok",
        focus: "check",
      },
      {
        stage: "Decision",
        title: "The decision is allow or refuse",
        titleEs: "La decisión es permitir o rechazar",
        body: "The weakness is a failed or skipped decision, not a recipe for signing in. The session is only the result of that decision.",
        bodyEs: "La debilidad es una decisión fallida u omitida, no una receta para entrar. La sesión es solo el resultado de esa decisión.",
        from: "check",
        to: "session",
        label: "Session decision",
        tone: "warn",
        focus: "session",
        diagram: {
          kind: "auth",
          title: "Authentication decision",
          titleEs: "Decisión de autenticación",
          note: "Abstract allow or refuse. No credentials.",
          noteEs: "Permitir o rechazar, en abstracto. Sin credenciales.",
          cells: [
            { label: "Check", state: "hot" },
            { label: "Session", state: "bad" },
          ],
        },
      },
      {
        stage: "Corrected",
        title: "A failed check does not open a session",
        titleEs: "Una comprobación fallida no abre sesión",
        body: "The corrected behavior refuses the session when the identity check does not pass.",
        bodyEs: "El comportamiento corregido rechaza la sesión cuando la comprobación de identidad no pasa.",
        from: "session",
        to: "check",
        label: "Session refused",
        tone: "ok",
        focus: "check",
      },
    ],
  };
}

function osProfile(): Profile {
  return {
    id: "os",
    devices: [
      { id: "user", label: "User process", kind: "process", ip: "user" },
      { id: "kernel", label: "Kernel boundary", kind: "process", ip: "kernel" },
      { id: "rights", label: "Permission", kind: "directory", ip: "rights" },
    ],
    steps: [
      {
        stage: "Normal",
        title: "The call stops at the boundary",
        titleEs: "La llamada se detiene en el límite",
        body: "A user process asks the operating system across a boundary. The permission is a separate decision.",
        bodyEs: "Un proceso de usuario pide al sistema a través de un límite. El permiso es una decisión aparte.",
        from: "user",
        to: "kernel",
        label: "System call",
        tone: "ok",
        focus: "kernel",
      },
      {
        stage: "Rights",
        title: "Permission is its own check",
        titleEs: "El permiso es otra comprobación",
        body: "Crossing the boundary is not the same as being allowed to act. The picture does not show a command.",
        bodyEs: "Cruzar el límite no es lo mismo que tener permiso para actuar. El dibujo no muestra un comando.",
        from: "kernel",
        to: "rights",
        label: "Permission check",
        tone: "warn",
        focus: "rights",
      },
      {
        stage: "Corrected",
        title: "The boundary keeps the old permission",
        titleEs: "El límite conserva el permiso anterior",
        body: "The corrected system refuses the action when the permission check fails.",
        bodyEs: "El sistema corregido rechaza la acción cuando falla la comprobación de permiso.",
        from: "rights",
        to: "kernel",
        label: "Permission held",
        tone: "ok",
        focus: "kernel",
        overlay: "patched",
      },
    ],
  };
}

function databaseProfile(): Profile {
  return {
    id: "database",
    devices: [
      { id: "app", label: "Application", kind: "server", ip: "app" },
      { id: "gate", label: "Access decision", kind: "firewall", ip: "authz" },
      { id: "db", label: "Database", kind: "database", ip: "data" },
    ],
    steps: [
      {
        stage: "Normal",
        title: "The application asks for its own data",
        titleEs: "La aplicación pide sus propios datos",
        body: "A normal query is limited to the rows the application is allowed to read.",
        bodyEs: "Una consulta normal se limita a las filas que la aplicación puede leer.",
        from: "app",
        to: "gate",
        label: "Scoped query",
        tone: "ok",
        focus: "gate",
      },
      {
        stage: "Decision",
        title: "The decision is the control",
        titleEs: "La decisión es el control",
        body: "If the decision is skipped, the database cannot tell a scoped query from a wider one. No query text is shown.",
        bodyEs: "Si se omite la decisión, la base de datos no distingue una consulta acotada de una más amplia. No se muestra el texto.",
        from: "gate",
        to: "db",
        label: "Access decision",
        tone: "warn",
        focus: "db",
      },
      {
        stage: "Corrected",
        title: "A refused query does not return rows",
        titleEs: "Una consulta rechazada no devuelve filas",
        body: "The corrected decision stops the query before the protected rows are read.",
        bodyEs: "La decisión corregida detiene la consulta antes de leer las filas protegidas.",
        from: "db",
        to: "gate",
        label: "Query refused",
        tone: "ok",
        focus: "gate",
      },
    ],
  };
}

function libraryProfile(product?: string): Profile {
  const name = product && product.length < 28 ? product : "Library";
  return {
    id: "library",
    devices: [
      { id: "app", label: "Application", kind: "server", ip: "app" },
      { id: "lib", label: name, kind: "dependency", ip: "library" },
      { id: "fix", label: "Corrected release", kind: "dependency", ip: "fixed" },
    ],
    steps: [
      {
        stage: "Normal",
        title: "The application calls the library",
        titleEs: "La aplicación llama a la biblioteca",
        body: "The application depends on the named library. The call stays inside the process. It is not a network packet.",
        bodyEs: "La aplicación depende de la biblioteca nombrada. La llamada se queda en el proceso. No es un paquete de red.",
        from: "app",
        to: "lib",
        label: "In-process call",
        tone: "ok",
        focus: "lib",
      },
      {
        stage: "Weakness",
        title: "The affected release is on the path",
        titleEs: "La versión afectada está en el camino",
        body: "The advisory names the affected releases. The picture does not run the library or show a payload.",
        bodyEs: "El aviso nombra las versiones afectadas. El dibujo no ejecuta la biblioteca ni muestra una carga.",
        from: "lib",
        to: "app",
        label: "Affected release",
        tone: "warn",
        focus: "lib",
      },
      {
        stage: "Corrected",
        title: "The corrected release replaces it",
        titleEs: "La versión corregida la sustituye",
        body: "Remediation is the published upgrade. The old release is no longer the one the application calls.",
        bodyEs: "La corrección es la actualización publicada. La aplicación ya no llama a la versión anterior.",
        from: "app",
        to: "fix",
        label: "Corrected dependency",
        tone: "ok",
        focus: "fix",
        overlay: "patched",
      },
    ],
  };
}

function profileFor(evidence: Evidence): Profile | null {
  const text = `${evidence.title} ${evidence.description} ${evidence.products.join(" ")}`.toLowerCase();
  const has = (id: string) => evidence.components.includes(id as Evidence["components"][number]);
  if (has("memory") || /buffer overflow|out-of-bounds|use-after-free|heap|stack memory/.test(text)) return memoryProfile();
  if (has("session") || /authentication|hard-coded credential|default credential|password/.test(text)) return authProfile();
  if (has("database") || /database|sql injection|\bmysql\b|\bpostgres/.test(text)) return databaseProfile();
  if (has("os-boundary") || /\bkernel\b|operating system/.test(text)) return osProfile();
  if (has("reverse-proxy") || has("validation") || /reverse proxy|request path|route matcher|web application|web management/.test(text)) {
    return webProfile(evidence.products[0]);
  }
  if (has("dependency") || /library|framework|\bpackage\b/.test(text)) return libraryProfile(evidence.products[0]);
  if (evidence.components.length >= 2) return libraryProfile(evidence.products[0]);
  return null;
}

function protocolSubject(evidence: Evidence): "TLS" | "HTTP" | "DNS" | "SSH" | null {
  const text = `${evidence.title} ${evidence.description}`.toLowerCase();
  if (/\btls handshake\b|\bssl handshake\b|\btls protocol\b/.test(text)) return "TLS";
  if (/\bdns resolver\b|\bdns server\b|\bname resolution\b/.test(text)) return "DNS";
  if (/\bssh (server|protocol|handshake)\b/.test(text)) return "SSH";
  if (/\bhttps? server\b|\bhttp\/1\b/.test(text)) return "HTTP";
  return null;
}

function fromTemplate(evidence: Evidence, templateId: NonNullable<ReturnType<typeof classifyTemplate>>): Scenario {
  const scenario = adaptScenario(scenarioFromTemplate(recordOf(evidence), templateId), recordOf(evidence));
  scenario.id = `intel-${evidence.id}`;
  if (scenario.confidence === "reviewed") scenario.confidence = "conceptual";
  scenario.animationMode = "conceptual";
  scenario.visuals = visualsFrom(scenario.packets, false);
  scenario.templateId = templateId;
  const note = "Class animation from the cited weakness. Conceptual events are not network frames.";
  const noteEs = "Animación de clase a partir de la debilidad citada. Los eventos conceptuales no son tramas de red.";
  scenario.limits = `${scenario.limits ?? ""} ${note}`.trim();
  scenario.limitsEs = `${scenario.limitsEs ?? ""} ${noteEs}`.trim();
  return scenario;
}

function fromProfile(evidence: Evidence, profile: Profile, fixed: boolean): Scenario {
  const devices = layout(profile.devices);
  const steps = fixed
    ? profile.steps
    : profile.steps.filter((step) => step.stage !== "Corrected");
  const packets = steps.map((step, index) => conceptualPacket(`ev-${index}`, step.from, step.to, step.label, step.tone, index * 7 + 0.6));
  if (evidence.remediation && !steps.some((step) => step.stage === "Corrected")) {
    const last = steps[steps.length - 1];
    const first = steps[0];
    if (last && first) packets.push(conceptualPacket("ev-fix", last.to, first.from, "Published fix applied", "ok", steps.length * 7 + 0.6));
  }
  const beats: Beat[] = steps.map((step, index) => ({
    ...beat(step.stage, step.title, step.titleEs, step.body, step.bodyEs, {
      focus: step.focus,
      overlay: step.overlay,
      diagram: step.diagram,
    }),
    t: index * 7,
  }));
  if (evidence.remediation && !steps.some((step) => step.stage === "Corrected")) {
    beats.push({
      ...beat(
        "Remediation",
        "Published fix",
        "Corrección publicada",
        evidence.remediation,
        `Corrección publicada (inglés): ${evidence.remediation}`,
        { focus: devices[devices.length - 1]?.id, overlay: "patched" },
      ),
      t: steps.length * 7,
    });
  }
  const last = packets[packets.length - 1];
  const duration = Math.max((beats.at(-1)?.t ?? 0) + 8, last ? last.start + last.travel + 1 : 8);
  return {
    id: `intel-${evidence.id}`,
    title: `${evidence.id} — ${evidence.title || profile.id}`,
    titleEs: `${evidence.id} — ${evidence.title || profile.id}`,
    summary: evidence.description.slice(0, 280),
    summaryEs: `Texto publicado (inglés): ${evidence.description.slice(0, 240)}`,
    confidence: evidence.confidence === "insufficient" ? "conceptual" : evidence.confidence,
    citations: [
      { label: `NVD — ${evidence.id}`, href: `https://nvd.nist.gov/vuln/detail/${evidence.id}` },
      { label: `CVE.org — ${evidence.id}`, href: `https://www.cve.org/CVERecord?id=${evidence.id}` },
      ...evidence.cwes.slice(0, 2).map((item) => ({
        label: item,
        href: `https://cwe.mitre.org/data/definitions/${item.replace(/\D/g, "")}.html`,
      })),
    ],
    duration,
    devices,
    links: chain(devices),
    beats,
    packets,
    animationMode: "conceptual",
    visuals: visualsFrom(packets, false),
    templateId: `env-${profile.id}`,
    limits: "Conceptual educational animation. Dashed events are not network frames, not a capture, and not a verified reconstruction.",
    limitsEs: "Animación educativa conceptual. Los eventos no son tramas de red, ni una captura, ni una reconstrucción verificada.",
  };
}

function fromProtocol(evidence: Evidence, protocol: "TLS" | "HTTP" | "DNS" | "SSH"): Scenario {
  const devices = layout([
    { id: "client", label: "Client", kind: "client", ip: "caller" },
    { id: "service", label: `${protocol} service`, kind: protocol === "DNS" ? "dns" : "server", ip: "service" },
  ]);
  const labels = protocol === "TLS" ? ["ClientHello", "ServerHello", "Finished"] : protocol === "DNS" ? ["Query", "Answer"] : protocol === "SSH" ? ["Banner", "Key exchange"] : ["Request", "Response"];
  const packets = labels.map((label, index) =>
    protocolPacket(`ex-${index}`, index % 2 === 0 ? "client" : "service", index % 2 === 0 ? "service" : "client", label, protocol, index * 6 + 0.5),
  );
  const beats: Beat[] = labels.map((label, index) => ({
    ...beat(
      "Protocol",
      `Normal ${protocol}: ${label}`,
      `${protocol} normal: ${label}`,
      `This beat shows a normal ${protocol} step named “${label}”. It is a protocol example, not this CVE’s packets.`,
      `Este paso muestra un paso normal de ${protocol} llamado “${label}”. Es un ejemplo del protocolo, no los paquetes de este CVE.`,
      { focus: index % 2 === 0 ? "client" : "service" },
    ),
    t: index * 6,
  }));
  return {
    id: `intel-${evidence.id}`,
    title: `${evidence.id} — normal ${protocol} example`,
    titleEs: `${evidence.id} — ejemplo normal de ${protocol}`,
    summary: evidence.description.slice(0, 280),
    summaryEs: `Texto publicado (inglés): ${evidence.description.slice(0, 240)}`,
    confidence: "generated",
    citations: [{ label: `CVE.org — ${evidence.id}`, href: `https://www.cve.org/CVERecord?id=${evidence.id}` }],
    duration: (labels.length - 1) * 6 + 8,
    devices,
    links: [["client", "service"]],
    beats,
    packets,
    animationMode: "protocol",
    visuals: visualsFrom(packets, true),
    templateId: `protocol-${protocol.toLowerCase()}`,
    limits: "Normal protocol example. These frames are not a reconstruction of the vulnerability.",
    limitsEs: "Ejemplo normal del protocolo. Estas tramas no reconstruyen la vulnerabilidad.",
  };
}

/** Returns a moving lesson, or null when the record should stay information-only. */
function chooseAnimation(evidence: Evidence): Scenario | null {
  if (QUIET.has(evidence.state) || !evidence.description.trim()) return null;
  const templateId = classifyTemplate(evidence.cwes, evidence.description);
  if (templateId) return fromTemplate(evidence, templateId);
  const protocol = protocolSubject(evidence);
  if (protocol) return fromProtocol(evidence, protocol);
  const profile = profileFor(evidence);
  if (!profile) return null;
  return fromProfile(evidence, profile, Boolean(evidence.remediation || evidence.fixed));
}

/** Keep sourced facts separate from the illustrative mechanics of the class. */
export function buildAnimatedScenario(evidence: Evidence): Scenario | null {
  const lesson = chooseAnimation(evidence);
  if (!lesson || !lesson.beats.length) return lesson;
  const product = evidence.products.find(p => p && p.length <= 60) || evidence.id;
  const impacts = {
    confidentiality: ["data exposure", "exposición de datos"],
    integrity: ["unauthorized changes", "cambios no autorizados"],
    availability: ["service disruption", "interrupción del servicio"],
  };
  const context = [product, evidence.affected, ...evidence.cwes.slice(0, 2)].filter(Boolean).join(" · ");
  const start = lesson.beats[0];
  lesson.beats[0] = { ...start,
    body: context + ". " + start.body, bodyEs: context + ". " + start.bodyEs,
    advanced: context + ". " + (start.advanced || start.body),
    advancedEs: context + ". " + (start.advancedEs || start.bodyEs),
  };
  if (lesson.animationMode !== "conceptual") return lesson;
  const routing = /route|request path/i.test(evidence.description) && /newline|line feed/i.test(evidence.description);
  const checks = lesson.beats.findIndex(b => b.stage === "Check");
  if (routing && lesson.templateId === "env-web" && checks >= 0) {
    const b = lesson.beats[checks];
    lesson.beats[checks] = { ...b, ...beat(b.stage, "Compare path normalization", "Comparar la normalización de rutas",
      product + " may interpret a trailing newline differently from the front layer. Compare the route selected by each layer for the same trace.",
      product + " puede interpretar un salto de línea final de forma distinta. Compara la ruta elegida en cada capa para la misma traza.") };
  }
  if (evidence.impacts.length) {
    let index = lesson.beats.length - 1;
    while (index >= 0 && /corrected|remediation|patched|defender/i.test(lesson.beats[index].stage)) index--;
    const b = lesson.beats[index];
    if (b && index > 0) {
      const names = (i: number) => evidence.impacts.map(k => impacts[k][i]).join(", ");
      const risk = " Potential impact for " + product + " according to CVSS: " + names(0) + ".";
      const riskEs = " Posible impacto en " + product + " según CVSS: " + names(1) + ".";
      lesson.beats[index] = { ...b, body: b.body + risk, bodyEs: b.bodyEs + riskEs,
        advanced: (b.advanced || b.body) + risk, advancedEs: (b.advancedEs || b.bodyEs) + riskEs,
        diagram: b.diagram ?? {kind: "compare", title: product, titleEs: product,
          note: "Potential impact from the published score", noteEs: "Posible impacto según la puntuación publicada",
          cells: evidence.impacts.map(key => ({ label: key, state: "bad" as const })) } };
    }
  }
  const fixIndex = lesson.beats.findIndex(b => /^(corrected|patched|remediation)$/i.test(b.stage));
  if (fixIndex >= 0 && evidence.fixed && evidence.fixed.length < 60) {
    const b = lesson.beats[fixIndex];
    const en = " Check the affected release line against the advisory (" + evidence.fixed + ").";
    const es = " Verifica la versión afectada en el aviso (" + evidence.fixed + ").";
    lesson.beats[fixIndex] = { ...b, body: b.body + en, bodyEs: b.bodyEs + es,
      advanced: (b.advanced || b.body) + en, advancedEs: (b.advancedEs || b.bodyEs) + es };
  }
  return lesson;
}
