import type { Beat, CveRecord, Device, Diagram, PacketSpec, Scenario, Tone } from "./types.ts";

export type TemplateId =
  | "memory-disclosure"
  | "memory-corruption"
  | "authentication"
  | "authorization"
  | "privilege"
  | "information-disclosure"
  | "denial-of-service"
  | "input-validation"
  | "database"
  | "path-traversal"
  | "web-trust"
  | "cloud-config"
  | "supply-chain"
  | "deserialization"
  | "race"
  | "crypto"
  | "session"
  | "api"
  | "container"
  | "network-service";

interface Draft {
  id: string;
  from: string;
  to: string;
  label: string;
  tone: Tone;
  protocol: string;
  purpose: string;
  purposeEs: string;
  defender: string;
  /** Extra delay so two events in one stage can overlap or follow. */
  lag?: number;
}

interface Step {
  stage: string;
  title: string;
  titleEs: string;
  body: string;
  bodyEs: string;
  focus?: string;
  diagram?: Diagram;
  hold?: number;
  packets?: Draft[];
}

interface TemplateSpec {
  id: TemplateId;
  /** More specific templates are matched first. */
  cwes: string[];
  title: string;
  titleEs: string;
  summary: string;
  summaryEs: string;
  devices: Device[];
  links: [string, string][];
  steps: Step[];
}

export interface TemplateScenario extends Scenario {
  templateId: TemplateId;
  cwes: string[];
}

const LIMITS =
  "Conceptual class model. Device names, addresses, and messages are synthetic. This is not a reconstruction of the CVE’s packets, and it is not a procedure.";
const LIMITS_ES =
  "Modelo conceptual de la clase. Nombres, direcciones y mensajes son sintéticos. No reconstruye los paquetes del CVE ni es un procedimiento.";

function diagram(
  kind: string,
  title: string,
  titleEs: string,
  note: string,
  noteEs: string,
  cells: Diagram["cells"],
): Diagram {
  return { kind, title, titleEs, note, noteEs, cells };
}

function packet(draft: Draft, start: number, travel: number): PacketSpec {
  return {
    ...draft,
    start,
    travel,
    srcPort: "—",
    dstPort: "—",
    length: "—",
    layers: [
      {
        name: "Conceptual",
        rows: [
          ["Class", "Educational model, not a capture"],
          ["Event", draft.label],
        ],
      },
    ],
    hex: "conceptual — no byte reconstruction",
  };
}

function firstSentence(text: string): string {
  const match = text.match(/^[\s\S]*?[.!?](?:\s|$)/);
  return (match?.[0] ?? text).trim();
}

function holdFor(step: Step): number {
  const words = step.body.trim().split(/\s+/).filter(Boolean).length;
  const packets = step.packets?.length ?? 0;
  if (packets === 0) return words > 32 ? 7 : 6;
  return Math.min(11, 8 + Math.floor(words / 24) + (step.diagram ? 1 : 0));
}

function assemble(spec: TemplateSpec): TemplateScenario {
  const beats: Beat[] = [];
  const packets: PacketSpec[] = [];
  let t = 0;
  for (const step of spec.steps) {
    const hold = step.hold ?? holdFor(step);
    beats.push({
      t,
      stage: step.stage,
      title: step.title,
      titleEs: step.titleEs,
      body: step.body,
      bodyEs: step.bodyEs,
      beginner: `In plain terms: ${firstSentence(step.body)} The drawing is a model of the class, not traffic from a product.`,
      beginnerEs: `En pocas palabras: ${firstSentence(step.bodyEs)} El dibujo es un modelo de la clase, no tráfico de un producto.`,
      focus: step.focus,
      diagram: step.diagram,
      advanced: `${step.body} ${LIMITS}`,
      advancedEs: `${step.bodyEs} ${LIMITS_ES}`,
    });
    for (const draft of step.packets ?? []) {
      const lag = draft.lag ?? 0;
      packets.push(packet(draft, t + 0.5 + lag, Math.max(3.2, hold - 1.3 - lag)));
    }
    t += hold;
  }
  const words = spec.steps.reduce((count, step) => count + step.body.split(/\s+/).filter(Boolean).length, 0);
  return {
    id: spec.id,
    templateId: spec.id,
    cwes: spec.cwes,
    title: spec.title,
    titleEs: spec.titleEs,
    summary: spec.summary,
    summaryEs: spec.summaryEs,
    confidence: "conceptual",
    citations: [],
    duration: Math.round((t + 1.1 + (words % 19) * 0.08) * 10) / 10,
    devices: spec.devices,
    links: spec.links,
    beats,
    packets,
    limits: LIMITS,
    limitsEs: LIMITS_ES,
  };
}

const SPECS: TemplateSpec[] = [
  {
    id: "path-traversal",
    cwes: ["22", "23", "35", "36", "73"],
    title: "Path boundary",
    titleEs: "Límite de ruta",
    summary: "A name is resolved against a directory the component was supposed to stay inside.",
    summaryEs: "Un nombre se resuelve contra un directorio del que el componente debía no salir.",
    devices: [
      { id: "client", label: "Client", kind: "client", ip: "203.0.113.20", x: 16, y: 62 },
      { id: "app", label: "Application", kind: "server", ip: "10.1.0.10", x: 48, y: 34 },
      { id: "public", label: "Public tree", kind: "file", ip: "files/public", x: 78, y: 24 },
      { id: "outside", label: "Other tree", kind: "file", ip: "files/other", x: 78, y: 72 },
    ],
    links: [
      ["client", "app"],
      ["app", "public"],
      ["app", "outside"],
    ],
    steps: [
      {
        stage: "Trees",
        title: "Two directories, one resolver",
        titleEs: "Dos directorios, un resolvedor",
        body: "The application may read a public tree. Another tree is outside that grant. Nothing has been opened yet.",
        bodyEs: "La aplicación puede leer un árbol público. Otro árbol está fuera de ese permiso. Aún no se abre nada.",
        focus: "app",
      },
      {
        stage: "Intended",
        title: "A name that stays inside",
        titleEs: "Un nombre que se queda dentro",
        body: "A normal name resolves under the public tree. The other tree is not on this path.",
        bodyEs: "Un nombre normal se resuelve bajo el árbol público. El otro árbol no está en esta ruta.",
        focus: "public",
        packets: [
          {
            id: "path-ok",
            from: "client",
            to: "public",
            label: "Name inside the public tree",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic request for a file the application is allowed to serve.",
            purposeEs: "Petición sintética de un archivo que la aplicación puede servir.",
            defender: "The resolved path and the allowed root are both useful to log. The name alone is not.",
          },
        ],
      },
      {
        stage: "Boundary",
        title: "The name leaves the root",
        titleEs: "El nombre sale de la raíz",
        body: "If the resolver does not confine the name to the public root, the open can land in the other tree. This picture does not show a traversal string.",
        bodyEs: "Si el resolvedor no confina el nombre a la raíz pública, la apertura puede caer en el otro árbol. Esta imagen no muestra una cadena de recorrido.",
        focus: "outside",
        diagram: diagram(
          "path-traversal",
          "Resolved location",
          "Ubicación resuelta",
          "Abstract trees. Not a filesystem listing.",
          "Árboles abstractos. No es un listado real.",
          [
            { label: "Public root", state: "ok" },
            { label: "Requested name", state: "hot" },
            { label: "Other tree", state: "bad" },
            { label: "Confine check", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "path-out",
            from: "client",
            to: "outside",
            label: "Name resolved outside the root",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows the trust boundary failing. It is not an example path.",
            purposeEs: "Muestra el fallo del límite de confianza. No es una ruta de ejemplo.",
            defender: "Compare the canonical path with the allowed prefix. Do not signature a placeholder.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The check holds the root",
        titleEs: "La verificación retiene la raíz",
        body: "After the fix, a name that would leave the root is refused before an open. The public tree still answers.",
        bodyEs: "Tras la corrección, un nombre que saldría de la raíz se rechaza antes de abrir. El árbol público sigue respondiendo.",
        focus: "app",
        packets: [
          {
            id: "path-deny",
            from: "app",
            to: "client",
            label: "Refused before open",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The application rejects the name. No file from the other tree is returned.",
            purposeEs: "La aplicación rechaza el nombre. No se devuelve un archivo del otro árbol.",
            defender: "A deny at the resolver is the control. A later file-read alert is a missed earlier check.",
          },
        ],
      },
    ],
  },
  {
    id: "database",
    cwes: ["89", "90", "943", "564"],
    title: "Database trust boundary",
    titleEs: "Límite de confianza de la base",
    summary: "The application and the database are different authorities. A query should carry data, not structure, from the caller.",
    summaryEs: "La aplicación y la base son autoridades distintas. Una consulta debe llevar datos del llamador, no estructura.",
    devices: [
      { id: "browser", label: "Browser", kind: "browser", ip: "203.0.113.40", x: 14, y: 58 },
      { id: "app", label: "Application", kind: "server", ip: "10.2.0.10", x: 46, y: 32 },
      { id: "db", label: "Database", kind: "database", ip: "10.2.0.20", x: 80, y: 58 },
    ],
    links: [
      ["browser", "app"],
      ["app", "db"],
    ],
    steps: [
      {
        stage: "Roles",
        title: "Caller, application, database",
        titleEs: "Llamador, aplicación, base",
        body: "The browser does not hold database credentials. The application does. That split is the boundary.",
        bodyEs: "El navegador no tiene credenciales de la base. La aplicación sí. Esa separación es el límite.",
        focus: "app",
      },
      {
        stage: "Separated",
        title: "Data stays data",
        titleEs: "Los datos siguen siendo datos",
        body: "A normal lookup sends a value. The statement shape stays under the application’s control.",
        bodyEs: "Una búsqueda normal envía un valor. La forma de la sentencia queda bajo control de la aplicación.",
        focus: "db",
        packets: [
          {
            id: "db-ok",
            from: "app",
            to: "db",
            label: "Value, not statement structure",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic query with the caller’s value separated from the statement.",
            purposeEs: "Consulta sintética con el valor del llamador separado de la sentencia.",
            defender: "Database logs show the statement family. They should not need the caller’s raw text to explain it.",
          },
        ],
      },
      {
        stage: "Mixed",
        title: "The caller’s text changes the statement",
        titleEs: "El texto del llamador cambia la sentencia",
        body: "If the application concatenates caller text into the statement, the database cannot tell data from structure. No statement text is shown here.",
        bodyEs: "Si la aplicación concatena el texto del llamador en la sentencia, la base no distingue datos de estructura. Aquí no se muestra texto de sentencia.",
        focus: "db",
        diagram: diagram(
          "database",
          "Query boundary",
          "Límite de la consulta",
          "Abstract. Not a query language example.",
          "Abstracto. No es un ejemplo de lenguaje de consulta.",
          [
            { label: "Caller value", state: "hot" },
            { label: "Statement", state: "ok" },
            { label: "Mixed text", state: "bad" },
            { label: "Database", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "db-mix",
            from: "browser",
            to: "db",
            label: "Unseparated caller text",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows caller text reaching the database as part of the statement. Not a payload.",
            purposeEs: "Muestra el texto del llamador llegando a la base como parte de la sentencia. No es una carga.",
            defender: "Watch for statement shapes that change with a single parameter. That is a code defect, not a signature of this placeholder.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The statement is fixed again",
        titleEs: "La sentencia vuelve a ser fija",
        body: "A parameterized interface keeps the caller’s value out of the statement structure. The database still answers the lookup.",
        bodyEs: "Una interfaz parametrizada deja el valor del llamador fuera de la estructura. La base sigue respondiendo la búsqueda.",
        focus: "app",
        packets: [
          {
            id: "db-fix",
            from: "db",
            to: "app",
            label: "Result for a fixed statement",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The database returns a row for the intended lookup only.",
            purposeEs: "La base devuelve una fila solo de la búsqueda prevista.",
            defender: "The control is in the application interface, not in a block list of characters.",
          },
        ],
      },
    ],
  },
  {
    id: "web-trust",
    cwes: ["79", "80", "83", "352", "601"],
    title: "Browser trust",
    titleEs: "Confianza del navegador",
    summary: "The browser treats some responses as content and some as instructions. The site decides which is which.",
    summaryEs: "El navegador trata algunas respuestas como contenido y otras como instrucciones. El sitio decide cuál es cuál.",
    devices: [
      { id: "browser", label: "Browser", kind: "browser", ip: "203.0.113.50", x: 18, y: 64 },
      { id: "site", label: "Site", kind: "server", ip: "198.51.100.20", x: 50, y: 30 },
      { id: "other", label: "Other origin", kind: "cloud", ip: "198.51.100.80", x: 82, y: 64 },
    ],
    links: [
      ["browser", "site"],
      ["browser", "other"],
    ],
    steps: [
      {
        stage: "Origins",
        title: "Page, site, other origin",
        titleEs: "Página, sitio, otro origen",
        body: "The browser isolates origins. A response is not automatically allowed to act as the other origin.",
        bodyEs: "El navegador aísla orígenes. Una respuesta no puede actuar como el otro origen por sí sola.",
        focus: "browser",
      },
      {
        stage: "Content",
        title: "Markup stays content",
        titleEs: "El marcado sigue siendo contenido",
        body: "A normal page is rendered as content. It does not become an instruction because a visitor typed it.",
        bodyEs: "Una página normal se muestra como contenido. No se vuelve una instrucción porque un visitante la escribió.",
        focus: "site",
        packets: [
          {
            id: "web-page",
            from: "site",
            to: "browser",
            label: "Page as content",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic document the browser renders as content.",
            purposeEs: "Documento sintético que el navegador muestra como contenido.",
            defender: "Response content-type and framing headers are the visible control, not the words on the page.",
          },
        ],
      },
      {
        stage: "Confused",
        title: "Caller text is treated as an instruction",
        titleEs: "El texto del llamador se trata como instrucción",
        body: "If the site reflects caller text into a context the browser executes or into a request the browser will repeat, the origin boundary is what failed. No script is shown.",
        bodyEs: "Si el sitio refleja el texto del llamador en un contexto que el navegador ejecuta, o en una petición que repetirá, el límite de origen es lo que falló. No se muestra un script.",
        focus: "browser",
        diagram: diagram(
          "web-trust",
          "What the browser will do",
          "Qué hará el navegador",
          "Abstract trust. Not markup.",
          "Confianza abstracta. No es marcado.",
          [
            { label: "Content", state: "ok" },
            { label: "Caller text", state: "hot" },
            { label: "Instruction", state: "bad" },
            { label: "Other origin", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "web-mix",
            from: "site",
            to: "browser",
            label: "Text placed in an active context",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows caller text rendered where the browser will act on it. Not a sample.",
            purposeEs: "Muestra texto del llamador donde el navegador actuará sobre él. No es una muestra.",
            defender: "Look at output encoding and request intent. Do not hunt for a string from this lesson.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The context stays content",
        titleEs: "El contexto sigue siendo contenido",
        body: "Encoding or a token that proves intent puts the caller’s text back in a content context. The other origin is unchanged.",
        bodyEs: "La codificación o un token que prueba la intención devuelve el texto a un contexto de contenido. El otro origen no cambia.",
        focus: "site",
        packets: [
          {
            id: "web-fix",
            from: "browser",
            to: "site",
            label: "Intent checked before the action",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The site accepts the action only with a matching intent token.",
            purposeEs: "El sitio acepta la acción solo con un token de intención coincidente.",
            defender: "Missing intent on a state-changing request is the defect. The token value is not the lesson.",
          },
        ],
      },
    ],
  },
  {
    id: "deserialization",
    cwes: ["502"],
    title: "Object interpretation",
    titleEs: "Interpretación de objetos",
    summary: "Bytes become objects only after the application decides the type is one it meant to accept.",
    summaryEs: "Los bytes se vuelven objetos solo después de que la aplicación decide que el tipo es uno que pensaba aceptar.",
    devices: [
      { id: "peer", label: "Peer", kind: "browser", ip: "203.0.113.60", x: 16, y: 58 },
      { id: "parser", label: "Parser", kind: "process", ip: "10.3.0.10", x: 50, y: 30 },
      { id: "objects", label: "Objects", kind: "server", ip: "10.3.0.20", x: 82, y: 62 },
    ],
    links: [
      ["peer", "parser"],
      ["parser", "objects"],
    ],
    steps: [
      {
        stage: "Bytes",
        title: "A parser sits in front of objects",
        titleEs: "Un analizador delante de los objetos",
        body: "The peer sends bytes. The parser is supposed to accept only types the application named.",
        bodyEs: "El par envía bytes. El analizador solo debería aceptar tipos que la aplicación nombró.",
        focus: "parser",
      },
      {
        stage: "Typed",
        title: "A known type is accepted",
        titleEs: "Se acepta un tipo conocido",
        body: "Bytes that match an expected type become one object. Other types are not constructed.",
        bodyEs: "Los bytes que coinciden con un tipo esperado se vuelven un objeto. Otros tipos no se construyen.",
        focus: "objects",
        packets: [
          {
            id: "ser-ok",
            from: "peer",
            to: "objects",
            label: "Known type",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic bytes for a type the application listed.",
            purposeEs: "Bytes sintéticos de un tipo que la aplicación listó.",
            defender: "The allow-list of types is the control. The byte length is only context.",
          },
        ],
      },
      {
        stage: "Trusted",
        title: "Any type the decoder knows",
        titleEs: "Cualquier tipo que el decodificador conoce",
        body: "If the decoder will build whatever type is named in the bytes, the peer chooses the object. This diagram does not name a class or a chain.",
        bodyEs: "Si el decodificador construye cualquier tipo nombrado en los bytes, el par elige el objeto. Este diagrama no nombra una clase ni una cadena.",
        focus: "parser",
        diagram: diagram(
          "deserialization",
          "What gets constructed",
          "Qué se construye",
          "Abstract types. Not a gadget.",
          "Tipos abstractos. No es una cadena de objetos.",
          [
            { label: "Bytes", state: "hot" },
            { label: "Expected type", state: "ok" },
            { label: "Other type", state: "bad" },
            { label: "Object", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "ser-any",
            from: "peer",
            to: "objects",
            label: "Type chosen by the peer",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows an unlisted type being constructed. Not a serialized sample.",
            purposeEs: "Muestra un tipo no listado que se construye. No es una muestra serializada.",
            defender: "Unexpected type names in the parser log are the signal. Do not replay bytes from a write-up into this view.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "Unknown types are refused",
        titleEs: "Los tipos desconocidos se rechazan",
        body: "The parser drops bytes whose type is not on the list, before an object exists.",
        bodyEs: "El analizador descarta bytes cuyo tipo no está en la lista, antes de que exista un objeto.",
        focus: "parser",
        packets: [
          {
            id: "ser-deny",
            from: "parser",
            to: "peer",
            label: "Type refused",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The parser rejects the bytes. No object is built.",
            purposeEs: "El analizador rechaza los bytes. No se construye un objeto.",
            defender: "A reject at the parser is the fix. A later crash is a missed type check.",
          },
        ],
      },
    ],
  },
  {
    id: "race",
    cwes: ["362", "366", "367", "368", "662"],
    title: "Shared state timing",
    titleEs: "Tiempo del estado compartido",
    summary: "Two workers touch one resource. The result depends on order unless the resource is held across the check and the change.",
    summaryEs: "Dos trabajadores tocan un recurso. El resultado depende del orden salvo que el recurso se retenga entre la verificación y el cambio.",
    devices: [
      { id: "a", label: "Worker A", kind: "process", ip: "10.4.0.11", x: 22, y: 26 },
      { id: "b", label: "Worker B", kind: "process", ip: "10.4.0.12", x: 22, y: 74 },
      { id: "resource", label: "Shared record", kind: "database", ip: "10.4.0.20", x: 78, y: 50 },
    ],
    links: [
      ["a", "resource"],
      ["b", "resource"],
    ],
    steps: [
      {
        stage: "Workers",
        title: "Two workers, one record",
        titleEs: "Dos trabajadores, un registro",
        body: "Neither worker is hostile in this picture. The defect is the gap between reading the record and writing it.",
        bodyEs: "Ningún trabajador es hostil en esta imagen. El defecto es el hueco entre leer el registro y escribirlo.",
        focus: "resource",
      },
      {
        stage: "Check",
        title: "Both read the same value",
        titleEs: "Ambos leen el mismo valor",
        body: "Each worker reads the record and decides it may proceed. Those reads overlap.",
        bodyEs: "Cada trabajador lee el registro y decide que puede seguir. Esas lecturas se solapan.",
        focus: "resource",
        packets: [
          {
            id: "race-a",
            from: "a",
            to: "resource",
            label: "Worker A reads",
            tone: "info",
            protocol: "Conceptual",
            purpose: "Synthetic read of the shared record.",
            purposeEs: "Lectura sintética del registro compartido.",
            defender: "Timing of the two reads is the evidence. The values can be identical and still be a race.",
          },
          {
            id: "race-b",
            from: "b",
            to: "resource",
            label: "Worker B reads",
            tone: "info",
            protocol: "Conceptual",
            purpose: "A second read that overlaps the first.",
            purposeEs: "Una segunda lectura que se solapa con la primera.",
            defender: "Correlate the two readers on the same key before either write.",
            lag: 0.8,
          },
        ],
      },
      {
        stage: "Gap",
        title: "Both write from a stale read",
        titleEs: "Ambos escriben desde una lectura vieja",
        body: "Each write assumed it was the only one. The later write does not see the earlier one. No interleaving trick is shown.",
        bodyEs: "Cada escritura supuso que era la única. La posterior no ve la anterior. No se muestra un truco de entrelazado.",
        focus: "resource",
        diagram: diagram(
          "race",
          "Check then change",
          "Verificar y luego cambiar",
          "Abstract workers. Not a schedule to copy.",
          "Trabajadores abstractos. No es un calendario para copiar.",
          [
            { label: "Read A", state: "hot" },
            { label: "Read B", state: "hot" },
            { label: "Write", state: "bad" },
            { label: "Held lock", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "race-write",
            from: "a",
            to: "resource",
            label: "Write from a stale read",
            tone: "warn",
            protocol: "Conceptual",
            purpose: "A write that used the earlier read, not the current record.",
            purposeEs: "Una escritura que usó la lectura anterior, no el registro actual.",
            defender: "Lost updates show up as two commits from the same prior version.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The record is held across both steps",
        titleEs: "El registro se retiene en ambos pasos",
        body: "With the record held from the check through the write, the second worker waits. The picture is the lock, not a recipe.",
        bodyEs: "Con el registro retenido desde la verificación hasta la escritura, el segundo trabajador espera. La imagen es el cerrojo, no una receta.",
        focus: "a",
        packets: [
          {
            id: "race-lock",
            from: "b",
            to: "resource",
            label: "Second worker waits",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The second worker cannot write until the first releases the record.",
            purposeEs: "El segundo trabajador no puede escribir hasta que el primero suelta el registro.",
            defender: "A wait on the same key is the corrected behavior, not an outage by itself.",
          },
        ],
      },
    ],
  },
  {
    id: "supply-chain",
    cwes: ["829", "494", "1357"],
    title: "Dependency trust",
    titleEs: "Confianza de dependencias",
    summary: "An application runs code it did not write. The build is supposed to know which component it fetched and whether that component still matches.",
    summaryEs: "Una aplicación ejecuta código que no escribió. La construcción debe saber qué componente obtuvo y si sigue coincidiendo.",
    devices: [
      { id: "dev", label: "Build", kind: "process", ip: "10.5.0.10", x: 16, y: 50 },
      { id: "pkg", label: "Component", kind: "dependency", ip: "registry", x: 50, y: 28 },
      { id: "app", label: "Application", kind: "server", ip: "10.5.0.20", x: 82, y: 62 },
    ],
    links: [
      ["dev", "pkg"],
      ["pkg", "app"],
    ],
    steps: [
      {
        stage: "Graph",
        title: "The build pulls a component",
        titleEs: "La construcción trae un componente",
        body: "The application does not contain this component’s source. It trusts the build to fetch the one that was reviewed.",
        bodyEs: "La aplicación no contiene el código de este componente. Confía en que la construcción traiga el que se revisó.",
        focus: "pkg",
      },
      {
        stage: "Pinned",
        title: "The fetched component matches the pin",
        titleEs: "El componente coincide con el ancla",
        body: "A normal build checks the name and the integrity the project recorded. Then it may run.",
        bodyEs: "Una construcción normal comprueba el nombre y la integridad que el proyecto registró. Luego puede ejecutar.",
        focus: "dev",
        packets: [
          {
            id: "sup-ok",
            from: "pkg",
            to: "dev",
            label: "Component matches the pin",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic fetch that matches the recorded identity.",
            purposeEs: "Obtención sintética que coincide con la identidad registrada.",
            defender: "The pin and the hash are the evidence. The package name alone is not.",
          },
        ],
      },
      {
        stage: "Swapped",
        title: "A different component takes that name",
        titleEs: "Otro componente toma ese nombre",
        body: "If the build accepts a name without the integrity check, a different component can be the one that runs. This is not a registry procedure.",
        bodyEs: "Si la construcción acepta un nombre sin la verificación de integridad, otro componente puede ser el que se ejecuta. Esto no es un procedimiento de registro.",
        focus: "app",
        diagram: diagram(
          "supply-chain",
          "What the build runs",
          "Qué ejecuta la construcción",
          "Abstract components. Not package names.",
          "Componentes abstractos. No son nombres de paquetes.",
          [
            { label: "Pinned", state: "ok" },
            { label: "Fetched", state: "hot" },
            { label: "Different", state: "bad" },
            { label: "Integrity", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "sup-bad",
            from: "pkg",
            to: "app",
            label: "Unverified component runs",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows an unchecked component reaching the application. Not a package to install.",
            purposeEs: "Muestra un componente no verificado que llega a la aplicación. No es un paquete para instalar.",
            defender: "A hash mismatch is the alert. Do not treat a popular name as integrity.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The mismatch stops the build",
        titleEs: "La diferencia detiene la construcción",
        body: "When the fetched bytes do not match the pin, the build stops before the application runs that component.",
        bodyEs: "Cuando los bytes obtenidos no coinciden con el ancla, la construcción se detiene antes de ejecutar ese componente.",
        focus: "dev",
        packets: [
          {
            id: "sup-stop",
            from: "dev",
            to: "pkg",
            label: "Build refused the mismatch",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The build rejects the component. The application does not start it.",
            purposeEs: "La construcción rechaza el componente. La aplicación no lo inicia.",
            defender: "A failed integrity check is the control working, not an availability incident by itself.",
          },
        ],
      },
    ],
  },
  {
    id: "session",
    cwes: ["384", "613", "614", "1004"],
    title: "Session lifetime",
    titleEs: "Vida de la sesión",
    summary: "A session is a server-side fact the browser carries a handle for. The handle should expire, and the browser should not send it where it does not belong.",
    summaryEs: "Una sesión es un hecho del servidor para el que el navegador lleva un identificador. El identificador debe caducar, y el navegador no debe enviarlo donde no corresponde.",
    devices: [
      { id: "browser", label: "Browser", kind: "browser", ip: "203.0.113.70", x: 18, y: 62 },
      { id: "app", label: "Application", kind: "process", ip: "10.6.0.10", x: 50, y: 30 },
      { id: "store", label: "Session store", kind: "database", ip: "10.6.0.20", x: 82, y: 62 },
    ],
    links: [
      ["browser", "app"],
      ["app", "store"],
    ],
    steps: [
      {
        stage: "Issued",
        title: "The server creates a session",
        titleEs: "El servidor crea una sesión",
        body: "The store holds the session. The browser receives a handle, not the session’s contents. No handle value is shown.",
        bodyEs: "El almacén guarda la sesión. El navegador recibe un identificador, no el contenido. No se muestra el valor.",
        focus: "store",
        packets: [
          {
            id: "ses-new",
            from: "app",
            to: "browser",
            label: "New session handle",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic issuance. The handle stands for a server-side record.",
            purposeEs: "Emisión sintética. El identificador representa un registro del servidor.",
            defender: "Issuance should be tied to a completed sign-in, not to the first request alone.",
          },
        ],
      },
      {
        stage: "Reuse",
        title: "The same handle is presented later",
        titleEs: "El mismo identificador se presenta después",
        body: "A later request presents the handle. The store decides whether that session is still the one it issued, and whether it is still valid.",
        bodyEs: "Una petición posterior presenta el identificador. El almacén decide si esa sesión es la que emitió y si sigue siendo válida.",
        focus: "app",
        packets: [
          {
            id: "ses-use",
            from: "browser",
            to: "store",
            label: "Handle presented",
            tone: "info",
            protocol: "Conceptual",
            purpose: "The browser sends the handle. The store looks up the session.",
            purposeEs: "El navegador envía el identificador. El almacén busca la sesión.",
            defender: "Correlate the handle’s id, not its secret, with the session record.",
          },
        ],
      },
      {
        stage: "Stale",
        title: "An old handle is still accepted",
        titleEs: "Un identificador viejo sigue aceptado",
        body: "If the store does not expire the session, or the browser will attach the handle on requests that should not carry it, presentation is not proof of a fresh sign-in.",
        bodyEs: "Si el almacén no caduca la sesión, o el navegador adjunta el identificador en peticiones que no deberían llevarlo, presentarlo no prueba un inicio reciente.",
        focus: "store",
        diagram: diagram(
          "session",
          "Session record",
          "Registro de sesión",
          "Abstract handle. No cookie value.",
          "Identificador abstracto. Sin valor de cookie.",
          [
            { label: "Issued", state: "ok" },
            { label: "Presented", state: "hot" },
            { label: "Expired", state: "idle" },
            { label: "Still accepted", state: "bad" },
          ],
        ),
        packets: [
          {
            id: "ses-old",
            from: "browser",
            to: "app",
            label: "Expired handle still accepted",
            tone: "warn",
            protocol: "Conceptual",
            purpose: "Shows a stale handle treated as valid. Not a captured cookie.",
            purposeEs: "Muestra un identificador caducado tratado como válido. No es una cookie capturada.",
            defender: "Session age and the flags on the handle are the fields that matter.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "Expiry and scope hold",
        titleEs: "La caducidad y el alcance se sostienen",
        body: "The store rejects a handle past its lifetime, and the browser is told not to attach it outside the intended channel.",
        bodyEs: "El almacén rechaza un identificador fuera de su vida, y al navegador se le indica que no lo adjunte fuera del canal previsto.",
        focus: "app",
        packets: [
          {
            id: "ses-deny",
            from: "app",
            to: "browser",
            label: "Handle rejected",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The application refuses the stale handle and does not resume the session.",
            purposeEs: "La aplicación rechaza el identificador caducado y no reanuda la sesión.",
            defender: "A reject here is the control. A new sign-in should issue a different handle.",
          },
        ],
      },
    ],
  },
  {
    id: "crypto",
    cwes: ["327", "328", "326", "295", "320", "330", "347", "916", "757"],
    title: "Cryptographic check",
    titleEs: "Verificación criptográfica",
    summary: "A protocol claims a property. The property holds only if the implementation actually checks the thing it claims to check.",
    summaryEs: "Un protocolo afirma una propiedad. La propiedad solo se cumple si la implementación verifica lo que dice verificar.",
    devices: [
      { id: "peer", label: "Peer", kind: "client", ip: "203.0.113.80", x: 18, y: 60 },
      { id: "endpoint", label: "Endpoint", kind: "server", ip: "198.51.100.30", x: 50, y: 30 },
      { id: "check", label: "Check", kind: "firewall", ip: "local", x: 82, y: 60 },
    ],
    links: [
      ["peer", "endpoint"],
      ["endpoint", "check"],
    ],
    steps: [
      {
        stage: "Claim",
        title: "The endpoint claims a property",
        titleEs: "El extremo afirma una propiedad",
        body: "Confidentiality, integrity, or identity only exist if a specific check succeeds. The claim alone is not the property.",
        bodyEs: "La confidencialidad, la integridad o la identidad solo existen si una verificación concreta tiene éxito. La afirmación no es la propiedad.",
        focus: "endpoint",
      },
      {
        stage: "Checked",
        title: "The check runs",
        titleEs: "La verificación se ejecuta",
        body: "A normal exchange fails closed when the check does not pass. The peer does not get to skip it.",
        bodyEs: "Un intercambio normal falla cerrado cuando la verificación no pasa. El par no puede omitirla.",
        focus: "check",
        packets: [
          {
            id: "cry-ok",
            from: "peer",
            to: "check",
            label: "Check runs before trust",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic exchange that is accepted only after the check.",
            purposeEs: "Intercambio sintético que se acepta solo después de la verificación.",
            defender: "Log the algorithm and the outcome of the check, not key material.",
          },
        ],
      },
      {
        stage: "Skipped",
        title: "The implementation skips the check",
        titleEs: "La implementación omite la verificación",
        body: "A weaker choice or a missing comparison means the property was not established. This picture does not name a broken construction to copy.",
        bodyEs: "Una opción más débil o una comparación ausente significa que la propiedad no se estableció. Esta imagen no nombra una construcción rota para copiar.",
        focus: "check",
        diagram: diagram(
          "crypto",
          "Property",
          "Propiedad",
          "Abstract check. Not parameters.",
          "Verificación abstracta. Sin parámetros.",
          [
            { label: "Claimed", state: "ok" },
            { label: "Chosen", state: "hot" },
            { label: "Check", state: "bad" },
            { label: "Property", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "cry-skip",
            from: "peer",
            to: "endpoint",
            label: "Accepted without the check",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows trust granted while the check did not run. Not a handshake script.",
            purposeEs: "Muestra confianza concedida sin la verificación. No es un guion de apretón de manos.",
            defender: "An accepted session with the check marked skipped is the defect.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "A failed check closes the exchange",
        titleEs: "Una verificación fallida cierra el intercambio",
        body: "The endpoint refuses to proceed when the check fails, including when the peer offers a weaker choice.",
        bodyEs: "El extremo se niega a seguir cuando la verificación falla, incluso si el par ofrece una opción más débil.",
        focus: "endpoint",
        packets: [
          {
            id: "cry-deny",
            from: "endpoint",
            to: "peer",
            label: "Exchange closed",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The endpoint aborts. No protected channel is claimed.",
            purposeEs: "El extremo aborta. No se afirma un canal protegido.",
            defender: "A closed exchange is the control. Downgrade should be visible as a failed check, not as success.",
          },
        ],
      },
    ],
  },
  {
    id: "container",
    cwes: ["653"],
    title: "Container boundary",
    titleEs: "Límite del contenedor",
    summary: "A workload runs inside a boundary the runtime is supposed to enforce. The host is not part of the workload’s grant.",
    summaryEs: "Una carga corre dentro de un límite que el entorno debe hacer cumplir. El host no forma parte del permiso de la carga.",
    devices: [
      { id: "work", label: "Workload", kind: "container", ip: "10.7.0.10", x: 18, y: 58 },
      { id: "runtime", label: "Runtime", kind: "process", ip: "10.7.0.1", x: 50, y: 30 },
      { id: "host", label: "Host", kind: "server", ip: "10.7.0.2", x: 82, y: 58 },
    ],
    links: [
      ["work", "runtime"],
      ["runtime", "host"],
    ],
    steps: [
      {
        stage: "Boundary",
        title: "The workload is not the host",
        titleEs: "La carga no es el host",
        body: "The runtime is the boundary. A normal workload uses only what the runtime exposed.",
        bodyEs: "El entorno es el límite. Una carga normal usa solo lo que el entorno expuso.",
        focus: "runtime",
      },
      {
        stage: "Contained",
        title: "The call stops at the runtime",
        titleEs: "La llamada se detiene en el entorno",
        body: "A permitted call reaches the runtime and returns. The host interface is not in that path.",
        bodyEs: "Una llamada permitida llega al entorno y regresa. La interfaz del host no está en esa ruta.",
        focus: "work",
        packets: [
          {
            id: "ctr-ok",
            from: "work",
            to: "runtime",
            label: "Call inside the boundary",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic call that the runtime is willing to serve.",
            purposeEs: "Llamada sintética que el entorno acepta servir.",
            defender: "The runtime’s policy, not the workload’s view of the filesystem, is the source of truth.",
          },
        ],
      },
      {
        stage: "Assumed",
        title: "The workload reaches the host",
        titleEs: "La carga alcanza el host",
        body: "If the runtime’s policy is broader than the diagram, a call can land on the host. This is the broken assumption, not a method.",
        bodyEs: "Si la política del entorno es más amplia que el diagrama, una llamada puede llegar al host. Es la suposición rota, no un método.",
        focus: "host",
        diagram: diagram(
          "container",
          "Isolation",
          "Aislamiento",
          "Abstract boundary. Not a runtime configuration.",
          "Límite abstracto. No es una configuración de entorno.",
          [
            { label: "Workload", state: "hot" },
            { label: "Runtime", state: "ok" },
            { label: "Host", state: "bad" },
            { label: "Policy", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "ctr-out",
            from: "work",
            to: "host",
            label: "Call crossed to the host",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows the boundary failing. It does not describe how.",
            purposeEs: "Muestra el fallo del límite. No describe cómo.",
            defender: "A workload principal on a host interface is the observation. Do not turn this label into a rule that blocks normal administration.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The policy stops at the runtime",
        titleEs: "La política se detiene en el entorno",
        body: "The host interface is not delegated. The same call now ends at the runtime.",
        bodyEs: "La interfaz del host no se delega. La misma llamada ahora termina en el entorno.",
        focus: "runtime",
        packets: [
          {
            id: "ctr-deny",
            from: "runtime",
            to: "work",
            label: "Host interface not delegated",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The runtime refuses the call. The host is unchanged.",
            purposeEs: "El entorno rechaza la llamada. El host no cambia.",
            defender: "The deny is the control. Host-level access should be a separate administrative path.",
          },
        ],
      },
    ],
  },
  {
    id: "cloud-config",
    cwes: ["1188"],
    title: "Cloud permission",
    titleEs: "Permiso en la nube",
    summary: "An identity, a policy, and an object are three different things. The object is exposed only if a policy says an identity may reach it.",
    summaryEs: "Una identidad, una política y un objeto son tres cosas distintas. El objeto queda expuesto solo si una política dice que una identidad puede alcanzarlo.",
    devices: [
      { id: "admin", label: "Operator", kind: "client", ip: "203.0.113.90", x: 14, y: 36 },
      { id: "identity", label: "Identity", kind: "directory", ip: "iam", x: 40, y: 70 },
      { id: "store", label: "Object store", kind: "cloud", ip: "store", x: 70, y: 36 },
      { id: "world", label: "Anyone", kind: "browser", ip: "0.0.0.0/0", x: 88, y: 74 },
    ],
    links: [
      ["admin", "identity"],
      ["identity", "store"],
      ["store", "world"],
    ],
    steps: [
      {
        stage: "Parts",
        title: "Identity, policy, object",
        titleEs: "Identidad, política, objeto",
        body: "The operator changes policy. The store holds objects. Callers do not get an object because it exists.",
        bodyEs: "El operador cambia la política. El almacén guarda objetos. Quien llama no obtiene un objeto solo porque existe.",
        focus: "store",
      },
      {
        stage: "Private",
        title: "Only the named identity can read",
        titleEs: "Solo la identidad nombrada puede leer",
        body: "A private object is reachable by the identity the policy names. Other callers are not on that path.",
        bodyEs: "Un objeto privado es alcanzable por la identidad que nombra la política. Otros llamadores no están en esa ruta.",
        focus: "identity",
        packets: [
          {
            id: "cld-ok",
            from: "identity",
            to: "store",
            label: "Named identity reads",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic read allowed by policy.",
            purposeEs: "Lectura sintética permitida por la política.",
            defender: "The policy principal and the object name are the fields to retain.",
          },
        ],
      },
      {
        stage: "Open",
        title: "The policy names everyone",
        titleEs: "La política nombra a todos",
        body: "If the policy grants the object to any caller, the store will serve it. This is a configuration picture, not a list of cloud controls to disable.",
        bodyEs: "Si la política concede el objeto a cualquier llamador, el almacén lo sirve. Es una imagen de configuración, no una lista de controles para desactivar.",
        focus: "world",
        diagram: diagram(
          "cloud-config",
          "Who can read the object",
          "Quién puede leer el objeto",
          "Abstract policy. Not a cloud console.",
          "Política abstracta. No es una consola.",
          [
            { label: "Identity", state: "ok" },
            { label: "Policy", state: "hot" },
            { label: "Object", state: "idle" },
            { label: "Anyone", state: "bad" },
          ],
        ),
        packets: [
          {
            id: "cld-open",
            from: "store",
            to: "world",
            label: "Object served to anyone",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows an object leaving because the policy said so. Not a bucket name.",
            purposeEs: "Muestra un objeto que sale porque la política lo dijo. No es un nombre de almacén.",
            defender: "A grant to the world, or an identity you do not own, is the finding.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The grant is narrowed",
        titleEs: "La concesión se reduce",
        body: "The policy names the identity again. The store refuses other callers.",
        bodyEs: "La política vuelve a nombrar la identidad. El almacén rechaza a los demás.",
        focus: "store",
        packets: [
          {
            id: "cld-deny",
            from: "world",
            to: "store",
            label: "Unnamed caller refused",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The store denies a caller the policy does not name.",
            purposeEs: "El almacén niega a un llamador que la política no nombra.",
            defender: "The deny is the corrected state. Confirm the policy, not just the object’s existence.",
          },
        ],
      },
    ],
  },
  {
    id: "api",
    cwes: ["918", "441"],
    title: "API gateway",
    titleEs: "Pasarela de API",
    summary: "A caller reaches a backend only through a gateway that is supposed to identify the caller first.",
    summaryEs: "Un llamador llega a un servicio interno solo por una pasarela que debería identificarlo primero.",
    devices: [
      { id: "client", label: "Caller", kind: "client", ip: "203.0.113.15", x: 12, y: 58 },
      { id: "gateway", label: "Gateway", kind: "api", ip: "10.8.0.1", x: 40, y: 30 },
      { id: "auth", label: "Identity", kind: "directory", ip: "10.8.0.5", x: 68, y: 30 },
      { id: "backend", label: "Backend", kind: "server", ip: "10.8.0.20", x: 86, y: 68 },
    ],
    links: [
      ["client", "gateway"],
      ["gateway", "auth"],
      ["gateway", "backend"],
    ],
    steps: [
      {
        stage: "Path",
        title: "The backend is not on the public path",
        titleEs: "El servicio interno no está en la ruta pública",
        body: "Callers talk to the gateway. The gateway is supposed to ask identity before it forwards.",
        bodyEs: "Los llamadores hablan con la pasarela. La pasarela debería consultar la identidad antes de reenviar.",
        focus: "gateway",
      },
      {
        stage: "Identified",
        title: "Identity, then the backend",
        titleEs: "Identidad, luego el servicio",
        body: "A normal call is identified and then forwarded. The backend sees a caller the gateway named.",
        bodyEs: "Una llamada normal se identifica y luego se reenvía. El servicio ve un llamador que la pasarela nombró.",
        focus: "auth",
        packets: [
          {
            id: "api-ok",
            from: "client",
            to: "backend",
            label: "Forwarded after identity",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic call the gateway forwards only after the identity check.",
            purposeEs: "Llamada sintética que la pasarela reenvía solo después de la identidad.",
            defender: "The gateway’s identity decision should appear in the same trace as the backend request.",
          },
        ],
      },
      {
        stage: "Forwarded",
        title: "The gateway forwards without a name",
        titleEs: "La pasarela reenvía sin un nombre",
        body: "If the gateway will fetch or forward wherever the caller points, the backend’s trust in the gateway is the defect. No internal address is shown.",
        bodyEs: "Si la pasarela obtiene o reenvía hacia donde apunta el llamador, el defecto es la confianza del servicio en la pasarela. No se muestra una dirección interna.",
        focus: "backend",
        diagram: diagram(
          "api",
          "Before the backend",
          "Antes del servicio",
          "Abstract hop. Not a URL.",
          "Salto abstracto. No es una URL.",
          [
            { label: "Caller", state: "hot" },
            { label: "Gateway", state: "ok" },
            { label: "Identity", state: "idle" },
            { label: "Backend", state: "bad" },
          ],
        ),
        packets: [
          {
            id: "api-skip",
            from: "client",
            to: "backend",
            label: "Forwarded with no identity",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows a backend request that skipped identity. Not a target address.",
            purposeEs: "Muestra una petición al servicio que omitió la identidad. No es una dirección de destino.",
            defender: "A backend request with an empty identity, or a destination the caller chose, is the signal.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "Unidentified calls stop at the gateway",
        titleEs: "Las llamadas sin identidad se detienen",
        body: "The gateway refuses to forward until identity answers. The backend does not see the call.",
        bodyEs: "La pasarela se niega a reenviar hasta que la identidad responde. El servicio no ve la llamada.",
        focus: "gateway",
        packets: [
          {
            id: "api-deny",
            from: "gateway",
            to: "client",
            label: "Stopped at the gateway",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The gateway rejects the call. Nothing is forwarded.",
            purposeEs: "La pasarela rechaza la llamada. No se reenvía nada.",
            defender: "The deny belongs on the gateway log. A backend hit without that deny is a bypass of this control.",
          },
        ],
      },
    ],
  },
  {
    id: "privilege",
    cwes: ["269", "250", "266", "268", "272"],
    title: "Privilege change",
    titleEs: "Cambio de privilegio",
    summary: "A process can hold more than one security context. A higher context should be a separate step, not a side effect of parsing input.",
    summaryEs: "Un proceso puede tener más de un contexto de seguridad. Un contexto superior debe ser un paso aparte, no un efecto de analizar entrada.",
    devices: [
      { id: "user", label: "User context", kind: "client", ip: "10.9.0.10", x: 16, y: 68 },
      { id: "process", label: "Process", kind: "process", ip: "10.9.0.20", x: 48, y: 36 },
      { id: "high", label: "Higher context", kind: "server", ip: "10.9.0.30", x: 82, y: 68 },
    ],
    links: [
      ["user", "process"],
      ["process", "high"],
    ],
    steps: [
      {
        stage: "Contexts",
        title: "Two contexts, one process",
        titleEs: "Dos contextos, un proceso",
        body: "The process starts in the user’s context. The higher context is a different grant.",
        bodyEs: "El proceso empieza en el contexto del usuario. El contexto superior es un permiso distinto.",
        focus: "process",
      },
      {
        stage: "Low",
        title: "Work stays in the user context",
        titleEs: "El trabajo sigue en el contexto del usuario",
        body: "Ordinary work does not enter the higher context. The process can finish the task where it started.",
        bodyEs: "El trabajo ordinario no entra en el contexto superior. El proceso puede terminar la tarea donde empezó.",
        focus: "user",
        packets: [
          {
            id: "prv-low",
            from: "user",
            to: "process",
            label: "Work in the user context",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic work that never requests the higher context.",
            purposeEs: "Trabajo sintético que nunca pide el contexto superior.",
            defender: "The process token before and after the call should match.",
          },
        ],
      },
      {
        stage: "Raised",
        title: "The context changes without a separate grant",
        titleEs: "El contexto cambia sin un permiso aparte",
        body: "If parsing input also moves the process into the higher context, the boundary between the two grants failed. The picture stops at that change.",
        bodyEs: "Si analizar entrada también mueve el proceso al contexto superior, falló el límite entre los dos permisos. La imagen se detiene en ese cambio.",
        focus: "high",
        diagram: diagram(
          "privilege",
          "Security context",
          "Contexto de seguridad",
          "Abstract contexts. Not an account name.",
          "Contextos abstractos. Sin nombre de cuenta.",
          [
            { label: "User", state: "ok" },
            { label: "Process", state: "hot" },
            { label: "Higher", state: "bad" },
            { label: "Separate grant", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "prv-up",
            from: "process",
            to: "high",
            label: "Context changed",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows the process entering the higher context. Not a method.",
            purposeEs: "Muestra el proceso entrando en el contexto superior. No es un método.",
            defender: "A token or uid change that is not paired with an administrative action is the signal.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The higher context stays a separate step",
        titleEs: "El contexto superior sigue siendo un paso aparte",
        body: "Input handling finishes in the user context. Entering the higher context requires a grant that this path does not have.",
        bodyEs: "El manejo de entrada termina en el contexto del usuario. Entrar al contexto superior exige un permiso que esta ruta no tiene.",
        focus: "process",
        packets: [
          {
            id: "prv-stay",
            from: "high",
            to: "process",
            label: "Higher context not entered",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The process remains in the user context after handling input.",
            purposeEs: "El proceso permanece en el contexto del usuario después de manejar la entrada.",
            defender: "No token change across the parse is the corrected observation.",
          },
        ],
      },
    ],
  },
  {
    id: "authentication",
    cwes: ["287", "288", "290", "294", "305", "306", "307", "521", "640", "798"],
    title: "Identity proof",
    titleEs: "Prueba de identidad",
    summary: "A claimant presents a proof. An authority decides. A later service should trust that decision, not the claimant’s word.",
    summaryEs: "Quien reclama presenta una prueba. Una autoridad decide. Un servicio posterior debe confiar en esa decisión, no en la palabra de quien reclama.",
    devices: [
      { id: "claimant", label: "Claimant", kind: "client", ip: "203.0.113.10", x: 14, y: 62 },
      { id: "authority", label: "Authority", kind: "directory", ip: "10.10.0.5", x: 48, y: 28 },
      { id: "service", label: "Service", kind: "server", ip: "10.10.0.20", x: 82, y: 62 },
    ],
    links: [
      ["claimant", "authority"],
      ["authority", "service"],
    ],
    steps: [
      {
        stage: "Parties",
        title: "Claimant, authority, service",
        titleEs: "Reclamante, autoridad, servicio",
        body: "The service does not store the proof. The authority does. That is why the decision has to come from the authority.",
        bodyEs: "El servicio no guarda la prueba. La autoridad sí. Por eso la decisión tiene que venir de la autoridad.",
        focus: "authority",
      },
      {
        stage: "Proof",
        title: "A proof is checked",
        titleEs: "Se comprueba una prueba",
        body: "The claimant presents a proof. The authority either confirms it or does not. No secret is shown.",
        bodyEs: "Quien reclama presenta una prueba. La autoridad la confirma o no. No se muestra un secreto.",
        focus: "authority",
        packets: [
          {
            id: "authn-proof",
            from: "claimant",
            to: "authority",
            label: "Proof presented",
            tone: "info",
            protocol: "Conceptual",
            purpose: "Synthetic proof. Not a password or token.",
            purposeEs: "Prueba sintética. No es una contraseña ni un token.",
            defender: "Log the result of the check and the account identifier, not the proof.",
          },
        ],
      },
      {
        stage: "Missing",
        title: "The service skips the authority",
        titleEs: "El servicio omite la autoridad",
        body: "If the service accepts the claimant without the authority’s decision, identity was not established. This is not a bypass procedure.",
        bodyEs: "Si el servicio acepta a quien reclama sin la decisión de la autoridad, la identidad no se estableció. No es un procedimiento de evasión.",
        focus: "service",
        diagram: diagram(
          "authentication",
          "Who decided",
          "Quién decidió",
          "Abstract proof. Not credentials.",
          "Prueba abstracta. Sin credenciales.",
          [
            { label: "Claimant", state: "hot" },
            { label: "Proof", state: "idle" },
            { label: "Authority", state: "ok" },
            { label: "Skipped", state: "bad" },
          ],
        ),
        packets: [
          {
            id: "authn-skip",
            from: "claimant",
            to: "service",
            label: "Accepted with no decision",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows the service proceeding without the authority. Not a request to copy.",
            purposeEs: "Muestra el servicio continuando sin la autoridad. No es una petición para copiar.",
            defender: "A service session with no corresponding authority decision is the gap.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "No decision, no service",
        titleEs: "Sin decisión, no hay servicio",
        body: "The authority refuses a proof it cannot confirm, and the service does not start work.",
        bodyEs: "La autoridad rechaza una prueba que no puede confirmar, y el servicio no empieza el trabajo.",
        focus: "authority",
        packets: [
          {
            id: "authn-deny",
            from: "authority",
            to: "claimant",
            label: "Proof not confirmed",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The authority denies the proof. The service is not entered.",
            purposeEs: "La autoridad niega la prueba. No se entra al servicio.",
            defender: "Denies at the authority should be visible. Success at the service without one is the defect.",
          },
        ],
      },
    ],
  },
  {
    id: "authorization",
    cwes: ["285", "862", "863", "639", "566", "732"],
    title: "Permission boundary",
    titleEs: "Límite de permiso",
    summary: "Identity answers who the caller is. Authorization answers whether that caller may touch this resource.",
    summaryEs: "La identidad responde quién es quien llama. La autorización responde si puede tocar este recurso.",
    devices: [
      { id: "user", label: "Caller", kind: "client", ip: "10.11.0.10", x: 16, y: 58 },
      { id: "policy", label: "Policy", kind: "firewall", ip: "10.11.0.1", x: 48, y: 28 },
      { id: "resource", label: "Resource", kind: "database", ip: "10.11.0.20", x: 82, y: 62 },
    ],
    links: [
      ["user", "policy"],
      ["policy", "resource"],
    ],
    steps: [
      {
        stage: "Policy",
        title: "The resource sits behind a policy",
        titleEs: "El recurso está detrás de una política",
        body: "Two callers can both be authenticated and still differ. The policy is the difference.",
        bodyEs: "Dos llamadores pueden estar autenticados y aun así diferir. La política es la diferencia.",
        focus: "policy",
      },
      {
        stage: "Allowed",
        title: "This caller, this resource",
        titleEs: "Este llamador, este recurso",
        body: "The policy allows this pair. The resource answers.",
        bodyEs: "La política permite este par. El recurso responde.",
        focus: "resource",
        packets: [
          {
            id: "authz-ok",
            from: "user",
            to: "resource",
            label: "Allowed by policy",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic request the policy permits.",
            purposeEs: "Petición sintética que la política permite.",
            defender: "Record the subject, the action, and the resource. Any one of them missing makes the log useless.",
          },
        ],
      },
      {
        stage: "Missing",
        title: "A different action is not checked",
        titleEs: "Otra acción no se comprueba",
        body: "If the check covers a different action or a different resource than the one performed, the call still reaches the resource. No bypass steps are shown.",
        bodyEs: "Si la verificación cubre una acción o un recurso distinto del que se ejecuta, la llamada igual llega al recurso. No se muestran pasos de evasión.",
        focus: "resource",
        diagram: diagram(
          "authorization",
          "Subject, action, resource",
          "Sujeto, acción, recurso",
          "Abstract policy. Not a role name.",
          "Política abstracta. Sin nombre de rol.",
          [
            { label: "Subject", state: "ok" },
            { label: "Action", state: "hot" },
            { label: "Resource", state: "bad" },
            { label: "Checked pair", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "authz-miss",
            from: "user",
            to: "resource",
            label: "Action not covered by the check",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows a call the policy did not evaluate. Not an identifier to request.",
            purposeEs: "Muestra una llamada que la política no evaluó. No es un identificador para pedir.",
            defender: "Compare the action in the check with the action in the audit event. A mismatch is the defect.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The unmatched action stops",
        titleEs: "La acción no coincidente se detiene",
        body: "The policy evaluates the action that will actually run, and refuses this one. The resource does not see it.",
        bodyEs: "La política evalúa la acción que realmente se ejecutará y rechaza esta. El recurso no la ve.",
        focus: "policy",
        packets: [
          {
            id: "authz-deny",
            from: "user",
            to: "policy",
            label: "Stopped at the policy",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The deny happens at the policy. The resource is not contacted.",
            purposeEs: "La negación ocurre en la política. No se contacta al recurso.",
            defender: "A deny at the policy is the control. A resource change without that decision is a miss.",
          },
        ],
      },
    ],
  },
  {
    id: "memory-disclosure",
    cwes: ["125", "126", "127"],
    title: "Memory disclosure",
    titleEs: "Divulgación de memoria",
    summary: "A component should copy only the bytes it was asked for, inside a buffer it owns. Reading past that range returns something else.",
    summaryEs: "Un componente solo debería copiar los bytes pedidos, dentro de un búfer propio. Leer más allá devuelve otra cosa.",
    devices: [
      { id: "peer", label: "Peer", kind: "client", ip: "203.0.113.30", x: 16, y: 60 },
      { id: "service", label: "Service", kind: "server", ip: "198.51.100.40", x: 50, y: 28 },
      { id: "memory", label: "Process memory", kind: "process", ip: "local", x: 82, y: 64 },
    ],
    links: [
      ["peer", "service"],
      ["service", "memory"],
    ],
    steps: [
      {
        stage: "Buffer",
        title: "A buffer has an end",
        titleEs: "Un búfer tiene un final",
        body: "The service owns a buffer. Neighboring memory is not part of the reply, even if it sits next to it.",
        bodyEs: "El servicio posee un búfer. La memoria vecina no forma parte de la respuesta, aunque esté al lado.",
        focus: "memory",
        diagram: diagram(
          "memory-disclosure",
          "Process memory",
          "Memoria del proceso",
          "Abstract blocks. Not recovered bytes.",
          "Bloques abstractos. No son bytes recuperados.",
          [
            { label: "Requested", state: "ok" },
            { label: "End of buffer", state: "hot" },
            { label: "Neighbor", state: "bad" },
            { label: "Not copied", state: "idle" },
          ],
        ),
      },
      {
        stage: "Bounded",
        title: "The reply matches the request",
        titleEs: "La respuesta coincide con la petición",
        body: "A normal exchange copies only the requested range. The neighbor stays put.",
        bodyEs: "Un intercambio normal copia solo el rango pedido. El vecino se queda.",
        focus: "service",
        packets: [
          {
            id: "memd-ok",
            from: "service",
            to: "peer",
            label: "Bounded reply",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic reply limited to the requested range.",
            purposeEs: "Respuesta sintética limitada al rango pedido.",
            defender: "Response length should match the length the service intended to send.",
          },
        ],
      },
      {
        stage: "Past",
        title: "The copy continues past the buffer",
        titleEs: "La copia sigue más allá del búfer",
        body: "If the service trusts a length it did not check against the buffer, the reply can include the neighbor. The neighbor is not shown as data.",
        bodyEs: "Si el servicio confía en una longitud que no comparó con el búfer, la respuesta puede incluir al vecino. El vecino no se muestra como datos.",
        focus: "memory",
        packets: [
          {
            id: "memd-over",
            from: "memory",
            to: "peer",
            label: "Reply longer than the buffer",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows extra bytes leaving. It is not those bytes.",
            purposeEs: "Muestra bytes de más que salen. No son esos bytes.",
            defender: "A response longer than the buffer the service owns is the observation. Contents are not the lesson.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The length is rejected",
        titleEs: "La longitud se rechaza",
        body: "The service compares the claimed length with the buffer and refuses the exchange when they disagree.",
        bodyEs: "El servicio compara la longitud declarada con el búfer y rechaza el intercambio cuando no coinciden.",
        focus: "service",
        packets: [
          {
            id: "memd-deny",
            from: "service",
            to: "peer",
            label: "Length refused",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "No extra copy is made. The peer gets a refusal, not the neighbor.",
            purposeEs: "No se hace una copia extra. El par recibe un rechazo, no al vecino.",
            defender: "The refusal is the control. A long reply after a short buffer is the miss.",
          },
        ],
      },
    ],
  },
  {
    id: "memory-corruption",
    cwes: ["119", "120", "121", "122", "787", "788", "416", "415", "824"],
    title: "Memory integrity",
    titleEs: "Integridad de la memoria",
    summary: "A parser should write only inside the object it allocated. Adjacent memory is a different object.",
    summaryEs: "Un analizador solo debería escribir dentro del objeto que reservó. La memoria adyacente es otro objeto.",
    devices: [
      { id: "client", label: "Client", kind: "client", ip: "203.0.113.35", x: 16, y: 62 },
      { id: "parser", label: "Parser", kind: "process", ip: "10.12.0.10", x: 50, y: 30 },
      { id: "guard", label: "Allocator", kind: "firewall", ip: "local", x: 82, y: 62 },
    ],
    links: [
      ["client", "parser"],
      ["parser", "guard"],
    ],
    steps: [
      {
        stage: "Object",
        title: "An object has neighbors",
        titleEs: "Un objeto tiene vecinos",
        body: "The allocator placed this object between other objects. Writing only changes the one the parser owns.",
        bodyEs: "El asignador colocó este objeto entre otros. Escribir solo cambia el que el analizador posee.",
        focus: "parser",
        diagram: diagram(
          "memory-corruption",
          "Adjacent objects",
          "Objetos adyacentes",
          "Abstract layout. Not addresses.",
          "Disposición abstracta. Sin direcciones.",
          [
            { label: "Header", state: "idle" },
            { label: "This object", state: "ok" },
            { label: "Neighbor", state: "hot" },
            { label: "Write stays", state: "bad" },
          ],
        ),
      },
      {
        stage: "Inside",
        title: "The write stays inside",
        titleEs: "La escritura se queda dentro",
        body: "A normal parse writes the fields of this object and stops at its end.",
        bodyEs: "Un análisis normal escribe los campos de este objeto y se detiene en su final.",
        focus: "parser",
        packets: [
          {
            id: "memc-ok",
            from: "client",
            to: "parser",
            label: "Input that fits the object",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic input the parser can store inside the object.",
            purposeEs: "Entrada sintética que el analizador puede guardar dentro del objeto.",
            defender: "The object size and the write size should be the same event.",
          },
        ],
      },
      {
        stage: "Past",
        title: "The write continues into the neighbor",
        titleEs: "La escritura sigue hacia el vecino",
        body: "If the parser does not stop at the object’s end, the neighbor changes. The picture does not show how to aim that write.",
        bodyEs: "Si el analizador no se detiene al final del objeto, el vecino cambia. La imagen no muestra cómo dirigir esa escritura.",
        focus: "guard",
        packets: [
          {
            id: "memc-over",
            from: "parser",
            to: "guard",
            label: "Write past the object",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows integrity failing at the object boundary. Not an input.",
            purposeEs: "Muestra la integridad fallando en el límite del objeto. No es una entrada.",
            defender: "An allocator fault or a neighbor’s header changing is the observation, not a payload.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The allocator rejects the size",
        titleEs: "El asignador rechaza el tamaño",
        body: "A size that does not fit is refused before the write. The neighbor is untouched.",
        bodyEs: "Un tamaño que no cabe se rechaza antes de escribir. El vecino no se toca.",
        focus: "guard",
        packets: [
          {
            id: "memc-deny",
            from: "guard",
            to: "parser",
            label: "Size refused",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The parser does not perform the write.",
            purposeEs: "El analizador no realiza la escritura.",
            defender: "The refusal before the write is the control.",
          },
        ],
      },
    ],
  },
  {
    id: "denial-of-service",
    cwes: ["400", "404", "405", "770", "835", "674"],
    title: "Service capacity",
    titleEs: "Capacidad del servicio",
    summary: "A service spends work or memory on each request. It stays available only while that spend stays bounded.",
    summaryEs: "Un servicio gasta trabajo o memoria en cada petición. Sigue disponible solo mientras ese gasto permanece limitado.",
    devices: [
      { id: "clients", label: "Callers", kind: "client", ip: "203.0.113.0/24", x: 16, y: 58 },
      { id: "edge", label: "Edge", kind: "firewall", ip: "198.51.100.1", x: 48, y: 28 },
      { id: "service", label: "Service", kind: "server", ip: "10.13.0.10", x: 82, y: 58 },
    ],
    links: [
      ["clients", "edge"],
      ["edge", "service"],
    ],
    steps: [
      {
        stage: "Budget",
        title: "Each request has a cost",
        titleEs: "Cada petición tiene un costo",
        body: "The service can do a bounded amount of work. Callers beyond that wait or are shed. This is not a method for spending the budget.",
        bodyEs: "El servicio puede hacer una cantidad limitada de trabajo. Quien llama de más espera o se descarta. No es un método para gastar el presupuesto.",
        focus: "service",
        diagram: diagram(
          "denial-of-service",
          "Capacity",
          "Capacidad",
          "Abstract load. Not a volume to send.",
          "Carga abstracta. No es un volumen para enviar.",
          [
            { label: "Idle", state: "ok" },
            { label: "Busy", state: "hot" },
            { label: "Queue", state: "bad" },
            { label: "Shed", state: "idle" },
          ],
        ),
      },
      {
        stage: "Normal",
        title: "Load stays inside the budget",
        titleEs: "La carga se queda en el presupuesto",
        body: "Ordinary requests are answered. The queue does not grow.",
        bodyEs: "Las peticiones ordinarias se responden. La cola no crece.",
        focus: "service",
        packets: [
          {
            id: "dos-ok",
            from: "clients",
            to: "service",
            label: "Request inside the budget",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic request the service can afford.",
            purposeEs: "Petición sintética que el servicio puede atender.",
            defender: "Latency and queue depth are the health signals.",
          },
        ],
      },
      {
        stage: "Unbounded",
        title: "Work grows without a cap",
        titleEs: "El trabajo crece sin un tope",
        body: "If one request can obligate an unbounded amount of work or state, later callers wait on a service that is still busy with the first.",
        bodyEs: "Si una petición puede obligar una cantidad ilimitada de trabajo o estado, los siguientes esperan a un servicio ocupado con la primera.",
        focus: "edge",
        packets: [
          {
            id: "dos-load",
            from: "clients",
            to: "service",
            label: "Work without a cap",
            tone: "warn",
            protocol: "Conceptual",
            purpose: "Shows the service accepting more work than its budget. Not a traffic pattern to generate.",
            purposeEs: "Muestra el servicio aceptando más trabajo que su presupuesto. No es un patrón de tráfico para generar.",
            defender: "A single request that allocates without a limit is the defect. Volume from many clients is a different problem.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The edge sheds what the budget cannot hold",
        titleEs: "El borde descarta lo que el presupuesto no admite",
        body: "A cap refuses the extra work before the service stalls. Callers inside the budget are still answered.",
        bodyEs: "Un tope rechaza el trabajo extra antes de que el servicio se detenga. Quienes están dentro del presupuesto siguen recibiendo respuesta.",
        focus: "edge",
        packets: [
          {
            id: "dos-shed",
            from: "clients",
            to: "edge",
            label: "Shed at the edge",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The edge refuses the extra request. The service does not take it.",
            purposeEs: "El borde rechaza la petición extra. El servicio no la toma.",
            defender: "A shed at the edge is the control. The service’s own latency should stay flat.",
          },
        ],
      },
    ],
  },
  {
    id: "information-disclosure",
    cwes: ["200", "201", "209", "214", "312", "359", "532", "538"],
    title: "Data exposure",
    titleEs: "Exposición de datos",
    summary: "Some data is allowed to leave. Other data is only allowed to exist inside a store or a log that callers cannot read.",
    summaryEs: "Algunos datos pueden salir. Otros solo deben existir en un almacén o un registro que quien llama no puede leer.",
    devices: [
      { id: "user", label: "Caller", kind: "client", ip: "203.0.113.45", x: 14, y: 50 },
      { id: "app", label: "Application", kind: "server", ip: "10.14.0.10", x: 46, y: 28 },
      { id: "store", label: "Private store", kind: "database", ip: "10.14.0.20", x: 78, y: 24 },
      { id: "log", label: "Log", kind: "file", ip: "10.14.0.30", x: 78, y: 74 },
    ],
    links: [
      ["user", "app"],
      ["app", "store"],
      ["app", "log"],
    ],
    steps: [
      {
        stage: "Stores",
        title: "A private store and a log",
        titleEs: "Un almacén privado y un registro",
        body: "The store holds data the caller should not receive whole. The log is for operators. Callers are not operators.",
        bodyEs: "El almacén guarda datos que quien llama no debería recibir enteros. El registro es para operadores. Quien llama no es operador.",
        focus: "store",
      },
      {
        stage: "Allowed",
        title: "A redacted answer leaves",
        titleEs: "Sale una respuesta recortada",
        body: "The application reads the store and returns only the fields this caller may see.",
        bodyEs: "La aplicación lee el almacén y devuelve solo los campos que este llamador puede ver.",
        focus: "app",
        packets: [
          {
            id: "inf-ok",
            from: "app",
            to: "user",
            label: "Redacted answer",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic response with the private fields removed.",
            purposeEs: "Respuesta sintética sin los campos privados.",
            defender: "The response schema is the control. Extra fields are the finding.",
          },
        ],
      },
      {
        stage: "Left",
        title: "Private data leaves in an answer or a log",
        titleEs: "Los datos privados salen en una respuesta o un registro",
        body: "An error, a debug field, or a log line can carry the private value to someone who can read it. The value is not drawn.",
        bodyEs: "Un error, un campo de depuración o una línea de registro puede llevar el valor privado a quien pueda leerlo. El valor no se dibuja.",
        focus: "log",
        diagram: diagram(
          "information-disclosure",
          "Where the value sits",
          "Dónde está el valor",
          "Abstract fields. Not the data.",
          "Campos abstractos. No son los datos.",
          [
            { label: "Private", state: "ok" },
            { label: "Answer", state: "hot" },
            { label: "Log", state: "bad" },
            { label: "Caller", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "inf-leak",
            from: "store",
            to: "log",
            label: "Private field copied to the log",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows a private field leaving the store. Not the field’s contents.",
            purposeEs: "Muestra un campo privado que sale del almacén. No es el contenido.",
            defender: "Log scrubbing and response allow-lists are the controls. Do not collect the value to prove it.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The private field stays in the store",
        titleEs: "El campo privado se queda en el almacén",
        body: "The answer and the log keep a reference, not the value. The caller still gets the redacted answer.",
        bodyEs: "La respuesta y el registro guardan una referencia, no el valor. Quien llama sigue recibiendo la respuesta recortada.",
        focus: "app",
        packets: [
          {
            id: "inf-fix",
            from: "app",
            to: "user",
            label: "Reference, not the value",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The caller receives an identifier, not the private field.",
            purposeEs: "Quien llama recibe un identificador, no el campo privado.",
            defender: "Confirm the field is absent in both the response and the log sample.",
          },
        ],
      },
    ],
  },
  {
    id: "network-service",
    cwes: ["319", "311"],
    title: "Network service",
    titleEs: "Servicio de red",
    summary: "A service listens behind a control. Cleartext or an unexpected request is a property of that path, not a reason to invent the service’s protocol.",
    summaryEs: "Un servicio escucha detrás de un control. El texto claro o una petición inesperada es una propiedad de esa ruta, no una razón para inventar el protocolo.",
    devices: [
      { id: "client", label: "Client", kind: "client", ip: "203.0.113.55", x: 14, y: 62 },
      { id: "control", label: "Control", kind: "firewall", ip: "198.51.100.1", x: 42, y: 30 },
      { id: "service", label: "Service", kind: "server", ip: "10.15.0.10", x: 74, y: 62 },
      { id: "sensor", label: "Sensor", kind: "router", ip: "span", x: 74, y: 24 },
    ],
    links: [
      ["client", "control"],
      ["control", "service"],
      ["service", "sensor"],
    ],
    steps: [
      {
        stage: "Listener",
        title: "The service is behind a control",
        titleEs: "El servicio está detrás de un control",
        body: "Clients do not share a wire with the service in this picture. The control is on the path, and a sensor can see metadata.",
        bodyEs: "En esta imagen los clientes no comparten un cable con el servicio. El control está en la ruta, y un sensor puede ver metadatos.",
        focus: "control",
      },
      {
        stage: "Allowed",
        title: "An expected request is forwarded",
        titleEs: "Se reenvía una petición esperada",
        body: "The control knows this service. An ordinary request is forwarded. The sensor sees addresses and sizes, not contents.",
        bodyEs: "El control conoce este servicio. Una petición ordinaria se reenvía. El sensor ve direcciones y tamaños, no el contenido.",
        focus: "service",
        packets: [
          {
            id: "net-ok",
            from: "client",
            to: "service",
            label: "Expected service request",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic request the control is willing to forward.",
            purposeEs: "Petición sintética que el control acepta reenviar.",
            defender: "The sensor’s metadata should match the control’s allow decision.",
          },
        ],
      },
      {
        stage: "Clear",
        title: "The path does not provide the property",
        titleEs: "La ruta no da la propiedad",
        body: "If the service accepts a request with no confidentiality on the path, the sensor and anyone on the path can see what the peers sent. Contents are not drawn.",
        bodyEs: "Si el servicio acepta una petición sin confidencialidad en la ruta, el sensor y quien esté en la ruta pueden ver lo que enviaron los pares. El contenido no se dibuja.",
        focus: "sensor",
        diagram: diagram(
          "network-service",
          "On the path",
          "En la ruta",
          "Abstract path. Not a packet capture.",
          "Ruta abstracta. No es una captura.",
          [
            { label: "Client", state: "hot" },
            { label: "Control", state: "ok" },
            { label: "Cleartext", state: "bad" },
            { label: "Service", state: "idle" },
          ],
        ),
        packets: [
          {
            id: "net-clear",
            from: "client",
            to: "sensor",
            label: "Visible on the path",
            tone: "warn",
            protocol: "Conceptual",
            purpose: "Shows that the path can observe the request. Not the request body.",
            purposeEs: "Muestra que la ruta puede observar la petición. No es el cuerpo.",
            defender: "Missing confidentiality is a property of the path. Do not store the body to prove it.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "Unexpected requests stop at the control",
        titleEs: "Las peticiones inesperadas se detienen",
        body: "The control drops a request the service did not agree to accept, and the protected path is what remains.",
        bodyEs: "El control descarta una petición que el servicio no aceptó recibir, y queda la ruta protegida.",
        focus: "control",
        packets: [
          {
            id: "net-drop",
            from: "client",
            to: "control",
            label: "Dropped at the control",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The control discards the request. The service does not see it.",
            purposeEs: "El control descarta la petición. El servicio no la ve.",
            defender: "A drop at the control is the decision. Confirm the service never logged the request.",
          },
        ],
      },
    ],
  },
  {
    id: "input-validation",
    cwes: ["20", "77", "94", "129", "917", "1284", "1285", "1286"],
    title: "Validation layers",
    titleEs: "Capas de validación",
    summary: "Untrusted input crosses several layers. Each layer is supposed to decide whether the value is data it understands.",
    summaryEs: "La entrada no confiable cruza varias capas. Cada capa debe decidir si el valor es un dato que entiende.",
    devices: [
      { id: "client", label: "Client", kind: "client", ip: "203.0.113.25", x: 12, y: 58 },
      { id: "edge", label: "Edge check", kind: "firewall", ip: "10.16.0.1", x: 38, y: 28 },
      { id: "app", label: "Application", kind: "server", ip: "10.16.0.10", x: 64, y: 58 },
      { id: "sink", label: "Interpreter", kind: "process", ip: "10.16.0.20", x: 88, y: 28 },
    ],
    links: [
      ["client", "edge"],
      ["edge", "app"],
      ["app", "sink"],
    ],
    steps: [
      {
        stage: "Layers",
        title: "Four stops, one value",
        titleEs: "Cuatro paradas, un valor",
        body: "The edge, the application, and the interpreter are different checks. Passing the edge is not acceptance by the interpreter.",
        bodyEs: "El borde, la aplicación y el intérprete son verificaciones distintas. Pasar el borde no es aceptación del intérprete.",
        focus: "edge",
      },
      {
        stage: "Data",
        title: "The value stays data",
        titleEs: "El valor sigue siendo datos",
        body: "A value the schema accepts moves inward as data. The interpreter does not treat it as an instruction.",
        bodyEs: "Un valor que el esquema acepta avanza como datos. El intérprete no lo trata como una instrucción.",
        focus: "app",
        packets: [
          {
            id: "inp-ok",
            from: "client",
            to: "app",
            label: "Value accepted as data",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "Synthetic value that matches the schema.",
            purposeEs: "Valor sintético que coincide con el esquema.",
            defender: "Schema rejects belong at the edge. Application accepts should match that schema.",
          },
        ],
      },
      {
        stage: "Instruction",
        title: "A layer treats the value as an instruction",
        titleEs: "Una capa trata el valor como instrucción",
        body: "If a later layer interprets the value instead of storing it, the earlier checks did not constrain that context. No instruction is shown.",
        bodyEs: "Si una capa posterior interpreta el valor en lugar de guardarlo, las verificaciones anteriores no limitaron ese contexto. No se muestra una instrucción.",
        focus: "sink",
        diagram: diagram(
          "input-validation",
          "Layers",
          "Capas",
          "Abstract value. Not an input sample.",
          "Valor abstracto. No es una muestra de entrada.",
          [
            { label: "Raw", state: "hot" },
            { label: "Schema", state: "ok" },
            { label: "Data", state: "idle" },
            { label: "Instruction", state: "bad" },
          ],
        ),
        packets: [
          {
            id: "inp-sink",
            from: "client",
            to: "sink",
            label: "Value reached the interpreter",
            tone: "danger",
            protocol: "Conceptual",
            purpose: "Shows the value crossing into interpretation. Not a sample to send.",
            purposeEs: "Muestra el valor cruzando hacia la interpretación. No es una muestra para enviar.",
            defender: "The defect is the context switch from data to instruction. Do not signature this label.",
          },
        ],
      },
      {
        stage: "Corrected",
        title: "The interpreter never sees the rejected value",
        titleEs: "El intérprete no ve el valor rechazado",
        body: "The edge refuses a value outside the schema, so the interpreter is not asked to handle it.",
        bodyEs: "El borde rechaza un valor fuera del esquema, así que no se le pide al intérprete que lo maneje.",
        focus: "edge",
        packets: [
          {
            id: "inp-deny",
            from: "client",
            to: "edge",
            label: "Rejected at the first check",
            tone: "ok",
            protocol: "Conceptual",
            purpose: "The value stops at the edge. Later layers do not run.",
            purposeEs: "El valor se detiene en el borde. Las capas posteriores no corren.",
            defender: "A reject at the edge, with no interpreter log line, is the corrected path.",
          },
        ],
      },
    ],
  },
];

export const TEMPLATES: TemplateScenario[] = SPECS.map((spec) => assemble(spec));

const BY_ID = new Map(TEMPLATES.map((template) => [template.templateId, template]));

export function cweNumbers(cwes: string[]): string[] {
  return cwes.map((entry) => entry.match(/(\d+)/)?.[1] ?? entry);
}

const CLASS_PHRASE: Record<string, TemplateId> = {
  "memory disclosure": "memory-disclosure",
  "memory corruption": "memory-corruption",
  "authentication failure": "authentication",
  "authorization failure": "authorization",
  "privilege escalation": "privilege",
  "information disclosure": "information-disclosure",
  "denial of service": "denial-of-service",
  "input validation": "input-validation",
  "database security": "database",
  "path traversal": "path-traversal",
  "web trust": "web-trust",
  "cloud configuration": "cloud-config",
  "supply chain": "supply-chain",
  "insecure deserialization": "deserialization",
  "race condition": "race",
  "cryptographic weakness": "crypto",
  "session management": "session",
  "api security": "api",
  "container isolation": "container",
  "network service": "network-service",
};

export function classFromPhrase(raw: string): TemplateId | null {
  const phrase = raw.trim().replace(/\s+/g, " ").toLowerCase();
  return CLASS_PHRASE[phrase] ?? null;
}

export function classOverview(id: TemplateId): Scenario {
  const template = templateById(id);
  return {
    ...template,
    id: `class-${id}`,
    citations: template.cwes.slice(0, 4).map((cwe) => ({
      label: `CWE-${cwe}`,
      href: `https://cwe.mitre.org/data/definitions/${cwe}.html`,
    })),
  };
}

export function templateById(id: TemplateId): TemplateScenario {
  const found = BY_ID.get(id);
  if (!found) throw new Error(`Unknown template ${id}`);
  return found;
}

export function classifyTemplate(cwes: string[], description = ""): TemplateId | null {
  const nums = new Set(cweNumbers(cwes));
  const text = description.toLowerCase();
  for (const template of TEMPLATES) {
    const ids =
      template.templateId === "authorization" ? template.cwes.filter((id) => id !== "732") : template.cwes;
    if (ids.some((id) => nums.has(id))) {
      if (template.templateId === "privilege" && /\b(docker|kubernetes|container)\b/.test(text)) {
        return "container";
      }
      return template.templateId;
    }
  }
  if (nums.has("732")) {
    if (/\b(s3|bucket|azure|gcp|iam|cloud storage)\b/.test(text)) return "cloud-config";
    return "authorization";
  }
  return null;
}

export function scenarioFingerprint(scenario: Scenario): string {
  const devices = scenario.devices.map((device) => `${device.id}:${device.kind}`).join(",");
  const links = scenario.links.map((link) => link.join("~")).join(",");
  const stages = scenario.beats.map((beat) => beat.stage).join(",");
  const packets = scenario.packets.map((item) => `${item.label}@${item.from}>${item.to}`).join(",");
  const diagrams = scenario.beats.map((beat) => beat.diagram?.kind ?? "-").join(",");
  return [scenario.duration, devices, links, stages, packets, diagrams].join("||");
}

export function validateScenario(scenario: Scenario): string[] {
  const errors: string[] = [];
  const ids = new Set(scenario.devices.map((device) => device.id));
  if (new Set(scenario.devices.map((device) => device.id)).size !== scenario.devices.length) {
    errors.push("duplicate device id");
  }
  for (const [a, b] of scenario.links) {
    if (!ids.has(a) || !ids.has(b)) errors.push(`link ${a}-${b}`);
  }
  const packetIds = new Set<string>();
  for (const item of scenario.packets) {
    if (packetIds.has(item.id)) errors.push(`duplicate packet ${item.id}`);
    packetIds.add(item.id);
    if (!ids.has(item.from) || !ids.has(item.to)) errors.push(`endpoint ${item.id}`);
    if (!(item.travel > 0) || item.start < 0) errors.push(`timing ${item.id}`);
    if (item.start + item.travel > scenario.duration + 0.01) errors.push(`overrun ${item.id}`);
  }
  for (const beat of scenario.beats) {
    if (beat.t < 0 || beat.t > scenario.duration) errors.push(`beat ${beat.stage}`);
    if (beat.focus && !ids.has(beat.focus)) errors.push(`focus ${beat.focus}`);
  }
  if (scenario.confidence === "insufficient") {
    if (scenario.packets.length !== 0) errors.push("information-only must not invent packets");
  } else if (scenario.packets.length < 3) {
    errors.push("too few events");
  }
  if (scenario.packets.length === 1 && scenario.packets[0]?.label === "Untrusted input") {
    errors.push("generic untrusted-input animation");
  }
  return errors;
}

function excerpt(description: string): string {
  const clean = description.replace(/\s+/g, " ").trim();
  if (clean.length <= 360) return clean;
  return `${clean.slice(0, 357)}…`;
}

export function scenarioFromTemplate(record: CveRecord, id: TemplateId): Scenario {
  const template = templateById(id);
  const note = excerpt(record.description);
  const advisory = note
    ? `Advisory: ${note}`
    : "The advisory did not include a description. The picture is still only the class model.";
  const advisoryEs = note
    ? `Aviso: ${note}`
    : "El aviso no incluyó una descripción. La imagen sigue siendo solo el modelo de clase.";
  const cwe = cweNumbers(record.cwes)[0];
  return {
    ...template,
    id: `class-${id}-${record.id}`,
    title: `${record.id} — ${template.title}`,
    titleEs: `${record.id} — ${template.titleEs}`,
    summary: note || template.summary,
    summaryEs: note || template.summaryEs,
    beats: template.beats.map((beat, index) =>
      index === 0
        ? {
            ...beat,
            body: `${advisory} ${beat.body}`,
            bodyEs: `${advisoryEs} ${beat.bodyEs}`,
            advanced: `CVSS ${record.cvss ?? "n/a"} ${record.severity ?? ""}. CWE ${record.cwes.join(", ") || "not listed"}.${record.kev ? " Listed in CISA KEV." : ""} ${beat.advanced ?? ""}`,
            advancedEs: `CVSS ${record.cvss ?? "n/d"} ${record.severity ?? ""}. CWE ${record.cwes.join(", ") || "no listado"}.${record.kev ? " En el catálogo KEV de CISA." : ""} ${beat.advancedEs ?? ""}`,
          }
        : beat,
    ),
    citations: [
      { label: `NVD — ${record.id}`, href: `https://nvd.nist.gov/vuln/detail/${record.id}` },
      ...(cwe
        ? [{ label: `CWE-${cwe}`, href: `https://cwe.mitre.org/data/definitions/${cwe}.html` }]
        : []),
      ...record.references.slice(0, 3).map((ref) => ({ label: ref.source || "Reference", href: ref.url })),
    ],
  };
}

export function informationOnlyScenario(record: CveRecord): Scenario {
  const note = excerpt(record.description) || "No description was published.";
  return {
    id: `info-${record.id}`,
    title: `${record.id} — information only`,
    titleEs: `${record.id} — solo información`,
    summary: note,
    summaryEs: note,
    confidence: "insufficient",
    templateId: undefined,
    limits: "Packet Studio will not invent a topology, messages, or a sequence when the advisory does not support a class model.",
    limitsEs: "Packet Studio no inventa una topología, mensajes o una secuencia cuando el aviso no sostiene un modelo de clase.",
    citations: [
      { label: `NVD — ${record.id}`, href: `https://nvd.nist.gov/vuln/detail/${record.id}` },
      ...record.references.slice(0, 4).map((ref) => ({ label: ref.source || "Reference", href: ref.url })),
    ],
    duration: 16,
    devices: [{ id: "record", label: "Advisory", kind: "server", ip: record.id, x: 50, y: 46 }],
    links: [],
    beats: [
      {
        t: 0,
        stage: "Advisory",
        title: "What was published",
        titleEs: "Lo que se publicó",
        body: note,
        bodyEs: note,
        advanced: `CVSS ${record.cvss ?? "n/a"} ${record.severity ?? ""}. CWE ${record.cwes.join(", ") || "not listed"}.${record.kev ? " Listed in CISA KEV." : ""}`,
        advancedEs: `CVSS ${record.cvss ?? "n/d"} ${record.severity ?? ""}. CWE ${record.cwes.join(", ") || "no listado"}.${record.kev ? " En el catálogo KEV de CISA." : ""}`,
      },
      {
        t: 8,
        stage: "Limit",
        title: "No class model",
        titleEs: "Sin modelo de clase",
        body: "There is no mapped weakness, so there is no animation. Read the references instead of a guessed picture.",
        bodyEs: "No hay una debilidad asignada, así que no hay animación. Lee las referencias en lugar de una imagen adivinada.",
      },
    ],
    packets: [],
  };
}
