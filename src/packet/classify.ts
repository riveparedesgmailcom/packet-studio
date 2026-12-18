import type { CveRecord, Scenario } from "./types";

export type WeaknessClass =
  | "memory-disclosure"
  | "memory-corruption"
  | "auth"
  | "authz"
  | "input"
  | "dos"
  | "crypto"
  | "exposure";

const CLASS_CWE: Record<WeaknessClass, string[]> = {
  "memory-disclosure": ["125", "200", "201", "209"],
  "memory-corruption": ["119", "787", "120", "416", "122"],
  auth: ["287", "290", "306", "798"],
  authz: ["285", "862", "863", "269"],
  input: ["20", "79", "89", "94", "917"],
  dos: ["400", "770", "405"],
  crypto: ["327", "326", "295", "320"],
  exposure: ["200", "532", "538", "668"],
};

const CLASS_COPY: Record<WeaknessClass, { title: string; body: string; bodyEs: string }> = {
  "memory-disclosure": {
    title: "Memory or information disclosure",
    body: "This weakness class is about reading or returning more data than the component should. A generic picture shows a request crossing into a component and a larger answer leaving. It is not a reconstruction of this CVE’s packets.",
    bodyEs: "Esta clase trata de leer o devolver más datos de los que el componente debería. La imagen es genérica: una petición entra y sale una respuesta mayor. No reconstruye los paquetes de este CVE.",
  },
  "memory-corruption": {
    title: "Memory corruption",
    body: "This weakness class is about a component mishandling memory when it parses untrusted input. The diagram stops at that boundary. It does not show how to trigger corruption.",
    bodyEs: "Esta clase trata de un componente que maneja mal la memoria al analizar entrada no confiable. El diagrama se detiene en ese límite. No muestra cómo provocar la corrupción.",
  },
  auth: {
    title: "Authentication weakness",
    body: "This weakness class is about proving identity. The diagram shows a claimant and an authority. It does not invent a bypass procedure.",
    bodyEs: "Esta clase trata de probar la identidad. El diagrama muestra a quien reclama y a la autoridad. No inventa un procedimiento de evasión.",
  },
  authz: {
    title: "Authorization weakness",
    body: "This weakness class is about an action allowed past a policy that should have refused it. The diagram shows the request reaching a protected component.",
    bodyEs: "Esta clase trata de una acción permitida pese a una política que debía rechazarla. El diagrama muestra la petición llegando a un componente protegido.",
  },
  input: {
    title: "Input handling weakness",
    body: "This weakness class is about untrusted input treated as something other than data. The diagram shows that input crossing into the application. It does not include a payload.",
    bodyEs: "Esta clase trata de entrada no confiable tratada como algo distinto de datos. El diagrama muestra esa entrada cruzando hacia la aplicación. No incluye una carga.",
  },
  dos: {
    title: "Availability weakness",
    body: "This weakness class is about a component spending work or state until it cannot serve. The diagram shows load arriving, not a method for causing it.",
    bodyEs: "Esta clase trata de un componente que gasta trabajo o estado hasta no poder servir. El diagrama muestra carga que llega, no un método para causarla.",
  },
  crypto: {
    title: "Cryptographic weakness",
    body: "This weakness class is about an algorithm, a check, or a protocol implementation that does not provide the property it claims. The diagram stays conceptual.",
    bodyEs: "Esta clase trata de un algoritmo, una verificación o una implementación que no da la propiedad que afirma. El diagrama sigue siendo conceptual.",
  },
  exposure: {
    title: "Information exposure",
    body: "This weakness class is about data leaving a boundary that should have held it. The diagram shows a disclosure path in the abstract.",
    bodyEs: "Esta clase trata de datos que salen de un límite que debía retenerlos. El diagrama muestra una ruta de divulgación en abstracto.",
  },
};

export function cweNumbers(cwes: string[]): string[] {
  return cwes.map((entry) => {
    const match = entry.match(/(\d+)/);
    return match?.[1] ?? entry;
  });
}

export function classifyWeakness(cwes: string[]): WeaknessClass | null {
  const nums = new Set(cweNumbers(cwes));
  const order: WeaknessClass[] = [
    "memory-disclosure",
    "memory-corruption",
    "auth",
    "authz",
    "input",
    "crypto",
    "dos",
    "exposure",
  ];
  for (const key of order) {
    if (CLASS_CWE[key].some((id) => nums.has(id))) return key;
  }
  return null;
}

/** Generic class model. Narration uses the NVD description verbatim. Packets are labeled conceptual. */
export function conceptualScenario(record: CveRecord, weakness: WeaknessClass): Scenario {
  const copy = CLASS_COPY[weakness];
  const description = record.description.trim();
  return {
    id: `generated-${record.id}`,
    title: `${record.id} — class model`,
    titleEs: `${record.id} — modelo de clase`,
    summary: description || copy.body,
    summaryEs: description || copy.bodyEs,
    confidence: "generated",
    citations: [
      { label: `NVD — ${record.id}`, href: `https://nvd.nist.gov/vuln/detail/${record.id}` },
      ...record.references.slice(0, 3).map((ref) => ({ label: ref.source || "Reference", href: ref.url })),
    ],
    duration: 28,
    devices: [
      { id: "peer", label: "Untrusted peer", kind: "client", ip: "198.51.100.8", x: 18, y: 58 },
      { id: "edge", label: "Boundary", kind: "firewall", ip: "203.0.113.1", x: 50, y: 34 },
      { id: "component", label: "Affected component", kind: "server", ip: "10.0.0.8", x: 82, y: 58 },
    ],
    links: [
      ["peer", "edge"],
      ["edge", "component"],
    ],
    beats: [
      {
        t: 0,
        stage: "Record",
        title: "What the advisory actually says",
        titleEs: "Lo que dice el aviso",
        body: description || "The advisory did not include a description.",
        bodyEs: description || "El aviso no incluyó una descripción.",
        advanced: `CVSS ${record.cvss ?? "n/a"} ${record.severity ?? ""}. CWE ${record.cwes.join(", ") || "not listed"}.${record.kev ? " Listed in CISA KEV." : ""}`,
        advancedEs: `CVSS ${record.cvss ?? "n/d"} ${record.severity ?? ""}. CWE ${record.cwes.join(", ") || "no listado"}.${record.kev ? " En el catálogo KEV de CISA." : ""}`,
      },
      {
        t: 10,
        stage: "Class model",
        title: copy.title,
        titleEs: copy.title,
        body: `${copy.body} Confidence: generated from the weakness class, not individually storyboarded.`,
        bodyEs: `${copy.bodyEs} Confianza: generado desde la clase de debilidad, no guionizado uno por uno.`,
      },
      {
        t: 20,
        stage: "Limit",
        title: "This is not this CVE’s traffic",
        titleEs: "Esto no es el tráfico de este CVE",
        body: "If the advisory does not describe messages, ports, or a sequence, Packet Studio will not invent them. Use the references for the vendor’s remediation.",
        bodyEs: "Si el aviso no describe mensajes, puertos o una secuencia, Packet Studio no los inventa. Usa las referencias para la corrección del fabricante.",
      },
    ],
    packets: [
      {
        id: "in",
        from: "peer",
        to: "component",
        label: "Untrusted input",
        tone: "warn",
        start: 11,
        travel: 4,
        protocol: "Conceptual",
        srcPort: "—",
        dstPort: "—",
        length: "—",
        purpose: "Generic class model. Not a captured or reconstructed packet for this CVE.",
        purposeEs: "Modelo genérico de clase. No es un paquete capturado ni reconstruido de este CVE.",
        defender: "See the vendor advisory. Do not signature this placeholder.",
        layers: [{ name: "Conceptual", rows: [["Class", copy.title], ["CVE", record.id]] }],
        hex: "conceptual — no byte reconstruction",
      },
    ],
  };
}
