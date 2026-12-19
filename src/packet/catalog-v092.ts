import type { PacketSpec, Scenario, Tone } from "./types.ts";

function pkt(partial: Omit<PacketSpec, "layers" | "hex" | "defender"> & { defender?: string }): PacketSpec {
  return {
    layers: [{ name: "Synthetic", rows: [["Note", "Educational fields, not a capture"]] }],
    hex: "00 00 00 00  .. conceptual, not a capture",
    defender: partial.defender ?? "Synthetic flow. Confirm against a real sensor before treating it as evidence.",
    ...partial,
  };
}

function lesson(
  id: string,
  title: string,
  titleEs: string,
  summary: string,
  summaryEs: string,
  citations: Scenario["citations"],
  duration: number,
  devices: Scenario["devices"],
  links: [string, string][],
  beats: Scenario["beats"],
  packets: PacketSpec[],
): Scenario {
  return {
    id,
    title,
    titleEs,
    summary,
    summaryEs,
    confidence: "reviewed",
    citations,
    duration,
    devices,
    links,
    beats,
    packets,
    limits: "Reviewed from the cited document. Addresses are illustrative, not a capture, and not a procedure.",
    limitsEs: "Revisado a partir del documento citado. Las direcciones son ilustrativas, no una captura ni un procedimiento.",
  };
}

const tone = (value: Tone) => value;

const pair = [
  { id: "client", label: "Client", kind: "client" as const, ip: "192.0.2.10", x: 16, y: 58 },
  { id: "server", label: "Service", kind: "server" as const, ip: "198.51.100.20", x: 78, y: 42 },
];

export const MORE2: Record<string, Scenario> = {
  smb: lesson(
    "smb",
    "SMB session",
    "Sesión SMB",
    "A client negotiates a dialect with a file server, then authenticates, then asks for a share. The file bytes are a later step this lesson does not draw.",
    "Un cliente negocia un dialecto con un servidor de archivos, se autentica y pide un recurso. Los bytes del archivo son un paso posterior que esta lección no dibuja.",
    [{ label: "MS-SMB2 — Server Message Block Protocol", href: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/" }],
    32,
    [
      { ...pair[0]!, label: "Client" },
      { id: "server", label: "File server", kind: "server", ip: "198.51.100.20", x: 78, y: 48 },
    ],
    [["client", "server"]],
    [
      { t: 0, stage: "Dialect", title: "Negotiate a dialect", titleEs: "Negociar un dialecto", body: "The client and server agree which SMB revision they will speak. Nothing has been opened yet.", bodyEs: "Cliente y servidor acuerdan qué revisión de SMB hablarán. Aún no se abre nada.", beginner: "They agree which version of the file-sharing language to use.", beginnerEs: "Acuerdan qué versión del lenguaje de archivos usar." },
      { t: 8, stage: "Identity", title: "Authenticate", titleEs: "Autenticar", body: "The client proves an identity. This picture does not show a password or a hash.", bodyEs: "El cliente prueba una identidad. Esta imagen no muestra una contraseña ni un hash.", beginner: "The computer signs in. The secret is not written here.", beginnerEs: "El equipo inicia sesión. El secreto no está escrito aquí." },
      { t: 16, stage: "Share", title: "Connect to a share", titleEs: "Conectar a un recurso", body: "After authentication, the client asks to use one named share. A tree connect is not the file contents.", bodyEs: "Tras autenticarse, el cliente pide usar un recurso con nombre. Conectar al árbol no es el contenido del archivo.", beginner: "It asks to open one shared folder, not a particular file yet.", beginnerEs: "Pide abrir una carpeta compartida, todavía no un archivo." },
      { t: 24, stage: "Stop", title: "The lesson stops at the share", titleEs: "La lección se detiene en el recurso", body: "Reading or writing a file would be another operation. This lesson does not show one.", bodyEs: "Leer o escribir un archivo sería otra operación. Esta lección no la muestra.", beginner: "We stop once the shared folder is connected.", beginnerEs: "Nos detenemos cuando la carpeta compartida está conectada." },
    ],
    [
      pkt({ id: "smb-neg", from: "client", to: "server", label: "Negotiate", tone: tone("info"), start: 1, travel: 6, protocol: "SMB", srcPort: "49152", dstPort: "445", length: "—", purpose: "Synthetic dialect negotiation.", purposeEs: "Negociación sintética de dialecto.", defender: "TCP 445 to a file server is the usual SMB transport. The dialect list is the field to log, not a secret." }),
      pkt({ id: "smb-auth", from: "client", to: "server", label: "Session setup", tone: tone("ok"), start: 9, travel: 6, protocol: "SMB", srcPort: "49152", dstPort: "445", length: "—", purpose: "Synthetic authentication. No credential is included.", purposeEs: "Autenticación sintética. No incluye una credencial.", defender: "A failed session setup is the event to count. The picture is not a signature." }),
      pkt({ id: "smb-tree", from: "client", to: "server", label: "Tree connect", tone: tone("info"), start: 17, travel: 6, protocol: "SMB", srcPort: "49152", dstPort: "445", length: "—", purpose: "Synthetic request to use one share.", purposeEs: "Petición sintética para usar un recurso.", defender: "The share name is visible to an operator. The file body is not part of this step." }),
    ],
  ),
  ipsec: lesson(
    "ipsec",
    "IPsec tunnel",
    "Túnel IPsec",
    "Two gateways authenticate, agree on keys, and then carry an inner packet inside an outer encrypted packet. The inner addresses are not the addresses on the wire.",
    "Dos puertas de enlace se autentican, acuerdan claves y luego llevan un paquete interior dentro de un paquete exterior cifrado. Las direcciones interiores no son las de la red.",
    [{ label: "RFC 4301 — Security Architecture for the Internet Protocol", href: "https://www.rfc-editor.org/rfc/rfc4301" }],
    32,
    [
      { id: "left", label: "Left gateway", kind: "router", ip: "192.0.2.1", x: 22, y: 40 },
      { id: "right", label: "Right gateway", kind: "router", ip: "198.51.100.1", x: 74, y: 40 },
    ],
    [["left", "right"]],
    [
      { t: 0, stage: "Peers", title: "Two gateways", titleEs: "Dos puertas de enlace", body: "Each gateway sits in front of a network. They are not the end hosts.", bodyEs: "Cada puerta de enlace está delante de una red. No son los hosts finales.", beginner: "Two routers will hide the traffic between their networks.", beginnerEs: "Dos enrutadores ocultarán el tráfico entre sus redes." },
      { t: 8, stage: "Keys", title: "They agree on protection", titleEs: "Acuerdan la protección", body: "IKE establishes which algorithms and keys the tunnel will use. The keys are not shown.", bodyEs: "IKE establece algoritmos y claves del túnel. Las claves no se muestran.", beginner: "They agree how to lock the tunnel. The key is not written here.", beginnerEs: "Acuerdan cómo cerrar el túnel. La clave no está escrita." },
      { t: 16, stage: "Inner", title: "An inner packet is carried", titleEs: "Se transporta un paquete interior", body: "A host packet is encapsulated. On the path between gateways, the visible source and destination are the gateways.", bodyEs: "Un paquete de host se encapsula. Entre las puertas de enlace, el origen y el destino visibles son ellas.", beginner: "The original packet rides inside another packet.", beginnerEs: "El paquete original viaja dentro de otro." },
      { t: 24, stage: "Outer", title: "The far side unwraps it", titleEs: "El otro lado lo abre", body: "The receiving gateway checks the tunnel and forwards the inner packet into its network. This is not a capture of ESP bytes.", bodyEs: "La puerta de enlace receptora comprueba el túnel y reenvía el paquete interior. No es una captura de bytes ESP.", beginner: "The far router opens the tunnel and delivers the original packet.", beginnerEs: "El enrutador lejano abre el túnel y entrega el paquete original." },
    ],
    [
      pkt({ id: "ike", from: "left", to: "right", label: "Key agreement", tone: tone("info"), start: 9, travel: 6, protocol: "IKE", srcPort: "500", dstPort: "500", length: "—", purpose: "Synthetic IKE exchange. No key material.", purposeEs: "Intercambio IKE sintético. Sin material de claves.", defender: "UDP 500 between the two gateways is the negotiation. Log the peers, not a key." }),
      pkt({ id: "esp", from: "left", to: "right", label: "Inner packet inside the tunnel", tone: tone("ok"), start: 17, travel: 6, protocol: "ESP", srcPort: "—", dstPort: "—", length: "—", purpose: "Synthetic encapsulated packet. Inner addresses are not on the outside header.", purposeEs: "Paquete encapsulado sintético. Las direcciones interiores no van en la cabecera exterior.", defender: "The outer addresses are the gateways. The inner flow is hidden from the path between them." }),
    ],
  ),
  doh: lesson(
    "doh",
    "DNS over HTTPS",
    "DNS sobre HTTPS",
    "A DNS question is carried inside HTTPS to a resolver, instead of as a plain DNS message on port 53. The resolver still returns a DNS answer.",
    "Una pregunta DNS viaja dentro de HTTPS hacia un resolutor, en lugar de un mensaje DNS en claro en el puerto 53. El resolutor igual devuelve una respuesta DNS.",
    [{ label: "RFC 8484 — DNS Queries over HTTPS", href: "https://www.rfc-editor.org/rfc/rfc8484" }],
    24,
    [
      { id: "client", label: "Client", kind: "client", ip: "192.0.2.10", x: 16, y: 58 },
      { id: "resolver", label: "DoH resolver", kind: "dns", ip: "192.0.2.53", x: 78, y: 40 },
    ],
    [["client", "resolver"]],
    [
      { t: 0, stage: "Channel", title: "HTTPS, then DNS", titleEs: "HTTPS y después DNS", body: "The client already has a TLS session to the resolver. The DNS question is the content of an HTTP request.", bodyEs: "El cliente ya tiene una sesión TLS con el resolutor. La pregunta DNS es el contenido de una petición HTTP.", beginner: "The question rides inside a secure web connection.", beginnerEs: "La pregunta viaja dentro de una conexión web segura." },
      { t: 8, stage: "Question", title: "The question is hidden from the path", titleEs: "La pregunta queda oculta en el camino", body: "On the path, an observer sees HTTPS to the resolver, not the DNS name in clear text. The resolver itself sees the name.", bodyEs: "En el camino, un observador ve HTTPS hacia el resolutor, no el nombre DNS en claro. El resolutor sí ve el nombre.", beginner: "People on the path see the connection, not the name. The resolver still sees the name.", beginnerEs: "Quien está en el camino ve la conexión, no el nombre. El resolutor sí lo ve." },
      { t: 16, stage: "Answer", title: "The answer comes back the same way", titleEs: "La respuesta vuelve por el mismo camino", body: "The resolver returns a DNS answer inside the HTTP response. This lesson does not show a real name or address.", bodyEs: "El resolutor devuelve una respuesta DNS dentro de la respuesta HTTP. Esta lección no muestra un nombre ni una dirección reales.", beginner: "The answer returns inside the same secure connection.", beginnerEs: "La respuesta vuelve por la misma conexión segura." },
    ],
    [
      pkt({ id: "doh-q", from: "client", to: "resolver", label: "DNS question inside HTTPS", tone: tone("info"), start: 1, travel: 6, protocol: "HTTPS", srcPort: "49152", dstPort: "443", length: "—", purpose: "Synthetic DoH query. The name is not shown.", purposeEs: "Consulta DoH sintética. El nombre no se muestra.", defender: "Port 443 to a known resolver is the observable flow. The query name is not on the outside." }),
      pkt({ id: "doh-a", from: "resolver", to: "client", label: "DNS answer inside HTTPS", tone: tone("ok"), start: 9, travel: 6, protocol: "HTTPS", srcPort: "443", dstPort: "49152", length: "—", purpose: "Synthetic DoH answer.", purposeEs: "Respuesta DoH sintética.", defender: "The answer is visible to the client and the resolver, not to a passive observer of the path." }),
    ],
  ),
  websocket: lesson(
    "websocket",
    "WebSocket",
    "WebSocket",
    "A web client asks to upgrade an HTTP connection. If the server accepts, later messages travel in both directions on that connection.",
    "Un cliente web pide actualizar una conexión HTTP. Si el servidor acepta, los mensajes posteriores viajan en ambos sentidos por esa conexión.",
    [{ label: "RFC 6455 — The WebSocket Protocol", href: "https://www.rfc-editor.org/rfc/rfc6455" }],
    24,
    [
      { id: "browser", label: "Browser", kind: "browser", ip: "192.0.2.20", x: 18, y: 55 },
      { id: "app", label: "Application", kind: "server", ip: "198.51.100.40", x: 76, y: 42 },
    ],
    [["browser", "app"]],
    [
      { t: 0, stage: "HTTP", title: "It starts as HTTP", titleEs: "Empieza como HTTP", body: "The browser sends an ordinary request that asks to change protocols. The application has not accepted yet.", bodyEs: "El navegador envía una petición ordinaria que pide cambiar de protocolo. La aplicación aún no acepta.", beginner: "The page asks the server to switch from a one-shot request to a conversation.", beginnerEs: "La página pide al servidor pasar de una petición suelta a una conversación." },
      { t: 8, stage: "Upgrade", title: "The server accepts", titleEs: "El servidor acepta", body: "A successful upgrade means the same connection will carry WebSocket messages. A rejected upgrade stays HTTP.", bodyEs: "Una actualización aceptada significa que la misma conexión llevará mensajes WebSocket. Si se rechaza, sigue siendo HTTP.", beginner: "If the server says yes, they keep the connection open.", beginnerEs: "Si el servidor dice que sí, mantienen la conexión abierta." },
      { t: 16, stage: "Messages", title: "Either side can send", titleEs: "Cualquiera puede enviar", body: "After the upgrade, messages are not limited to request then response. This lesson stops at the first message in each direction.", bodyEs: "Tras la actualización, los mensajes no se limitan a petición y respuesta. Esta lección se detiene en el primer mensaje de cada sentido.", beginner: "Now either side can talk without waiting for a new page request.", beginnerEs: "Ahora cualquiera puede hablar sin esperar una página nueva." },
    ],
    [
      pkt({ id: "ws-up", from: "browser", to: "app", label: "Upgrade request", tone: tone("info"), start: 1, travel: 6, protocol: "HTTP", srcPort: "49160", dstPort: "443", length: "—", purpose: "Synthetic upgrade request. No application message yet.", purposeEs: "Petición de actualización sintética. Aún no hay mensaje de aplicación.", defender: "The HTTP request is the point where a proxy may allow or refuse the upgrade." }),
      pkt({ id: "ws-ok", from: "app", to: "browser", label: "Upgrade accepted", tone: tone("ok"), start: 9, travel: 6, protocol: "HTTP", srcPort: "443", dstPort: "49160", length: "—", purpose: "Synthetic acceptance.", purposeEs: "Aceptación sintética.", defender: "The status that accepts the upgrade is the control to log." }),
      pkt({ id: "ws-msg", from: "browser", to: "app", label: "Message on the open connection", tone: tone("info"), start: 17, travel: 5, protocol: "WebSocket", srcPort: "49160", dstPort: "443", length: "—", purpose: "Synthetic message after the upgrade. The contents are not shown.", purposeEs: "Mensaje sintético tras la actualización. El contenido no se muestra.", defender: "After the upgrade, message rate on the same connection is the signal, not a new TCP handshake." }),
    ],
  ),
  zerologon: lesson(
    "zerologon",
    "Zerologon — CVE-2020-1472",
    "Zerologon — CVE-2020-1472",
    "Netlogon on a domain controller could accept a weak cryptographic handshake from the network. An attacker who reached that service could impersonate the controller. This lesson does not show that handshake.",
    "Netlogon en un controlador de dominio podía aceptar un apretón de manos criptográfico débil desde la red. Quien llegara a ese servicio podía hacerse pasar por el controlador. Esta lección no muestra ese apretón.",
    [
      { label: "NVD — CVE-2020-1472", href: "https://nvd.nist.gov/vuln/detail/CVE-2020-1472" },
      { label: "Microsoft — CVE-2020-1472", href: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1472" },
    ],
    36,
    [
      { id: "caller", label: "Network caller", kind: "client", ip: "203.0.113.50", x: 14, y: 60 },
      { id: "dc", label: "Domain controller", kind: "directory", ip: "198.51.100.10", x: 78, y: 40 },
    ],
    [["caller", "dc"]],
    [
      { t: 0, stage: "Role", title: "Netlogon on the domain controller", titleEs: "Netlogon en el controlador", body: "Domain machines use Netlogon to talk to a domain controller. The service is not a general file share.", bodyEs: "Los equipos del dominio usan Netlogon para hablar con un controlador. El servicio no es un recurso de archivos.", beginner: "Domain computers have a special channel to the server that runs the domain.", beginnerEs: "Los equipos del dominio tienen un canal especial con el servidor del dominio." },
      { t: 8, stage: "Flaw", title: "The check could be bypassed", titleEs: "La comprobación podía saltarse", body: "CVE-2020-1472 was a flaw in the cryptography used to authenticate that channel. A caller on the network could impersonate a computer account, including the domain controller, without a valid secret. The bytes are not shown.", bodyEs: "CVE-2020-1472 era un fallo en la criptografía que autenticaba ese canal. Un llamante en la red podía suplantar una cuenta de equipo, incluido el controlador, sin un secreto válido. Los bytes no se muestran.", beginner: "A flaw let someone pretend to be the domain server. This picture does not show how.", beginnerEs: "Un fallo permitía fingir ser el servidor del dominio. Esta imagen no muestra cómo." },
      { t: 18, stage: "Impact", title: "Domain control was the impact", titleEs: "El impacto era el control del dominio", body: "Impersonating the domain controller is a complete loss of the domain’s trust. Microsoft documented that impact. This lesson does not demonstrate it.", bodyEs: "Suplantar al controlador es una pérdida total de la confianza del dominio. Microsoft documentó ese impacto. Esta lección no lo demuestra.", beginner: "If the pretend worked, the domain’s trust was gone. We do not replay that.", beginnerEs: "Si el engaño funcionaba, la confianza del dominio se perdía. No lo repetimos." },
      { t: 26, stage: "Patch", title: "The patch, then enforcement", titleEs: "El parche y después la exigencia", body: "Microsoft first updated the service, then required secure Netlogon. Unpatched controllers remained exposed until enforcement. Blocking the service from untrusted networks is a containment, not a substitute for the update.", bodyEs: "Microsoft primero actualizó el servicio y luego exigió Netlogon seguro. Los controladores sin parche seguían expuestos hasta esa exigencia. Bloquear el servicio desde redes no confiables contiene, no sustituye la actualización.", beginner: "Install the update. Keeping the old check is not enough.", beginnerEs: "Instale la actualización. Dejar la comprobación vieja no basta." },
    ],
    [
      pkt({ id: "zl-reach", from: "caller", to: "dc", label: "Netlogon connection", tone: tone("warn"), start: 9, travel: 6, protocol: "Netlogon", srcPort: "49170", dstPort: "—", length: "—", purpose: "Synthetic connection to the domain controller. Not the vulnerable exchange.", purposeEs: "Conexión sintética al controlador. No es el intercambio vulnerable.", defender: "Netlogon should not be reachable from networks you do not trust. Reachability is the observation, not a particular byte string." }),
      pkt({ id: "zl-note", from: "dc", to: "caller", label: "Weak check, not drawn", tone: tone("danger"), start: 19, travel: 6, protocol: "Conceptual", srcPort: "—", dstPort: "—", length: "—", purpose: "Marks the documented failure. It is not the cryptographic exchange.", purposeEs: "Marca el fallo documentado. No es el intercambio criptográfico.", defender: "Do not hunt for a byte string from a write-up. Confirm the domain controller build and enforcement mode." }),
      pkt({ id: "zl-fix", from: "dc", to: "caller", label: "Secure channel required", tone: tone("ok"), start: 28, travel: 6, protocol: "Netlogon", srcPort: "—", dstPort: "49170", length: "—", purpose: "After enforcement, the weak authentication is refused. The refusal is not a signature to copy.", purposeEs: "Tras la exigencia, la autenticación débil se rechaza. El rechazo no es una firma para copiar.", defender: "The control is the patched domain controller in enforcement mode." }),
    ],
  ),
};
