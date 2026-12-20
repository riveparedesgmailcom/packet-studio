import type { Device, DeviceKind, PacketSpec, Scenario } from "./types.ts";
import type { NetTerm } from "./net-terms.ts";

export type Motion =
  | "wrap"
  | "unwrap"
  | "local"
  | "leave"
  | "rewrite"
  | "ttl"
  | "split"
  | "tunnel"
  | "lookup"
  | "handshake"
  | "close"
  | "reset"
  | "policy"
  | "learn"
  | "clock"
  | "copy"
  | "collect"
  | "proxy"
  | "routes"
  | "exchange";

const SETS: Record<Motion, string[]> = {
  wrap: ["osi", "tcpip-model", "encapsulation", "pdu", "application", "process", "socket", "port", "ephemeral-port", "well-known-port", "kernel", "tcpip-stack", "checksum", "nic", "driver", "offload", "segment", "datagram", "frame"],
  unwrap: ["deencapsulation"],
  local: ["ethernet", "mac-address", "oui", "unicast", "broadcast", "multicast", "broadcast-domain", "collision-domain", "switch", "mac-table", "vlan", "trunk", "access-port", "stp", "bpdu", "arp", "ndp", "link-local", "duplex", "poe", "mdns", "netbios", "ipv6", "apipa"],
  leave: ["ip-address", "ipv4", "default-gateway", "router", "routing-table", "next-hop", "default-route", "static-route", "hop", "icmp", "subnet", "cidr", "subnet-mask"],
  rewrite: ["nat", "pat", "private-address", "public-address"],
  ttl: ["ttl"],
  split: ["mtu", "fragmentation"],
  tunnel: ["sdwan", "underlay", "overlay", "mpls", "vpn", "ipsec", "tunnel"],
  lookup: ["dns", "resolver", "authoritative", "a-record", "aaaa", "cname", "mx", "dns-ttl", "doh", "dot"],
  handshake: ["tcp", "handshake", "syn", "ack", "quic", "tls", "https", "sni", "certificate", "connection", "sequence-number", "window"],
  close: ["fin"],
  reset: ["rst"],
  policy: ["firewall", "acl", "stateful", "ids"],
  learn: [],
  clock: ["dhcp", "lease", "ntp"],
  copy: ["span", "pcap"],
  collect: ["syslog", "netflow", "zeek", "siem", "snmp"],
  proxy: ["proxy"],
  routes: ["ospf", "bgp"],
  exchange: ["udp", "http", "websocket", "ssh", "rdp", "winrm", "smb", "ftp", "smtp", "imap", "ldap", "kerberos", "mqtt", "sql"],
};

const MOTION = new Map<string, Motion>();
for (const [motion, ids] of Object.entries(SETS) as [Motion, string[]][]) {
  for (const id of ids) MOTION.set(id, motion);
}

export function motionOf(id: string): Motion {
  return MOTION.get(id) ?? "exchange";
}

const HOPS: Record<Motion, [string, string][]> = {
  wrap: [["app", "stack"], ["stack", "nic"], ["nic", "sw"]],
  unwrap: [["sw", "nic"], ["nic", "stack"], ["stack", "app"]],
  local: [["app", "sw"], ["sw", "lan"], ["lan", "sw"]],
  leave: [["app", "gate"], ["gate", "far"], ["far", "app"]],
  rewrite: [["app", "gate"], ["gate", "far"], ["far", "gate"]],
  ttl: [["app", "gate"], ["gate", "far"], ["far", "app"]],
  split: [["app", "gate"], ["gate", "far"], ["gate", "far"]],
  tunnel: [["app", "gate"], ["gate", "far"], ["far", "gate"]],
  lookup: [["app", "gate"], ["gate", "app"], ["app", "far"]],
  handshake: [["app", "far"], ["far", "app"], ["app", "far"]],
  close: [["app", "far"], ["far", "app"], ["app", "far"]],
  reset: [["app", "far"], ["far", "app"], ["app", "far"]],
  policy: [["app", "gate"], ["gate", "far"], ["far", "app"]],
  learn: [["app", "sw"], ["sw", "lan"], ["lan", "sw"]],
  clock: [["app", "gate"], ["gate", "app"], ["app", "gate"]],
  copy: [["app", "sw"], ["sw", "sensor"], ["sw", "lan"]],
  collect: [["app", "gate"], ["gate", "far"], ["far", "gate"]],
  proxy: [["app", "gate"], ["gate", "far"], ["far", "gate"]],
  routes: [["gate", "far"], ["far", "gate"], ["gate", "far"]],
  exchange: [["app", "gate"], ["gate", "far"], ["far", "app"]],
};

function words(motion: Motion, term: NetTerm): { en: string[]; es: string[] } {
  const n = term.term;
  const s = term.termEs;
  const pair = (en: string[], es: string[]) => ({ en: en.map((item) => `${n} · ${item}`), es: es.map((item) => `${s} · ${item}`) });
  switch (motion) {
    case "wrap":
      return pair(["data", "segment", "frame"], ["datos", "segmento", "trama"]);
    case "unwrap":
      return pair(["frame", "packet", "data"], ["trama", "paquete", "datos"]);
    case "local":
      return pair(["on this link", "to a neighbor", "does not leave"], ["en este enlace", "a un vecino", "no sale"]);
    case "leave":
      return pair(["not local", "out the gateway", "reply"], ["no es local", "sale por la puerta", "respuesta"]);
    case "rewrite":
      return pair(["private source", "rewritten", "reply to the public side"], ["origen privado", "reescrito", "respuesta al lado público"]);
    case "ttl":
      return pair(["TTL 64", "TTL 63", "time exceeded"], ["TTL 64", "TTL 63", "tiempo agotado"]);
    case "split":
      return pair(["larger than the link", "part 1", "part 2"], ["más grande que el enlace", "parte 1", "parte 2"]);
    case "tunnel":
      return pair(["inside", "outer header", "far side unwraps"], ["interior", "encabezado exterior", "el otro lado lo abre"]);
    case "lookup":
      return pair(["question", "answer", "then use it"], ["pregunta", "respuesta", "luego se usa"]);
    case "handshake":
      return pair(["open", "agree", "data may start"], ["abrir", "acordar", "los datos pueden empezar"]);
    case "close":
      return pair(["FIN", "ACK", "the other way can stay open"], ["FIN", "ACK", "el otro sentido puede seguir"]);
    case "reset":
      return pair(["RST", "aborted", "not a graceful close"], ["RST", "abortado", "no es un cierre ordenado"]);
    case "policy":
      return pair(["check", "permit", "the reply matches state"], ["revisar", "permitir", "la respuesta coincide con el estado"]);
    case "learn":
      return pair(["notice the source", "forward", "remember"], ["notar el origen", "reenviar", "recordar"]);
    case "clock":
      return pair(["ask", "answer", "it expires"], ["pedir", "respuesta", "caduca"]);
    case "copy":
      return pair(["original", "a copy", "the original continues"], ["original", "una copia", "el original sigue"]);
    case "collect":
      return pair(["an event", "to the collector", "a summary, not the payload"], ["un evento", "al colector", "un resumen, no la carga"]);
    case "proxy":
      return pair(["client session", "a new session", "server reply"], ["sesión del cliente", "una sesión nueva", "respuesta del servidor"]);
    case "routes":
      return pair(["my prefixes", "your prefixes", "traffic follows them"], ["mis prefijos", "tus prefijos", "el tráfico los sigue"]);
    default:
      return pair(["request", "across", "reply"], ["petición", "de un lado a otro", "respuesta"]);
  }
}

const META: Record<string, { label: string; kind: DeviceKind; ip: string }> = {
  app: { label: "App", kind: "browser", ip: "your PC" },
  stack: { label: "TCP/IP", kind: "process", ip: "stack" },
  nic: { label: "NIC", kind: "container", ip: "frame" },
  sw: { label: "Switch", kind: "server", ip: "LAN" },
  lan: { label: "Neighbor", kind: "client", ip: "on-link" },
  gate: { label: "Gateway", kind: "router", ip: "route" },
  far: { label: "Far side", kind: "cloud", ip: "WAN" },
  sensor: { label: "Sensor", kind: "firewall", ip: "copy" },
};

function place(ids: string[]): Device[] {
  const raised = new Set(["lan", "sensor"]);
  const row = ids.filter((id) => !raised.has(id));
  const up = ids.filter((id) => raised.has(id));
  const devices: Device[] = row.map((id, index) => {
    const x = row.length === 1 ? 50 : 16 + (index * 68) / (row.length - 1);
    return { id, ...META[id]!, x, y: up.length ? 70 : 52 };
  });
  for (const [index, id] of up.entries()) {
    const host = devices[Math.min(devices.length - 1, index + 1)] ?? devices[0];
    devices.push({ id, ...META[id]!, x: host?.x ?? 50, y: 24 });
  }
  return devices;
}

function packet(id: string, from: string, to: string, label: string, start: number): PacketSpec {
  return {
    id,
    from,
    to,
    label,
    tone: "info",
    start,
    travel: 1.8,
    protocol: "Conceptual",
    srcPort: "—",
    dstPort: "—",
    length: "—",
    purpose: label,
    purposeEs: label,
    defender: "Teaching motion. Not a capture.",
    layers: [{ name: "Note", rows: [["Kind", "Conceptual motion for one term. Not a capture."]] }],
    hex: "00 00 00 00  .. illustrative, not a capture",
  };
}

/** A three-step picture of one term. Conceptual, not a capture. */
export function termScenario(term: NetTerm): Scenario {
  const motion = motionOf(term.id);
  const hops = HOPS[motion];
  const text = words(motion, term);
  const ids = [...new Set(hops.flat())];
  const packets = hops.map(([from, to], index) => {
    const label = text.en[index] ?? term.term;
    const labelEs = text.es[index] ?? term.termEs;
    const item = packet(`term-${term.id}-${index + 1}`, from!, to!, label, 0.35 + index * 2.2);
    item.purposeEs = labelEs;
    return item;
  });
  const linkKey = new Set<string>();
  const links: [string, string][] = [];
  for (const [from, to] of hops) {
    const key = from < to ? `${from}|${to}` : `${to}|${from}`;
    if (linkKey.has(key) || from === to) continue;
    linkKey.add(key);
    links.push([from!, to!]);
  }
  return {
    id: `term-${term.id}`,
    title: term.term,
    titleEs: term.termEs,
    summary: term.short,
    summaryEs: term.shortEs,
    confidence: "conceptual",
    citations: [],
    duration: 7.4,
    devices: place(ids),
    links,
    animationMode: "conceptual",
    packets,
    beats: packets.map((item, index) => ({
      t: item.start,
      stage: String(index + 1),
      title: text.en[index] ?? term.term,
      titleEs: text.es[index] ?? term.termEs,
      body: term.short,
      bodyEs: term.shortEs,
      beginner: term.short,
      beginnerEs: term.shortEs,
    })),
    limits: "A short teaching motion for this term. It is not a packet capture.",
    limitsEs: "Un movimiento corto para enseñar este término. No es una captura.",
  };
}
