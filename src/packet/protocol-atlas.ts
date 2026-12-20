import { getScenario } from "./scenarios.ts";
import type { Device, DeviceKind, PacketSpec, Scenario, Tone } from "./types.ts";

export const LOG_SOURCES = [
  { id: "firewall", name: "Firewall", nameEs: "Cortafuegos", hint: "IPs, protocol, ports, allow or deny, and byte counts.", hintEs: "IPs, protocolo, puertos, permitir o denegar, y bytes." },
  { id: "zeek", name: "Zeek", nameEs: "Zeek", hint: "conn.log for the session. dns.log, http.log, ssl.log, or smb.log when a parser recognizes the protocol.", hintEs: "conn.log para la sesión. dns.log, http.log, ssl.log o smb.log cuando un parser reconoce el protocolo." },
  { id: "dns", name: "DNS resolver", nameEs: "Resolutor DNS", hint: "Query name, type, and response code.", hintEs: "Nombre consultado, tipo y código de respuesta." },
  { id: "web", name: "Web access log", nameEs: "Registro web", hint: "Method, path, and status once a server actually sees HTTP.", hintEs: "Método, ruta y estado cuando un servidor ve HTTP." },
  { id: "tls", name: "TLS / ssl.log", nameEs: "TLS / ssl.log", hint: "Version, server name, and certificate subject. Not the URL path.", hintEs: "Versión, nombre del servidor y sujeto del certificado. No la ruta." },
  { id: "windows", name: "Windows Security", nameEs: "Windows Security", hint: "Logons, Kerberos tickets, and share access.", hintEs: "Inicios de sesión, tickets Kerberos y acceso a recursos." },
  { id: "sysmon", name: "Sysmon", nameEs: "Sysmon", hint: "A process opened a connection, or the DNS client issued a query.", hintEs: "Un proceso abrió una conexión, o el cliente DNS hizo una consulta." },
  { id: "auth", name: "Auth log", nameEs: "Registro de autenticación", hint: "sshd and other account messages on the host.", hintEs: "sshd y otros mensajes de cuentas en el equipo." },
  { id: "dhcp", name: "DHCP server", nameEs: "Servidor DHCP", hint: "Client MAC, offered address, and lease time.", hintEs: "MAC del cliente, dirección ofrecida y tiempo de concesión." },
  { id: "mail", name: "Mail log", nameEs: "Registro de correo", hint: "Envelope sender, recipient, and what the queue did.", hintEs: "Remitente, destinatario y qué hizo la cola." },
  { id: "directory", name: "Directory audit", nameEs: "Auditoría de directorio", hint: "Binds and searches on a directory server.", hintEs: "Binds y búsquedas en un servidor de directorio." },
  { id: "database", name: "Database audit", nameEs: "Auditoría de base de datos", hint: "Account, database, and a summarized statement.", hintEs: "Cuenta, base de datos y una sentencia resumida." },
  { id: "router", name: "Router log", nameEs: "Registro del enrutador", hint: "Neighbors, interfaces, and control-plane events.", hintEs: "Vecinos, interfaces y eventos del plano de control." },
  { id: "switch", name: "Switch / local link", nameEs: "Switch / enlace local", hint: "MAC table and local broadcasts. Often never shipped to a SIEM.", hintEs: "Tabla MAC y difusiones locales. A menudo no llegan a un SIEM." },
  { id: "vpn", name: "VPN gateway", nameEs: "Pasarela VPN", hint: "Which peers built a tunnel. Not the packet inside it.", hintEs: "Qué pares armaron un túnel. No el paquete de dentro." },
  { id: "syslog", name: "Syslog collector", nameEs: "Colector syslog", hint: "Whatever message another device chose to emit.", hintEs: "El mensaje que otro equipo decidió emitir." },
] as const;

export type LogId = (typeof LOG_SOURCES)[number]["id"];

export interface LogLanding {
  log: LogId;
  /** False when analysts commonly open this log and should not expect a line. */
  present: boolean;
  t: number;
  line: string;
  sees: string;
  seesEs: string;
}

export interface ProtocolEntry {
  id: string;
  name: string;
  nameEs: string;
  ports: string;
  /** Existing reviewed lesson. Omit when this module builds the picture. */
  scenarioId?: string;
  landings: LogLanding[];
}

const seen = (log: LogId, t: number, line: string, sees: string, seesEs: string): LogLanding => ({
  log, present: true, t, line, sees, seesEs,
});
const absent = (log: LogId, sees: string, seesEs: string): LogLanding => ({
  log, present: false, t: 0, line: "—", sees, seesEs,
});

export const PROTOCOLS: ProtocolEntry[] = [
  {
    id: "arp",
    scenarioId: "arp",
    name: "ARP",
    nameEs: "ARP",
    ports: "local link",
    landings: [
      seen("switch", 1, "vlan=10 mac=learned port=Gi1/0/4", "The switch learns a MAC on a port. That table is local unless the switch exports it.", "El switch aprende una MAC en un puerto. Esa tabla es local salvo que el switch la exporte."),
      absent("firewall", "ARP does not cross a router, so the perimeter firewall usually has no line at all.", "ARP no cruza un enrutador, así que el cortafuegos del perímetro normalmente no tiene ninguna línea."),
      absent("dns", "ARP asks who owns an IP on this link. It is not a name lookup.", "ARP pregunta quién tiene una IP en este enlace. No es una consulta de nombre."),
    ],
  },
  {
    id: "ipv6",
    scenarioId: "ipv6",
    name: "IPv6 neighbor discovery",
    nameEs: "Descubrimiento de vecinos IPv6",
    ports: "ICMPv6",
    landings: [
      seen("switch", 1, "nd=neighbor-solicitation vlan=10", "Neighbor discovery stays on the link, like ARP. A switch or a host sees it.", "El descubrimiento de vecinos se queda en el enlace, como ARP. Lo ve un switch o un host."),
      seen("firewall", 8, "action=allow proto=ipv6-icmp type=echo edge=lab", "Only packets that the firewall actually forwards, such as an echo past the segment, show up here.", "Aquí solo aparece lo que el cortafuegos reenvía de verdad, como un eco que sale del segmento."),
      absent("dns", "Finding a neighbor is not a DNS query.", "Encontrar un vecino no es una consulta DNS."),
    ],
  },
  {
    id: "icmp",
    scenarioId: "icmp",
    name: "ICMP echo",
    nameEs: "Eco ICMP",
    ports: "icmp",
    landings: [
      seen("firewall", 1, "action=allow proto=icmp type=8 src=192.0.2.10 dst=198.51.100.20", "Echo request and reply. There is no port and no payload worth treating as a message.", "Petición y respuesta de eco. No hay puerto ni un contenido que convenga tratar como mensaje."),
      seen("zeek", 1, "proto=icmp id.orig_h=192.0.2.10 id.resp_h=198.51.100.20", "Zeek records the pair and the ICMP type, not a conversation.", "Zeek anota el par y el tipo ICMP, no una conversación."),
      absent("web", "Ping never reaches a web server log.", "Un ping nunca llega al registro de un servidor web."),
    ],
  },
  {
    id: "tcp",
    scenarioId: "tcp",
    name: "TCP handshake",
    nameEs: "Apretón de manos TCP",
    ports: "tcp",
    landings: [
      seen("firewall", 7, "action=allow proto=tcp src=192.0.2.10 dst=203.0.113.10 dpt=443 flags=SYN", "The firewall logs the attempt and the result. The three segments are one connection, not three incidents.", "El cortafuegos anota el intento y el resultado. Los tres segmentos son una conexión, no tres incidentes."),
      seen("zeek", 7, "proto=tcp conn_state=SF service=- history=ShA", "conn.log shows that the handshake completed. The service column stays empty until a parser recognizes one.", "conn.log muestra que el apretón terminó. La columna de servicio sigue vacía hasta que un parser reconoce uno."),
      absent("web", "TCP itself has no method, path, or status.", "TCP por sí solo no tiene método, ruta ni estado."),
    ],
  },
  {
    id: "dhcp",
    scenarioId: "dhcp",
    name: "DHCP",
    nameEs: "DHCP",
    ports: "udp/67-68",
    landings: [
      seen("dhcp", 1, "mac=02:00:00:00:00:14 yiaddr=192.0.2.40 lease=3600", "The server log is the one that records who was offered which address.", "El registro del servidor es el que anota a quién se ofreció qué dirección."),
      seen("firewall", 1, "action=allow proto=udp src=0.0.0.0 dst=255.255.255.255 dpt=67", "A firewall on the segment may see the broadcast. A perimeter firewall often does not.", "Un cortafuegos en el segmento puede ver la difusión. El del perímetro a menudo no."),
      absent("dns", "Receiving an address is not looking up a name.", "Recibir una dirección no es buscar un nombre."),
    ],
  },
  {
    id: "dns",
    scenarioId: "dns",
    name: "DNS",
    nameEs: "DNS",
    ports: "udp/53",
    landings: [
      seen("dns", 8, "query=lab.example qtype=A rcode=NOERROR", "The resolver log is where the name is written.", "El registro del resolutor es donde queda escrito el nombre."),
      seen("firewall", 8, "action=allow proto=udp src=192.0.2.10 dst=192.0.2.53 dpt=53", "Without DNS inspection, this line has addresses and port 53, not the name that was asked.", "Sin inspección DNS, esta línea tiene direcciones y el puerto 53, no el nombre preguntado."),
      seen("zeek", 8, "query=lab.example qtype=A rcode=NOERROR proto=udp", "Zeek dns.log has the name. conn.log only has the UDP session.", "Zeek dns.log tiene el nombre. conn.log solo tiene la sesión UDP."),
      seen("sysmon", 8, "EventID=22 QueryName=lab.example Image=lab-client.exe", "On a Windows host, the DNS client can log the query next to the process.", "En un equipo Windows, el cliente DNS puede anotar la consulta junto al proceso."),
      absent("web", "A name lookup is not an HTTP request.", "Una consulta de nombre no es una petición HTTP."),
    ],
  },
  {
    id: "doh",
    scenarioId: "doh",
    name: "DNS over HTTPS",
    nameEs: "DNS sobre HTTPS",
    ports: "tcp/443",
    landings: [
      seen("firewall", 1, "action=allow proto=tcp src=192.0.2.10 dst=192.0.2.53 dpt=443", "The path shows HTTPS to a resolver. Port 53 stays quiet, and the looked-up name is not in this line.", "El camino muestra HTTPS hacia un resolutor. El puerto 53 no aparece, y el nombre buscado no está en esta línea."),
      seen("tls", 1, "server_name=resolver.lab version=TLS1.3", "SNI names the resolver, not the name the client is asking that resolver about.", "El SNI nombra al resolutor, no el nombre que el cliente le está preguntando."),
      seen("dns", 9, "source=doh-front-end query=(resolver log only) qtype=A", "The resolver that decrypted DoH can log the question. A passive dns.log on the path does not.", "El resolutor que descifró DoH puede anotar la pregunta. Un dns.log pasivo en el camino no."),
      absent("web", "The client’s own web server, if it has one, never sees this. Only the DoH front end has an HTTP request.", "El servidor web del cliente, si lo tiene, no ve esto. Solo el frontal DoH tiene una petición HTTP."),
    ],
  },
  {
    id: "mdns",
    name: "mDNS",
    nameEs: "mDNS",
    ports: "udp/5353",
    landings: [
      seen("switch", 2, "dst=224.0.0.251 dpt=5353 vlan=10", "Multicast stays on the local link. A span or the hosts themselves see it.", "La multidifusión se queda en el enlace local. La ve un puerto espejo o los propios hosts."),
      absent("dns", "The corporate resolver is not asked. mDNS is between neighbors.", "No se pregunta al resolutor corporativo. mDNS es entre vecinos."),
      absent("firewall", "A perimeter firewall does not see link-local multicast.", "Un cortafuegos de perímetro no ve multidifusión de enlace local."),
    ],
  },
  {
    id: "netbios",
    name: "NetBIOS name service",
    nameEs: "Servicio de nombres NetBIOS",
    ports: "udp/137",
    landings: [
      seen("firewall", 2, "action=allow proto=udp dpt=137", "If the query is routed, the firewall shows port 137 and the two addresses, not a file.", "Si la consulta se enruta, el cortafuegos muestra el puerto 137 y las dos direcciones, no un archivo."),
      seen("windows", 10, "EventID=4624 LogonType=3 note=later-session-only", "A name query is not a logon. A following SMB session may create a type 3 logon.", "Una consulta de nombre no es un inicio de sesión. Una sesión SMB posterior sí puede crear un logon tipo 3."),
      absent("dns", "NetBIOS names are a different system from DNS.", "Los nombres NetBIOS son un sistema distinto de DNS."),
    ],
  },
  {
    id: "tls",
    scenarioId: "tls",
    name: "TLS handshake",
    nameEs: "Apretón de manos TLS",
    ports: "tcp/443",
    landings: [
      seen("tls", 8, "server_name=lab.example version=TLS1.3 resumed=false", "ssl.log records the handshake: version, server name, and certificate subject.", "ssl.log anota el apretón: versión, nombre del servidor y sujeto del certificado."),
      seen("firewall", 8, "action=allow proto=tcp dpt=443 bytes=5200", "The firewall sees a completed 443 connection and sizes. It does not see the URL.", "El cortafuegos ve una conexión 443 terminada y los tamaños. No ve la URL."),
      seen("zeek", 8, "proto=tcp service=ssl history=ShA", "conn.log says the service parsed as TLS. The name is in ssl.log, not here.", "conn.log dice que el servicio se interpretó como TLS. El nombre está en ssl.log, no aquí."),
      absent("web", "A handshake has no method and no path. Those appear only after HTTP starts inside the session.", "Un apretón no tiene método ni ruta. Eso aparece solo cuando HTTP empieza dentro de la sesión."),
    ],
  },
  {
    id: "http",
    scenarioId: "http",
    name: "HTTP",
    nameEs: "HTTP",
    ports: "tcp/80",
    landings: [
      seen("web", 8, "method=GET path=/lab/status status=200 bytes=128", "The access log is the protocol’s own record: method, path, and status.", "El registro de acceso es el propio del protocolo: método, ruta y estado."),
      seen("firewall", 8, "action=allow proto=tcp dpt=80", "Cleartext HTTP may also be parsed by the firewall. If the port is 443, this path will not be in the connection line.", "HTTP en claro también puede analizarlo el cortafuegos. Si el puerto es 443, esta ruta no estará en la línea de conexión."),
      seen("zeek", 8, "method=GET host=lab.example uri=/lab/status status_code=200", "Zeek http.log mirrors the request line. conn.log does not.", "Zeek http.log refleja la línea de petición. conn.log no."),
      absent("tls", "This lesson is cleartext HTTP, so there is no handshake log. HTTPS would add one and hide the path from the path sensor.", "Esta lección es HTTP en claro, así que no hay registro de apretón. HTTPS añadiría uno y ocultaría la ruta al sensor del camino."),
    ],
  },
  {
    id: "websocket",
    scenarioId: "websocket",
    name: "WebSocket",
    nameEs: "WebSocket",
    ports: "tcp/80 or 443",
    landings: [
      seen("web", 1, "method=GET path=/lab/socket status=101 upgrade=websocket", "The access log shows the upgrade. Later frames usually are not separate lines.", "El registro de acceso muestra la mejora. Las tramas posteriores normalmente no son líneas aparte."),
      seen("firewall", 1, "action=allow proto=tcp dpt=443 duration=long", "After the upgrade, the firewall still sees one long connection, not each message.", "Tras la mejora, el cortafuegos sigue viendo una conexión larga, no cada mensaje."),
      absent("dns", "Opening a socket does not look up a name by itself.", "Abrir un socket no busca un nombre por sí solo."),
    ],
  },
  {
    id: "quic",
    scenarioId: "quic",
    name: "QUIC / HTTP/3",
    nameEs: "QUIC / HTTP/3",
    ports: "udp/443",
    landings: [
      seen("firewall", 1, "action=allow proto=udp dpt=443", "QUIC is UDP to 443. A rule that only watches TCP 443 will miss it.", "QUIC es UDP hacia 443. Una regla que solo mira TCP 443 no lo verá."),
      seen("tls", 1, "server_name=lab.example proto=quic", "The handshake still exposes a server name to a parser that understands QUIC.", "El apretón sigue exponiendo un nombre de servidor a un parser que entienda QUIC."),
      seen("web", 9, "method=GET path=/lab/status proto=HTTP/3 status=200", "The web server that terminates HTTP/3 logs the request. A passive firewall line does not include the path.", "El servidor web que termina HTTP/3 anota la petición. Una línea pasiva del cortafuegos no incluye la ruta."),
      absent("zeek", "Classic conn.log is a TCP idea. QUIC needs a quic.log; otherwise the flow is only a UDP row.", "El conn.log clásico es una idea de TCP. QUIC necesita un quic.log; si no, el flujo es solo una fila UDP."),
    ],
  },
  {
    id: "ssh",
    scenarioId: "ssh",
    name: "SSH",
    nameEs: "SSH",
    ports: "tcp/22",
    landings: [
      seen("auth", 8, "sshd session=accepted method=publickey user=lab", "The host auth log is where success or failure is written. The key itself is not this line.", "El registro de autenticación del equipo es donde se anota el éxito o el fallo. La clave no es esta línea."),
      seen("firewall", 8, "action=allow proto=tcp dpt=22", "The firewall confirms that TCP 22 was allowed. It does not show the user.", "El cortafuegos confirma que se permitió TCP 22. No muestra el usuario."),
      seen("sysmon", 8, "EventID=3 DestinationPort=22 Image=ssh.exe", "The client host can show which process opened the session.", "El equipo cliente puede mostrar qué proceso abrió la sesión."),
      absent("web", "SSH is not an HTTP request.", "SSH no es una petición HTTP."),
    ],
  },
  {
    id: "rdp",
    name: "RDP",
    nameEs: "RDP",
    ports: "tcp/3389",
    landings: [
      seen("firewall", 2, "action=allow proto=tcp dpt=3389", "The firewall sees the port. It does not see the desktop.", "El cortafuegos ve el puerto. No ve el escritorio."),
      seen("windows", 18, "EventID=4624 LogonType=10 WorkstationName=lab-client", "A successful graphical logon is type 10. A failure is often 4625, still without a picture of the session.", "Un inicio gráfico correcto es tipo 10. Un fallo suele ser 4625, igual sin una imagen de la sesión."),
      absent("web", "RDP does not write a web access log.", "RDP no escribe un registro de acceso web."),
    ],
  },
  {
    id: "winrm",
    name: "WinRM",
    nameEs: "WinRM",
    ports: "tcp/5985",
    landings: [
      seen("windows", 10, "EventID=4624 LogonType=3 Process=winrm", "A remote command is a network logon, type 3, not a graphical type 10.", "Un comando remoto es un inicio de red, tipo 3, no uno gráfico tipo 10."),
      seen("firewall", 2, "action=allow proto=tcp dpt=5985", "Port 5985 is the cleartext listener. 5986 is the TLS listener. The command text is not in this line.", "El puerto 5985 es el receptor en claro. 5986 es el de TLS. El texto del comando no está en esta línea."),
      seen("syslog", 18, "winrm operation=completed result=summarized", "The operational log can say a command finished. This lesson does not quote the command.", "El registro operativo puede decir que un comando terminó. Esta lección no cita el comando."),
      absent("web", "WinRM uses HTTP framing, but it is not the site’s access log unless that exact listener writes one.", "WinRM usa un marco HTTP, pero no es el registro de acceso del sitio salvo que ese receptor lo escriba."),
    ],
  },
  {
    id: "kerberos",
    scenarioId: "kerberos",
    name: "Kerberos",
    nameEs: "Kerberos",
    ports: "tcp/88",
    landings: [
      seen("windows", 9, "EventID=4768 TicketEncryption=aes Account=lab-user Result=0x0", "4768 is a ticket-granting ticket. 4769 is a service ticket. 4771 is a failure.", "4768 es un ticket de concesión. 4769 es un ticket de servicio. 4771 es un fallo."),
      seen("firewall", 9, "action=allow proto=tcp dst=dc01.lab dpt=88", "The domain controller’s port 88 is the visible flow. The ticket is not printed here.", "El puerto 88 del controlador es el flujo visible. El ticket no se imprime aquí."),
      seen("directory", 21, "kdc=dc01 account=lab-user service=host/files.lab result=issued", "The directory that issued the ticket has the account and the service name.", "El directorio que emitió el ticket tiene la cuenta y el nombre del servicio."),
      absent("web", "A ticket request is not an HTTP access line.", "Pedir un ticket no es una línea de acceso HTTP."),
    ],
  },
  {
    id: "ldap",
    scenarioId: "ldap",
    name: "LDAP",
    nameEs: "LDAP",
    ports: "tcp/389",
    landings: [
      seen("directory", 1, "bind=success account=lab-reader search=base scope=one", "The directory audit has the bind and the search base. This lesson does not print the filter.", "La auditoría del directorio tiene el bind y la base de búsqueda. Esta lección no imprime el filtro."),
      seen("firewall", 1, "action=allow proto=tcp dpt=389", "Port 636 would mean LDAP over TLS. Either way the firewall lacks the search.", "El puerto 636 significaría LDAP sobre TLS. En ambos casos el cortafuegos no tiene la búsqueda."),
      absent("dns", "Looking up a directory entry is not a DNS query.", "Buscar una entrada de directorio no es una consulta DNS."),
    ],
  },
  {
    id: "smb",
    scenarioId: "smb",
    name: "SMB",
    nameEs: "SMB",
    ports: "tcp/445",
    landings: [
      seen("firewall", 1, "action=allow proto=tcp dpt=445", "TCP 445 is the usual transport. The dialect and the share are not in a basic connection line.", "TCP 445 es el transporte habitual. El dialecto y el recurso no están en una línea básica de conexión."),
      seen("windows", 17, "EventID=5140 ShareName=lab ObjectType=File", "5140 and 5145 record share and file access. 4624 type 3 may sit beside them for the logon.", "5140 y 5145 anotan el acceso al recurso y al archivo. 4624 tipo 3 puede acompañarlos por el inicio de sesión."),
      seen("zeek", 1, "service=smb path=\\\\lab\\share", "A Zeek smb log can name the share. conn.log only shows 445.", "Un log smb de Zeek puede nombrar el recurso. conn.log solo muestra 445."),
      absent("web", "File sharing does not write a web access log.", "Compartir archivos no escribe un registro de acceso web."),
    ],
  },
  {
    id: "ftp",
    scenarioId: "ftp",
    name: "FTP",
    nameEs: "FTP",
    ports: "tcp/21",
    landings: [
      seen("firewall", 1, "action=allow proto=tcp dpt=21", "Port 21 is only the control channel. A second, negotiated port carries the listing or the file.", "El puerto 21 es solo el canal de control. Un segundo puerto negociado lleva el listado o el archivo."),
      seen("auth", 8, "ftpd user=lab result=authenticated", "The daemon’s log has the account. It should not be treated as the file bytes.", "El registro del demonio tiene la cuenta. No debe tratarse como los bytes del archivo."),
      absent("web", "FTP is not HTTP, even though both move files.", "FTP no es HTTP, aunque ambos muevan archivos."),
    ],
  },
  {
    id: "smtp",
    scenarioId: "smtp",
    name: "SMTP",
    nameEs: "SMTP",
    ports: "tcp/25",
    landings: [
      seen("mail", 1, "from=<lab@example> to=<desk@example> status=queued", "The mail log has the envelope. The message body is a different store.", "El registro de correo tiene el sobre. El cuerpo del mensaje es otro almacén."),
      seen("firewall", 1, "action=allow proto=tcp dpt=25", "Submission is often 587, and TLS-wrapped mail is 465. The firewall line is still just the port.", "El envío desde clientes suele ser 587, y el correo envuelto en TLS es 465. La línea del cortafuegos sigue siendo solo el puerto."),
      absent("dns", "Delivering mail may cause a DNS lookup, but the SMTP conversation itself is not a DNS log.", "Entregar correo puede provocar una consulta DNS, pero la conversación SMTP no es un registro DNS."),
    ],
  },
  {
    id: "imap",
    name: "IMAP",
    nameEs: "IMAP",
    ports: "tcp/993",
    landings: [
      seen("mail", 10, "imap user=lab folder=INBOX fetched=envelope", "The mailbox server logs the folder and that an envelope was read. The body is not this line.", "El servidor del buzón anota la carpeta y que se leyó un sobre. El cuerpo no es esta línea."),
      seen("tls", 2, "server_name=mail.lab version=TLS1.3 port=993", "IMAP over TLS looks like a handshake to port 993. The folder name is inside.", "IMAP sobre TLS parece un apretón hacia el puerto 993. El nombre de la carpeta va dentro."),
      seen("firewall", 2, "action=allow proto=tcp dpt=993", "The firewall can confirm the mailbox port. It cannot list the folder.", "El cortafuegos puede confirmar el puerto del buzón. No puede listar la carpeta."),
      absent("web", "Unless the user is on webmail, IMAP does not hit the web access log.", "Salvo que el usuario esté en correo web, IMAP no entra en el registro de acceso web."),
    ],
  },
  {
    id: "sql",
    name: "SQL session",
    nameEs: "Sesión SQL",
    ports: "tcp/1433",
    landings: [
      seen("database", 10, "db=lab account=app-reader statement=summarized rows=1", "The audit log has the account and a summary. The full statement is deliberately not reproduced here.", "La auditoría tiene la cuenta y un resumen. La sentencia completa no se reproduce aquí a propósito."),
      seen("firewall", 2, "action=allow proto=tcp dpt=1433", "Port 1433 is one common listener. MySQL is often 3306 and Postgres 5432. None of those lines contain the query.", "El puerto 1433 es un receptor habitual. MySQL suele ser 3306 y Postgres 5432. Ninguna de esas líneas contiene la consulta."),
      absent("web", "The application’s HTTP log and the database audit are different events. Correlate them by time and account, do not merge them.", "El registro HTTP de la aplicación y la auditoría de la base son eventos distintos. Correlaciónalos por tiempo y cuenta, no los fusiones."),
    ],
  },
  {
    id: "ntp",
    name: "NTP",
    nameEs: "NTP",
    ports: "udp/123",
    landings: [
      seen("firewall", 2, "action=allow proto=udp dpt=123", "Time sync is a small UDP exchange. Many networks do not have a dedicated NTP log beyond this.", "La sincronización de hora es un intercambio UDP pequeño. Muchas redes no tienen un registro NTP aparte de esto."),
      seen("syslog", 10, "ntpd offset=0.002 peer=198.51.100.123", "The daemon may emit a syslog line when it accepts a peer. That line is optional.", "El demonio puede emitir una línea syslog cuando acepta un par. Esa línea es opcional."),
      absent("dns", "Asking the time is not a name lookup.", "Pedir la hora no es una consulta de nombre."),
    ],
  },
  {
    id: "snmp",
    name: "SNMP",
    nameEs: "SNMP",
    ports: "udp/161",
    landings: [
      seen("router", 2, "snmp=response agent=198.51.100.1 oid=system", "The device that answered, or its management station, has the request. The community string is not drawn.", "El equipo que respondió, o su estación de gestión, tiene la petición. La comunidad no se dibuja."),
      seen("firewall", 2, "action=allow proto=udp dpt=161", "Port 161 is a query. Traps leave the device toward 162.", "El puerto 161 es una consulta. Las trampas salen del equipo hacia el 162."),
      absent("web", "SNMP is not HTTP.", "SNMP no es HTTP."),
    ],
  },
  {
    id: "syslog",
    name: "Syslog",
    nameEs: "Syslog",
    ports: "udp/514",
    landings: [
      seen("syslog", 2, "host=router-1 app=bgp msg=neighbor-up", "This protocol is how a log line travels. The collector stores the message the sender chose.", "Este protocolo es cómo viaja una línea. El colector guarda el mensaje que el emisor eligió."),
      seen("firewall", 2, "action=allow proto=udp dpt=514", "The firewall sees the transport. TLS syslog is TCP 6514 and hides the message text.", "El cortafuegos ve el transporte. El syslog con TLS es TCP 6514 y oculta el texto del mensaje."),
      absent("dns", "Shipping a log line does not look up a name.", "Enviar una línea de registro no busca un nombre."),
    ],
  },
  {
    id: "bgp",
    name: "BGP",
    nameEs: "BGP",
    ports: "tcp/179",
    landings: [
      seen("router", 2, "bgp neighbor=198.51.100.1 state=established", "The router log is the authority for neighbor state. A SIEM only has it if syslog is shipped.", "El registro del enrutador es la autoridad del estado del vecino. Un SIEM solo lo tiene si se envía syslog."),
      seen("firewall", 2, "action=allow proto=tcp dpt=179", "If the session crosses a filter, the firewall shows port 179 and not the routes.", "Si la sesión cruza un filtro, el cortafuegos muestra el puerto 179 y no las rutas."),
      absent("windows", "BGP is a router conversation. A Windows Security log does not record it.", "BGP es una conversación de enrutadores. Un registro Windows Security no la anota."),
    ],
  },
  {
    id: "ipsec",
    scenarioId: "ipsec",
    name: "IPsec / IKE",
    nameEs: "IPsec / IKE",
    ports: "udp/500",
    landings: [
      seen("vpn", 9, "ike peer=198.51.100.1 result=established child=esp", "The gateway log says the tunnel came up. Keys are not in the line.", "El registro de la pasarela dice que el túnel subió. Las claves no están en la línea."),
      seen("firewall", 9, "action=allow proto=udp dpt=500", "UDP 500 is the negotiation. ESP itself often has no port, so a port-only rule misses the tunnel traffic.", "UDP 500 es la negociación. ESP a menudo no tiene puerto, así que una regla solo de puertos no ve el tráfico del túnel."),
      absent("web", "A tunnel does not create a web request.", "Un túnel no crea una petición web."),
    ],
  },
  {
    id: "mqtt",
    name: "MQTT",
    nameEs: "MQTT",
    ports: "tcp/8883",
    landings: [
      seen("syslog", 10, "broker client=lab-sensor topic=lab/status result=publish", "The broker’s own log has the client id and the topic. This lesson uses a status topic, not a secret.", "El registro del bróker tiene el id del cliente y el tema. Esta lección usa un tema de estado, no un secreto."),
      seen("tls", 2, "server_name=broker.lab port=8883", "Port 8883 is MQTT over TLS. Port 1883 would be cleartext and would expose the topic on the path.", "El puerto 8883 es MQTT sobre TLS. El 1883 sería en claro y expondría el tema en el camino."),
      seen("firewall", 2, "action=allow proto=tcp dpt=8883", "The firewall sees the broker port, not the topic, when the session is encrypted.", "El cortafuegos ve el puerto del bróker, no el tema, cuando la sesión va cifrada."),
      absent("windows", "A sensor broker is not a Windows logon.", "Un bróker de sensores no es un inicio de sesión de Windows."),
    ],
  },
];

const LOG_IDS = new Set<string>(LOG_SOURCES.map((source) => source.id));

export function logSource(id: LogId) {
  return LOG_SOURCES.find((source) => source.id === id)!;
}

export function protocolsForLog(id: LogId | "all"): ProtocolEntry[] {
  if (id === "all") return PROTOCOLS;
  return PROTOCOLS.filter((entry) => entry.landings.some((landing) => landing.present && landing.log === id));
}

export function isProtocolScenario(id: string): boolean {
  return PROTOCOLS.some((entry) => entry.id === id || entry.scenarioId === id);
}

function pkt(partial: Omit<PacketSpec, "layers" | "hex" | "defender"> & { defender: string }): PacketSpec {
  return {
    layers: [{ name: "Specification", rows: [["Note", "Normal exchange from the cited document. Not a capture."]] }],
    hex: "00 00 00 00  .. illustrative, not a capture",
    ...partial,
  };
}

function tone(value: Tone): Tone {
  return value;
}

function pair(left: string, leftKind: DeviceKind, right: string, rightKind: DeviceKind): Device[] {
  return [
    { id: "client", label: left, kind: leftKind, ip: "192.0.2.14", x: 18, y: 62 },
    { id: "server", label: right, kind: rightKind, ip: "198.51.100.20", x: 78, y: 40 },
  ];
}

interface Step {
  from: string;
  to: string;
  label: string;
  tone: Tone;
  src: string;
  dst: string;
  purpose: string;
  purposeEs: string;
  defender: string;
  stage: string;
  title: string;
  titleEs: string;
  body: string;
  bodyEs: string;
  beginner: string;
  beginnerEs: string;
}

function flow(
  id: string,
  title: string,
  titleEs: string,
  summary: string,
  summaryEs: string,
  href: string,
  cite: string,
  devices: Device[],
  steps: Step[],
): Scenario {
  const packets = steps.map((step, index) =>
    pkt({
      id: `${id}-${index + 1}`,
      from: step.from,
      to: step.to,
      label: step.label,
      tone: tone(step.tone),
      start: 2 + index * 8,
      travel: 5,
      protocol: title.split(" ")[0] ?? title,
      srcPort: step.src,
      dstPort: step.dst,
      length: "—",
      purpose: step.purpose,
      purposeEs: step.purposeEs,
      defender: step.defender,
    }),
  );
  return {
    id,
    title,
    titleEs,
    summary,
    summaryEs,
    confidence: "reviewed",
    citations: [{ label: cite, href }],
    duration: 8 + steps.length * 8,
    devices,
    links: [["client", "server"]],
    animationMode: "protocol",
    limits: "Normal protocol behavior from the cited specification. Addresses are documentation examples, not a capture and not a procedure.",
    limitsEs: "Comportamiento normal del protocolo según la especificación citada. Las direcciones son ejemplos de documentación, no una captura ni un procedimiento.",
    beats: [
      ...steps.map((step, index) => ({
        t: index * 8,
        stage: step.stage,
        title: step.title,
        titleEs: step.titleEs,
        body: step.body,
        bodyEs: step.bodyEs,
        beginner: step.beginner,
        beginnerEs: step.beginnerEs,
      })),
      {
        t: steps.length * 8,
        stage: "Logs",
        title: "Where a defender would look",
        titleEs: "Dónde miraría quien defiende",
        body: "The lines beside this picture are example fields. Match them to a real sensor before treating them as evidence.",
        bodyEs: "Las líneas junto a esta imagen son campos de ejemplo. Compáralas con un sensor real antes de tratarlas como evidencia.",
        beginner: "The animation shows the exchange. The log lines show what a tool would actually write down.",
        beginnerEs: "La animación muestra el intercambio. Las líneas muestran lo que una herramienta escribiría de verdad.",
      },
    ],
    packets,
  };
}

const EXTRA: Record<string, Scenario> = {
  mdns: flow(
    "mdns",
    "mDNS",
    "mDNS",
    "A host asks the local link, by multicast, which neighbor owns a name. The corporate resolver is not involved.",
    "Un equipo pregunta al enlace local, por multidifusión, qué vecino tiene un nombre. El resolutor corporativo no interviene.",
    "https://www.rfc-editor.org/rfc/rfc6762",
    "RFC 6762 — Multicast DNS",
    pair("Asking host", "client", "Neighbor", "client"),
    [
      { from: "client", to: "server", label: "Multicast question", tone: "info", src: "5353", dst: "5353", purpose: "One neighbor stands in for the multicast group 224.0.0.251.", purposeEs: "Un vecino representa al grupo de multidifusión 224.0.0.251.", defender: "On the wire this is multicast, not a session through the firewall.", stage: "Ask", title: "Ask the link", titleEs: "Preguntar al enlace", body: "The host sends a multicast DNS question. Every neighbor can hear it. A recursive resolver is not contacted.", bodyEs: "El equipo envía una pregunta DNS de multidifusión. Todos los vecinos pueden oírla. No se contacta un resolutor recursivo.", beginner: "It asks the room, not the internet’s phone book.", beginnerEs: "Pregunta a la sala, no a la guía de internet." },
      { from: "server", to: "client", label: "Neighbor answers", tone: "ok", src: "5353", dst: "5353", purpose: "The owner of the name answers. The name is a lab placeholder.", purposeEs: "El dueño del nombre responde. El nombre es un ejemplo de laboratorio.", defender: "The answer stays on the link.", stage: "Answer", title: "The owner answers", titleEs: "El dueño responde", body: "The host that owns the name replies. Other neighbors may cache that reply.", bodyEs: "El equipo dueño del nombre responde. Otros vecinos pueden guardar esa respuesta.", beginner: "Whoever has the name says so out loud.", beginnerEs: "Quien tiene el nombre lo dice en voz alta." },
      { from: "server", to: "client", label: "Service record", tone: "info", src: "5353", dst: "5353", purpose: "A second record can name a service port. No request body is included.", purposeEs: "Un segundo registro puede nombrar el puerto de un servicio. No hay cuerpo de petición.", defender: "Still link-local. Still not a firewall session.", stage: "Service", title: "A service can be named too", titleEs: "También se puede nombrar un servicio", body: "mDNS can also answer with a service and a port. This picture stops at the advertisement.", bodyEs: "mDNS también puede responder con un servicio y un puerto. Esta imagen se detiene en el anuncio.", beginner: "The neighbor can also say which service it offers.", beginnerEs: "El vecino también puede decir qué servicio ofrece." },
    ],
  ),
  netbios: flow(
    "netbios",
    "NetBIOS name service",
    "Servicio de nombres NetBIOS",
    "A legacy name query on UDP 137, then a name reply. A later file session is a different protocol.",
    "Una consulta de nombre heredada en UDP 137 y su respuesta. Una sesión de archivos posterior es otro protocolo.",
    "https://www.rfc-editor.org/rfc/rfc1002",
    "RFC 1002 — NetBIOS over TCP",
    pair("Client", "client", "Name owner", "server"),
    [
      { from: "client", to: "server", label: "Name query", tone: "info", src: "137", dst: "137", purpose: "Synthetic NetBIOS name query. The name is a placeholder.", purposeEs: "Consulta de nombre NetBIOS sintética. El nombre es un ejemplo.", defender: "UDP 137 is the name service. It is not the file bytes.", stage: "Query", title: "Ask for a NetBIOS name", titleEs: "Preguntar un nombre NetBIOS", body: "The client asks which address owns a short name. This is not DNS.", bodyEs: "El cliente pregunta qué dirección tiene un nombre corto. Esto no es DNS.", beginner: "It looks up an old-style computer name.", beginnerEs: "Busca un nombre de equipo al estilo antiguo." },
      { from: "server", to: "client", label: "Name reply", tone: "ok", src: "137", dst: "137", purpose: "The owner returns an address. No file is opened.", purposeEs: "El dueño devuelve una dirección. No se abre un archivo.", defender: "A reply is not a logon.", stage: "Reply", title: "The owner replies", titleEs: "El dueño responde", body: "The answer carries an address. Nothing has been authenticated.", bodyEs: "La respuesta lleva una dirección. Nadie se ha autenticado.", beginner: "The other computer answers with its address.", beginnerEs: "El otro equipo responde con su dirección." },
      { from: "client", to: "server", label: "Session request", tone: "info", src: "49152", dst: "139", purpose: "A following session request on TCP 139. No tree or file is opened in this lesson.", purposeEs: "Una petición de sesión posterior en TCP 139. Esta lección no abre un árbol ni un archivo.", defender: "TCP 139 is the legacy session port. TCP 445 is the direct SMB port.", stage: "Session", title: "A session can follow", titleEs: "Después puede haber una sesión", body: "If the client continues, it opens a session on TCP 139. The file contents are still a later step, and this lesson does not draw them.", bodyEs: "Si el cliente sigue, abre una sesión en TCP 139. El contenido del archivo es un paso posterior y esta lección no lo dibuja.", beginner: "Saying hello on the file port is not the same as copying a file.", beginnerEs: "Saludar en el puerto de archivos no es lo mismo que copiar un archivo." },
    ],
  ),
  rdp: flow(
    "rdp",
    "RDP",
    "RDP",
    "A client opens a remote desktop session. The picture stops at the session coming up. It does not draw a password or the screen.",
    "Un cliente abre una sesión de escritorio remoto. La imagen se detiene cuando la sesión queda lista. No dibuja una contraseña ni la pantalla.",
    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/",
    "MS-RDPBCGR — Remote Desktop Protocol",
    pair("Client", "client", "Host", "server"),
    [
      { from: "client", to: "server", label: "Connection request", tone: "info", src: "49152", dst: "3389", purpose: "Initial connection request. No credential.", purposeEs: "Petición inicial de conexión. Sin credencial.", defender: "TCP 3389 is the usual listener.", stage: "Connect", title: "Open the desktop port", titleEs: "Abrir el puerto del escritorio", body: "The client starts a TCP connection to the host. No one is signed in yet.", bodyEs: "El cliente inicia una conexión TCP con el equipo. Nadie ha iniciado sesión todavía.", beginner: "The computers connect. Nobody is signed in yet.", beginnerEs: "Los equipos se conectan. Nadie ha entrado todavía." },
      { from: "server", to: "client", label: "Capability exchange", tone: "info", src: "3389", dst: "49152", purpose: "The hosts agree what the session can do. The screen is not drawn.", purposeEs: "Los equipos acuerdan qué puede hacer la sesión. La pantalla no se dibuja.", defender: "Capabilities are not a logon result.", stage: "Agree", title: "Agree how the session will work", titleEs: "Acordar cómo será la sesión", body: "They exchange what each side supports. A password is not part of this step.", bodyEs: "Intercambian qué admite cada lado. Una contraseña no forma parte de este paso.", beginner: "They agree on the features. The secret is not written here.", beginnerEs: "Acuerdan las funciones. El secreto no está escrito aquí." },
      { from: "client", to: "server", label: "Session is up", tone: "ok", src: "49152", dst: "3389", purpose: "The graphical session is established. Pixels and credentials are omitted.", purposeEs: "La sesión gráfica queda establecida. Se omiten píxeles y credenciales.", defender: "Windows Security event 4624 with LogonType 10 is the usual success record.", stage: "Session", title: "The session is up", titleEs: "La sesión está lista", body: "Authentication finishes inside the protocol. This picture does not show the secret. The host records success or failure in the Security log.", bodyEs: "La autenticación termina dentro del protocolo. Esta imagen no muestra el secreto. El equipo anota el éxito o el fallo en el registro de seguridad.", beginner: "The desktop session starts. The proof is a Windows logon event, not the firewall line.", beginnerEs: "Empieza la sesión de escritorio. La prueba es un evento de inicio de Windows, no la línea del cortafuegos." },
    ],
  ),
  winrm: flow(
    "winrm",
    "WinRM",
    "WinRM",
    "A management client asks a host to run work over WinRM. The command text is not shown.",
    "Un cliente de administración pide a un equipo que haga un trabajo por WinRM. El texto del comando no se muestra.",
    "https://learn.microsoft.com/en-us/windows/win32/winrm/portal",
    "Microsoft WinRM overview",
    pair("Admin client", "client", "Host", "server"),
    [
      { from: "client", to: "server", label: "Open WinRM", tone: "info", src: "49152", dst: "5985", purpose: "Connection to the WinRM listener. No command text.", purposeEs: "Conexión al receptor WinRM. Sin texto de comando.", defender: "TCP 5985 is cleartext WinRM. TCP 5986 is the TLS listener.", stage: "Connect", title: "Connect to the listener", titleEs: "Conectar al receptor", body: "The client opens the management port. Nothing has run yet.", bodyEs: "El cliente abre el puerto de administración. Aún no se ejecuta nada.", beginner: "It knocks on the management port.", beginnerEs: "Llama al puerto de administración." },
      { from: "server", to: "client", label: "Auth challenge", tone: "warn", src: "5985", dst: "49152", purpose: "The host asks for authentication. No secret is included.", purposeEs: "El equipo pide autenticación. No se incluye un secreto.", defender: "A challenge is not a successful logon.", stage: "Auth", title: "The host asks who this is", titleEs: "El equipo pregunta quién es", body: "WinRM authenticates the caller. The secret stays out of the picture.", bodyEs: "WinRM autentica a quien llama. El secreto queda fuera de la imagen.", beginner: "The host asks for proof. The proof is not written here.", beginnerEs: "El equipo pide una prueba. La prueba no está escrita aquí." },
      { from: "server", to: "client", label: "Result summarized", tone: "ok", src: "5985", dst: "49152", purpose: "A completed operation. The command and its output are not reproduced.", purposeEs: "Una operación terminada. El comando y su salida no se reproducen.", defender: "Windows 4624 LogonType 3 is the usual network logon beside this flow.", stage: "Result", title: "The work finishes", titleEs: "El trabajo termina", body: "The host returns a result. This lesson summarizes it instead of quoting a command.", bodyEs: "El equipo devuelve un resultado. Esta lección lo resume en lugar de citar un comando.", beginner: "The host finishes the task and answers. We do not print the command.", beginnerEs: "El equipo termina la tarea y responde. No imprimimos el comando." },
    ],
  ),
  imap: flow(
    "imap",
    "IMAP",
    "IMAP",
    "A mailbox server greets a client, the client selects a folder, and an envelope is fetched. The message body is not shown.",
    "Un servidor de buzón saluda a un cliente, el cliente elige una carpeta y se obtiene un sobre. El cuerpo del mensaje no se muestra.",
    "https://www.rfc-editor.org/rfc/rfc9051",
    "RFC 9051 — Internet Message Access Protocol",
    pair("Mail client", "client", "Mailbox", "server"),
    [
      { from: "server", to: "client", label: "Greeting", tone: "info", src: "993", dst: "49152", purpose: "Server greeting after TLS. No message.", purposeEs: "Saludo del servidor tras TLS. Sin mensaje.", defender: "Port 993 is IMAP over TLS.", stage: "Hello", title: "The mailbox says hello", titleEs: "El buzón saluda", body: "The server greets the client on the TLS-wrapped IMAP port. No folder is open yet.", bodyEs: "El servidor saluda al cliente en el puerto IMAP envuelto en TLS. Aún no hay carpeta abierta.", beginner: "The mail server answers. No message is open.", beginnerEs: "El servidor de correo responde. No hay un mensaje abierto." },
      { from: "client", to: "server", label: "Select INBOX", tone: "info", src: "49152", dst: "993", purpose: "Folder selection. Authentication is assumed and not drawn.", purposeEs: "Selección de carpeta. La autenticación se da por hecha y no se dibuja.", defender: "The secret used to authenticate is not part of this picture.", stage: "Folder", title: "Open the inbox", titleEs: "Abrir la bandeja", body: "The client selects a folder. Selecting a folder does not download every message.", bodyEs: "El cliente selecciona una carpeta. Seleccionar una carpeta no descarga todos los mensajes.", beginner: "It opens the inbox, not every letter.", beginnerEs: "Abre la bandeja, no todas las cartas." },
      { from: "server", to: "client", label: "Envelope only", tone: "ok", src: "993", dst: "49152", purpose: "An envelope summary. The body is omitted.", purposeEs: "Un resumen del sobre. Se omite el cuerpo.", defender: "The mail log can say an envelope was read. That is not the message body.", stage: "Fetch", title: "Read the envelope", titleEs: "Leer el sobre", body: "The server returns who the message is from and its subject field as a summary. The body stays on the server in this lesson.", bodyEs: "El servidor devuelve de quién es el mensaje y el asunto como resumen. El cuerpo se queda en el servidor en esta lección.", beginner: "It shows the envelope, not the letter inside.", beginnerEs: "Muestra el sobre, no la carta de dentro." },
    ],
  ),
  sql: flow(
    "sql",
    "SQL session",
    "Sesión SQL",
    "A client signs in to a database, sends one summarized statement, and receives a row count. The statement text is not reproduced.",
    "Un cliente entra en una base de datos, envía una sentencia resumida y recibe un conteo de filas. El texto de la sentencia no se reproduce.",
    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/",
    "MS-TDS — tabular data stream",
    pair("App", "api", "Database", "database"),
    [
      { from: "client", to: "server", label: "Login", tone: "info", src: "49152", dst: "1433", purpose: "Session login. No password is included.", purposeEs: "Inicio de sesión. No se incluye una contraseña.", defender: "TCP 1433 is a common SQL Server listener. Other engines use other ports.", stage: "Login", title: "Open a database session", titleEs: "Abrir una sesión de base de datos", body: "The application connects and authenticates. The secret is not in the picture.", bodyEs: "La aplicación se conecta y se autentica. El secreto no está en la imagen.", beginner: "The app signs in to the database. The password is not shown.", beginnerEs: "La aplicación entra en la base. La contraseña no se muestra." },
      { from: "client", to: "server", label: "Summarized statement", tone: "info", src: "49152", dst: "1433", purpose: "A statement represented only as a summary.", purposeEs: "Una sentencia representada solo como resumen.", defender: "Audit systems should store a summary or a hash when the full text is sensitive.", stage: "Query", title: "Ask a summarized question", titleEs: "Hacer una pregunta resumida", body: "The client sends a statement. This lesson keeps it summarized so the picture is not a query to copy.", bodyEs: "El cliente envía una sentencia. Esta lección la deja resumida para que la imagen no sea una consulta que copiar.", beginner: "It asks the database something. We do not print the question.", beginnerEs: "Le pregunta algo a la base. No imprimimos la pregunta." },
      { from: "server", to: "client", label: "One row", tone: "ok", src: "1433", dst: "49152", purpose: "A result count, not the cell values.", purposeEs: "Un conteo de resultados, no los valores de las celdas.", defender: "The audit line records that a statement returned rows. It is not the data.", stage: "Result", title: "The database answers", titleEs: "La base responde", body: "The server reports that one row matched. The cell values stay out of this lesson.", bodyEs: "El servidor informa de que una fila coincidió. Los valores de las celdas quedan fuera de esta lección.", beginner: "The database says one row matched. The actual data is not drawn.", beginnerEs: "La base dice que coincidió una fila. Los datos no se dibujan." },
    ],
  ),
  ntp: flow(
    "ntp",
    "NTP",
    "NTP",
    "A client asks a time server what time it is, takes an answer, and checks again later.",
    "Un cliente pregunta a un servidor de hora qué hora es, toma una respuesta y vuelve a comprobar más tarde.",
    "https://www.rfc-editor.org/rfc/rfc5905",
    "RFC 5905 — Network Time Protocol",
    pair("Client", "client", "Time server", "server"),
    [
      { from: "client", to: "server", label: "Time query", tone: "info", src: "123", dst: "123", purpose: "Client mode query. No other payload.", purposeEs: "Consulta en modo cliente. Sin otra carga.", defender: "UDP 123 in both directions is the usual NTP pattern.", stage: "Ask", title: "Ask the time", titleEs: "Preguntar la hora", body: "The client sends a short request to the time server.", bodyEs: "El cliente envía una petición corta al servidor de hora.", beginner: "The computer asks what time it is.", beginnerEs: "El equipo pregunta qué hora es." },
      { from: "server", to: "client", label: "Time reply", tone: "ok", src: "123", dst: "123", purpose: "Server time reply. The timestamp is illustrative.", purposeEs: "Respuesta de hora. La marca de tiempo es ilustrativa.", defender: "Many sites have no NTP log beyond the firewall allow.", stage: "Answer", title: "The server answers", titleEs: "El servidor responde", body: "The server returns its time. The client can correct its clock.", bodyEs: "El servidor devuelve su hora. El cliente puede corregir su reloj.", beginner: "The server says the time, and the client can fix its clock.", beginnerEs: "El servidor dice la hora y el cliente puede ajustar su reloj." },
      { from: "client", to: "server", label: "Later check", tone: "info", src: "123", dst: "123", purpose: "A later poll. Still only a time query.", purposeEs: "Un sondeo posterior. Sigue siendo solo una consulta de hora.", defender: "Repeated UDP 123 is normal polling, not a scan by itself.", stage: "Poll", title: "It checks again later", titleEs: "Vuelve a comprobar más tarde", body: "NTP keeps polling. A repeating UDP 123 flow is what healthy time sync looks like.", bodyEs: "NTP sigue sondeando. Un flujo UDP 123 que se repite es la sincronización sana.", beginner: "Checking the time again is normal.", beginnerEs: "Volver a comprobar la hora es normal." },
    ],
  ),
  snmp: flow(
    "snmp",
    "SNMP",
    "SNMP",
    "A management station reads one value from a device, gets a reply, and later receives a trap. The community string is not shown.",
    "Una estación de gestión lee un valor de un equipo, recibe la respuesta y más tarde una trampa. La cadena de comunidad no se muestra.",
    "https://www.rfc-editor.org/rfc/rfc3416",
    "RFC 3416 — SNMP protocol operations",
    pair("Manager", "client", "Device", "router"),
    [
      { from: "client", to: "server", label: "Get system name", tone: "info", src: "49152", dst: "161", purpose: "A read of one object. No community string.", purposeEs: "Lectura de un objeto. Sin cadena de comunidad.", defender: "UDP 161 is the query port.", stage: "Get", title: "Ask the device for one fact", titleEs: "Pedir un dato al equipo", body: "The manager requests a single value, such as the system name.", bodyEs: "La estación pide un solo valor, como el nombre del sistema.", beginner: "The management computer asks the device one question.", beginnerEs: "El equipo de gestión le hace una pregunta al dispositivo." },
      { from: "server", to: "client", label: "Response", tone: "ok", src: "161", dst: "49152", purpose: "The device returns the value. Illustrated as a name only.", purposeEs: "El equipo devuelve el valor. Se ilustra solo como un nombre.", defender: "The reply confirms the agent is reachable.", stage: "Response", title: "The device answers", titleEs: "El equipo responde", body: "The agent returns that one value. This is a normal poll.", bodyEs: "El agente devuelve ese valor. Es un sondeo normal.", beginner: "The device answers the question.", beginnerEs: "El dispositivo responde la pregunta." },
      { from: "server", to: "client", label: "Trap", tone: "warn", src: "161", dst: "162", purpose: "An unsolicited notice. The cause is not specified.", purposeEs: "Un aviso no solicitado. No se especifica la causa.", defender: "Traps are sent toward UDP 162 on the manager.", stage: "Trap", title: "The device speaks first", titleEs: "El equipo habla primero", body: "A trap is the device reporting an event without being asked. The picture does not invent which event.", bodyEs: "Una trampa es el equipo informando de un evento sin que se lo pidan. La imagen no inventa cuál.", beginner: "Sometimes the device sends a notice on its own.", beginnerEs: "A veces el dispositivo envía un aviso por su cuenta." },
    ],
  ),
  syslog: flow(
    "syslog",
    "Syslog",
    "Syslog",
    "A device sends log messages to a collector. The messages in this lesson are ordinary status, not an attack.",
    "Un equipo envía mensajes de registro a un colector. Los mensajes de esta lección son estado ordinario, no un ataque.",
    "https://www.rfc-editor.org/rfc/rfc5424",
    "RFC 5424 — The Syslog Protocol",
    pair("Router", "router", "Collector", "server"),
    [
      { from: "client", to: "server", label: "Interface up", tone: "ok", src: "514", dst: "514", purpose: "A status message. UDP 514, one way.", purposeEs: "Un mensaje de estado. UDP 514, en un sentido.", defender: "The collector only knows what the sender decided to say.", stage: "Status", title: "A device reports status", titleEs: "Un equipo informa su estado", body: "Syslog is one-way in the common UDP form. The collector does not acknowledge each line.", bodyEs: "Syslog es de un solo sentido en la forma UDP habitual. El colector no confirma cada línea.", beginner: "The device tells the collector that something ordinary happened.", beginnerEs: "El equipo le cuenta al colector que pasó algo ordinario." },
      { from: "client", to: "server", label: "Neighbor up", tone: "info", src: "514", dst: "514", purpose: "A second ordinary message.", purposeEs: "Un segundo mensaje ordinario.", defender: "Each message is a separate datagram.", stage: "Another", title: "Another ordinary message", titleEs: "Otro mensaje ordinario", body: "A second message rides the same way. There is still no reply.", bodyEs: "Un segundo mensaje viaja igual. Sigue sin haber respuesta.", beginner: "It can send another note the same way.", beginnerEs: "Puede enviar otra nota del mismo modo." },
      { from: "client", to: "server", label: "Clock stepped", tone: "info", src: "514", dst: "514", purpose: "A time-change notice. Not a login.", purposeEs: "Un aviso de cambio de hora. No es un inicio de sesión.", defender: "TLS syslog would be a different port and would hide this text on the path.", stage: "Notice", title: "The text is whatever the device emits", titleEs: "El texto es lo que el equipo emite", body: "The collector stores the message. It cannot see events the device never sent.", bodyEs: "El colector guarda el mensaje. No puede ver eventos que el equipo nunca envió.", beginner: "The log only contains what the device chose to say.", beginnerEs: "El registro solo contiene lo que el equipo decidió decir." },
    ],
  ),
  bgp: flow(
    "bgp",
    "BGP",
    "BGP",
    "Two routers open a BGP session, exchange opens, and keep the session alive. No routes are invented.",
    "Dos enrutadores abren una sesión BGP, intercambian aperturas y mantienen la sesión. No se inventan rutas.",
    "https://www.rfc-editor.org/rfc/rfc4271",
    "RFC 4271 — A Border Gateway Protocol 4",
    pair("Router A", "router", "Router B", "router"),
    [
      { from: "client", to: "server", label: "OPEN", tone: "info", src: "49152", dst: "179", purpose: "BGP OPEN. No route list.", purposeEs: "OPEN de BGP. Sin lista de rutas.", defender: "TCP 179 is the BGP listener.", stage: "Open", title: "Introduce the neighbor", titleEs: "Presentar al vecino", body: "One router opens TCP to port 179 and sends OPEN. The session is not up yet.", bodyEs: "Un enrutador abre TCP al puerto 179 y envía OPEN. La sesión aún no está lista.", beginner: "One router introduces itself.", beginnerEs: "Un enrutador se presenta." },
      { from: "server", to: "client", label: "OPEN", tone: "info", src: "179", dst: "49152", purpose: "The other router answers with its own OPEN.", purposeEs: "El otro enrutador responde con su propio OPEN.", defender: "Both sides must accept the session.", stage: "Reply", title: "The other router answers", titleEs: "El otro enrutador responde", body: "The neighbor sends its own OPEN. If the parameters fit, the session can establish.", bodyEs: "El vecino envía su propio OPEN. Si los parámetros encajan, la sesión puede establecerse.", beginner: "The neighbor introduces itself back.", beginnerEs: "El vecino se presenta también." },
      { from: "client", to: "server", label: "KEEPALIVE", tone: "ok", src: "49152", dst: "179", purpose: "A keepalive. Routes are not listed.", purposeEs: "Un keepalive. No se listan rutas.", defender: "Established is a router-log state, not a firewall verdict.", stage: "Alive", title: "The session stays up", titleEs: "La sesión sigue arriba", body: "KEEPALIVE messages mean the neighbor relationship is alive. This lesson does not draw a routing update.", bodyEs: "Los mensajes KEEPALIVE significan que la relación de vecino sigue viva. Esta lección no dibuja una actualización de rutas.", beginner: "They send small hellos so each side knows the other is still there.", beginnerEs: "Envían saludos pequeños para saber que el otro sigue ahí." },
    ],
  ),
  mqtt: flow(
    "mqtt",
    "MQTT",
    "MQTT",
    "A sensor connects to a broker over TLS, gets an acknowledgement, and publishes a status topic. No credential is shown.",
    "Un sensor se conecta a un bróker sobre TLS, recibe el acuse y publica un tema de estado. No se muestra una credencial.",
    "https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html",
    "OASIS MQTT Version 5.0",
    pair("Sensor", "container", "Broker", "cloud"),
    [
      { from: "client", to: "server", label: "CONNECT", tone: "info", src: "49152", dst: "8883", purpose: "MQTT CONNECT over TLS. No password.", purposeEs: "CONNECT de MQTT sobre TLS. Sin contraseña.", defender: "TCP 8883 is the usual TLS MQTT port.", stage: "Connect", title: "The sensor connects", titleEs: "El sensor se conecta", body: "The client tells the broker it wants a session. The secret is not in the picture.", bodyEs: "El cliente le dice al bróker que quiere una sesión. El secreto no está en la imagen.", beginner: "The sensor asks the broker for a session.", beginnerEs: "El sensor le pide una sesión al bróker." },
      { from: "server", to: "client", label: "CONNACK", tone: "ok", src: "8883", dst: "49152", purpose: "The broker accepts the connection.", purposeEs: "El bróker acepta la conexión.", defender: "Acceptance is a broker log, not a firewall log.", stage: "Accept", title: "The broker accepts", titleEs: "El bróker acepta", body: "CONNACK means the session is accepted. No message has been published yet.", bodyEs: "CONNACK significa que la sesión fue aceptada. Aún no se ha publicado un mensaje.", beginner: "The broker says the sensor may stay.", beginnerEs: "El bróker dice que el sensor puede quedarse." },
      { from: "client", to: "server", label: "PUBLISH lab/status", tone: "info", src: "49152", dst: "8883", purpose: "A status publication. The payload is the word ok.", purposeEs: "Una publicación de estado. La carga es la palabra ok.", defender: "Inside TLS, a path sensor does not see the topic.", stage: "Publish", title: "Publish a status", titleEs: "Publicar un estado", body: "The sensor publishes a status topic. Subscribers would hear it from the broker, which this lesson does not draw.", bodyEs: "El sensor publica un tema de estado. Los suscriptores lo oirían desde el bróker, que esta lección no dibuja.", beginner: "It posts a simple status. The password is not in the post.", beginnerEs: "Publica un estado simple. La contraseña no va en el mensaje." },
    ],
  ),
};

const LAN = new Set(["arp", "ipv6", "mdns", "dhcp"]);

const ROLE: Record<string, { label: string; kind: DeviceKind }> = {
  arp: { label: "LAN host", kind: "client" },
  ipv6: { label: "Neighbor", kind: "client" },
  mdns: { label: "Neighbor", kind: "client" },
  dhcp: { label: "DHCP", kind: "server" },
  dns: { label: "Resolver", kind: "dns" },
  doh: { label: "DoH", kind: "dns" },
  http: { label: "Web", kind: "server" },
  tls: { label: "Web", kind: "server" },
  quic: { label: "Web", kind: "server" },
  websocket: { label: "App", kind: "api" },
  ssh: { label: "Host", kind: "server" },
  rdp: { label: "Desktop", kind: "server" },
  winrm: { label: "Host", kind: "server" },
  kerberos: { label: "DC", kind: "directory" },
  ldap: { label: "Directory", kind: "directory" },
  smb: { label: "Files", kind: "server" },
  ftp: { label: "Files", kind: "file" },
  smtp: { label: "Mail", kind: "server" },
  imap: { label: "Mailbox", kind: "server" },
  sql: { label: "Database", kind: "database" },
  ntp: { label: "Time", kind: "server" },
  snmp: { label: "Device", kind: "router" },
  syslog: { label: "Collector", kind: "server" },
  bgp: { label: "Router B", kind: "router" },
  ipsec: { label: "Gateway", kind: "router" },
  mqtt: { label: "Broker", kind: "cloud" },
  netbios: { label: "Name owner", kind: "server" },
  icmp: { label: "Remote", kind: "server" },
  tcp: { label: "Service", kind: "server" },
};

/** App, stack, NIC, the LAN switch, then out the gateway onto the SD-WAN. */
function onFabric(scenario: Scenario, protocolId: string): Scenario {
  const lan = LAN.has(protocolId);
  const role = ROLE[protocolId] ?? { label: "Service", kind: "server" as DeviceKind };
  const dhcp = protocolId === "dhcp";
  const devices: Device[] = [
    { id: "app", label: "App", kind: "browser", ip: "this PC", x: 8, y: 62 },
    { id: "stack", label: "TCP/IP", kind: "process", ip: "kernel", x: 20, y: 62 },
    { id: "nic", label: "NIC", kind: "container", ip: "192.168.1.14", x: 32, y: 62 },
    { id: "switch", label: "Switch", kind: "server", ip: "LAN", x: 46, y: 62 },
    { id: "gateway", label: "Gateway", kind: "router", ip: "192.168.1.1", x: 60, y: 38 },
    { id: "inet", label: "Internet", kind: "cloud", ip: "WAN 1", x: 78, y: 18 },
    { id: "mpls", label: "MPLS", kind: "router", ip: "WAN 2", x: 78, y: 70 },
    { id: "hub", label: "Hub", kind: "firewall", ip: "10.255.0.1", x: 92, y: 18 },
    { id: "service", label: role.label, kind: role.kind, ip: "10.8.0.20", x: 92, y: 70 },
  ];
  if (lan && !dhcp) {
    devices.push({ id: "lan", label: role.label, kind: role.kind, ip: "192.168.1.20", x: 46, y: 24 });
  }
  const source = [...scenario.devices].sort((a, b) => a.x - b.x || a.y - b.y)[0]?.id ?? scenario.packets[0]?.from;
  const far = lan ? (dhcp ? "gateway" : "lan") : "service";
  const place = (id: string) => (id === source ? "app" : far);
  const packets = scenario.packets.map((packet) => {
    let from = place(packet.from);
    let to = place(packet.to);
    if (from === to) {
      if (from === "app") to = dhcp ? "gateway" : lan ? "lan" : "gateway";
      else {
        from = "hub";
        to = "service";
      }
    }
    return { ...packet, from, to };
  });
  const ids = new Set(devices.map((device) => device.id));
  const links: [string, string][] = [
    ["app", "stack"],
    ["stack", "nic"],
    ["nic", "switch"],
    ["switch", "gateway"],
    ["gateway", "inet"],
    ["gateway", "mpls"],
    ["inet", "hub"],
    ["mpls", "hub"],
    ["hub", "service"],
  ];
  if (lan && !dhcp) links.push(["switch", "lan"]);
  return {
    ...scenario,
    devices,
    links,
    packets,
    beats: scenario.beats.map((beat) => (beat.focus && !ids.has(beat.focus) ? { ...beat, focus: undefined } : beat)),
    limits: lan
      ? "The packet starts in the app, crosses TCP/IP and the NIC, then stays on the internal switch. It does not leave the gateway. Teaching route, not a capture."
      : "The packet starts in the app, crosses TCP/IP and the NIC, crosses the internal switch, and leaves through the gateway onto Internet or MPLS. Teaching route, not a capture.",
    limitsEs: lan
      ? "El paquete nace en la app, cruza TCP/IP y la NIC, y se queda en el switch interno. No sale por la puerta de enlace. Ruta didáctica, no una captura."
      : "El paquete nace en la app, cruza TCP/IP y la NIC, pasa el switch interno y sale por la puerta de enlace hacia Internet o MPLS. Ruta didáctica, no una captura.",
  };
}

export function protocolScenario(id: string): Scenario | null {
  const entry = PROTOCOLS.find((item) => item.id === id);
  if (!entry) return null;
  const raw = entry.scenarioId ? getScenario(entry.scenarioId) : EXTRA[entry.id];
  if (!raw) return null;
  return onFabric(raw, entry.id);
}

export function assertAtlas(): string[] {
  const errors: string[] = [];
  const ids = new Set<string>();
  for (const entry of PROTOCOLS) {
    if (ids.has(entry.id)) errors.push(`duplicate ${entry.id}`);
    ids.add(entry.id);
    if (!protocolScenario(entry.id)) errors.push(`missing picture ${entry.id}`);
    if (!entry.landings.some((landing) => landing.present)) errors.push(`no log ${entry.id}`);
    for (const landing of entry.landings) {
      if (!LOG_IDS.has(landing.log)) errors.push(`bad log ${entry.id}`);
      if (/password\s*=|%0a|exploit/i.test(landing.line + landing.sees)) errors.push(`unsafe line ${entry.id}`);
    }
  }
  for (const source of LOG_SOURCES) {
    if (!protocolsForLog(source.id).length) errors.push(`empty log ${source.id}`);
  }
  return errors;
}
