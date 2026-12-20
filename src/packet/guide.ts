import type { Beat, Scenario } from "./types.ts";

type Check = [question: string, questionEs: string, answer: string, answerEs: string];

const checks: Record<string, Check> = {
  heartbleed: ["Does a large encrypted reply prove a leak?", "¿Una respuesta cifrada grande demuestra una fuga?", "No. Size is a clue. You need evidence of what the server actually returned, such as a decoded reply or endpoint diagnostics.", "No. El tamaño es una pista. Necesitas saber qué devolvió el servidor mediante una respuesta descifrada o diagnósticos del equipo."],
  tcp: ["Why is there a third message?", "¿Por qué hay un tercer mensaje?", "The server has acknowledged the client’s starting number. The final ACK tells the server that the client also received its starting number.", "El servidor ya confirmó el número inicial del cliente. El ACK final confirma que el cliente también recibió el del servidor."],
  dns: ["Does a DNS answer mean a page opened?", "¿Una respuesta DNS indica que se abrió una página?", "No. The resolver returned an address. Look for a later connection and an HTTP exchange before drawing that conclusion.", "No. El resolvedor devolvió una dirección. Busca una conexión posterior y un intercambio HTTP antes de llegar a esa conclusión."],
  http: ["Can a working connection return a 404?", "¿Una conexión que funciona puede devolver un 404?", "Yes. The server received the request and sent an HTTP response saying it could not find the resource.", "Sí. El servidor recibió la solicitud y respondió por HTTP que no encontró el recurso."],
  tls: ["What can a passive observer still measure?", "¿Qué puede medir un observador pasivo?", "Record sizes, timing and endpoint addresses remain useful. Reading the protected request requires access to plaintext.", "Se pueden medir tamaños, tiempos y direcciones. Para leer la solicitud protegida hace falta acceso al texto descifrado."],
  ssh: ["Whose identity does the host key help verify?", "¿Qué identidad ayuda a verificar la clave del host?", "The server’s, when checked against a trusted key. The user still needs to authenticate separately.", "La del servidor, al compararla con una clave de confianza. El usuario aún debe autenticarse por separado."],
  kerberos: ["Which ticket goes to the application?", "¿Qué ticket recibe la aplicación?", "The service ticket. The client uses its ticket-granting ticket with the ticket service to obtain it.", "El ticket de servicio. El cliente lo obtiene al presentar su ticket inicial al servicio de concesión de tickets."],
  log4shell: ["Does an outbound lookup prove code ran?", "¿Una consulta saliente demuestra que se ejecutó código?", "No. Identify the process behind the connection and check endpoint activity at the same time. A lookup alone establishes very little.", "No. Identifica el proceso que abrió la conexión y revisa la actividad simultánea del equipo. Una consulta aislada dice muy poco."],
  eternalblue: ["Does an SMB connection prove compromise?", "¿Una conexión SMB demuestra una intrusión?", "No. Check which protocol version was negotiated, the host’s patch history and independent evidence of activity on that host.", "No. Comprueba la versión negociada del protocolo, el historial de parches y la actividad registrada en el equipo."],
};

export function checkpoint(scenario: Scenario, es: boolean) {
  const check = checks[scenario.id.replace(/^fabric-/, "")] ?? [
    "How would you verify this lesson on a real system?", "¿Cómo comprobarías esta lección en un sistema real?",
    scenario.animationMode === "information" || scenario.animationMode === "conceptual"
      ? "Check the advisory against the installed product, version and configuration. A matching description cannot establish that an incident occurred."
      : "Match the time and endpoints to an independent log. Check the receiving system for the result before inferring success from a request.",
    scenario.animationMode === "information" || scenario.animationMode === "conceptual"
      ? "Compara el aviso con el producto, la versión y la configuración. Una descripción coincidente no demuestra un incidente."
      : "Compara la hora y los equipos con un registro independiente. Verifica el resultado en el receptor antes de deducir que la solicitud tuvo éxito."
  ];
  return { question: check[es ? 1 : 0], answer: check[es ? 3 : 2] };
}

export function evidencePrompt(beat: Beat, es: boolean) {
  const note = es ? beat.diagram?.noteEs : beat.diagram?.note;
  if (note && !(es ? beat.bodyEs : beat.body).includes(note)) return note;
  const prompts: [RegExp, string, string][] = [
    [/^SYN$/, "A SYN consumes one sequence number. Look for an acknowledgment one higher in the reverse direction.", "El SYN consume un número de secuencia. Busca una confirmación una unidad mayor en sentido inverso."],
    [/SYN-ACK|Established/, "Track the two sequence spaces separately. Each acknowledgment names the next byte expected from the other side.", "Sigue las dos secuencias por separado. Cada confirmación indica el siguiente byte esperado del otro extremo."],
    [/query|answer/i, "Match the transaction ID and question across both directions. The answer may come from cache.", "Compara el identificador y la pregunta en ambos sentidos. La respuesta puede venir de la caché."],
    [/^request$|^response$/i, "Correlate the method and path with the response status on the same HTTP exchange.", "Relaciona el método y la ruta con el estado de respuesta del mismo intercambio HTTP."],
    [/hello|encrypted|key exchange|authenticated transport/i, "Separate negotiation from identity verification. Check the endpoint’s trust decision before assuming authentication succeeded.", "Distingue la negociación de la verificación de identidad. Comprueba si el equipo aceptó la identidad presentada."],
    [/AS exchange|TGS exchange|^Service$/, "Correlate the client principal, requested service and time. Ticket issuance alone cannot confirm use.", "Relaciona el cliente, el servicio solicitado y la hora. Emitir un ticket no confirma que se usó."],
    [/patched|corrected|remediation|fix/i, "Compare the running build and effective configuration with the vendor’s fixed versions.", "Compara la versión en ejecución y la configuración activa con las correcciones del proveedor."],
    [/impact|outcome|disclosure|defender/i, "What independent host or application record would distinguish an attempted action from a completed one?", "¿Qué registro independiente del equipo o aplicación distinguiría un intento de una acción completada?"],
    [/environment|context|overview/i, "Identify which component processes the input and what permissions it has before assessing impact.", "Identifica qué componente procesa los datos y qué permisos tiene antes de evaluar el impacto."],
    [/lookup|trust boundary/i, "Correlate resolver events with the originating process. Shared resolver traffic can mask the original client.", "Relaciona las consultas con el proceso de origen. Un resolvedor compartido puede ocultar el cliente original."],
  ];
  const row = prompts.find(([pattern]) => pattern.test(beat.stage));
  if (row) return es ? row[2] : row[1];
  return es ? "Para verificar «" + beat.titleEs + "», distingue lo que registra el emisor de lo que solo puede confirmar el receptor." : "To verify “" + beat.title + "”, separate what the sender records from what only the receiver can confirm.";
}
