import { useMemo, useState } from "react";
import { incidentExample } from "../../packet/telemetry";
import { filterSoc, SOC_SENSORS, socCsv, socJson, socTimeline, type SocSensor } from "../../packet/soc";
import { flightColor, indexScene } from "../../packet/scene";
import type { PacketSpec, Scenario } from "../../packet/types";
import type { SyntheticEvent } from "../../packet/telemetry";

export function SequenceView({
  scenario,
  time,
  es,
  selectedId,
  onSelect,
  onSeek,
}: {
  scenario: Scenario;
  time: number;
  es: boolean;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onSeek: (time: number) => void;
}) {
  const index = indexScene(scenario);
  return (
    <div className="ps-seq" role="list">
      {scenario.beats.map((beat, beatAt) => {
        const end = scenario.beats[beatAt + 1]?.t ?? scenario.duration;
        const packets = scenario.packets.filter((packet) => packet.start >= beat.t && packet.start < end);
        const local = packets.length === 0 || beat.overlay === "patched" || beat.overlay === "memory-leak" || beat.overlay === "memory-ok";
        const active = time >= beat.t && time < end;
        return (
          <div key={`${beat.stage}-${beat.t}`} className={"ps-seq-row" + (active ? " on" : "")} role="listitem">
            <button type="button" className="ps-seq-time" onClick={() => onSeek(beat.t)}>
              {beat.t.toFixed(1)}s
            </button>
            <div className="ps-seq-body">
              <strong>{es ? beat.titleEs : beat.title}</strong>
              {local && (
                <span className="ps-local">
                  {es ? "Evento local" : "Local event"}
                  {beat.overlay === "patched" ? (es ? " · descarte en el proceso" : " · discarded in-process") : ""}
                </span>
              )}
              {packets.map((packet) => {
                const dest = index.byId.get(packet.to);
                const color = flightColor(packet, dest?.kind);

                return (
                  <button
                    key={packet.id}
                    type="button"
                    className={"ps-seq-packet" + (selectedId === packet.id ? " on" : "")}
                    onClick={() => {
                      onSelect(packet.id);
                      onSeek(packet.start);
                    }}
                  >
                    <span>{packet.from}</span>
                    <span style={{ color }}>→</span>
                    <span>{packet.to}</span>
                    <span style={{ color }}>{packet.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function InspectorView({
  scenario,
  packet,
  es,
  advanced,
  onSelect,
  onSeek,
}: {
  onSelect: (id: string) => void;
  onSeek: (t: number) => void;
  scenario: Scenario;
  packet: PacketSpec | null;
  es: boolean;
  advanced: boolean;
}) {
  const picker = scenario.packets.length > 0 && <label className="ps-event-picker">
    {es ? "Evento" : "Event"}
    <select value={packet?.id ?? ""} onChange={event => {
      const choice = scenario.packets.find(p => p.id === event.target.value);
      if (choice) { onSelect(choice.id); onSeek(choice.start); }
    }}>
      <option value="" disabled>{es ? "Elegir evento" : "Choose an event"}</option>
      {scenario.packets.map(p => <option key={p.id} value={p.id}>{p.start.toFixed(1)}s · {p.label}</option>)}
    </select>
  </label>;
  if (!packet && picker) return <div className="ps-pad">{picker}</div>;
  if (!packet) {
    return <p className="ps-pad ps-muted">{es ? "Elige un evento en movimiento para inspeccionarlo." : "Select a moving event to inspect it."}</p>;
  }
  const index = indexScene(scenario);
  const from = index.byId.get(packet.from);
  const to = index.byId.get(packet.to);
  return (
    <div className="ps-pad">
      {picker}
      <div className="ps-ends">
        <Endpoint label={es ? "Emisor" : "Sender"} name={from?.label ?? packet.from} kind={from?.kind ?? "client"} />
        <Endpoint label={es ? "Receptor" : "Receiver"} name={to?.label ?? packet.to} kind={to?.kind ?? "server"} />
      </div>
      <h2>{packet.label}</h2>
      <Field k="Protocol" v={packet.protocol} />
      {(packet.protocol === "Conceptual" || packet.protocol === "Internal") && (
        <p className="ps-muted">{es ? "Evento conceptual. No es tráfico de red." : "Conceptual event. Not network traffic."}</p>
      )}
      <Field k={es ? "Puertos" : "Ports"} v={`${packet.srcPort} → ${packet.dstPort}`} />
      <Field k={es ? "Longitud" : "Length"} v={packet.length} />
      {packet.flags && <Field k="Flags" v={packet.flags} />}
      <Field k={es ? "Ruta" : "Path"} v={`${packet.from} → ${packet.to}`} />
      <p>{es ? packet.purposeEs : packet.purpose}</p>
      <p className="ps-muted">{es ? "Observación pasiva, sintética. No es una captura." : "Passive observation, synthetic. Not a capture."}</p>
      <p className="ps-muted">{packet.defender}</p>
      {advanced && (
        <div>
          {packet.layers.map((layer) => (
            <div key={layer.name}>
              <p className="ps-mint">{layer.name}</p>
              {layer.rows.map(([key, value]) => (
                <Field key={key} k={key} v={value} />
              ))}
            </div>
          ))}
          <p className="ps-mono">{packet.hex}</p>
        </div>
      )}
    </div>
  );
}

function Endpoint({ label, name, kind }: { label: string; name: string; kind: string }) {
  return (
    <div>
      <span className="ps-kicker">{label}</span>
      <strong>{name}</strong>
      <span className="ps-muted">{kind}</span>
    </div>
  );
}

function Field({ k, v }: { k: string; v: string }) {
  return (
    <div className="ps-field">
      <span>{k}</span>
      <b>{v}</b>
    </div>
  );
}

function roleLabel(role: string, es: boolean): string {
  if (role === "suspicious") return es ? "Actividad sospechosa" : "Suspicious activity";
  if (role === "impact") return es ? "Posible impacto" : "Possible impact";
  if (role === "scenario-evidence") return es ? "Confirmado en el escenario ficticio" : "Confirmed in this fictional scenario";
  return es ? "Investigación defensiva" : "Defensive investigation";
}

function downloadText(name: string, body: string, type: string) {
  const url = URL.createObjectURL(new Blob([body], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function SocBoard({ scenario, es, time, revealAll }: { scenario: Scenario; es: boolean; time: number; revealAll: boolean }) {
  const [sensor, setSensor] = useState<SocSensor | "all">("all");
  const [query, setQuery] = useState("");
  const [copied, setCopied] = useState(false);
  const records = useMemo(() => socTimeline(scenario) ?? [], [scenario]);
  const visible = filterSoc(records, { sensor, query, time, revealAll });
  if (records.length === 0) return null;
  return (
    <div className="ps-soc">
      <h2>{es ? "Mesa SOC de entrenamiento" : "SOC training desk"}</h2>
      <p>
        {es
          ? "Ejemplos sintéticos alineados con la línea de tiempo. No son capturas ni una determinación real."
          : "Synthetic examples aligned to the timeline. Not captures and not a real determination."}
      </p>
      <div className="ps-soc-tools">
        <select aria-label={es ? "Filtrar sensor" : "Filter sensor"} value={sensor} onChange={(event) => setSensor(event.target.value as SocSensor | "all")}>
          <option value="all">{es ? "Todos los sensores" : "All sensors"}</option>
          {SOC_SENSORS.map((id) => (
            <option key={id} value={id}>{id}</option>
          ))}
        </select>
        <input
          aria-label={es ? "Filtrar registros simulados" : "Filter simulated logs"}
          value={query}
          placeholder={es ? "Filtrar" : "Filter"}
          onChange={(event) => setQuery(event.target.value)}
        />
        <button
          type="button"
          onClick={() => {
            const text = visible.map((row) => `${row.t.toFixed(1)} ${row.sensor} ${row.fields}`).join("\n");
            void navigator.clipboard?.writeText(text).then(() => setCopied(true)).catch(() => setCopied(false));
          }}
        >
          {copied ? (es ? "Copiado" : "Copied") : (es ? "Copiar visibles" : "Copy visible")}
        </button>
        <button type="button" onClick={() => downloadText("packet-studio-simulated-logs.json", socJson(visible), "application/json")}>JSON</button>
        <button type="button" onClick={() => downloadText("packet-studio-simulated-logs.csv", socCsv(visible), "text/csv")}>CSV</button>
      </div>
      {visible.length === 0 && (
        <p className="ps-muted">
          {es ? "Ningún registro simulado coincide. Prueba otro sensor o muestra todos." : "No simulated records match. Try another sensor, or show all logs."}
        </p>
      )}
      {visible.map((row) => (
        <div key={row.id} className="ps-soc-row">
          <div className="ps-role" data-role={row.role}>
            <span className="ps-mono">{row.t.toFixed(1)}s</span> · {row.sensor} · {roleLabel(row.role, es)}
          </div>
          <p>{es ? row.summaryEs : row.summary}</p>
          <pre className="ps-soc-line">{row.fields}</pre>
        </div>
      ))}
    </div>
  );
}

function IncidentLogs({ scenario, es, time, onSeek }: { scenario: Scenario; es: boolean; time: number; onSeek: (t: number) => void }) {
  const [all, setAll] = useState(false);
  const example = incidentExample(scenario);
  if (!example) {
    if (!/CVE-\d{4}-\d+/i.test(scenario.id + " " + scenario.title)) return null;
    return (
      <section className="ps-incident">
        <strong>{es ? "Sin ejemplo de explotación para este CVE" : "No exploitation example for this CVE yet"}</strong>
        <p>{es ? "Compara los registros del servicio afectado con la auditoría del sistema. Busca un efecto inesperado en el mismo equipo y periodo."
          : "Compare affected service logs with system audit events. Look for an unexpected outcome on the same host in the same time window."}</p>
      </section>
    );
  }
  return (
    <section className="ps-incident" data-testid="incident">
      <div className="ps-log-head">
        <div>
          <span className="ps-kicker">{es ? "Simulación" : "Simulated logs"} · {example.id}</span>
          <h2>{example.exact ? (es ? "Posible explotación" : "Possible exploitation")
            : (es ? "Ejemplo de esta clase de fallo" : "Vulnerability class example")}</h2>
        </div>
        <button type="button" aria-pressed={all} onClick={() => setAll(!all)}>
          {all ? (es ? "Seguir reproducción" : "Follow playback") : (es ? "Ver todo" : "Show all logs")}
        </button>
      </div>
      <p>{es ? "Datos ficticios en UTC. Elige una hora para avanzar. El identificador conecta los dos eventos del laboratorio."
        : "Fictional UTC records. Select a time to jump there. The trace ID connects the two lab events."}</p>
      {example.lines.map((line, i) => {
        const t = example.times[i];
        const reached = time >= t;
        return <div className={"ps-evidence " + (reached ? "reached" : "")} key={line}>
          <button type="button" onClick={() => onSeek(t)}>
            <span>{t.toFixed(1)}s</span>
            {i === 0 ? (es ? "Actividad sospechosa" : "Suspicious activity")
              : (es ? "Posible impacto" : "Possible impact")}
            <small>{reached ? "✓" : "↗"}</small>
          </button>
          {(all || reached) && <code>{line}</code>}
        </div>;
      })}
      {(all || time >= example.times[1]) && <p><strong>{es ? "Qué verificar" : "What to verify"}</strong> · {es ? example.es : example.en}</p>}
      {example.supplemental.some(row => all || time >= row.t) && <div>
        <h2>{es ? "Fuentes relacionadas" : "Related sensor records"}</h2>
        <p>{es ? "Campos simulados. Un evento aislado no confirma el CVE." : "Selected simulated fields. No single event proves exploitation of this CVE."}</p>
        {example.supplemental.filter(row => all || time >= row.t).map(row => <div key={row.name}>
          <strong>{row.name} · {row.t.toFixed(1)}s</strong><code>{row.fields}</code>
        </div>)}
      </div>}
      <SocBoard scenario={scenario} es={es} time={time} revealAll={all} />
    </section>
  );
}

export function AnalystView({
  events,
  time,
  es,
  scenario,
  onSeek,
}: {
  events: SyntheticEvent[];
  time: number;
  es: boolean;
  scenario: Scenario;
  onSeek: (time: number) => void;
}) {
  const active = [...events].reverse().find((event) => event.t <= time) ?? null;
  const points = scenario.devices.filter((device) => device.kind === "firewall" || device.kind === "router" || device.kind === "dns");
  return (
    <div className="ps-pad">
      <IncidentLogs key={scenario.id} scenario={scenario} es={es} time={time} onSeek={onSeek} />
      <p className="ps-kicker">{es ? "Telemetría sintética" : "Synthetic telemetry"}</p>
      <p className="ps-muted">
        {es
          ? "Estas líneas se generan de la lección. No son registros de un sensor ni indicadores reales."
          : "These lines are generated from the lesson. They are not sensor logs and not real-world indicators."}
      </p>
      {points.length > 0 && (
        <p className="ps-muted">
          {es ? "Puntos de observación: " : "Observation points: "}
          {points.map((device) => device.label).join(", ")}
        </p>
      )}
      <div className="ps-log">
        {events.length === 0 && (
          <p className="ps-muted">{es ? "Esta lección no incluye eventos de red. No hay cronología de paquetes." : "This lesson has no network events. No packet timeline is available."}</p>
        )}
        {events.map((event) => (
          <button
            key={event.id}
            type="button"
            className={"ps-log-row" + (active?.id === event.id ? " on" : "")}
            onClick={() => onSeek(event.t)}
          >
            <span className="ps-mono">{event.t.toFixed(1)}s</span>
            <span>{es ? event.titleEs : event.title}</span>
            <span className="ps-muted">{es ? event.detailEs : event.detail}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
