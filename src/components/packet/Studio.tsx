import { useEffect, useMemo, useRef, useState } from "react";
import { conceptualScenario, classifyWeakness, informationOnlyScenario } from "../../packet/classify";
import { explanation } from "../../packet/levels";
import { createLookupGate } from "../../packet/lookup-gate";
import { lookupCve } from "../../packet/nvd";
import { getScenario, SCENARIOS } from "../../packet/scenarios";
import { LABELS, resolveQuery, type Resolve } from "../../packet/search";
import { classFromPhrase, classOverview } from "../../packet/templates";
import { syntheticEvents } from "../../packet/telemetry";
import { activeBeat, beatIndex, progressOf, stageNames } from "../../packet/timeline";
import type { CveRecord, Scenario } from "../../packet/types";
import { Topology } from "./Topology";
import { RecordClip } from "./RecordClip";

type Level = "beginner" | "intermediate" | "advanced";
type Lang = "en" | "es";
type View = "network" | "sequence" | "internal";

const SPEEDS = [0.25, 0.5, 1, 2, 4];

function pictureLimits(scenario: Scenario, es: boolean): string {
  if (es && scenario.limitsEs) return scenario.limitsEs;
  if (!es && scenario.limits) return scenario.limits;
  if (scenario.confidence === "reviewed") {
    return es
      ? "Lección revisada a partir de los documentos citados. Los campos sintéticos no son una captura."
      : "Reviewed from the cited documents. Synthetic fields are not a packet capture.";
  }
  return es
    ? "Esta imagen no reconstruye el tráfico de un CVE concreto."
    : "This picture is not a reconstruction of one CVE’s traffic.";
}

export function Studio() {
  const [query, setQuery] = useState("");
  const [scenario, setScenario] = useState<Scenario>(SCENARIOS.heartbleed!);
  const [notice, setNotice] = useState<Resolve | null>(null);
  const [record, setRecord] = useState<CveRecord | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [time, setTime] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [view, setView] = useState<View>("network");
  const [level, setLevel] = useState<Level>("intermediate");
  const [lang, setLang] = useState<Lang>("en");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loop, setLoop] = useState(false);
  const [clean, setClean] = useState(false);
  const gate = useRef(createLookupGate());

  useEffect(() => {
    if (!playing) return;
    let frame = 0;
    let last = performance.now();
    const tick = (now: number) => {
      const delta = ((now - last) / 1000) * speed;
      last = now;
      setTime((current) => {
        const next = current + delta;
        if (next >= scenario.duration) {
          if (loop) return 0;
          setPlaying(false);
          return scenario.duration;
        }
        return next;
      });
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [playing, speed, scenario.duration, loop]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA")) return;
      if (event.code === "Space") {
        event.preventDefault();
        setPlaying((value) => !value);
      } else if (event.key === "ArrowRight") {
        setTime((value) => Math.min(scenario.duration, value + 2));
      } else if (event.key === "ArrowLeft") {
        setTime((value) => Math.max(0, value - 2));
      } else if (event.key === "l" || event.key === "L") {
        setLoop((value) => !value);
      } else if (event.key === "h" || event.key === "H") {
        setClean((value) => !value);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [scenario.duration]);

  const beat = activeBeat(scenario.beats, time);
  const stages = stageNames(scenario);
  const selected = scenario.packets.find((packet) => packet.id === selectedId) ?? null;
  const es = lang === "es";

  const openScenario = (next: Scenario) => {
    gate.current.start();
    setScenario(next);
    setNotice(null);
    setRecord(null);
    setLookupError(null);
    setTime(0);
    setPlaying(false);
    setSelectedId(null);
    setView("network");
  };

  const applyResolve = async (raw: string) => {
    const result = resolveQuery(raw);
    if (result.kind === "scenario") {
      const found = getScenario(result.id);
      if (found) openScenario(found);
      return;
    }
    if (result.kind === "unsupported") {
      const classId = classFromPhrase(raw);
      if (classId) {
        openScenario(classOverview(classId));
        return;
      }
    }
    setPlaying(false);
    setNotice(result);
    setRecord(null);
    setLookupError(null);
    if (result.kind !== "cve-library-miss") return;
    const token = gate.current.start();
    setLoading(true);
    try {
      const looked = await lookupCve({ data: { cveId: result.cveId } });
      if (!gate.current.isCurrent(token)) return;
      if (!looked.ok) {
        setLookupError(looked.error);
        return;
      }
      setRecord(looked.record);
      const weakness = classifyWeakness(looked.record.cwes, looked.record.description);
      const next = weakness
        ? conceptualScenario(looked.record, weakness)
        : informationOnlyScenario(looked.record);
      setScenario(next);
      setTime(0);
      setPlaying(false);
      setSelectedId(null);
      setView("network");
    } catch {
      if (!gate.current.isCurrent(token)) return;
      setLookupError("Lookup failed. Library lessons still work offline.");
    } finally {
      if (gate.current.isCurrent(token)) setLoading(false);
    }
  };

  const body = useMemo(() => (beat ? explanation(beat, level, es) : ""), [beat, level, es]);
  const events = useMemo(() => syntheticEvents(scenario), [scenario]);
  const activeEvent = [...events].reverse().find((event) => event.t <= time) ?? null;

  const seekStage = (stage: string) => {
    const found = scenario.beats.find((item) => item.stage === stage);
    if (!found) return;
    setTime(found.t);
    setPlaying(false);
  };

  const stepBeat = (direction: -1 | 1) => {
    const index = beatIndex(scenario, time);
    const next = scenario.beats[index + direction];
    if (!next) return;
    setTime(next.t);
    setPlaying(false);
  };

  return (
    <div className="relative flex h-dvh flex-col overflow-hidden bg-bg text-fg">
      <header className={(clean ? "hidden " : "flex ") + "flex-wrap items-center gap-3 border-b border-line px-4 py-3"}>
        <div className="min-w-36">
          <p className="font-mono text-xs tracking-widest text-primary">PACKET STUDIO</p>
          <p className="text-sm text-muted">0.9.3 · educational</p>
        </div>
        <form
          className="flex min-w-0 flex-1 gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            void applyResolve(query);
          }}
        >
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={es ? "CVE, protocolo o nombre" : "CVE, protocol, or name"}
            className="min-w-0 flex-1 rounded-lg border border-line bg-surface px-3 py-2 text-sm text-fg outline-none focus:border-primary"
            aria-label="Search"
          />
          <button type="submit" className="rounded-lg bg-primary px-3 py-2 text-sm font-medium text-primary-fg">
            {es ? "Ver" : "Show"}
          </button>
        </form>
        <div className="flex gap-2">
          <select
            value={lang}
            onChange={(event) => setLang(event.target.value as Lang)}
            className="rounded-lg border border-line bg-surface px-2 py-2 text-sm"
            aria-label="Language"
          >
            <option value="en">English</option>
            <option value="es">Español</option>
          </select>
          <select
            value={level}
            onChange={(event) => setLevel(event.target.value as Level)}
            className="rounded-lg border border-line bg-surface px-2 py-2 text-sm"
            aria-label="Detail"
          >
            <option value="beginner">{es ? "Inicial" : "Beginner"}</option>
            <option value="intermediate">{es ? "Medio" : "Intermediate"}</option>
            <option value="advanced">{es ? "Avanzado" : "Advanced"}</option>
          </select>
        </div>
      </header>

      {notice && notice.kind !== "scenario" && !clean && (
        <SearchNotice
          notice={notice}
          loading={loading}
          error={lookupError}
          record={record}
          onPick={(id) => {
            const found = getScenario(id);
            if (found) {
              setQuery(LABELS[id] ?? id);
              openScenario(found);
            }
          }}
        />
      )}

      <div className={(clean ? "hidden " : "flex ") + "max-h-12 flex-nowrap gap-2 overflow-x-auto border-b border-line px-4 py-2"}>
        {stages.map((stage) => (
          <button
            key={stage}
            type="button"
            onClick={() => seekStage(stage)}
            className={
              "shrink-0 rounded-md px-2 py-1 text-xs " +
              (beat?.stage === stage ? "bg-primary text-primary-fg" : "bg-surface text-muted")
            }
          >
            {stage}
          </button>
        ))}
        <span
          className={
            "ml-auto shrink-0 self-center rounded-md border px-2 py-1 text-xs " +
            (scenario.confidence === "reviewed"
              ? "border-primary text-primary"
              : scenario.confidence === "generated"
                ? "border-info text-info"
                : scenario.confidence === "conceptual"
                  ? "border-warning text-warning"
                  : "border-line text-muted")
          }
        >
          {scenario.confidence === "reviewed"
            ? es
              ? "Verificado"
              : "Verified"
            : scenario.confidence === "generated"
              ? es
                ? "Con fuentes"
                : "Source-supported"
              : scenario.confidence === "conceptual"
                ? es
                  ? "Conceptual"
                  : "Conceptual"
                : es
                  ? "Solo información"
                  : "Information only"}
        </span>
      </div>

      <div className={clean ? "min-h-0 flex-1" : "grid min-h-0 flex-1 grid-cols-1 overflow-y-auto lg:grid-cols-[minmax(0,7fr)_minmax(280px,3fr)] lg:overflow-hidden"}>
        <section className={clean ? "h-full min-h-0" : "relative min-h-0 border-b border-line lg:border-r lg:border-b-0"}>
          <div className={(clean ? "hidden " : "flex ") + "items-center justify-between px-4 py-2"}>
            <h1 className="text-sm font-medium">{es ? scenario.titleEs : scenario.title}</h1>
            <div className="flex gap-1">
              {(
                [
                  ["network", es ? "Red" : "Network"],
                  ["sequence", es ? "Secuencia" : "Sequence"],
                  ["internal", es ? "Interno" : "Internal"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setView(id)}
                  className={
                    "rounded-md px-2 py-1 text-xs " + (view === id ? "bg-surface-2 text-fg" : "text-muted")
                  }
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div className={clean ? "h-full min-h-[280px]" : "h-[46vh] min-h-[280px] lg:h-[calc(100%-40px)] lg:min-h-0"}>
            {view === "network" && (
              <Topology
                scenario={scenario}
                time={time}
                overlay={beat?.overlay ?? "none"}
                diagram={beat?.diagram}
                focus={beat?.focus}
                caption={beat ? (es ? beat.titleEs : beat.title) : undefined}
                es={es}
                selectedId={selectedId}
                onSelect={setSelectedId}
              />
            )}
            {view === "sequence" && <Sequence scenario={scenario} time={time} onSelect={setSelectedId} />}
            {view === "internal" && (
              <div className="grid h-full gap-3 p-4 lg:grid-cols-[1.2fr_1fr]">
                <Topology
                  scenario={scenario}
                  time={time}
                  overlay={beat?.overlay ?? "none"}
                  diagram={beat?.diagram}
                  focus={beat?.focus}
                  caption={beat ? (es ? beat.titleEs : beat.title) : undefined}
                  es={es}
                  selectedId={selectedId}
                  onSelect={setSelectedId}
                />
                <p className="text-sm leading-relaxed text-muted">{body}</p>
              </div>
            )}
          </div>
        </section>

        <aside className={(clean ? "hidden " : "flex ") + "min-h-0 flex-col gap-4 overflow-y-auto p-4"}>
          <p className="text-sm leading-relaxed text-muted">{es ? scenario.summaryEs : scenario.summary}</p>
          <details className="text-xs text-muted">
            <summary className="cursor-pointer text-fg">{es ? "Por qué esta imagen" : "Why this picture"}</summary>
            <p className="mt-2 leading-relaxed">{pictureLimits(scenario, es)}</p>
          </details>
          <div>
            <h2 className="text-xs tracking-wide text-primary">{beat ? (es ? beat.titleEs : beat.title) : ""}</h2>
            <p className="mt-1 text-sm leading-relaxed text-fg">{body}</p>
          </div>
          <Inspector packet={selected} es={es} advanced={level === "advanced"} />
          <div className="rounded-xl border border-line bg-surface p-3">
            <h2 className="text-xs tracking-wide text-primary">{es ? "Notas del defensor — sintéticas" : "Defender notes — synthetic"}</h2>
            <p className="mt-1 text-xs leading-relaxed text-muted">
              {es
                ? "Estas líneas se generan de la lección. No son registros de un sensor ni indicadores reales."
                : "These lines are generated from the lesson. They are not sensor logs and not real-world indicators."}
            </p>
            <p className="mt-2 text-xs leading-relaxed text-fg">
              {es ? "Qué puede ver un defensor: " : "What a defender can see: "}
              {activeEvent ? (es ? activeEvent.detailEs : activeEvent.detail) : es ? "Todavía no hay un evento." : "No event yet."}
            </p>
            <p className="mt-1 text-xs leading-relaxed text-muted">
              {es
                ? "Qué queda oculto: el contenido que la lección no reconstruye, y la intención de quien envía el mensaje."
                : "What stays hidden: contents the lesson does not reconstruct, and the sender’s intent."}
            </p>
            <ul className="mt-2 max-h-36 space-y-1 overflow-y-auto">
              {events.map((event) => (
                <li key={event.id}>
                  <button
                    type="button"
                    className={"text-left text-xs " + (activeEvent?.id === event.id ? "text-primary" : "text-muted")}
                    onClick={() => {
                      setTime(event.t);
                      setPlaying(false);
                    }}
                  >
                    {event.t.toFixed(1)}s · {es ? event.titleEs : event.title}
                  </button>
                </li>
              ))}
            </ul>
          </div>
          <ul className="space-y-1 text-xs text-muted">
            {scenario.citations.map((citation) => (
              <li key={citation.href}>
                <a className="underline decoration-line underline-offset-2" href={citation.href} target="_blank" rel="noreferrer">
                  {citation.label}
                </a>
              </li>
            ))}
          </ul>
        </aside>
      </div>

      {clean && (
        <button
          type="button"
          className="absolute bottom-4 left-4 z-20 rounded-md bg-surface px-3 py-2 text-sm"
          onClick={() => setClean(false)}
        >
          {es ? "Mostrar interfaz" : "Show interface"}
        </button>
      )}
      <footer className={(clean ? "hidden " : "") + "border-t border-line px-4 py-3"}>
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <button type="button" className="rounded-md bg-surface-2 px-3 py-2 text-sm" onClick={() => setPlaying((value) => !value)}>
            {playing ? (es ? "Pausa" : "Pause") : es ? "Reproducir" : "Play"}
          </button>
          <button type="button" className="rounded-md bg-surface px-3 py-2 text-sm" onClick={() => stepBeat(-1)}>
            {es ? "Anterior" : "Previous"}
          </button>
          <button type="button" className="rounded-md bg-surface px-3 py-2 text-sm" onClick={() => stepBeat(1)}>
            {es ? "Siguiente" : "Next"}
          </button>
          <button
            type="button"
            className="rounded-md bg-surface px-3 py-2 text-sm"
            onClick={() => {
              setTime(0);
              setPlaying(false);
            }}
          >
            {es ? "Reiniciar" : "Restart"}
          </button>
          <button
            type="button"
            aria-pressed={loop}
            className={"rounded-md px-3 py-2 text-sm " + (loop ? "bg-primary text-primary-fg" : "bg-surface")}
            onClick={() => setLoop((value) => !value)}
          >
            {es ? "Bucle" : "Loop"}
          </button>
          <button type="button" className="rounded-md bg-surface px-3 py-2 text-sm" onClick={() => setClean(true)}>
            {es ? "Limpiar" : "Clean"}
          </button>
          <select
            value={speed}
            onChange={(event) => setSpeed(Number(event.target.value))}
            className="rounded-md border border-line bg-surface px-2 py-2 text-sm"
            aria-label="Speed"
          >
            {SPEEDS.map((value) => (
              <option key={value} value={value}>
                {value}×
              </option>
            ))}
          </select>
          <RecordClip scenario={scenario} level={level} es={es} playing={playing} time={time} />
          <span className="ml-auto font-mono text-xs text-muted">
            {time.toFixed(1)}s / {scenario.duration}s
          </span>
        </div>
        <input
          type="range"
          min={0}
          max={scenario.duration}
          step={0.1}
          value={Math.min(time, scenario.duration)}
          onChange={(event) => {
            setTime(Number(event.target.value));
            setPlaying(false);
          }}
          className="w-full accent-primary"
          aria-label="Timeline"
        />
      </footer>
    </div>
  );
}

function SearchNotice({
  notice,
  loading,
  error,
  record,
  onPick,
}: {
  notice: Exclude<Resolve, { kind: "scenario" }>;
  loading: boolean;
  error: string | null;
  record: CveRecord | null;
  onPick: (id: string) => void;
}) {
  if (notice.kind === "ambiguous") {
    return (
      <div className="border-b border-line px-4 py-2 text-sm">
        <p className="text-muted">That could be more than one lesson.</p>
        <div className="mt-2 flex flex-wrap gap-2">
          {notice.options.map((option) => (
            <button key={option.id} type="button" className="rounded-md bg-surface-2 px-2 py-1 text-xs" onClick={() => onPick(option.id)}>
              {option.label}
            </button>
          ))}
        </div>
      </div>
    );
  }
  if (notice.kind === "invalid-cve") {
    return (
      <p className="border-b border-line px-4 py-2 text-sm text-warning">
        {notice.raw} is not a CVE identifier. Use CVE-year-number, four to seven digits.
      </p>
    );
  }
  if (notice.kind === "unsupported") {
    return (
      <div className="border-b border-line px-4 py-2 text-sm">
        <p className="text-muted">No lesson matches “{notice.query}”. Nothing was substituted.</p>
        <div className="mt-2 flex flex-wrap gap-2">
          {notice.suggestions.map((option) => (
            <button key={option.id} type="button" className="rounded-md bg-surface px-2 py-1 text-xs" onClick={() => onPick(option.id)}>
              {option.label}
            </button>
          ))}
        </div>
      </div>
    );
  }
  return (
    <div className="border-b border-line px-4 py-2 text-sm text-muted">
      {loading && <p>Checking NVD for {notice.cveId}…</p>}
      {error && <p className="text-warning">{error}</p>}
      {record && (
        <p>
          {record.id}
          {record.severity ? ` · ${record.severity}` : ""}
          {record.cvss ? ` · CVSS ${record.cvss}` : ""}
          {record.kev ? " · CISA KEV" : ""}
          {record.products && record.products.length > 0 ? ` · ${record.products.join(", ")}` : ""}
          {record.cwes.length ? ` · ${record.cwes.join(", ")}` : " · no CWE"}
          {!record.cwes.length || !record.description
            ? " · not enough public detail for a class model"
            : " · class model only, not this CVE’s packets"}
        </p>
      )}
    </div>
  );
}

function Inspector({
  packet,
  es,
  advanced,
}: {
  packet: Scenario["packets"][number] | null;
  es: boolean;
  advanced: boolean;
}) {
  if (!packet) {
    return <p className="text-xs text-muted">{es ? "Elige un paquete en movimiento para inspeccionarlo." : "Select a moving packet to inspect it."}</p>;
  }
  return (
    <div className="rounded-xl border border-line bg-surface p-3 text-xs">
      <h2 className="text-sm text-fg">{packet.label}</h2>
      <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-muted">
        <dt>Protocol</dt>
        <dd className="text-fg">{packet.protocol}</dd>
        <dt>Ports</dt>
        <dd className="text-fg">
          {packet.srcPort} → {packet.dstPort}
        </dd>
        <dt>Length</dt>
        <dd className="text-fg">{packet.length}</dd>
        {packet.flags && (
          <>
            <dt>Flags</dt>
            <dd className="text-fg">{packet.flags}</dd>
          </>
        )}
        <dt>Path</dt>
        <dd className="text-fg">
          {packet.from} → {packet.to}
        </dd>
      </dl>
      <p className="mt-2 leading-relaxed text-fg">{es ? packet.purposeEs : packet.purpose}</p>
      <p className="mt-2 leading-relaxed text-muted">{packet.defender}</p>
      {advanced && (
        <div className="mt-2 space-y-2">
          {packet.layers.map((layer) => (
            <div key={layer.name}>
              <p className="text-primary">{layer.name}</p>
              {layer.rows.map(([key, value]) => (
                <p key={key} className="font-mono text-muted">
                  {key}: {value}
                </p>
              ))}
            </div>
          ))}
          <p className="font-mono break-all text-muted">{packet.hex}</p>
        </div>
      )}
    </div>
  );
}

function Sequence({
  scenario,
  time,
  onSelect,
}: {
  scenario: Scenario;
  time: number;
  onSelect: (id: string) => void;
}) {
  const shown = scenario.packets.filter((packet) => progressOf(packet, time) >= 0);
  return (
    <div className="h-full overflow-auto p-4">
      <div className="mb-6 flex justify-between gap-2">
        {scenario.devices.map((device) => (
          <div key={device.id} className="flex flex-1 flex-col items-center">
            <span className="text-xs text-fg">{device.label}</span>
            <span className="mt-2 h-64 w-px bg-line" />
          </div>
        ))}
      </div>
      <ol className="space-y-2">
        {shown.map((packet) => {
          const arrived = progressOf(packet, time) >= 1;
          return (
            <li key={packet.id}>
              <button type="button" className="text-left text-sm" onClick={() => onSelect(packet.id)}>
                <span className={arrived ? "text-muted" : "text-primary"}>{packet.label}</span>
                <span className="text-muted">
                  {" "}
                  · {packet.from} → {packet.to}
                  {arrived ? " · delivered" : " · in flight"}
                </span>
              </button>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
