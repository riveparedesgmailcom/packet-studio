import { Guide } from "./Guide";
import { Investigation } from "./Investigation";
import { StudyNotes } from "./StudyNotes";
import { AdvisoryBrief } from "./AdvisoryBrief";
import { lazy, Suspense, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { createClock, type PlaybackClock } from "../../packet/clock";
import { deviceSvg } from "../../packet/device-art";
import { lookupIntel } from "../../packet/intel";
import { evidenceToCveRecord, stateLabel, type IntelLesson, type IntelState } from "../../packet/intel/model";
import { readCachedLesson, writeCachedLesson } from "../../packet/intel/retrieve";
import { explanation } from "../../packet/levels";
import { createLookupGate } from "../../packet/lookup-gate";
import { getScenario, SCENARIOS } from "../../packet/scenarios";
import { LABELS, resolveQuery, type Resolve } from "../../packet/search";
import { classFromPhrase, classOverview } from "../../packet/templates";
import { incidentExample, syntheticEvents } from "../../packet/telemetry";
import { beatIndex, stageNames } from "../../packet/timeline";
import type { CveRecord, Scenario } from "../../packet/types";
import "../../studio.css";
import { LatestCves } from "./LatestCves";
import { ProtocolAtlas } from "./ProtocolAtlas";
import { TermList } from "./TermList";
import { findTerm } from "../../packet/net-terms";
import { protocolScenario } from "../../packet/protocol-atlas";
import { Topology } from "./Topology";
import { AnalystView, InspectorView, SequenceView } from "./Views";

const Network3D = lazy(() => import("./Network3D"));
const RecordClip = lazy(() => import("./RecordClip").then((mod) => ({ default: mod.RecordClip })));

type Level = "beginner" | "intermediate" | "advanced";
type Lang = "en" | "es";
type View = "network" | "sequence" | "inspector" | "analyst" | "atlas" | "terms" | "lab";

const SPEEDS = [0.25, 0.5, 1, 2, 4];
const KIT = ["client", "router", "server", "firewall", "database", "cloud"] as const;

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

function confidenceLabel(scenario: Scenario, es: boolean): string {
  if (scenario.confidence === "reviewed") return es ? "Revisado" : "Reviewed";
  if (scenario.confidence === "generated") return es ? "Con fuentes" : "Source-supported";
  if (scenario.confidence === "conceptual") return es ? "Conceptual" : "Conceptual";
  return es ? "Solo información" : "Information only";
}

export function Studio() {
  const clock = useRef(createClock(0)).current;
  const [query, setQuery] = useState("");
  const [scenario, setScenario] = useState<Scenario>(SCENARIOS.heartbleed!);
  const [notice, setNotice] = useState<Resolve | null>(null);
  const [intel, setIntel] = useState<IntelLesson | null>(null);
  const [record, setRecord] = useState<CveRecord | null>(null);
  const [intelState, setIntelState] = useState<IntelState | null>(null);
  const [historyNote, setHistoryNote] = useState<string | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [stepPause, setStepPause] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [view, setView] = useState<View>("network");
  const [atlasId, setAtlasId] = useState<string | null>("dns");
  const [termId, setTermId] = useState<string | null>("encapsulation");
  const [level, setLevel] = useState<Level>("intermediate");
  const [lang, setLang] = useState<Lang>("en");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loop, setLoop] = useState(false);
  const [clean, setClean] = useState(false);
  const gate = useRef(createLookupGate());
  const libraryRef = useRef<HTMLDialogElement>(null);
  const kitRef = useRef<HTMLDialogElement>(null);
  const exportRef = useRef<HTMLDialogElement>(null);
  const playingRef = useRef(playing);
  const speedRef = useRef(speed);
  const loopRef = useRef(loop);
  const durationRef = useRef(scenario.duration);
  playingRef.current = playing;
  speedRef.current = speed;
  loopRef.current = loop;
  durationRef.current = scenario.duration;

  useEffect(() => {
    if (!playing) return;
    let frame = 0;
    let last = performance.now();
    const tick = (now: number) => {
      if (!playingRef.current) return;
      const delta = ((now - last) / 1000) * speedRef.current;
      last = now;
      let next = clock.getTime() + delta;
      if (stepPause) {
        const boundary = scenario.beats[beatIndex(scenario, clock.getTime()) + 1];
        if (boundary && next >= boundary.t) {
          clock.setTime(boundary.t);
          setPlaying(false);
          return;
        }
      }
      if (next >= durationRef.current) {
        if (loopRef.current) next = 0;
        else {
          clock.setTime(durationRef.current);
          setPlaying(false);
          return;
        }
      }
      clock.setTime(next);
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [playing, clock, stepPause, scenario]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (event.defaultPrevented || event.ctrlKey || event.altKey || event.metaKey || event.isComposing) return;
      if (target?.closest("input, textarea, select, [contenteditable]")) return;
      if (event.code === "Space" && (event.repeat || target?.closest("button, a, summary"))) return;
      if (document.querySelector("dialog[open]")) return;
      if (event.code === "Space") {
        event.preventDefault();
        if (!playingRef.current && clock.getTime() >= durationRef.current) clock.setTime(0);
        setPlaying((value) => !value);
      } else if (event.key === "ArrowRight") {
        clock.setTime(Math.min(durationRef.current, clock.getTime() + 2));
        setPlaying(false);
      } else if (event.key === "ArrowLeft") {
        clock.setTime(Math.max(0, clock.getTime() - 2));
        setPlaying(false);
      } else if (event.key === "l" || event.key === "L") {
        setLoop((value) => !value);
      } else if (event.key === "h" || event.key === "H") {
        setClean((value) => !value);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [clock]);

  const es = lang === "es";
  const events = useMemo(() => syntheticEvents(scenario), [scenario]);
  const stages = stageNames(scenario);

  const openScenario = (next: Scenario) => {
    const fabric = protocolScenario(next.id);
    gate.current.start();
    setLoading(false);
    setScenario(fabric ?? next);
    if (fabric) setAtlasId(next.id);
    setIntel(null);
    setNotice(null);
    setRecord(null);
    setIntelState(null);
    setHistoryNote(null);
    setLookupError(null);
    clock.setTime(0);
    setPlaying(false);
    setSelectedId(null);
    setView("network");
    libraryRef.current?.close();
  };

  const applyLesson = (lesson: IntelLesson) => {
    setIntel(lesson);
    setRecord(evidenceToCveRecord(lesson.evidence));
    setIntelState(lesson.evidence.state);
    setScenario(lesson.scenario);
    setHistoryNote(
      lesson.history.length
        ? es
          ? "Los datos públicos cambiaron desde la versión guardada."
          : "Public facts changed since the saved version."
        : null,
    );
    setLookupError(lesson.evidence.state === "source-unavailable" ? (es ? "Fuente no disponible. No es un CVE inexistente." : "Source unavailable. This is not a missing CVE.") : null);
    clock.setTime(0);
    setPlaying(false);
    setSelectedId(null);
    setView("network");
  };

  const applyResolve = async (raw: string, refresh = false) => {
    const token = gate.current.start();
    setLoading(false);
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
      const term = findTerm(raw);
      if (term) {
        setTermId(term.id);
        setNotice(null);
        setView("terms");
        return;
      }
    }
    setPlaying(false);
    setNotice(result);
    setRecord(null);
    setIntelState(null);
    setHistoryNote(null);
    setLookupError(null);
    if (result.kind !== "cve-library-miss") return;
    let store: Storage | null = null;
    try { store = window.localStorage; } catch { /* Private mode can block storage. */ }
    if (!refresh && store) {
      const cached = readCachedLesson(store, result.cveId);
      if (cached && !cached.expired) {
        applyLesson(cached.lesson);
        return;
      }
    }
    setLoading(true);
    try {
      const looked = await lookupIntel({ data: { cveId: result.cveId, refresh } });
      if (!gate.current.isCurrent(token)) return;
      let lesson = looked.lesson;
      if (store && lesson.evidence.state !== "source-unavailable") {
        try { lesson = writeCachedLesson(store, lesson).lesson; } catch { /* Quota must not hide a valid result. */ }
      }
      applyLesson(lesson);
      if (!looked.ok && looked.error) setLookupError(looked.error);
    } catch {
      if (!gate.current.isCurrent(token)) return;
      setLookupError(es ? "La consulta falló. Las lecciones locales siguen sin red." : "Lookup failed. Library lessons still work offline.");
    } finally {
      if (gate.current.isCurrent(token)) setLoading(false);
    }
  };

  const showMotion = (next: Scenario) => {
    gate.current.start();
    setLoading(false);
    setScenario(next);
    setIntel(null);
    setNotice(null);
    setRecord(null);
    setIntelState(null);
    setHistoryNote(null);
    setLookupError(null);
    clock.setTime(0);
    setPlaying(true);
    setSelectedId(null);
    setView("network");
  };

  const openProtocol = (id: string) => {
    const next = protocolScenario(id);
    if (!next) return;
    gate.current.start();
    setAtlasId(id);
    setLoading(false);
    setScenario(next);
    setIntel(null);
    setNotice(null);
    setRecord(null);
    setIntelState(null);
    setHistoryNote(null);
    setLookupError(null);
    clock.setTime(0);
    setPlaying(true);
    setSelectedId(null);
    setView("network");
  };

  const showAtlas = () => {
    setView("atlas");
  };

  const seek = (next: number) => {
    clock.setTime(Math.max(0, Math.min(scenario.duration, next)));
    setPlaying(false);
  };

  return (
    <div className={clean ? "ps ps-clean" : "ps"}>
      <header className="ps-header">
        <div className="ps-brand">
          <svg viewBox="0 0 40 40" aria-hidden="true">
            <path fill="#62eccb" d="M2 12 20 2 38 12 20 22Z M2 20 20 30 38 20V26L20 36 2 26Z" />
            <path fill="#141e33" d="M13 12 20 8 27 12 20 16Z" />
          </svg>
          <span>Packet Studio</span>
        </div>
        <form
          className="ps-search"
          onSubmit={(event) => {
            event.preventDefault();
            void applyResolve(query);
          }}
        >
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={es ? "CVE, protocolo o nombre" : "CVE, protocol, or name"}
            aria-label="Search"
          />
          <button type="submit" className="ps-primary">{es ? "Ver" : "Show"}</button>
        </form>
        <div className="ps-row">
          <button type="button" className="ps-flat" onClick={() => libraryRef.current?.showModal()}>{es ? "Biblioteca" : "Library"}</button>
          <LatestCves es={es} onVisualize={(id) => { setQuery(id); void applyResolve(id, true); }} />
          <button type="button" className="ps-flat" onClick={() => kitRef.current?.showModal()}>{es ? "Diseño" : "Design kit"}</button>
          <button type="button" className="ps-primary" onClick={() => exportRef.current?.showModal()}>{es ? "Exportar" : "Export"}</button>
        </div>
      </header>

      {notice && notice.kind !== "scenario" && (
        <SearchNotice
          notice={notice}
          loading={loading}
          error={lookupError}
          record={record}
          intelState={intelState}
          historyNote={historyNote}
          es={es}
          onRetry={() => void applyResolve(query, true)}
          onPick={(id) => {
            const found = getScenario(id);
            if (found) {
              setQuery(LABELS[id] ?? id);
              openScenario(found);
            }
          }}
        />
      )}

      <main className="ps-main">
        <div className="ps-spread ps-titlebar" style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "end" }}>
          <div>
            <div className="guide-heading">
            <button className="guide-link" onClick={() => {
              const guide = document.getElementById("lesson-guide");
              guide?.focus({ preventScroll:true });
              guide?.scrollIntoView({block:"nearest"});
            }}>{es ? "Guía paso a paso" : "Guided walkthrough"} · v1.3 ↘</button>
              <span className="ps-pill">{confidenceLabel(scenario, es)}</span>
            </div>
            <div className="ps-row" style={{ flexWrap: "wrap", alignItems: "center" }}>
              <h1>{es ? scenario.titleEs : scenario.title}</h1>
            </div>
          </div>
          <div className="ps-row">
            <select value={level} onChange={(event) => setLevel(event.target.value as Level)} aria-label="Detail">
              <option value="beginner">{es ? "Inicial" : "Beginner"}</option>
              <option value="intermediate">{es ? "Medio" : "Intermediate"}</option>
              <option value="advanced">{es ? "Avanzado" : "Advanced"}</option>
            </select>
            <select value={lang} onChange={(event) => setLang(event.target.value as Lang)} aria-label="Language">
              <option value="en">English</option>
              <option value="es">Español</option>
            </select>
          </div>
        </div>

        <div className="ps-work">
          <section className="ps-box">
            <nav className="ps-nav" aria-label={es ? "Vistas" : "Views"}>
              {(
                [
                  ["network", es ? "Red" : "Network"],
                  ["sequence", es ? "Secuencia" : "Sequence"],
                  ["inspector", es ? "Inspector" : "Inspector"],
                  ["analyst", es ? "Registros" : "Logs"],
                  ["lab", "Lab"],
                  ["atlas", es ? "Protocolos" : "Protocols"],
                  ["terms", es ? "Términos" : "Terms"],
                ] as const
              ).map(([id, label]) => (
                <button key={id} type="button" aria-pressed={view === id} className={view === id ? "on" : ""} onClick={() => (id === "atlas" ? showAtlas() : setView(id))}>
                  {label}
                </button>
              ))}
              <StudyNotes key={scenario.id} clock={clock} scenario={scenario} es={es}
                onPause={() => setPlaying(false)} onJump={t => { seek(t); setView("network"); setSelectedId(null); }} />
            </nav>
            <Stage key={scenario.id}
              intel={intel}
              clock={clock}
              scenario={scenario}
              view={view}
              onLogs={() => setView("analyst")}
              atlasId={atlasId}
              termId={termId}
              onPickTerm={setTermId}
              onOpenProtocol={openProtocol}
              onShowMotion={showMotion}
              es={es}
              level={level}
              selectedId={selectedId}
              onSelect={id => { setSelectedId(id); setPlaying(false); setView("inspector"); }}
              events={events}
              onSeek={seek}
            />
            <Transport
              clock={clock}
              duration={scenario.duration}
              es={es}
              playing={playing}
              speed={speed}
              loop={loop}
              onToggle={() => { if (!playing && clock.getTime() >= scenario.duration) clock.setTime(0); setPlaying((value) => !value); }}
              onSeek={seek}
              onSpeed={setSpeed}
              onLoop={() => setLoop((value) => !value)}
              onClean={() => setClean(true)}
              scenario={scenario}
            />
          </section>
          <aside className="ps-box ps-rail">
            <Guide clock={clock} scenario={scenario} es={es} pause={stepPause} setPause={setStepPause}
              jump={time => {
                seek(time);
                setView("network");
                setSelectedId(null);
                if (window.matchMedia("(max-width: 980px)").matches) {
                  requestAnimationFrame(() => document.querySelector(".ps-work")?.scrollIntoView({block:"start"}));
                }
              }} />
            <div className="ps-spread ps-pad" style={{ display: "flex", justifyContent: "space-between" }}>
              <strong>{es ? "Etapas" : "Lesson stages"}</strong>
              <span className="ps-mono">{stages.length}</span>
            </div>
            <StageList clock={clock} scenario={scenario} es={es} onSeek={seek} />
            <div className="ps-pad" style={{ borderTop: "1px solid var(--line)" }}>
              {record?.description ? <AdvisoryBrief key={record.id + record.description} description={record.description} es={es} /> : <p>{es ? scenario.summaryEs : scenario.summary}</p>}
              <details style={{ marginTop: 10 }}>
                <summary>{es ? "Por qué esta imagen" : "Why this picture"}</summary>
                <p>{pictureLimits(scenario, es)}</p>
              </details>
              <ul>
                {scenario.citations.filter(citation=>/^https:\/\//i.test(citation.href)).map((citation) => (
                  <li key={citation.href}>
                    <a href={citation.href} target="_blank" rel="noreferrer">{citation.label}</a>
                  </li>
                ))}
              </ul>
            </div>
          </aside>
        </div>
      </main>

      {clean && (
        <button type="button" className="ps-primary ps-show" onClick={() => setClean(false)}>
          {es ? "Mostrar interfaz" : "Show interface"}
        </button>
      )}

      <dialog ref={libraryRef} className="ps-dialog">
        <div className="ps-spread" style={{ display: "flex", justifyContent: "space-between" }}>
          <h2>{es ? "Biblioteca" : "Library"}</h2>
          <button type="button" className="ps-flat" onClick={() => libraryRef.current?.close()}>{es ? "Cerrar" : "Close"}</button>
        </div>
        <p>{es ? "Tarjetas del catálogo revisado. Nada se sustituye por TCP." : "Cards from the reviewed catalog. Nothing is silently replaced with TCP."}</p>
        <div className="ps-grid">
          {Object.entries(LABELS).map(([id, label]) => {
            const item = getScenario(id);
            if (!item) return null;
            return (
              <button key={id} type="button" className={"ps-cardbtn" + (item.id === scenario.id ? " on" : "")} onClick={() => openScenario(item)}>
                <span dangerouslySetInnerHTML={{ __html: deviceSvg(item.devices[0]?.kind ?? "server", "#62eccb") }} />
                <h3>{label}</h3>
                <span className="ps-pill">{confidenceLabel(item, es)}</span>
              </button>
            );
          })}
        </div>
      </dialog>

      <dialog ref={kitRef} className="ps-dialog">
        <div className="ps-spread" style={{ display: "flex", justifyContent: "space-between" }}>
          <h2>{es ? "Sistema visual" : "Design kit"}</h2>
          <button type="button" className="ps-flat" onClick={() => kitRef.current?.close()}>{es ? "Cerrar" : "Close"}</button>
        </div>
        <p>{es ? "Menta sale, lila vuelve, coral marca exposición. El color no sustituye la etiqueta." : "Mint is outbound, lilac is a response, coral marks exposure. Color never replaces the label."}</p>
        <div className="ps-row" style={{ margin: "12px 0" }}>
          <span className="ps-swatch" style={{ background: "#62eccb" }} />
          <span className="ps-swatch" style={{ background: "#b09bff" }} />
          <span className="ps-swatch" style={{ background: "#ff897f" }} />
        </div>
        <div className="ps-grid">
          {KIT.map((kind) => (
            <div key={kind} className="ps-cardbtn">
              <span dangerouslySetInnerHTML={{ __html: deviceSvg(kind, "#62eccb") }} />
              <h3>{kind}</h3>
            </div>
          ))}
        </div>
      </dialog>

      <dialog ref={exportRef} className="ps-dialog">
        <div className="ps-spread" style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
          <h2>{es ? "Exportar" : "Export"}</h2>
          <button type="button" className="ps-flat" onClick={() => exportRef.current?.close()}>{es ? "Cerrar" : "Close"}</button>
        </div>
        <Suspense fallback={<p>{es ? "Cargando exportación…" : "Loading export…"}</p>}>
          <RecordClip scenario={scenario} level={level} es={es} playing={playing} clock={clock} />
        </Suspense>
      </dialog>
    </div>
  );
}

function Stage({
  intel,
  onLogs,
  atlasId,
  termId,
  onPickTerm,
  onOpenProtocol,
  onShowMotion,
  clock,
  scenario,
  view,
  es,
  level,
  selectedId,
  onSelect,
  events,
  onSeek,
}: {
  clock: PlaybackClock;
  scenario: Scenario;
  view: View;
  intel: IntelLesson | null;
  onLogs: () => void;
  atlasId: string | null;
  termId: string | null;
  onPickTerm: (id: string) => void;
  onOpenProtocol: (id: string) => void;
  onShowMotion: (scenario: Scenario) => void;
  es: boolean;
  level: Level;
  selectedId: string | null;
  onSelect: (id: string) => void;
  events: ReturnType<typeof syntheticEvents>;
  onSeek: (time: number) => void;
}) {
  const time = useSyncExternalStore(clock.subscribe, clock.getTime, clock.getTime);
  const beat = scenario.beats[beatIndex(scenario, time)];
  const [depth, setDepth] = useState(false);
  const selected = scenario.packets.find(packet => packet.id === selectedId) ??
    scenario.packets.find(packet => time >= packet.start && time < packet.start + packet.travel) ?? null;
  const incident = useMemo(() => incidentExample(scenario), [scenario]);
  const count = incident?.times.filter(t => t <= time).length ?? 0;
  const body = beat ? explanation(beat, level, es) : "";
  return (
    <>
      {view === "network" && !depth && (
        <Topology
          onDepth={() => setDepth(true)}
          scenario={scenario}
          time={time}
          onJump={(t) => onSeek(t + 0.1)}
          overlay={beat?.overlay ?? "none"}
          diagram={beat?.diagram}
          focus={beat?.focus}
          es={es}
          selectedId={selectedId}
          onSelect={onSelect}
        />
      )}
      {view === "network" && depth && <Suspense fallback={<p className="ps-pad">{es ? "Cargando 3D…" : "Loading 3D…"}</p>}>
        <Network3D scenario={scenario} time={time} onExit={() => setDepth(false)} onSelect={onSelect} es={es} onSeek={onSeek} />
      </Suspense>}
      {view === "lab" && <Investigation key={scenario.id} scenario={scenario} intel={intel} time={time} es={es} onSeek={onSeek} />}
      {view === "sequence" && (
        <div className="ps-pad">
          <SequenceView scenario={scenario} time={time} es={es} selectedId={selectedId} onSelect={onSelect} onSeek={onSeek} />
        </div>
      )}
      {view === "inspector" && <InspectorView scenario={scenario} packet={selected} es={es} advanced={level === "advanced"} onSelect={onSelect} onSeek={onSeek} />}
      {view === "analyst" && <AnalystView events={events} time={time} es={es} scenario={scenario} onSeek={onSeek} />}
      {view === "atlas" && (
        <ProtocolAtlas
          es={es}
          time={time}
          activeId={atlasId}
          onSeek={onSeek}
          onOpen={onOpenProtocol}
        />
      )}
      {view === "terms" && (
        <TermList es={es} activeId={termId} onPick={onPickTerm} onPlay={onOpenProtocol} onShow={onShowMotion} />
      )}
      {view === "network" && incident && <button type="button" className="ps-live" onClick={onLogs}>
        <span>{es ? "Registros simulados" : "Simulated logs"} · {count}/2</span>
        {count ? <span>{count === 1 ? (es ? "Actividad sospechosa" : "Suspicious activity") : (es ? "Posible impacto" : "Possible impact")}</span>
          : <span>{es ? "Primer evento" : "First event"} · {incident.times[0].toFixed(1)}s</span>}
      </button>}
      {view !== "terms" && (
      <div className="ps-caption">
        <span className="ps-kicker">{beat ? (es ? beat.titleEs : beat.title) : ""}</span>
        <p>{body}</p>
      </div>
      )}
    </>
  );
}

function StageList({
  clock,
  scenario,
  es,
  onSeek,
}: {
  clock: PlaybackClock;
  scenario: Scenario;
  es: boolean;
  onSeek: (time: number) => void;
}) {
  const time = useSyncExternalStore(clock.subscribe, clock.getTime, clock.getTime);
  const current = scenario.beats[beatIndex(scenario, time)]?.stage;
  const seen = new Set<string>();
  return (
    <div>
      {scenario.beats.map((beat) => {
        if (seen.has(beat.stage)) return null;
        seen.add(beat.stage);
        return (
          <button aria-current={current === beat.stage ? "step" : undefined} key={beat.stage} type="button" className={"ps-chap" + (current === beat.stage ? " on" : "")} onClick={() => onSeek(beat.t)}>
            <span className="ps-num">{String(seen.size).padStart(2,"0")}</span>
            <span>{es ? beat.titleEs : beat.title}</span>
            <span>{beat.t.toFixed(0)}s</span>
          </button>
        );
      })}
    </div>
  );
}

function Transport({
  clock,
  duration,
  es,
  playing,
  speed,
  loop,
  onToggle,
  onSeek,
  onSpeed,
  onLoop,
  onClean,
  scenario,
}: {
  clock: PlaybackClock;
  duration: number;
  es: boolean;
  playing: boolean;
  speed: number;
  loop: boolean;
  onToggle: () => void;
  onSeek: (time: number) => void;
  onSpeed: (speed: number) => void;
  onLoop: () => void;
  onClean: () => void;
  scenario: Scenario;
}) {
  const time = useSyncExternalStore(clock.subscribe, clock.getTime, clock.getTime);
  const step = (direction: -1 | 1) => {
    const index = beatIndex(scenario, clock.getTime());
    const next = scenario.beats[index + direction];
    if (next) onSeek(next.t);
  };
  return (
    <div className="ps-transport">
      <button type="button" onClick={() => onSeek(0)}>{es ? "Reiniciar" : "Restart"}</button>
      <button type="button" onClick={() => step(-1)}>{es ? "Anterior" : "Previous"}</button>
      <button type="button" className="ps-primary" onClick={onToggle}>
        {playing ? (es ? "Pausa" : "Pause") : es ? "Reproducir" : "Play"}
      </button>
      <button type="button" onClick={() => step(1)}>{es ? "Siguiente" : "Next"}</button>
      <span className="ps-clock">{time.toFixed(1)}s / {duration}s</span>
      <input
        className="ps-seek"
        type="range"
        min={0}
        max={duration}
        step={0.1}
        value={Math.min(time, duration)}
        aria-label="Lesson time"
        onChange={(event) => onSeek(Number(event.target.value))}
      />
      <select value={speed} onChange={(event) => onSpeed(Number(event.target.value))} aria-label="Speed">
        {SPEEDS.map((value) => (
          <option key={value} value={value}>{value}×</option>
        ))}
      </select>
      <button type="button" aria-pressed={loop} className={loop ? "ps-primary" : ""} onClick={onLoop}>{es ? "Bucle" : "Loop"}</button>
      <button type="button" onClick={onClean}>{es ? "Limpiar" : "Clean"}</button>
    </div>
  );
}

function SearchNotice({
  notice,
  loading,
  error,
  record,
  intelState,
  historyNote,
  es,
  onPick,
  onRetry,
}: {
  notice: Exclude<Resolve, { kind: "scenario" }>;
  loading: boolean;
  error: string | null;
  record: CveRecord | null;
  intelState: IntelState | null;
  historyNote: string | null;
  es: boolean;
  onPick: (id: string) => void;
  onRetry: () => void;
}) {
  if (notice.kind === "ambiguous") {
    return (
      <div className="ps-banner">
        <p>{es ? "Puede ser más de una lección." : "That could be more than one lesson."}</p>
        <div className="ps-row" style={{ flexWrap: "wrap", marginTop: 8 }}>
          {notice.options.map((option) => (
            <button key={option.id} type="button" onClick={() => onPick(option.id)}>{option.label}</button>
          ))}
        </div>
      </div>
    );
  }
  if (notice.kind === "invalid-cve") {
    return <p className="ps-banner ps-note">{notice.raw} is not a CVE identifier. Use CVE-year-number, four to seven digits.</p>;
  }
  if (notice.kind === "unsupported") {
    return (
      <div className="ps-banner">
        <p>{es ? `Ninguna lección coincide con “${notice.query}”. No se sustituyó nada.` : `No lesson matches “${notice.query}”. Nothing was substituted.`}</p>
        <div className="ps-row" style={{ flexWrap: "wrap", marginTop: 8 }}>
          {notice.suggestions.map((option) => (
            <button key={option.id} type="button" onClick={() => onPick(option.id)}>{option.label}</button>
          ))}
        </div>
      </div>
    );
  }
  return (
    <div className="ps-banner">
      {loading && <p role="status">{es ? `Consultando fuentes para ${notice.cveId}…` : `Checking authoritative sources for ${notice.cveId}…`}</p>}
      {error && (
        <p className="ps-note">
          {error}{" "}
          <button type="button" onClick={onRetry}>{es ? "Actualizar" : "Refresh"}</button>
        </p>
      )}
      {record && (
        <p>
          {record.id}
          {intelState ? ` · ${stateLabel(intelState, es)}` : ""}
          {record.severity ? ` · ${record.severity}` : ""}
          {record.cvss ? ` · CVSS ${record.cvss}` : ""}
          {record.kev ? " · CISA KEV" : record.kevChecked ? (es ? " · Sin entrada en KEV" : " · Not listed in KEV") : es ? " · KEV no comprobado" : " · KEV not checked"}
          {record.products && record.products.length > 0 ? ` · ${record.products.join(", ")}` : ""}
          {record.cwes.length ? ` · ${record.cwes.join(", ")}` : es ? " · sin CWE" : " · no CWE"}
          <button type="button" className="ps-refresh" onClick={onRetry}>{es ? "Actualizar" : "Refresh"}</button>
        </p>
      )}
      {historyNote && <p>{historyNote}</p>}
      {!loading && !error && !record && <p>{es ? "Sin red o sin respuesta. Las lecciones locales siguen disponibles." : "Offline or no response. Local lessons still work."}</p>}
    </div>
  );
}

