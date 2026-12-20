import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { createClock } from "../../packet/clock";
import { NET_TERMS, TERM_GROUPS, termsInGroup, type TermGroup } from "../../packet/net-terms";
import { termScenario } from "../../packet/term-motion";
import type { Scenario } from "../../packet/types";
import { Topology } from "./Topology";

export function TermList({
  es,
  activeId,
  onPick,
  onPlay,
  onShow,
}: {
  es: boolean;
  activeId: string | null;
  onPick: (id: string) => void;
  onPlay: (protocolId: string) => void;
  onShow: (scenario: Scenario) => void;
}) {
  const [group, setGroup] = useState<TermGroup | "all">("all");
  const [query, setQuery] = useState("");
  const terms = useMemo(() => {
    const base = termsInGroup(group);
    const q = query.trim().toLowerCase();
    if (q.length < 2) return base;
    return base.filter((item) =>
      item.term.toLowerCase().includes(q)
      || item.termEs.toLowerCase().includes(q)
      || item.short.toLowerCase().includes(q)
      || item.aliases.some((alias) => alias.includes(q)),
    );
  }, [group, query]);
  const selected = NET_TERMS.find((item) => item.id === activeId) ?? terms[0] ?? null;
  const scene = useMemo(() => (selected ? termScenario(selected) : null), [selected]);

  return (
    <div className="ps-atlas ps-terms">
      <div className="ps-atlas-logs" role="tablist" aria-label={es ? "Grupos" : "Groups"}>
        <button type="button" aria-pressed={group === "all"} className={group === "all" ? "on" : ""} onClick={() => setGroup("all")}>
          <b>{es ? "Todos" : "All terms"}</b>
          <span>{NET_TERMS.length}</span>
        </button>
        {TERM_GROUPS.map((item) => (
          <button key={item.id} type="button" aria-pressed={group === item.id} className={group === item.id ? "on" : ""} onClick={() => setGroup(item.id)}>
            <b>{es ? item.nameEs : item.name}</b>
            <span>{termsInGroup(item.id).length}</span>
          </button>
        ))}
      </div>
      <div className="ps-atlas-main">
        <p className="ps-atlas-note">
          {es
            ? "Cada término tiene un movimiento corto. No es una captura."
            : "Every term has a short motion. It is not a capture."}
        </p>
        <input
          className="ps-term-find"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder={es ? "Buscar un término" : "Find a term"}
          aria-label={es ? "Buscar un término" : "Find a term"}
        />
        <div className="ps-term-grid">
          {terms.map((item) => (
            <button key={item.id} type="button" aria-pressed={selected?.id === item.id} className={selected?.id === item.id ? "on" : ""} onClick={() => onPick(item.id)}>
              {es ? item.termEs : item.term}
            </button>
          ))}
        </div>
        {selected && scene && (
          <article className="ps-term-card">
            <h2>{es ? selected.termEs : selected.term}</h2>
            <TermMotion key={scene.id} scenario={scene} es={es} />
            <p>{es ? selected.shortEs : selected.short}</p>
            <div className="ps-row" style={{ gap: 8, marginTop: 12, flexWrap: "wrap" }}>
              <button type="button" className="ps-primary" onClick={() => onShow(scene)}>
                {es ? "Abrir en Red" : "Open on Network"}
              </button>
              {selected.plays && (
                <button type="button" className="ps-flat" onClick={() => onPlay(selected.plays!)}>
                  {es ? "Intercambio completo" : "Full exchange"}
                </button>
              )}
            </div>
          </article>
        )}
      </div>
    </div>
  );
}

function TermMotion({ scenario, es }: { scenario: Scenario; es: boolean }) {
  const clock = useRef(createClock(0)).current;
  const time = useSyncExternalStore(clock.subscribe, clock.getTime, clock.getTime);
  useEffect(() => {
    let frame = 0;
    let last = performance.now();
    const tick = (now: number) => {
      const delta = (now - last) / 1000;
      last = now;
      let next = clock.getTime() + delta;
      if (next >= scenario.duration) next = 0;
      clock.setTime(next);
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [clock, scenario]);
  return (
    <div className="ps-term-stage">
      <Topology
        scenario={scenario}
        time={time}
        overlay="none"
        es={es}
        selectedId={null}
        onSelect={() => {}}
      />
    </div>
  );
}
