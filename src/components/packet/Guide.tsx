import { useSyncExternalStore } from "react";
import type { PlaybackClock } from "../../packet/clock";
import type { Scenario } from "../../packet/types";
import { beatIndex } from "../../packet/timeline";
import { checkpoint } from "../../packet/guide";

type Props = {
  scenario: Scenario;
  clock: PlaybackClock;
  es: boolean;
  jump: (time: number) => void;
  pause: boolean;
  setPause: (enabled: boolean) => void;
};

export function Guide({ scenario, clock, es, jump, pause, setPause }: Props) {
  const snapshot = () => beatIndex(scenario, clock.getTime());
  const index = useSyncExternalStore(clock.subscribe, snapshot, snapshot);
  const beat = scenario.beats[index];
  if (!beat) return null;
  const check = checkpoint(scenario, es);
  const heart = scenario.id === "heartbleed";
  const current = ["Healthy heartbeat", "Disclosure", "Patched"].indexOf(beat.stage);
  const labels = es ? ["Eco normal", "Fuga de memoria", "Con parche"] : ["Normal echo", "Memory leak", "Patched"];
  const details = es ? ["Solo los datos originales", "Se añade memoria privada", "Se descarta sin responder"] : ["Only the original data", "Private memory included", "Discarded without a reply"];
  const next = scenario.beats[index + 1];
  const prev = scenario.beats[index - 1];
  return <div className="ps-guide" id="lesson-guide" tabIndex={-1}>
    <div className="guide-count"><b>{es ? "Guía paso a paso" : "Guided walkthrough"}</b><span>{index + 1} / {scenario.beats.length}</span></div>
    <progress value={index+1} max={scenario.beats.length} aria-label={es ? "Progreso" : "Lesson progress"} />
    {heart ? <>
      <h2>{es ? "¿Qué devuelve el servidor?" : "What comes back?"}</h2>
      <p>{es ? "Elige una fila para ver el intercambio. Cada bloque representa datos." : "Choose a row to freeze the exchange mid-flight. Blocks represent data."}</p>
      {["hb-ok-r","hb-leak","hb-patched"].map((id,i) => {
        const packet = scenario.packets.find(p => p.id === id);
        if (!packet) return null;
        return <button key={id} className="guide-case" aria-pressed={current === i} onClick={() => jump(packet.start + packet.travel / 2)}>
          <span><strong>{labels[i]}</strong><small>{details[i]}</small></span>
          <span aria-hidden="true" className={"guide-bytes outcome-" + i}>
            {i === 2 ? "∅" : Array.from({length: i ? 6 : 3},(_,k) => <i key={k} />)}
          </span>
        </button>;
      })}
    </> : <>
      <h2>{es ? beat.titleEs : beat.title}</h2>
      <p>{next ? (es ? "A continuación · " + next.titleEs : "Up next · " + next.title) : (es ? "Repasa la lección y comprueba lo aprendido." : "Review the lesson and test your understanding.")}</p>
    </>}
    <div className="guide-move">
      <button disabled={!prev} onClick={() => prev && jump(prev.t)}>{es ? "← Atrás" : "← Back"}</button>
      <button onClick={() => jump(next?.t ?? 0)}>{next ? (es ? "Avanzar →" : "Next step →") : (es ? "Reiniciar ↺" : "Restart ↺")}</button>
    </div>
    <label><input type="checkbox" checked={pause} onChange={e=>setPause(e.target.checked)} />{es ? "Pausar en cada paso" : "Pause at each step"}</label>
    <div className="guide-quiz">
      <b>{es ? "Comprueba lo aprendido" : "Quick check"}</b>
      <p>{check.question}</p>
      <details key={scenario.id}><summary>{es ? "Ver explicación" : "Reveal answer"}</summary><p>{check.answer}</p></details>
    </div>
  </div>;
}
