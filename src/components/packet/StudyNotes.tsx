import { useRef, useState } from "react";
import type { PlaybackClock } from "../../packet/clock";
import type { Scenario } from "../../packet/types";
import { beatIndex } from "../../packet/timeline";

type Note = { id: string; t: number; text: string };
function readNotes(key: string): Note[] {
  try {
    const data: unknown = JSON.parse(localStorage.getItem(key) || "[]");
    return Array.isArray(data) ? data.filter(n => n && typeof n.text === "string" &&
      typeof n.id === "string" && Number.isFinite(n.t) && n.t >= 0) : [];
  } catch { return []; }
}

export function StudyNotes({ clock, scenario, es, onJump, onPause }: {
  clock: PlaybackClock; scenario: Scenario; es: boolean; onJump: (t: number) => void; onPause: () => void;
}) {
  const key = "packet-notes-v1:" + scenario.id;
  const [notes, setNotes] = useState(() => readNotes(key));
  const [time, setTime] = useState(0);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [undo, setUndo] = useState<Note | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const field = useRef<HTMLTextAreaElement>(null);
  function save(next: Note[]) {
    next.sort((a,b) => a.t - b.t);
    try { localStorage.setItem(key, JSON.stringify(next)); }
    catch { setError(true); return false; }
    setNotes(next);
    setError(false);
    return true;
  }
  function reset() { setEditing(null); setDraft(""); setTime(clock.getTime()); }
  function download() {
    const content = [es ? scenario.titleEs : scenario.title, ...notes.map(n => n.t.toFixed(1) + "s  " + n.text)].join("\n\n");
    const link = document.createElement("a");
    link.download = scenario.id.replace(/[^a-zA-Z0-9-]/g, "_") + "-notes.txt";
    link.href = URL.createObjectURL(new Blob([content], {type:"text/plain;charset=utf-8"}));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
  }
  const beat = scenario.beats[beatIndex(scenario, time)];
  return <>
    <button type="button" className="ps-notes-btn" aria-haspopup="dialog" onClick={() => {
      onPause(); if (!draft && !editing) setTime(clock.getTime()); dialog.current?.showModal(); field.current?.focus();
    }}>{es ? "Notas" : "Notes"}{notes.length ? " · " + notes.length : ""}</button>
    <dialog className="ps-dialog ps-notes" aria-labelledby="notes-title" ref={dialog}>
      <header>
        <h2 id="notes-title">{es ? "Mis notas" : "Study notes"}</h2>
        <button type="button" onClick={() => dialog.current?.close()}>{es ? "Cerrar" : "Close"}</button>
      </header>
      <p>{es ? scenario.titleEs : scenario.title}</p>
      <form onSubmit={event => {
        event.preventDefault();
        if (!draft.trim()) return;
        const next = {id: editing ?? crypto.randomUUID(), t: time, text: draft.trim()};
        if (save([...notes.filter(n => n.id !== editing), next])) { reset(); field.current?.focus(); }
      }}>
        <label htmlFor="new-note">{time.toFixed(1)}s · {es ? beat?.titleEs : beat?.title}</label>
        <textarea id="new-note" ref={field} value={draft} maxLength={2000} rows={3}
          placeholder={es ? "¿Qué observaste?" : "What did you notice?"} onChange={e => setDraft(e.target.value)} />
        <div className="ps-row">
          <button type="submit" className="ps-primary" disabled={!draft.trim()}>{editing ? (es ? "Actualizar" : "Update note") : (es ? "Guardar" : "Save note")}</button>
          {(editing || draft) && <button type="button" onClick={reset}>{es ? "Descartar" : "Discard"}</button>}
        </div>
      </form>
      <p role="status">{error ? (es ? "No se pudo guardar. Revisa el almacenamiento del navegador." : "Could not save. Check browser storage.") :
        (es ? "Las notas se guardan en este navegador para esta lección." : "Notes stay in this browser for this lesson.")}</p>
      {undo && <button type="button" onClick={() => { if (save([...notes, undo])) setUndo(null); }}>{es ? "Deshacer eliminación" : "Undo deletion"}</button>}
      <ol>{notes.map(n => <li key={n.id}>
        <button type="button" className="ps-note-time" onClick={() => { dialog.current?.close(); onJump(n.t); }}>{n.t.toFixed(1)}s ↗</button>
        <span>{n.text}</span>
        <div>
          <button type="button" disabled={!!draft || !!editing} onClick={() => { setTime(n.t); setDraft(n.text); setEditing(n.id); field.current?.focus(); }}>{es ? "Editar" : "Edit"}</button>
          <button type="button" disabled={editing === n.id} onClick={() => { if (save(notes.filter(row => row.id !== n.id))) setUndo(n); }}>{es ? "Eliminar" : "Delete"}</button>
        </div>
      </li>)}</ol>
      {!!notes.length && <button type="button" onClick={download}>{es ? "Descargar notas" : "Download notes"}</button>}
    </dialog>
  </>;
}
