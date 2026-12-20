import { useMemo, useState, useRef } from "react";
import { boundaries, huntResult, risks } from "../../packet/investigation";
import { socTimeline } from "../../packet/soc";
import { incidentExample } from "../../packet/telemetry";
import type { IntelLesson } from "../../packet/intel/model";
import type { Scenario } from "../../packet/types";

export function Investigation({scenario,intel,time,es,onSeek}:{
  scenario:Scenario; intel:IntelLesson|null; time:number; es:boolean; onSeek:(t:number)=>void;
}) {
  const tr=(en:string,spanish:string)=>es?spanish:en;
  const [tab,setTab]=useState(0);
  const [link,setLink]=useState(0);
  const [risk,setRisk]=useState(3);
  const [selected,select]=useState<string[]>([]);
  const result=useRef<HTMLDivElement>(null);
  const [checked,check]=useState(false);
  const [complete,setComplete]=useState<string[]>([]);
  const links=useMemo(()=>boundaries(scenario),[scenario]);
  const rows=useMemo(()=>socTimeline(scenario)??[],[scenario]);
  const incident=useMemo(()=>incidentExample(scenario),[scenario]);
  const visible=rows.filter(r=>r.t<=time && (r.role==="suspicious" || r.role==="impact"));
  const next=rows.find(r=>r.t>time && (r.role==="suspicious" || r.role==="impact"));
  const evidence=intel?.evidence;
  const group=links[link];
  const choice=risks[risk]!;
  const mark=link+"-"+risk;
  const matched=huntResult(visible,new Set(selected),time);
  return <section className="ps-pad ps-lab" aria-label={tr("Investigation lab","Laboratorio")}>
    <div className="ps-lab-nav">
      {[tr("Hunt","Investigar"),tr("Intel","Fuentes"),tr("Threat model","Modelo")].map((label,i)=>
        <button type="button" key={i} aria-pressed={tab===i} onClick={()=>setTab(i)}>{label}</button>)}
    </div>
    {tab===0 && <div>
      <span className="ps-kicker">{tr("Simulated investigation","Investigación simulada")}</span>
      {incident ? <>
        <h2>{tr("Can you connect the signal to an outcome?","¿Puedes relacionar la señal con un resultado?")}</h2>
        <p>{tr("Select two lab records with the same trace ID. A connection alone can be normal. Check whether the second record shows an unexpected result.","Selecciona dos registros con la misma traza. Una conexión puede ser normal. Busca un resultado inesperado en el segundo registro.")}</p>
        <div className="ps-hunt-tools">
          {next && <button type="button" onClick={()=>{onSeek(next.t);check(false);}}>{tr("Next evidence","Siguiente indicio")} · {next.t.toFixed(1)}s →</button>}
          <button type="button" onClick={()=>{onSeek(0);select([]);check(false);}}>{tr("Reset hunt","Reiniciar caso")}</button>
        </div>
        {visible.map(r=><label className="ps-clue" key={r.id}>
          <input type="checkbox" checked={selected.includes(r.id)} onChange={()=>{
            select(old=>old.includes(r.id)?old.filter(x=>x!==r.id):[...old,r.id]); check(false);
          }} />
          <span><b>{r.sensor} · {r.t.toFixed(1)}s</b><code>{r.fields}</code></span>
        </label>)}
        {!!visible.length && <button type="button" className="ps-primary" onClick={()=>{ check(true); requestAnimationFrame(()=>result.current?.scrollIntoView({block:"nearest"})); }}>{tr("Check evidence","Comprobar indicios")}</button>}
        <div ref={result} role="status">{checked && (matched && visible.filter(r=>selected.includes(r.id)).length===2 ?
          <p className="ps-result">{tr("Matching trace. This supports the lab hypothesis only. ","La traza coincide solo en la simulación. ")}{es?incident.es:incident.en}</p> :
          <p>{tr("Find one signal and one later outcome sharing a trace_id. Exclude unrelated records.","Busca una señal y un resultado posterior con el mismo trace_id. Excluye registros ajenos.")}</p>)}</div>
      </> : <p>{tr("No simulated case for this lesson. Try Heartbleed or Log4Shell, or explore the model here.","No hay caso simulado para esta lección. Prueba Heartbleed o Log4Shell o explora el modelo.")}</p>}
    </div>}
    {tab===1 && <div>
      <span className="ps-kicker">{tr("Source review","Revisión de fuentes")}</span>
      <h2>{evidence?.id ?? (es?scenario.titleEs:scenario.title)}</h2>
      {evidence ? <>
        <dl className="ps-facts">{[
          [tr("Lesson checked","Consulta"),intel?.checkedAt],
          [tr("Published","Publicación"),evidence.published],
          [tr("Products","Productos"),evidence.products.join(", ")],
          ["CVSS", [evidence.cvss,evidence.severity].filter(Boolean).join(" ")],
          ["CWE",evidence.cwes.join(", ")],
          ["CISA KEV",evidence.kev===true?tr("Listed","Incluido"):evidence.kev===false?tr("Not listed at lookup","No incluido al consultar"):tr("Unknown","Sin verificar")],
          [tr("Affected range","Versiones afectadas"),evidence.affected],
          [tr("Fix in record","Corrección indicada"),evidence.fixed],
        ].map(([key,value])=><div key={key}><dt>{key}</dt><dd>{value || tr("Unknown","Sin datos")}</dd></div>)}</dl>
        <p>{tr("Confirm the product and release line with the vendor. Catalog status cannot establish a local incident.","Confirma el producto y la versión con el proveedor. El catálogo no demuestra un incidente local.")}</p>
        <div className="ps-sources">{evidence.sources.map(s=><span key={s.id}>{s.id} · {s.status}</span>)}</div>
        {evidence.notes.map((note,i)=><p key={i}>{note}</p>)}
      </> : <p>{tr("Built-in lesson. Reference links are provided below. No live catalog check was made.","Lección local. Consulta las referencias. No se ha consultado el catálogo en vivo.")}</p>}
      {scenario.citations.filter(c=>/^https:\/\//i.test(c.href)).map(c=><a key={c.href} href={c.href} target="_blank" rel="noreferrer">{c.label} ↗</a>)}
    </div>}
    {tab===2 && <div>
      <span className="ps-kicker">STRIDE · {tr("Design review","Revisión de diseño")}</span>
      <h2>{tr("Where does trust change?","¿Dónde cambia la confianza?")}</h2>
      {!group ? <p>{tr("No data flow is documented for this lesson.","No hay flujo de datos documentado.")}</p> : <>
        <p>{tr("Treat this connection as a potential trust boundary. These are review questions, not findings.","Evalúa esta conexión como posible frontera de confianza. Son preguntas para revisar el diseño.")}</p>
        <label className="ps-flow-choice">{tr("Connection","Conexión")}
          <select value={link} onChange={e=>setLink(Number(e.target.value))}>{links.map((l,i)=><option key={i} value={i}>{l.from.label} ↔ {l.to.label}</option>)}</select>
        </label>
        <div className="ps-risk">{risks.map((r,i)=><button type="button" key={r[0]} aria-label={r[0]+" · "+r[es?2:1]} aria-pressed={i===risk} onClick={()=>setRisk(i)}>
          {r[0]}{complete.includes(link+"-"+i)?" ✓":""}</button>)}</div>
        <h2>{choice[es?2:1]}</h2><p>{choice[es?4:3]}</p>
        <p className="ps-result">{choice[es?6:5]}</p>
        <label className="ps-clue"><input type="checkbox" checked={complete.includes(mark)} onChange={()=>setComplete(old=>old.includes(mark)?old.filter(k=>k!==mark):[...old,mark])}/>{tr("Reviewed","Revisado")} · {complete.filter(k=>k.startsWith(link+"-")).length}/6</label>
        {group.events.map(p=><button className="ps-flow-event" type="button" key={p.id} onClick={()=>onSeek(p.start)}>{p.start.toFixed(1)}s · {p.label}</button>)}
      </>}
    </div>}
  </section>;
}
