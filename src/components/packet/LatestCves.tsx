import { useMemo, useRef, useState } from "react";
import { lookupIntel, lookupRecent } from "../../packet/intel";
import { stateLabel } from "../../packet/intel/model";
import {
  loadBookmarks,
  nextExpiredBookmark,
  recentRange,
  toggleBookmark,
  writeCachedLesson,
  type RecentItem,
} from "../../packet/intel/retrieve";

type Period = "today" | "yesterday" | "7" | "30" | "custom";

export function LatestCves({ es, onVisualize }: { es: boolean; onVisualize: (id: string) => void }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [period, setPeriod] = useState<Period>("today");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [keyword, setKeyword] = useState("");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [completeness, setCompleteness] = useState("");
  const [visualization, setVisualization] = useState("");
  const [patch, setPatch] = useState("");
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [total, setTotal] = useState(0);
  const [items, setItems] = useState<RecentItem[]>([]);
  const [bookmarks, setBookmarks] = useState<string[]>([]);
  const [notice, setNotice] = useState<string | null>(null);
  const [fetchedAt, setFetchedAt] = useState<string | null>(null);

  const load = async (nextPage: number, range: { start: string; end: string }, term: string) => {
    if (!range.start || !range.end) {
      setError(es ? "Elige un rango de fechas." : "Choose a date range.");
      return;
    }
    setLoading(true);
    setError(null);
    const result = await lookupRecent({ data: { start: range.start, end: range.end, startIndex: nextPage * 20, keyword: term } });
    setLoading(false);
    setFetchedAt(result.fetchedAt);
    if (!result.ok) {
      setItems([]);
      setTotal(0);
      setError(result.error ?? (es ? "Fuente no disponible" : "Source unavailable"));
      return;
    }
    setItems(result.items);
    setTotal(result.total);
    setPage(nextPage);
  };

  const rangeFor = (next: Period) => (next === "custom" ? { start, end } : recentRange(next, new Date()));

  const open = () => {
    try {
      setBookmarks(loadBookmarks(localStorage));
      const stale = nextExpiredBookmark(localStorage);
      if (stale) {
        void lookupIntel({ data: { cveId: stale, refresh: true } }).then((looked) => {
          const written = writeCachedLesson(localStorage, looked.lesson);
          if (written.changed) {
            setNotice(es ? `${stale} tiene información pública nueva.` : `${stale} has updated public information.`);
          }
        });
      }
    } catch {
      /* storage unavailable */
    }
    const range = recentRange(period === "custom" ? "today" : period, new Date());
    if (!start || !end) {
      setStart(range.start);
      setEnd(range.end);
    }
    dialogRef.current?.showModal();
    if (items.length === 0 && !loading) void load(0, period === "custom" && start && end ? { start, end } : range, keyword);
  };

  const visible = useMemo(
    () =>
      items.filter((item) => {
        if (severity && item.severity !== severity) return false;
        if (completeness && item.completeness !== completeness) return false;
        if (visualization && item.visualization !== visualization) return false;
        if (patch && item.patch !== patch) return false;
        if (category) {
          const haystack = `${item.cwes.join(" ")} ${item.description}`.toLowerCase();
          if (!haystack.includes(category.toLowerCase())) return false;
        }
        return true;
      }),
    [items, severity, category, completeness, visualization, patch],
  );

  return (
    <>
      <button type="button" className="ps-flat" onClick={open}>{es ? "Recientes" : "Latest"}</button>
      <dialog ref={dialogRef} className="ps-dialog">
        <div className="ps-spread" style={{ display: "flex", justifyContent: "space-between", gap: 12 }}>
          <h2>{es ? "CVE recientes" : "Latest CVEs"}</h2>
          <button type="button" className="ps-flat" onClick={() => dialogRef.current?.close()}>{es ? "Cerrar" : "Close"}</button>
        </div>
        <p className="ps-muted">{es ? "Fechas en UTC. Una lista vacía por un fallo de red no significa que no haya CVE." : "Dates are UTC. A network failure is not an empty publication day."}</p>
        <div className="ps-row" style={{ flexWrap: "wrap", margin: "10px 0" }}>
          {([
            ["today", es ? "Hoy" : "Today"],
            ["yesterday", es ? "Ayer" : "Yesterday"],
            ["7", es ? "7 días" : "7 days"],
            ["30", es ? "30 días" : "30 days"],
            ["custom", es ? "Rango" : "Custom"],
          ] as const).map(([id, label]) => (
            <button key={id} type="button" className={period === id ? "ps-primary" : ""} onClick={() => setPeriod(id)}>{label}</button>
          ))}
        </div>
        <div className="ps-row" style={{ flexWrap: "wrap", gap: 8 }}>
          <input aria-label={es ? "Desde" : "Start date"} type="date" value={start} onChange={(event) => { setPeriod("custom"); setStart(event.target.value); }} />
          <input aria-label={es ? "Hasta" : "End date"} type="date" value={end} onChange={(event) => { setPeriod("custom"); setEnd(event.target.value); }} />
          <input aria-label={es ? "Producto o proveedor" : "Vendor or product"} value={keyword} placeholder={es ? "Producto o proveedor" : "Vendor or product"} onChange={(event) => setKeyword(event.target.value)} />
          <button type="button" className="ps-primary" onClick={() => void load(0, rangeFor(period), keyword)}>{es ? "Buscar" : "Search"}</button>
        </div>
        <div className="ps-row" style={{ flexWrap: "wrap", gap: 8, marginTop: 8 }}>
          <select aria-label={es ? "Severidad" : "Severity"} value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">{es ? "Severidad" : "Severity"}</option>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((item) => <option key={item} value={item}>{item}</option>)}
          </select>
          <input aria-label={es ? "Categoría" : "Category"} value={category} placeholder={es ? "CWE o categoría" : "CWE or category"} onChange={(event) => setCategory(event.target.value)} />
          <select aria-label={es ? "Completitud" : "Completeness"} value={completeness} onChange={(event) => setCompleteness(event.target.value)}>
            <option value="">{es ? "Completitud" : "Completeness"}</option>
            <option value="full">{es ? "Datos suficientes" : "Full"}</option>
            <option value="partial">{es ? "Parcial" : "Partial"}</option>
            <option value="empty">{es ? "Vacío" : "Empty"}</option>
          </select>
          <select aria-label={es ? "Visualización" : "Visualization"} value={visualization} onChange={(event) => setVisualization(event.target.value)}>
            <option value="">{es ? "Visualización" : "Visualization"}</option>
            <option value="architecture">{es ? "Arquitectura" : "Architecture"}</option>
            <option value="information">{es ? "Solo información" : "Information"}</option>
          </select>
          <select aria-label={es ? "Parche" : "Patch"} value={patch} onChange={(event) => setPatch(event.target.value)}>
            <option value="">{es ? "Parche" : "Patch"}</option>
            <option value="yes">{es ? "Corrección citada" : "Fix cited"}</option>
            <option value="unknown">{es ? "No indicado" : "Not stated"}</option>
          </select>
        </div>
        {notice && <p className="ps-note">{notice}</p>}
        {loading && <p>{es ? "Consultando NVD…" : "Checking NVD…"}</p>}
        {error && <p className="ps-note">{error}</p>}
        {!loading && !error && visible.length === 0 && <p>{es ? "No hay resultados en esta página con esos filtros." : "No rows on this page match those filters."}</p>}
        {bookmarks.length > 0 && <p className="ps-muted">{es ? "Marcadores: " : "Bookmarks: "}{bookmarks.join(", ")}</p>}
        <div className="ps-grid">
          {visible.map((item) => (
            <article key={item.id} className="ps-cardbtn" style={{ textAlign: "left" }}>
              <h3>{item.id}</h3>
              <p>{item.products[0] || (es ? "Producto no estructurado" : "No structured product")}</p>
              <p className="ps-muted">{(item.published || "").replace("T", " ").slice(0, 16)} UTC{item.severity ? ` · ${item.severity}` : ""}{item.cvss ? ` · ${item.cvss}` : ""}</p>
              <p>{item.description.slice(0, 180) || (es ? "Sin descripción publicada en esta fila." : "No description on this row.")}</p>
              <p className="ps-muted">{item.visualization === "architecture" ? (es ? "Arquitectura posible" : "Architecture available") : (es ? "Solo información" : "Information only")} · {item.vulnStatus || stateLabel(item.completeness === "empty" ? "awaiting-enrichment" : "published-partial", es)}</p>
              <div className="ps-row" style={{ flexWrap: "wrap" }}>
                <button type="button" className="ps-primary" onClick={() => { dialogRef.current?.close(); onVisualize(item.id); }}>{es ? "Ver" : "Visualize"}</button>
                <button
                  type="button"
                  onClick={() => {
                    try {
                      setBookmarks(toggleBookmark(localStorage, item.id));
                    } catch {
                      /* ignore */
                    }
                  }}
                >
                  {bookmarks.includes(item.id) ? (es ? "Guardado" : "Saved") : (es ? "Marcar" : "Bookmark")}
                </button>
                <a href={item.advisory || `https://nvd.nist.gov/vuln/detail/${item.id}`} target="_blank" rel="noreferrer">{es ? "Aviso" : "Advisory"}</a>
              </div>
            </article>
          ))}
        </div>
        <div className="ps-row" style={{ marginTop: 12 }}>
          <button type="button" disabled={page === 0 || loading} onClick={() => void load(page - 1, rangeFor(period), keyword)}>{es ? "Anterior" : "Previous"}</button>
          <button type="button" disabled={loading || (page + 1) * 20 >= total} onClick={() => void load(page + 1, rangeFor(period), keyword)}>{es ? "Siguiente" : "Next"}</button>
          <span className="ps-muted">{total} · {fetchedAt ? `${fetchedAt.slice(0, 16)} UTC` : ""}</span>
        </div>
      </dialog>
    </>
  );
}
