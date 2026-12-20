import {
  CVE_RE,
  hitFromBody,
  lessonFromSources,
  type IntelLesson,
  type SourceHit,
  type SourceId,
} from "./model.ts";

export const INTEL_TTL_MS = 6 * 60 * 60 * 1000;
export const CACHE_KEY = "ps-intel-v2";
export const BOOKMARK_KEY = "ps-intel-bookmarks";
const SOURCES: SourceId[] = ["cveawg", "cvelist", "nvd", "ghsa", "redhat", "ubuntu", "msrc", "cisco"];

export interface KeyValue {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export interface IntelLookup {
  ok: boolean;
  error?: string;
  lesson: IntelLesson;
}

export interface RecentItem {
  id: string;
  published?: string;
  description: string;
  severity?: string;
  cvss?: string;
  cwes: string[];
  products: string[];
  vulnStatus?: string;
  completeness: "full" | "partial" | "empty";
  visualization: "architecture" | "information";
  patch: "yes" | "unknown";
  advisory?: string;
}

export interface RecentPage {
  ok: boolean;
  error?: string;
  status?: "unavailable" | "rate-limit" | "bad-range";
  total: number;
  startIndex: number;
  items: RecentItem[];
  fetchedAt: string;
}

export interface RecentQuery {
  start: string;
  end: string;
  startIndex?: number;
  keyword?: string;
}

const memory = new Map<string, { at: number; lookup: IntelLookup }>();
const inflight = new Map<string, Promise<IntelLookup>>();
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
let kevMemory: { worker?: string; at: number; ids: Set<string> } | null = null;

/** CISA KEV ids. Undefined means the catalog was not checked, which is not the same as absent. */
export async function loadKevIds(worker?: string, doFetch: typeof fetch = fetch, now = Date.now()): Promise<Set<string> | undefined> {
  if (kevMemory && kevMemory.worker === worker && now - kevMemory.at < INTEL_TTL_MS) return kevMemory.ids;
  const url = worker ? `${worker.replace(/\/$/, "")}/kev` : KEV_URL;
  try {
    const response = await doFetch(url, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(2500) });
    if (!response.ok) return undefined;
    const body = (await response.json()) as { ids?: unknown; vulnerabilities?: { cveID?: string }[] };
    const raw = Array.isArray(body.ids)
      ? body.ids
      : Array.isArray(body.vulnerabilities)
        ? body.vulnerabilities.map((row) => row.cveID)
        : null;
    if (!raw) return undefined;
    const ids = new Set(raw.map((id) => String(id ?? "").toUpperCase()).filter((id) => CVE_RE.test(id)));
    if (!ids.size) return undefined;
    kevMemory = { worker, at: now, ids };
    return ids;
  } catch {
    return undefined;
  }
}

export function cveListPath(id: string): string | null {
  const match = id.match(/^CVE-(\d{4})-(\d{4,7})$/);
  if (!match) return null;
  const digits = match[2]!.padStart(4, "0");
  const bucket = `${digits.slice(0, -3)}xxx`;
  return `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${match[1]}/${bucket}/${id}.json`;
}

export function sourceUrl(source: SourceId, cveId: string): string | null {
  switch (source) {
    case "nvd":
      return `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`;
    case "cveawg":
      return `https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`;
    case "cvelist":
      return cveListPath(cveId);
    case "redhat":
      return `https://access.redhat.com/hydra/rest/securitydata/cve/${encodeURIComponent(cveId)}.json`;
    case "ubuntu":
      return `https://ubuntu.com/security/cves/${encodeURIComponent(cveId)}.json`;
    case "ghsa":
      return `https://api.github.com/advisories?cve_id=${encodeURIComponent(cveId)}`;
    case "msrc":
      return `https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?$filter=${encodeURIComponent(`cveNumber eq '${cveId}'`)}`;
    case "cisco":
      return `https://sec.cloudapps.cisco.com/security/center/publicationService.x?cves=${encodeURIComponent(cveId)}&resultsPerPage=1`;
    default:
      return null;
  }
}

async function readOne(source: SourceId, cveId: string, doFetch: typeof fetch, signal: AbortSignal, worker?: string): Promise<SourceHit> {
  const direct = sourceUrl(source, cveId);
  const url = worker ? `${worker.replace(/\/$/, "")}/source/${source}?cveId=${encodeURIComponent(cveId)}` : direct;
  if (!url) return { id: source, status: "skipped", reason: "no-url" };
  const headers: Record<string, string> = { Accept: "application/json" };
  if (source === "ghsa") headers["User-Agent"] = "PacketStudio-educational";
  let last: SourceHit = { id: source, status: "unavailable", reason: "network" };
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const response = await doFetch(url, { headers, signal });
      if (response.status === 403 || response.status === 429) {
        last = { id: source, status: "unavailable", http: response.status, reason: "rate-limit" };
        if (attempt === 0) {
          await new Promise((resolve) => setTimeout(resolve, 250));
          continue;
        }
        return last;
      }
      const text = await response.text();
      let body: unknown = null;
      try {
        body = text ? JSON.parse(text) : null;
      } catch {
        return { id: source, status: response.status === 404 ? "not-found" : "unavailable", http: response.status, reason: "not-json" };
      }
      return hitFromBody(source, response.status, body);
    } catch (error) {
      const aborted = signal.aborted || (error instanceof Error && error.name === "AbortError");
      last = { id: source, status: "unavailable", reason: aborted ? "timeout" : "network" };
      if (aborted) return last;
    }
  }
  return last;
}

export async function gatherIntel(
  cveId: string,
  deps?: { fetch?: typeof fetch; signal?: AbortSignal; refresh?: boolean; cache?: Map<string, { at: number; lookup: IntelLookup }>; now?: number; kevIds?: Set<string>; worker?: string },
): Promise<IntelLookup> {
  const id = cveId.toUpperCase();
  const now = deps?.now ?? Date.now();
  const cache = deps?.cache ?? memory;
  if (!CVE_RE.test(id)) {
    const lesson = lessonFromSources(id || "CVE-0000-0000", [{ id: "nvd", status: "not-found", reason: "invalid" }]);
    lesson.evidence.state = "not-found";
    return { ok: false, error: "Invalid CVE identifier", lesson };
  }
  if (!deps?.refresh) {
    const cached = cache.get(id);
    if (cached && now - cached.at < INTEL_TTL_MS) return cached.lookup;
    if (!deps?.cache && inflight.has(id)) return inflight.get(id)!;
  }
  const run = (async () => {
    const doFetch = deps?.fetch ?? fetch;
    const signal = deps?.signal ?? AbortSignal.timeout(12000);
    const hits = await Promise.all(SOURCES.map((source) => readOne(source, id, doFetch, signal, deps?.worker)));
    const lesson = lessonFromSources(id, hits, new Date(now).toISOString(), {
      kev: deps?.kevIds ? deps.kevIds.has(id) : undefined,
    });
    const unavailable = lesson.evidence.state === "source-unavailable";
    const lookup: IntelLookup = {
      ok: !unavailable,
      error: unavailable ? "One or more sources were unavailable, and none returned a record. This is not a not-found result." : undefined,
      lesson,
    };
    if (!unavailable) cache.set(id, { at: now, lookup });
    return lookup;
  })();
  if (!deps?.cache && !deps?.refresh) {
    inflight.set(id, run);
    void run.finally(() => inflight.delete(id));
  }
  return run;
}

export function nvdStamp(date: Date): string {
  const pad = (value: number, width = 2) => String(value).padStart(width, "0");
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}T${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}.${pad(date.getUTCMilliseconds(), 3)}`;
}

export function recentRange(preset: "today" | "yesterday" | "7" | "30", now: Date): { start: string; end: string } {
  const end = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const start = new Date(end);
  if (preset === "yesterday") {
    start.setUTCDate(start.getUTCDate() - 1);
    end.setUTCDate(end.getUTCDate() - 1);
  } else if (preset === "7") start.setUTCDate(start.getUTCDate() - 6);
  else if (preset === "30") start.setUTCDate(start.getUTCDate() - 29);
  return { start: start.toISOString().slice(0, 10), end: end.toISOString().slice(0, 10) };
}

export function recentUrl(query: RecentQuery): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(query.start) || !/^\d{4}-\d{2}-\d{2}$/.test(query.end)) return null;
  const start = new Date(`${query.start}T00:00:00.000Z`);
  const end = new Date(`${query.end}T23:59:59.999Z`);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || end < start) return null;
  if (end.getTime() - start.getTime() > 120 * 24 * 60 * 60 * 1000) return null;
  const params = new URLSearchParams({
    pubStartDate: nvdStamp(start),
    pubEndDate: nvdStamp(new Date(`${query.end}T23:59:59.999Z`)),
    resultsPerPage: "20",
    startIndex: String(Math.max(0, query.startIndex ?? 0)),
  });
  if (query.keyword?.trim()) params.set("keywordSearch", query.keyword.trim());
  return `https://services.nvd.nist.gov/rest/json/cves/2.0?${params.toString()}`;
}

function summarizeRecent(cve: Record<string, unknown>): RecentItem | null {
  const id = typeof cve.id === "string" ? cve.id : "";
  if (!CVE_RE.test(id)) return null;
  const descriptions = Array.isArray(cve.descriptions) ? cve.descriptions : [];
  const english = descriptions.find((item) => (item as { lang?: string }).lang === "en") as { value?: string } | undefined;
  const description = (english?.value ?? (descriptions[0] as { value?: string } | undefined)?.value ?? "").replace(/\s+/g, " ").trim();
  const metrics = cve.metrics as { cvssMetricV31?: { cvssData?: { baseScore?: number; baseSeverity?: string } }[] } | undefined;
  const cvssData = metrics?.cvssMetricV31?.[0]?.cvssData;
  const weaknesses = Array.isArray(cve.weaknesses) ? cve.weaknesses : [];
  const cwes = weaknesses
    .flatMap((item) => ((item as { description?: { value?: string }[] }).description ?? []).map((row) => row.value ?? ""))
    .filter((value) => value.startsWith("CWE-"));
  const products: string[] = [];
  const configs = Array.isArray(cve.configurations) ? cve.configurations : [];
  for (const config of configs) {
    const nodes = Array.isArray((config as { nodes?: unknown[] }).nodes) ? (config as { nodes: unknown[] }).nodes : [];
    for (const node of nodes) {
      const matches = Array.isArray((node as { cpeMatch?: { criteria?: string }[] }).cpeMatch) ? (node as { cpeMatch: { criteria?: string }[] }).cpeMatch : [];
      for (const match of matches) {
        const parts = (match.criteria ?? "").split(":");
        if (parts[3] && parts[4] && parts[3] !== "*" && parts[4] !== "*") products.push(`${parts[3]} ${parts[4]}`.replace(/_/g, " "));
      }
    }
  }
  const references = Array.isArray(cve.references) ? cve.references : [];
  const advisory = (references.find((item) => typeof (item as { url?: string }).url === "string") as { url?: string } | undefined)?.url;
  const patch = /upgrade to|update to|fixed in/i.test(description) ? "yes" : "unknown";
  const completeness = description && products.length && cwes.length && cvssData?.baseScore != null ? "full" : description ? "partial" : "empty";
  return {
    id,
    published: typeof cve.published === "string" ? cve.published : undefined,
    description: description.slice(0, 280),
    severity: cvssData?.baseSeverity,
    cvss: cvssData?.baseScore != null ? String(cvssData.baseScore) : undefined,
    cwes,
    products: products.slice(0, 3),
    vulnStatus: typeof cve.vulnStatus === "string" ? cve.vulnStatus : undefined,
    completeness,
    visualization: /reverse proxy|buffer overflow|kernel|firewall|framework|library|credential/i.test(description) ? "architecture" : "information",
    patch,
    advisory,
  };
}

export async function fetchRecent(query: RecentQuery, deps?: { fetch?: typeof fetch; signal?: AbortSignal; worker?: string }): Promise<RecentPage> {
  const direct = recentUrl(query);
  const url = direct && deps?.worker ? deps.worker + "/recent?" + new URLSearchParams({
    start: query.start, end: query.end, startIndex: String(query.startIndex ?? 0), keyword: query.keyword ?? "",
  }) : direct;
  const fetchedAt = new Date().toISOString();
  if (!url) return { ok: false, status: "bad-range", error: "Date range must be valid and at most 120 days.", total: 0, startIndex: 0, items: [], fetchedAt };
  try {
    const response = await (deps?.fetch ?? fetch)(url, { headers: { Accept: "application/json" }, signal: deps?.signal ?? AbortSignal.timeout(12000) });
    if (response.status === 403 || response.status === 429) {
      return { ok: false, status: "rate-limit", error: "NVD rate limit. The recent list was not treated as empty.", total: 0, startIndex: query.startIndex ?? 0, items: [], fetchedAt };
    }
    if (!response.ok) return { ok: false, status: "unavailable", error: `NVD returned ${response.status}.`, total: 0, startIndex: query.startIndex ?? 0, items: [], fetchedAt };
    const body = (await response.json()) as { totalResults?: number; vulnerabilities?: { cve?: Record<string, unknown> }[] };
    const items = (body.vulnerabilities ?? []).map((item) => (item.cve ? summarizeRecent(item.cve) : null)).filter((item): item is RecentItem => Boolean(item));
    return { ok: true, total: body.totalResults ?? items.length, startIndex: query.startIndex ?? 0, items, fetchedAt };
  } catch {
    return { ok: false, status: "unavailable", error: "NVD did not answer. This is not an empty publication day.", total: 0, startIndex: query.startIndex ?? 0, items: [], fetchedAt };
  }
}

interface CacheFile {
  lessons: Record<string, IntelLesson & { savedAt: number }>;
}

function readFile(storage: KeyValue): CacheFile {
  try {
    const parsed = JSON.parse(storage.getItem(CACHE_KEY) || "") as CacheFile;
    if (parsed && typeof parsed.lessons === "object") return parsed;
  } catch {
    /* empty cache */
  }
  return { lessons: {} };
}

export function readCachedLesson(storage: KeyValue, id: string, now = Date.now(), ttl = INTEL_TTL_MS): { lesson: IntelLesson; expired: boolean } | null {
  const file = readFile(storage);
  const lesson = file.lessons[id.toUpperCase()];
  if (!lesson) return null;
  return { lesson, expired: now - lesson.savedAt >= ttl };
}

export function writeCachedLesson(storage: KeyValue, lesson: IntelLesson, now = Date.now()): { changed: boolean; lesson: IntelLesson } {
  const file = readFile(storage);
  const previous = file.lessons[lesson.evidence.id];
  const changed = Boolean(previous && previous.fingerprint !== lesson.fingerprint);
  const history = previous
    ? [...(previous.history ?? []), ...(changed ? [{ fingerprint: previous.fingerprint, checkedAt: previous.checkedAt, state: previous.evidence.state, cvss: previous.evidence.cvss, product: previous.evidence.products[0] }] : [])].slice(-5)
    : lesson.history;
  const stored = { ...lesson, history };
  file.lessons[lesson.evidence.id] = { ...stored, savedAt: now };
  storage.setItem(CACHE_KEY, JSON.stringify(file));
  return { changed, lesson: stored };
}

export function loadBookmarks(storage: KeyValue): string[] {
  try {
    const parsed = JSON.parse(storage.getItem(BOOKMARK_KEY) || "[]") as unknown;
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string" && CVE_RE.test(item)) : [];
  } catch {
    return [];
  }
}

export function toggleBookmark(storage: KeyValue, id: string): string[] {
  const upper = id.toUpperCase();
  const current = loadBookmarks(storage);
  const next = current.includes(upper) ? current.filter((item) => item !== upper) : [...current, upper].slice(0, 40);
  storage.setItem(BOOKMARK_KEY, JSON.stringify(next));
  return next;
}

export function nextExpiredBookmark(storage: KeyValue, now = Date.now(), ttl = INTEL_TTL_MS): string | null {
  for (const id of loadBookmarks(storage)) {
    const cached = readCachedLesson(storage, id, now, ttl);
    if (cached?.expired) return id;
  }
  return null;
}
