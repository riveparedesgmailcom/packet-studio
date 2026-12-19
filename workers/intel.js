/**
 * Allowlisted CVE proxy for a Cloudflare Worker.
 * Bundled into the private demo under /intel.
 *
 * Routes:
 *   GET /health
 *   GET /cve?cveId=CVE-2026-155940
 *   GET /recent?start=YYYY-MM-DD&end=YYYY-MM-DD&startIndex=0&keyword=
 *   GET /kev
 *   GET /source/{cveawg|nvd|redhat|ubuntu|ghsa|msrc|cisco|cvelist}?cveId=
 */
const CVE = /^CVE-\d{4}-\d{4,7}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const SOURCES = new Set(["cveawg", "nvd", "redhat", "ubuntu", "ghsa", "msrc", "cisco", "cvelist"]);
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const WINDOW_MS = 60_000;
const LIMIT = 30;
const hits = new Map();

function cors(response) {
  const headers = new Headers(response.headers);
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Access-Control-Allow-Methods", "GET, OPTIONS");
  headers.set("Access-Control-Allow-Headers", "Accept");
  return new Response(response.body, { status: response.status, headers });
}

function json(body, status) {
  return cors(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

function allowed(ip) {
  const now = Date.now();
  if (hits.size >= 4096) {
    for (const [key, times] of hits) if (now - times[times.length - 1] >= WINDOW_MS) hits.delete(key);
    if (hits.size >= 4096 && !hits.has(ip)) return false;
  }
  const recent = (hits.get(ip) || []).filter((time) => now - time < WINDOW_MS);
  if (recent.length >= LIMIT) {
    hits.set(ip, recent);
    return false;
  }
  recent.push(now);
  hits.set(ip, recent);
  return true;
}

function cveListPath(id) {
  const match = id.match(/^CVE-(\d{4})-(\d{4,7})$/);
  if (!match) return null;
  const digits = match[2].padStart(4, "0");
  return `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${match[1]}/${digits.slice(0, -3)}xxx/${id}.json`;
}

function sourceUrl(source, id) {
  switch (source) {
    case "nvd":
      return `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`;
    case "cveawg":
      return `https://cveawg.mitre.org/api/cve/${encodeURIComponent(id)}`;
    case "cvelist":
      return cveListPath(id);
    case "redhat":
      return `https://access.redhat.com/hydra/rest/securitydata/cve/${encodeURIComponent(id)}.json`;
    case "ubuntu":
      return `https://ubuntu.com/security/cves/${encodeURIComponent(id)}.json`;
    case "ghsa":
      return `https://api.github.com/advisories?cve_id=${encodeURIComponent(id)}`;
    case "msrc":
      return `https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?$filter=${encodeURIComponent(`cveNumber eq '${id}'`)}`;
    case "cisco":
      return `https://sec.cloudapps.cisco.com/security/center/publicationService.x?cves=${encodeURIComponent(id)}&resultsPerPage=1`;
    default:
      return null;
  }
}

function nvdStamp(date) {
  const pad = (value, width = 2) => String(value).padStart(width, "0");
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}T${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}.${pad(date.getUTCMilliseconds(), 3)}`;
}

async function pull(url, headers) {
  let last = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const response = await fetch(url, { headers, redirect: "error", signal: AbortSignal.timeout(9000) });
      if ((response.status === 403 || response.status === 429) && attempt === 0) {
        last = response;
        await new Promise((resolve) => setTimeout(resolve, 400));
        continue;
      }
      return response;
    } catch {
      last = null;
    }
  }
  return last;
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return cors(new Response(null, { status: 204 }));
    const url = new URL(request.url);
    if (url.pathname === "/health") return json({ ok: true, service: "packet-studio-intel", ai: false }, 200);
    if (request.method !== "GET") return json({ error: "Method not allowed" }, 405);
    const ip = request.headers.get("CF-Connecting-IP") || "local";
    if (!allowed(ip)) return json({ error: "Rate limit. Try again shortly." }, 429);
    const sourceName = url.pathname.startsWith("/source/") ? url.pathname.slice("/source/".length) : "";
    const wantsRecent = url.pathname === "/recent";
    const wantsCve = url.pathname === "/cve";
    const wantsKev = url.pathname === "/kev";
    if (!wantsRecent && !wantsCve && !wantsKev && !SOURCES.has(sourceName)) return json({ error: "Not found" }, 404);
    const headers = { Accept: "application/json" };
    if (sourceName === "ghsa" || wantsCve) headers["User-Agent"] = "PacketStudio-educational";
    if (env.NVD_API_KEY && (sourceName === "nvd" || wantsRecent)) headers.apiKey = env.NVD_API_KEY;
    if (wantsKev) {
      const cacheKey = new Request("https://packet-studio.invalid/intel/kev", { method: "GET" });
      const cache = globalThis.caches?.default;
      const hit = await cache?.match(cacheKey).catch(() => undefined);
      if (hit) return cors(hit);
      const response = await pull(KEV_URL, { Accept: "application/json" });
      if (!response?.ok) return json({ error: "KEV catalog did not answer. Unknown is not the same as absent." }, 502);
      let ids = null;
      try {
        const body = await response.json();
        const rows = Array.isArray(body?.vulnerabilities) ? body.vulnerabilities : null;
        ids = rows && rows.map((row) => String(row.cveID || "").toUpperCase()).filter((id) => CVE.test(id));
      } catch {
        ids = null;
      }
      if (!ids) return json({ error: "KEV catalog was not a list. Unknown is not the same as absent." }, 502);
      const stored = json({ ids, count: ids.length }, 200);
      if (cache) ctx.waitUntil(cache.put(cacheKey, stored.clone()).catch(() => undefined));
      return stored;
    }
    let upstream = "";
    if (wantsRecent) {
      const start = url.searchParams.get("start") || "";
      const end = url.searchParams.get("end") || "";
      if (!DAY.test(start) || !DAY.test(end)) return json({ error: "Bad date range" }, 400);
      const from = new Date(`${start}T00:00:00.000Z`);
      const to = new Date(`${end}T23:59:59.999Z`);
      if (Number.isNaN(from.getTime()) || to < from || to.getTime() - from.getTime() > 120 * 86400000) {
        return json({ error: "Date range must be within 120 days" }, 400);
      }
      const params = new URLSearchParams({
        pubStartDate: nvdStamp(from),
        pubEndDate: nvdStamp(to),
        resultsPerPage: "20",
        startIndex: String(Math.max(0, Number(url.searchParams.get("startIndex") || 0) || 0)),
      });
      const keyword = (url.searchParams.get("keyword") || "").trim();
      if (keyword) params.set("keywordSearch", keyword.slice(0, 80));
      upstream = `https://services.nvd.nist.gov/rest/json/cves/2.0?${params.toString()}`;
    } else {
      const id = (url.searchParams.get("cveId") || "").toUpperCase();
      if (!CVE.test(id)) return json({ error: "Bad CVE id" }, 400);
      if (wantsCve) upstream = sourceUrl("cveawg", id);
      else upstream = sourceUrl(sourceName, id);
    }
    if (!upstream) return json({ error: "Source not allowlisted" }, 400);
    const cacheKey = new Request(`https://packet-studio.invalid/intel${url.pathname}?${url.searchParams.toString()}`, { method: "GET" });
    const cache = globalThis.caches?.default;
    const hit = await cache?.match(cacheKey).catch(() => undefined);
    if (hit) return cors(hit);
    const response = await pull(upstream, headers);
    if (!response) return json({ error: "Source did not answer. This is not a not-found result." }, 502);
    const stored = new Response(response.body, {
      status: response.status,
      headers: { "Content-Type": "application/json", "Cache-Control": response.ok ? "public, max-age=3600" : "no-store" },
    });
    if (response.ok && cache) ctx.waitUntil(cache.put(cacheKey, stored.clone()).catch(() => undefined));
    return cors(stored);
  },
};
