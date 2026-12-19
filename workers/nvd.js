/**
 * NVD proxy for a Cloudflare Worker.
 * Not deployed. No account, zone, or DNS is changed by this file.
 *
 * Routes:
 *   GET /health
 *   GET /cve?cveId=CVE-2014-0160
 *
 * Optional secret: NVD_API_KEY, sent as the apiKey header only if the
 * Worker environment defines it. Do not put a key in this source file.
 */
const CVE = /^CVE-\d{4}-\d{4,7}$/;
const WINDOW_MS = 60_000;
const LIMIT = 30;
const hits = new Map();

function cors(response) {
  const headers = new Headers(response.headers);
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Access-Control-Allow-Methods", "GET, OPTIONS");
  headers.set("Access-Control-Allow-Headers", "Accept");
  headers.set("Cache-Control", headers.get("Cache-Control") || "public, max-age=300");
  return new Response(response.body, { status: response.status, headers });
}

function json(body, status) {
  return cors(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

function allowed(ip) {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((time) => now - time < WINDOW_MS);
  if (recent.length >= LIMIT) {
    hits.set(ip, recent);
    return false;
  }
  recent.push(now);
  hits.set(ip, recent);
  return true;
}

async function readNvd(id, apiKey) {
  const upstream = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`;
  const headers = { Accept: "application/json" };
  if (apiKey) headers.apiKey = apiKey;
  let last = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const response = await fetch(upstream, { headers, signal: AbortSignal.timeout(12000) });
      if (response.status === 403 || response.status === 429) {
        last = response;
        if (attempt === 0) {
          await new Promise((resolve) => setTimeout(resolve, 400));
          continue;
        }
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
    if (url.pathname === "/health") return json({ ok: true, service: "packet-studio-nvd" }, 200);
    if (url.pathname !== "/cve") return json({ error: "Not found" }, 404);
    if (request.method !== "GET") return json({ error: "Method not allowed" }, 405);
    const id = (url.searchParams.get("cveId") || "").toUpperCase();
    if (!CVE.test(id)) return json({ error: "Bad CVE id" }, 400);
    const ip = request.headers.get("CF-Connecting-IP") || "local";
    if (!allowed(ip)) return json({ error: "Rate limit. Try again shortly." }, 429);
    const cacheKey = new Request(`https://packet-studio.invalid/nvd/${id}`, { method: "GET" });
    const hit = await caches.default.match(cacheKey);
    if (hit) return cors(hit);
    const response = await readNvd(id, env.NVD_API_KEY);
    if (!response) return json({ error: "NVD did not answer. Library lessons still work offline." }, 502);
    if (!response.ok) return json({ error: `NVD returned ${response.status}.` }, response.status);
    const stored = new Response(response.body, {
      status: 200,
      headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600" },
    });
    ctx.waitUntil(caches.default.put(cacheKey, stored.clone()));
    return cors(stored);
  },
};
