/**
 * Optional NVD proxy for a Cloudflare Worker.
 * Not deployed. No credentials. Do not publish this without an explicit decision.
 *
 * GET /cve?cveId=CVE-2014-0160
 */
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname !== "/cve") return new Response("Not found", { status: 404 });
    const id = (url.searchParams.get("cveId") || "").toUpperCase();
    if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) return new Response("Bad CVE id", { status: 400 });
    const upstream = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`;
    const cacheKey = new Request(upstream, { method: "GET" });
    const hit = await caches.default.match(cacheKey);
    if (hit) return hit;
    const response = await fetch(upstream, { headers: { Accept: "application/json" } });
    if (!response.ok) return new Response(response.body, { status: response.status });
    const stored = new Response(response.body, response);
    stored.headers.set("Cache-Control", "public, max-age=3600");
    ctx.waitUntil(caches.default.put(cacheKey, stored.clone()));
    return stored;
  },
};
