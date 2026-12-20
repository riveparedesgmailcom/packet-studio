// Bundle the Vite output and allowlisted proxy into one private Worker.
import { readFileSync, readdirSync, mkdirSync, writeFileSync } from "node:fs";
import { extname, relative, join, sep } from "node:path";
const mime = { ".html":"text/html", ".js":"text/javascript", ".css":"text/css", ".svg":"image/svg+xml", ".json":"application/json" };
const assets = [];
for (const path of readdirSync("dist", {recursive:true,withFileTypes:true})) {
  if (!path.isFile()) continue;
  const key = "/" + relative("dist", join(path.parentPath, path.name)).split(sep).join("/");
  const type = mime[extname(key)];
  if (!type) throw new Error("Unsupported asset " + key);
  let body = readFileSync("dist" + key, "utf8");
  if (key === "/index.html") body = body.replace(/<link[^>]*href="https:\/\/fonts\.(?:googleapis|gstatic)\.com[^"]*"[^>]*>/g, "").replace("<head>", '<head><meta name="packet-intel" content="/intel">');
  assets.push([key,[body,type]]);
}
const api = readFileSync("workers/intel.js","utf8").replace("export default {","const api = {");
const code = api + "\nconst assets = new Map(" + JSON.stringify(assets) + ");\n" + `
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (!["GET","HEAD"].includes(request.method)) return new Response(null,{status:405});
    if (url.pathname.startsWith("/intel/")) {
      url.pathname = url.pathname.slice(6);
      const response = await api.fetch(new Request(url, {headers: request.headers}), env, ctx);
      const result = new Response(response.body, response);
      result.headers.delete("Access-Control-Allow-Origin");
      result.headers.set("X-Content-Type-Options", "nosniff");
      return result;
    }
    const asset = assets.get(url.pathname === "/" ? "/index.html" : url.pathname);
    if (!asset) return new Response("Not found", {status:404});
    return new Response(request.method === "HEAD" ? null : asset[0], {headers:{
      "Content-Type":asset[1] + "; charset=utf-8",
      "Cache-Control":url.pathname.startsWith("/assets/") ? "private, max-age=86400" : "private, no-cache",
      "X-Content-Type-Options":"nosniff",
    }});
  }
};`;
mkdirSync("artifacts/worker",{recursive:true});
writeFileSync("artifacts/worker/index.js",code);
const worker = (await import("../artifacts/worker/index.js")).default;
for (const [path,status] of [["/",200],["/intel/health",200],["/intel/source/freeform",404],["/intel/source/nvd?cveId=bad",400]]) {
  const r = await worker.fetch(new Request("https://demo.invalid" + path), {}, {});
  if (r.status !== status) throw new Error("Unexpected Worker response " + path);
}
