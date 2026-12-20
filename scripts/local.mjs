import { createServer } from "node:http";
import { existsSync } from "node:fs";
import { spawn } from "node:child_process";

const portable = new URL("../app.mjs", import.meta.url);
const app = (await import(existsSync(portable) ? portable.href : "../artifacts/worker/index.js")).default;
const port = Number(process.env.PORT || 4173);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error("PORT must be between 1 and 65535.");
  process.exit(1);
}
const host = "127.0.0.1";
const origin = "http://" + host + ":" + port;
const offline = process.argv.includes("--offline");
const server = createServer(async (req, res) => {
  const fail = (status, message) => { res.writeHead(status, { "Content-Type":"text/plain" }); res.end(message); };
  if (req.headers.host !== host + ":" + port || (req.headers.origin && req.headers.origin !== origin)
    || req.headers["sec-fetch-site"] === "cross-site") return fail(403, "Local requests only");
  if (!["GET","HEAD"].includes(req.method)) return fail(405, "Read only");
  try {
    const url = new URL(req.url, origin);
    if (url.origin !== origin) return fail(403, "Local requests only");
    if (offline && url.pathname.startsWith("/intel/") && url.pathname !== "/intel/health") {
      return fail(503, "Offline mode");
    }
    const response = await app.fetch(new Request(url, {method:req.method}), {}, {waitUntil(p){ void p.catch(() => {}); }});
    const bytes = Buffer.from(await response.arrayBuffer());
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(req.method === "HEAD" ? undefined : bytes);
  } catch {
    fail(502, "Request unavailable");
  }
});
server.on("error", error => {
  console.error(error.code === "EADDRINUSE" ? "Port busy. Try PORT=" + (port === 4174 ? 4175 : 4174) + " bash start.sh" : error.message);
  process.exitCode = 1;
});
server.listen(port, host, () => {
  console.log("Packet Studio  " + origin + (offline ? "  (offline)" : "") + "\nPress Ctrl+C to stop.");
  if (process.platform === "win32" && !process.argv.includes("--no-open")) {
    const child = spawn("explorer.exe", [origin], {detached:true,stdio:"ignore"});
    child.on("error", () => console.log("Open " + origin + " in your browser."));
    child.unref();
  }
});
