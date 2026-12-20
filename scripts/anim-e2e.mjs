import { cpSync, mkdirSync } from "node:fs";
import { spawn } from "node:child_process";
import { chromium } from "playwright";

const base = process.env.BASE_URL || "http://127.0.0.1:4173";
mkdirSync("artifacts", { recursive: true });
cpSync("dist", "artifacts/dist", {recursive:true});
await import("./package-private.mjs");
const browser = await chromium.launch({ args: ["--no-sandbox", "--disable-dev-shm-usage"] });
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
const errors = [];
const local = spawn(process.execPath, ["scripts/local.mjs","--offline","--no-open"], {env:{...process.env,PORT:"4189"},stdio:"inherit"});
page.on("pageerror", (error) => errors.push(String(error)));
try {
  const localUrl = "http://127.0.0.1:4189";
  for (let i=0; i<50; i++) {
    if (await fetch(localUrl + "/intel/health").then(r => r.ok).catch(() => false)) break;
    await page.waitForTimeout(100);
  }
  const requests = [];
  page.on("request", r => { if (/^https?:/.test(r.url()) && !r.url().startsWith(localUrl)) requests.push(r.url()); });
  await page.goto(localUrl, {waitUntil:"networkidle"});
  if (requests.length) errors.push("Offline app loaded external URLs " + requests.join(", "));
  page.setDefaultTimeout(6000);
  const guide = page.locator(".ps-guide");
  for (const [name, expected] of [["Normal echo","16 bytes"],["Patched","silent"],["Memory leak","boundary"]]) {
    await guide.getByRole("button",{name:new RegExp(name)}).click();
    await page.locator(".ps-caption").filter({hasText:expected}).waitFor();
  }
  await guide.locator("summary").click();
  await guide.getByText(/Size is a clue/).waitFor();
  await page.screenshot({ path:"artifacts/guide.png" });
  await page.getByLabel("Language",{exact:true}).selectOption("es");
  await page.getByLabel("Detail",{exact:true}).selectOption("beginner");
  await page.locator(".ps-caption").filter({hasText:"página adjunta"}).waitFor();
  await page.getByLabel("Detail",{exact:true}).selectOption("advanced");
  await page.locator(".ps-caption").filter({hasText:"respuesta descifrada"}).waitFor();
  await page.getByLabel("Language",{exact:true}).selectOption("en");
  await page.getByLabel("Detail",{exact:true}).selectOption("intermediate");
  await guide.getByRole("checkbox").check();
  await guide.getByRole("button",{name:/Patched/}).click();
  await guide.getByRole("button",{name:/Back/}).click();
  await page.getByRole("button",{name:"Play",exact:true}).click();
  await guide.getByRole("button",{name:/Patched/,pressed:true}).waitFor({timeout:10000});
  await page.getByRole("button",{name:"Play",exact:true}).waitFor();
  await page.reload({waitUntil:"networkidle"});
  await page.getByRole("button",{name:/Skip to first event/}).click();
  await page.locator(".ps-flight-list button").first().click();
  await page.locator(".ps-event-picker select").selectOption({index:2});
  const notes = page.locator(".ps-notes-btn");
  await notes.click();
  await page.locator("#new-note").fill("Follow the response");
  await page.getByRole("button",{name:"Save note"}).click();
  await page.reload({waitUntil:"networkidle"});
  await notes.focus();
  await page.keyboard.press("Space");
  await page.locator(".ps-note-time").click();
  if (await page.getByLabel("Lesson time").inputValue() !== "13") errors.push("Note did not seek to response");
  await notes.click();
  await page.getByRole("button",{name:"Delete",exact:true}).click();
  await page.getByRole("button",{name:"Undo deletion"}).click();
  await page.getByText("Follow the response",{exact:true}).waitFor();
  await page.screenshot({path:"artifacts/notes.png"});
  await page.keyboard.press("Escape");
  const btn = name=>page.getByRole("button",{name,exact:true});
  await btn("3D").click();
  await page.locator(".ps-world svg path").first().waitFor({state:"attached"});
  await btn("Rotate right").click();
  await page.locator(".ps-dot3").first().waitFor();
  await page.screenshot({path:"artifacts/orbit.png"});
  await btn("2D").click();
  await btn("Lab").click();
  await page.getByRole("button",{name:/Next evidence/}).click();
  await page.getByRole("button",{name:/Next evidence/}).click();
  for(const item of await page.locator(".ps-clue").filter({hasText:"trace_id="}).all()) await item.click();
  await btn("Check evidence").click();
  await page.getByText(/Matching trace/).waitFor();
  await page.screenshot({path:"artifacts/hunt.png"});
  await btn("Threat model").click();
  await page.locator(".ps-lab input").check();
  await page.getByText(/Reviewed · 1/).waitFor();
  await btn("Intel").click();
  await page.getByText(/Built-in lesson/).waitFor();
  await page.setViewportSize({width:390,height:844});
  await btn("Network").click();
  await btn("3D").click();
  await page.locator(".ps-world svg path").first().waitFor({state:"attached"});
  await page.screenshot({path:"artifacts/phone-3d.png"});
  await btn("2D").click();
  await page.getByLabel("Search",{exact:true}).fill("DNS");
  await btn("Show").click();
  await btn("3D").click();
  await page.locator(".ps-key3").waitFor();
  await page.screenshot({path:"artifacts/dns-3d.png"});
  page.setDefaultTimeout(30000);
  await page.goto(base, { waitUntil: "networkidle" });
  for (const [width, height] of [[375, 812], [390, 844], [430, 932], [768, 1024], [1366, 768], [1920, 1080]]) {
    await page.setViewportSize({ width, height });
    const play = await page.getByRole("button", { name: "Play", exact: true }).boundingBox();
    if (!play || play.y + play.height > height) errors.push("Playback below viewport " + width);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
    if (overflow) errors.push("Horizontal overflow " + width);
    await page.screenshot({ path: "artifacts/viewport-" + width + "x" + height + ".png" });
  }
  await page.setViewportSize({width:1280,height:800});
  await page.getByRole("button",{name:/Skip to first event/}).click();
  await page.locator(".ps-packet").first().waitFor({timeout:5000});
  await page.locator(".ps-live").click();
  await page.getByTestId("incident").waitFor({timeout:5000});
  await page.getByLabel("Search").fill("CVE-2026-155940");
  await page.getByRole("button", { name: "Show", exact: true }).click();
  await page.getByRole("heading", { name: /CVE-2026-155940/ }).waitFor({ timeout: 40000 });
  await page.getByRole("button", { name: "Play" }).click();
  await page.waitForTimeout(1200);

  await page.getByRole("button", { name: "Pause" }).click();
  for (const width of [390, 1280]) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 800 });
    const stage = page.locator(".ps-stage");
    await stage.locator(".ps-node-label").first().waitFor();
    await stage.screenshot({ path: "artifacts/topology-" + width + ".png" });
    const clipped = await stage.evaluate((root) => {
      const bounds = root.getBoundingClientRect();
      return [...root.querySelectorAll(".ps-node-label, .ps-art svg")].some(node => {
        const box = node.getBoundingClientRect();
        return box.left < bounds.left || box.right > bounds.right || box.top < bounds.top || box.bottom > bounds.bottom;
      });
    });
    if (clipped) errors.push("Device outside stage at " + width);
  }
  await page.screenshot({ path: "artifacts/cve-2026-155940.png", fullPage: true });
  await page.getByRole("button", { name: "Logs", exact: true }).click();
  const logs = page.getByTestId("incident");
  await logs.waitFor();
  if (await logs.locator("code").count() !== 0) throw new Error("Logs revealed early");
  await logs.getByRole("button", { name:/Suspicious activity/ }).click();
  if (await logs.locator("code").count() !== 1) throw new Error("Missing first event");
  await logs.getByRole("button", { name:/Possible impact/ }).click();
  await logs.locator("code", { hasText: "route=restricted" }).waitFor({ timeout: 5000 });
  if (await logs.locator("code").count() !== 2) throw new Error("Missing incident evidence");
  await logs.screenshot({ path: "artifacts/incident.png" });
  await page.getByRole("button", { name: "Restart", exact:true }).click();
  if (await logs.locator("code").count()) throw new Error("Restart leaked future logs");
  await logs.getByRole("button", { name:"Show all logs" }).click();
  await logs.locator("code", { hasText: "route=restricted" }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await logs.screenshot({ path: "artifacts/incident-mobile.png" });
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByRole("button", { name: "Export", exact: true }).click();
  await page.getByLabel("Export scope").selectOption("stage");
  await page.getByLabel("Export speed").selectOption("4");
  await page.getByLabel("Resolution").selectOption("1280x720");
  await page.getByLabel("Frame rate").selectOption("24");
  await page.getByRole("button", { name: "Record" }).click();
  await page.getByLabel("Exported lesson").waitFor({ timeout: 60000 });
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: /Download/ }).click();
  await (await download).saveAs("artifacts/cve-2026-155940-stage.webm");
} catch (error) {
  await page.screenshot({ path: "artifacts/anim-failure.png" }).catch(() => {});
  errors.push(String(error));
}
local.kill();
await browser.close();
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
console.log("animation evidence written to artifacts/");
