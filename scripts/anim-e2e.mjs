import { mkdirSync } from "node:fs";
import { chromium } from "playwright";

const base = process.env.BASE_URL || "http://127.0.0.1:4173";
mkdirSync("artifacts", { recursive: true });
const browser = await chromium.launch({ args: ["--no-sandbox", "--disable-dev-shm-usage"] });
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
const errors = [];
page.on("pageerror", (error) => errors.push(String(error)));
try {
  await page.goto(base, { waitUntil: "networkidle" });
  await page.getByLabel("Search").fill("CVE-2026-155940");
  await page.getByRole("button", { name: "Show" }).click();
  await page.getByRole("heading", { name: /CVE-2026-155940/ }).waitFor({ timeout: 40000 });
  await page.getByRole("button", { name: "Play" }).click();
  await page.waitForTimeout(1200);
  await page.screenshot({ path: "artifacts/cve-2026-155940.png" });
  await page.getByRole("button", { name: "Pause" }).click();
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
await browser.close();
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
console.log("animation evidence written to artifacts/");
