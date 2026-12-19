import { chromium } from "playwright";

const base = process.env.BASE_URL || "http://127.0.0.1:4173";
const viewports = [
  [1920, 1080],
  [1366, 768],
  [1024, 768],
  [768, 1024],
  [390, 844],
  [375, 812],
];
const browser = await chromium.launch({ args: ["--no-sandbox"] });
const errors = [];
for (const [width, height] of viewports) {
  const page = await browser.newPage({ viewport: { width, height } });
  page.on("pageerror", (error) => errors.push(`${width}x${height} ${error}`));
  await page.goto(base, { waitUntil: "networkidle" });
  await page.getByText("PACKET STUDIO").waitFor();
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
  );
  if (overflow) errors.push(`${width}x${height} horizontal overflow`);
  await page.close();
}
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
page.on("pageerror", (error) => errors.push(String(error)));
await page.goto(base, { waitUntil: "networkidle" });
await page.getByLabel("Search").fill("SMB");
await page.keyboard.press("Enter");
await page.getByRole("heading", { name: /SMB session/ }).waitFor();
await page.getByLabel("Detail").selectOption("beginner");
await page.getByLabel("Language").selectOption("es");
await page.getByRole("button", { name: "Reproducir" }).click();
await page.waitForTimeout(250);
await page.getByRole("button", { name: "Pausa" }).click();
await page.getByRole("button", { name: "Exportar", exact: true }).click();
await page.getByLabel("Export scope").selectOption("stage");
await page.getByLabel("Export speed").selectOption("4");
await page.getByLabel("Resolution").selectOption("1280x720");
await page.getByLabel("Frame rate").selectOption("24");
await page.getByRole("button", { name: "Grabar" }).click();
await page.getByLabel("Exported lesson").waitFor({ timeout: 30000 });
const clip = await page.evaluate(async () => {
  const video = document.querySelector("video[aria-label='Exported lesson']");
  await new Promise((resolve) => {
    if (video.readyState >= 1) resolve();
    else video.addEventListener("loadedmetadata", () => resolve(), { once: true });
  });
  await video.play().catch(() => {});
  await new Promise((resolve) => setTimeout(resolve, 300));
  return { width: video.videoWidth, height: video.videoHeight, time: video.currentTime };
});
if (clip.width !== 1280 || clip.height !== 720 || clip.time <= 0) errors.push(`clip ${JSON.stringify(clip)}`);
await browser.close();
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
console.log("browser e2e ok", JSON.stringify(clip));
