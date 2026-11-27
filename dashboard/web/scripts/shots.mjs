// Screenshots of every screen, for visual review. FROZEN.
//   node scripts/shots.mjs [live|benchmark]     (server on 127.0.0.1:8800, app built)
// Writes to dashboard/progress/shots/ and prints page errors and scroll overflow.
import { chromium } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const base = "http://127.0.0.1:8800";
const out = fileURLToPath(new URL("../../progress/shots/", import.meta.url));
const mode = process.argv[2] === "benchmark" ? "benchmark" : "live";
mkdirSync(out, { recursive: true });
const browser = await chromium.launch(
  process.env.KRONUS_CHROMIUM ? { executablePath: process.env.KRONUS_CHROMIUM } : {},
);
const problems = [];
for (const [width, height] of [[1920, 1080], [1366, 768]]) {
  const page = await browser.newPage({ viewport: { width, height } });
  page.on("pageerror", (e) => problems.push(`${width} page error: ${e.message}`));
  page.on("console", (m) => m.type() === "error" && problems.push(`${width} console: ${m.text()}`));
  const shot = async (name) => {
    await page.screenshot({ path: `${out}${name}_${width}.png` });
    const [x, y] = await page.evaluate(() => [
      document.documentElement.scrollWidth - innerWidth,
      document.documentElement.scrollHeight - innerHeight,
    ]);
    if (x > 0 || y > 0) problems.push(`${name} ${width}: document scrolls by ${x}x${y}`);
  };
  await page.goto(`${base}/?screen=setup`);
  await page.getByTestId("dataset-card-nsl-kdd-test").click({ timeout: 60000 });
  await shot("setup");
  await page.getByTestId("profile-registry").click();
  await page.getByTestId(`mode-${mode}`).click();
  await page.getByTestId("start-run").click();
  const screen = mode === "live" ? "live" : "bench";
  for (const [label, wait] of [["early", 5000], ["mid", 12000], ["late", 15000]]) {
    await page.waitForTimeout(wait);
    await shot(`${screen}_${label}`);
  }
  for (const [name, testid] of [["evidence", "nav-evidence"]]) {
    if (await page.getByTestId(testid).count()) {
      await page.getByTestId(testid).click();
      await page.waitForTimeout(800);
      await shot(name);
    }
  }
  if (mode === "live" && (await page.getByTestId("nav-live").count())) {
    await page.getByTestId("nav-live").click();
    await page.keyboard.press("p");
    await page.waitForTimeout(800);
    await shot("live_projector");
    await page.keyboard.press("p");
    await page.keyboard.press("h");
    await page.waitForTimeout(800);
    await shot("honeypot");
  }
  await page.close();
}
await browser.close();
console.log(problems.length ? problems.join("\n") : "no page errors, no document scroll");
console.log(`screenshots in ${out}`);
