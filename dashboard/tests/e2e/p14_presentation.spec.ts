/* FROZEN. Projector theme, keyboard, and fitting common screens without scrolling. */
import { expect, test } from "@playwright/test";
import { startRun, uploadSmallCapture, watch } from "./helpers";

for (const size of [{ width: 1920, height: 1080 }, { width: 1366, height: 768 }]) {
  test(`every screen fits ${size.width}x${size.height}`, async ({ page, request }) => {
    await page.setViewportSize(size);
    const problems = watch(page);
    const dataset = await uploadSmallCapture(page, request);
    await startRun(page, dataset, "live");
    await page.waitForTimeout(6000);
    for (const screen of ["live", "bench", "evidence", "setup"]) {
      await page.getByTestId(`nav-${screen}`).click();
      const extra = await page.evaluate(() => [document.documentElement.scrollWidth - innerWidth, document.documentElement.scrollHeight - innerHeight]);
      expect(extra[0], `${screen} scrolls sideways`).toBeLessThanOrEqual(0);
      expect(extra[1], `${screen} scrolls down`).toBeLessThanOrEqual(0);
    }
    await page.getByTestId("nav-live").click();
    for (const id of ["stage", "inspector", "graph", "breaker-used", "verify", "pause"]) await expect(page.getByTestId(id)).toBeInViewport({ ratio: 0.9 });
    expect(problems).toEqual([]);
  });
}

test("keyboard drives the demo", async ({ page, request }) => {
  const dataset = await uploadSmallCapture(page, request);
  await startRun(page, dataset, "live");
  await page.getByTestId("stage").click();
  await page.keyboard.press("Space");
  await expect(page.getByTestId("run-state")).toHaveAttribute("data-state", "paused");
  await page.keyboard.press("Space");
  await expect(page.getByTestId("run-state")).toHaveAttribute("data-state", /^(running|idle)$/);
  await page.keyboard.press("p");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "projector");
  await page.keyboard.press("p");
  await expect(page.locator("html")).not.toHaveAttribute("data-theme", "projector");
  await page.keyboard.press("h");
  await expect(page.getByTestId("honeypot-drawer")).toBeVisible();
});

test("reloading in the middle of a run restores the screen", async ({ page, request }) => {
  const dataset = await uploadSmallCapture(page, request);
  const run = await startRun(page, dataset, "live");
  await page.waitForTimeout(4000);
  await page.reload();
  await page.getByTestId("nav-live").click();
  await expect.poll(async () => {
    const shown = Number(((await page.getByTestId("processed").textContent()) ?? "0").replace(/\D/g, ""));
    const events = await (await request.get(`/api/runs/${run}/events`)).json();
    const last = events.events.filter((e: { type: string }) => e.type === "tick").at(-1)?.data.processed ?? -1;
    return events.state === "idle" && shown === last;
  }, { timeout: 90_000 }).toBe(true);
});
