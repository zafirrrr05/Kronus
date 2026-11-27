/* FROZEN. Inspector, corrections, logbook and honeypot. */
import { expect, test } from "@playwright/test";
import { intOf, startRun, uploadSmallCapture, watch } from "./helpers";

test("inspect, release, verify, tamper and attack the honeypot", async ({ page, request }) => {
  const problems = watch(page);
  const dataset = await uploadSmallCapture(page, request);
  const run = await startRun(page, dataset, "live");
  await page.getByTestId("speed").selectOption("200");
  await expect(page.getByTestId("run-state")).toHaveAttribute("data-state", "idle", { timeout: 90_000 });

  await expect(page.getByTestId("inspector-confidence")).toContainText("%");
  await expect(page.getByTestId("graph")).toBeVisible();

  const report = await (await request.get(`/api/runs/${run}/report`)).json();
  if (report.actions["block:confidence_above_threshold"]) {
    const release = page.locator('[data-testid^="release-"]:not([disabled])').first();
    const ip = (await release.getAttribute("data-testid"))!.replace("release-", "");
    await release.click();
    await expect(page.getByTestId(`release-${ip}`)).toBeDisabled();
  }

  await page.getByTestId("verify").click();
  await expect(page.getByTestId("toast")).toContainText("intact");
  await page.getByTestId("tamper").click();
  await expect(page.getByTestId("toast")).toContainText("fails at entry");
  await page.getByTestId("verify").click();
  await expect(page.getByTestId("toast")).toContainText("intact");

  const before = await intOf(page, "log-count");
  await page.getByTestId("honeypot-open").click();
  await expect(page.getByTestId("honeypot-drawer")).toBeVisible();
  await page.getByTestId("decoy-sim").click();
  await expect(page.getByTestId("honeypot-terminal")).toContainText("203.0.113.66");
  await expect.poll(() => intOf(page, "log-count")).toBeGreaterThan(before);

  await page.getByTestId("honeypot-port").fill("2297");
  await page.getByTestId("honeypot-real-toggle").click();
  await expect(page.getByTestId("honeypot-command")).toContainText("-p 2297");
  expect((await (await request.get(`/api/runs/${run}/honeypot`)).json()).enabled).toBe(true);
  await page.getByTestId("honeypot-real-toggle").click();
  await expect.poll(async () => (await (await request.get(`/api/runs/${run}/honeypot`)).json()).enabled).toBe(false);
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("honeypot-drawer")).toBeHidden();
  expect(problems).toEqual([]);
});
