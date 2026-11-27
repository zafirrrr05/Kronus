/* FROZEN. Live stage: motion, controls, exact counts. */
import { expect, test } from "@playwright/test";
import { intOf, startRun, uploadSmallCapture, watch } from "./helpers";

test("streams flows, pauses, steps and finishes with the server's counts", async ({ page, request }) => {
  const problems = watch(page);
  const dataset = await uploadSmallCapture(page, request);
  const run = await startRun(page, dataset, "live");
  const stage = page.getByTestId("stage");
  await expect(stage).toBeVisible();
  await expect.poll(() => intOf(page, "processed")).toBeGreaterThan(10);

  const first = await stage.screenshot();
  await page.waitForTimeout(700);
  expect((await stage.screenshot()).equals(first)).toBe(false);

  await page.getByTestId("pause").click();
  await expect(page.getByTestId("run-state")).toHaveAttribute("data-state", "paused");
  await page.waitForTimeout(600);
  const held = await intOf(page, "processed");
  await page.waitForTimeout(700);
  expect(await intOf(page, "processed")).toBe(held);
  await page.getByTestId("step").click();
  await expect.poll(() => intOf(page, "processed")).toBe(held + 1);

  await page.getByTestId("speed").selectOption("200");
  await page.getByTestId("pause").click();
  await expect(page.getByTestId("run-state")).toHaveAttribute("data-state", "idle", { timeout: 90_000 });
  expect(await intOf(page, "processed")).toBe(await intOf(page, "total"));

  const report = await (await request.get(`/api/runs/${run}/report`)).json();
  const sum = (test: (key: string) => boolean) => Object.entries(report.actions as Record<string, number>).filter(([k]) => test(k)).reduce((a, [, n]) => a + n, 0);
  await expect.poll(() => intOf(page, "count-block"), { timeout: 10_000 }).toBe(sum((k) => k.startsWith("block:")));
  await expect.poll(() => intOf(page, "count-throttled")).toBe(sum((k) => k.startsWith("throttled:")));
  await expect.poll(() => intOf(page, "count-review")).toBe(sum((k) => k === "dry_run:gray_zone"));
  await expect.poll(() => intOf(page, "count-logged")).toBe(sum((k) => k.startsWith("dry_run:") && k !== "dry_run:gray_zone"));
  expect(problems).toEqual([]);
});
