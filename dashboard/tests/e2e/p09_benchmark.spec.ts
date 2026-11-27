/* FROZEN. Benchmark screen. */
import { expect, test } from "@playwright/test";
import { intOf, startRun, watch } from "./helpers";

test("scores the whole NSL-KDD file and states parity truthfully", async ({ page, request }) => {
  const problems = watch(page);
  await page.goto("/?screen=setup");
  const run = await startRun(page, "nsl-kdd-test", "benchmark");
  for (const lane of ["bouncer", "detective"]) {
    await expect(page.getByTestId(`bench-parity-${lane}`)).toHaveAttribute("data-parity", /^(match|differs)$/, { timeout: 90_000 });
  }
  const report = await (await request.get(`/api/runs/${run}/report`)).json();
  for (const done of report.bench) {
    await expect(page.getByTestId(`bench-parity-${done.lane}`)).toHaveAttribute("data-parity", done.parity);
    for (const cell of ["tp", "fp", "fn", "tn"]) expect(await intOf(page, `cm-${done.lane}-${cell}`)).toBe(done.tally[cell]);
    const total = done.tally.tp + done.tally.fp + done.tally.fn + done.tally.tn;
    expect(await intOf(page, `bench-revealed-${done.lane}`)).toBe(total);
  }
  expect(problems).toEqual([]);
});
