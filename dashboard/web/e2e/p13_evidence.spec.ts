/* FROZEN. Evidence screen shows the committed results, good and bad. */
import { expect, test } from "@playwright/test";
import { watch } from "./helpers";

test("lists every experiment with the status the files justify", async ({ page, request }) => {
  const problems = watch(page);
  await page.goto("/?screen=evidence");
  const evidence = await (await request.get("/api/evidence")).json();
  for (const row of evidence.rows) {
    await expect(page.getByTestId(`evidence-row-${row.id}`)).toContainText(row.name);
    for (const lane of ["bouncer", "detective"]) {
      const cell = page.getByTestId(`evidence-${row.id}-${lane}`);
      await expect(cell).toHaveAttribute("data-status", row[lane].status);
      if (row[lane].status === "reported" || row[lane].status === "below_slo") await expect(cell).toContainText(row[lane].f1.toFixed(3));
      if (row[lane].status === "not_reportable") await expect(cell).not.toContainText(row[lane].f1.toFixed(3));
    }
  }
  expect(problems).toEqual([]);
});
