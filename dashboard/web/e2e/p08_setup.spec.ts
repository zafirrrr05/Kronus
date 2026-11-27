/* FROZEN. Set up screen. */
import { expect, test } from "@playwright/test";
import { uploadSmallCapture, watch } from "./helpers";

test("shows datasets, models and machine checks from the server", async ({ page, request }) => {
  const problems = watch(page);
  await page.goto("/");
  await expect(page.getByTestId("dataset-card-nsl-kdd-test")).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId("profile-registry")).toBeVisible();
  const health = await (await request.get("/api/health")).json();
  for (const check of health.checks) await expect(page.getByTestId(`check-${check.id}`)).toHaveAttribute("data-ok", String(check.ok));
  await page.getByTestId("dataset-card-nsl-kdd-test").click();
  await expect(page.getByTestId("caveats")).toContainText("category");
  expect(problems).toEqual([]);
});

test("uploads a capture and explains a bad one", async ({ page, request }) => {
  const id = await uploadSmallCapture(page, request);
  await expect(page.getByTestId(`dataset-card-${id}`)).toBeVisible();
  await page.getByTestId("upload-input").setInputFiles({ name: "bad.csv", mimeType: "text/csv", buffer: Buffer.from("a,b,c\n1,2,3\n") });
  await expect(page.getByTestId("setup-error")).toContainText("Unrecognised");
  await expect(page.getByTestId(`dataset-card-${id}`)).toBeVisible();
});
