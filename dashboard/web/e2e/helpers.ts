/* FROZEN end-to-end helpers. */
import { expect, type APIRequestContext, type Page } from "@playwright/test";

/** A small capture built from recorded flows: real hosts, ports and labels from
    the pipeline fixture; byte counts and durations are fixed test values. */
export async function uploadSmallCapture(page: Page, request: APIRequestContext): Promise<string> {
  const { readFileSync } = await import("node:fs");
  const path = new URL("../src/fixtures/live.ndjson", import.meta.url);
  const label: Record<string, string> = { normal: "benign", dos: "flood", probe: "port_scan" };
  const rows = ["source_ip,dest_ip,dest_port,protocol,bytes,duration_ms,label"];
  for (const line of readFileSync(path, "utf-8").trim().split("\n")) {
    const message = JSON.parse(line);
    if (message.type !== "tick") continue;
    for (const f of message.data.flows) {
      if (rows.length <= 600) rows.push(`${f.src},${f.dst},${f.port ?? ""},tcp,100,0,${label[f.category] ?? f.category}`);
    }
  }
  await page.goto("/?screen=setup");
  await page.getByTestId("upload-input").setInputFiles({ name: "e2e-capture.csv", mimeType: "text/csv", buffer: Buffer.from(rows.join("\n")) });
  await expect.poll(async () => {
    const catalog = await (await request.get("/api/catalog")).json();
    return catalog.datasets.find((d: { name: string }) => d.name === "e2e-capture.csv")?.id ?? "";
  }).not.toBe("");
  const catalog = await (await request.get("/api/catalog")).json();
  const mine = catalog.datasets.filter((d: { name: string }) => d.name === "e2e-capture.csv");
  return mine.at(-1).id;
}

export async function startRun(page: Page, datasetId: string, mode: "live" | "benchmark") {
  await page.getByTestId(`dataset-card-${datasetId}`).click();
  await page.getByTestId("profile-registry").click();
  await page.getByTestId(`mode-${mode}`).click();
  const created = page.waitForResponse((r) => r.url().endsWith("/api/runs") && r.request().method() === "POST");
  await page.getByTestId("start-run").click();
  const response = await created;
  expect(response.status()).toBe(200);
  return (await response.json()).run_id as string;
}

export const intOf = async (page: Page, testId: string) =>
  Number(((await page.getByTestId(testId).textContent()) ?? "").replace(/[^\d]/g, "") || "0");

/** Fails the test on page errors, console errors, or any request leaving localhost. */
export function watch(page: Page) {
  const problems: string[] = [];
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  page.on("console", (m) => { if (m.type() === "error") problems.push(`console: ${m.text()}`); });
  page.on("request", (r) => {
    const url = new URL(r.url());
    if (!["127.0.0.1", "localhost"].includes(url.hostname) && !["data:", "blob:"].includes(url.protocol)) problems.push(`external request: ${r.url()}`);
  });
  return problems;
}
