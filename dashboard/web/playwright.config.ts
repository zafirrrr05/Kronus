import { defineConfig, devices } from "@playwright/test";

// The Python server serves the built app. Build first: npm run build
export default defineConfig({
  testDir: "./e2e",
  timeout: 120_000,
  expect: { timeout: 20_000 },
  fullyParallel: false,
  workers: 1,
  use: {
    baseURL: "http://127.0.0.1:8800",
    viewport: { width: 1920, height: 1080 },
    trace: "retain-on-failure",
    // Optional: point at an installed Chromium instead of `npx playwright install chromium`.
    launchOptions: process.env.KRONUS_CHROMIUM ? { executablePath: process.env.KRONUS_CHROMIUM } : {},
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1920, height: 1080 } } }],
  webServer: {
    command: "cd ../.. && python -m dashboard.server --port 8800",
    url: "http://127.0.0.1:8800/api/health",
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
