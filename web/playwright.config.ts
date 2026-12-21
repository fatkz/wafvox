import { defineConfig, devices } from "@playwright/test";

const real = process.env.E2E_BASE_URL ?? "";
const port = Number(process.env.E2E_PORT ?? "3443");
const upstream = Number(process.env.E2E_UPSTREAM_PORT ?? "4010");
const local = `https://127.0.0.1:${port}`;

export default defineConfig({
  testDir: "e2e",
  outputDir: "test-results/e2e",
  forbidOnly: true,
  fullyParallel: false,
  retries: 0,
  workers: real === "" ? 4 : 1,
  timeout: real === "" ? 30_000 : 600_000,
  expect: { timeout: real === "" ? 7_000 : 20_000 },
  reporter: [["list"], ["junit", { outputFile: process.env.E2E_JUNIT ?? "test-results/e2e.xml" }]],
  use: {
    ...devices["Desktop Chrome"],
    baseURL: real === "" ? local : real,
    ignoreHTTPSErrors: real === "" || process.env.E2E_STRICT_TLS !== "1",
    locale: "en-GB",
    timezoneId: "UTC",
    colorScheme: "light",
    trace: "retain-on-failure",
  },
  projects:
    real === ""
      ? [{ name: "mocked", testMatch: "mocked/*.spec.ts" }]
      : [
          { name: "real", testMatch: "real/*.spec.ts" },
          { name: "stage14", testMatch: "stage14/*.spec.ts" },
          { name: "stage17", testMatch: "stage17/*.spec.ts" },
        ],
  webServer:
    real === ""
      ? {
          command: "sh e2e/serve.sh",
          url: `${local}/login`,
          ignoreHTTPSErrors: true,
          reuseExistingServer: false,
          timeout: 60_000,
          stdout: "ignore",
          stderr: "pipe",
          env: {
            PORT: String(port),
            PRODUCT_NAME: "Test Shield",
            CONTROL_INTERNAL_URL: `http://127.0.0.1:${upstream}`,
          },
        }
      : undefined,
});
