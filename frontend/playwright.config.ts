import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",

  testMatch: "**/*.spec.ts",

  fullyParallel: true,

  timeout: 30000,

  retries: 0,

  reporter: "html",

  use: {
    baseURL: "http://localhost:3000",
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },

  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],

  webServer: {
    command: "npm run dev",
    url: "http://localhost:3000",
    reuseExistingServer: true,
    timeout: 120000,
  },
});
