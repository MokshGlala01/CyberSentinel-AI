import { expect, test } from "@playwright/test";

const PUBLIC_ROUTES = ["/", "/about", "/demo", "/login", "/register", "/forgot-password"];

const DASHBOARD_ROUTES = [
  "/dashboard",
  "/dashboard/events",
  "/dashboard/alerts",
  "/dashboard/endpoints",
  "/dashboard/network",
  "/dashboard/incidents",
  "/dashboard/forensics",
  "/dashboard/evidence",
  "/dashboard/intelligence",
  "/dashboard/vulnerabilities",
  "/dashboard/scans",
  "/dashboard/ai-detection",
  "/dashboard/ai-assistant",
  "/dashboard/automation",
  "/dashboard/reports",
  "/dashboard/integrations",
  "/dashboard/users",
  "/dashboard/settings",
  "/dashboard/audit-logs",
  "/dashboard/onboarding",
];

test("audits all public and dashboard pages for render errors and console errors", async ({
  context,
  page,
}) => {
  test.setTimeout(180000);
  const errors: string[] = [];

  page.on("pageerror", (err) => {
    errors.push(`PAGEERROR ${page.url()}: ${err.message}`);
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const txt = msg.text();
      // Ignore expected unreachable-API fetch notices in standalone offline Demo Mode
      if (/failed to fetch|net::ERR_CONNECTION_REFUSED/i.test(txt)) return;
      errors.push(`CONSOLE_ERROR ${page.url()}: ${txt}`);
    }
  });

  for (const route of PUBLIC_ROUTES) {
    const resp = await page.goto(route, { waitUntil: "domcontentloaded" });
    expect(resp?.status(), `HTTP status for ${route}`).toBeLessThan(400);
    await expect(page.locator("body")).toBeVisible();
    const crashCount = await page.getByText(/Unable to Render Module/i).count();
    expect(crashCount, `Module crash banner on ${route}`).toBe(0);
  }

  await context.addCookies([
    {
      name: "cs_demo_mode",
      value: "1",
      url: "http://localhost:3000",
    },
  ]);

  for (const route of DASHBOARD_ROUTES) {
    const resp = await page.goto(route, { waitUntil: "domcontentloaded" });
    expect(resp?.status(), `HTTP status for ${route}`).toBeLessThan(400);
    await expect(page.locator("body")).toBeVisible();
    await page.waitForTimeout(350);
    const crashCount = await page.getByText(/Unable to Render Module/i).count();
    expect(crashCount, `Module crash banner on ${route}`).toBe(0);
  }

  expect(errors).toEqual([]);
});
