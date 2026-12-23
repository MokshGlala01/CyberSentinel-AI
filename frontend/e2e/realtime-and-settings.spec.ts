import { expect, test } from "@playwright/test";

test.describe("SOC Overview Realtime Isolation & Dataset Filtering", () => {
  test.beforeEach(async ({ context }) => {
    await context.addCookies([
      {
        name: "cs_demo_mode",
        value: "1",
        url: "http://localhost:3000",
      },
    ]);
  });

  test("navigates across SOC routes without Realtime subscription errors", async ({
    page,
  }) => {
    const realtimeErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        const text = msg.text();
        if (/postgres_changes|after subscribe|unable to render module/i.test(text)) {
          realtimeErrors.push(text);
        }
      }
    });
    page.on("pageerror", (err) => {
      realtimeErrors.push(err.message);
    });

    await page.goto("/dashboard");
    await expect(
      page.getByRole("heading", { name: /SOC Overview/i }).first()
    ).toBeVisible();
    await expect(page.getByText(/Unable to Render Module/i)).toHaveCount(0);

    await page.goto("/dashboard/events");
    await expect(
      page.getByRole("heading", { name: /Security Events/i }).first()
    ).toBeVisible();

    await page.goto("/dashboard/incidents");
    const datasetSelect = page.getByLabel(/filter incidents by dataset/i);
    await expect(datasetSelect).toBeVisible();
    await datasetSelect.selectOption("live");
    await expect(page.getByText("Incident Response Cases (0)")).toBeVisible();
    await datasetSelect.selectOption("synthetic");
    await expect(page.getByText("Incident Response Cases (3)")).toBeVisible();

    await page.goto("/dashboard/settings");
    await expect(page.getByRole("heading", { name: /Settings/i }).first()).toBeVisible();

    // Return to SOC Overview to exercise route unmount/remount lifecycle
    await page.goto("/dashboard");
    await expect(
      page.getByRole("heading", { name: /SOC Overview/i }).first()
    ).toBeVisible();
    await expect(page.getByText(/Unable to Render Module/i)).toHaveCount(0);

    expect(realtimeErrors).toEqual([]);
  });
});
