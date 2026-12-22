import { expect, test } from "@playwright/test";

test.describe("Incident Creation & Alert Escalation (Demo Mode)", () => {
  test.beforeEach(async ({ context }) => {
    await context.addCookies([
      {
        name: "cs_demo_mode",
        value: "1",
        url: "http://localhost:3000",
      },
    ]);
  });

  test("validates, creates, persists, and updates counters for a Demo Mode incident", async ({
    page,
  }) => {
    await page.goto("/dashboard/incidents");

    const createBtn = page.getByRole("button", { name: /^create incident$/i });
    await expect(createBtn).toBeVisible();
    await expect(createBtn).toBeEnabled();

    await createBtn.click();
    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("heading", { name: /create incident case/i })
    ).toBeVisible();

    // Validation check on empty title (scoped to dialog to distinguish from toast)
    await dialog.getByRole("button", { name: /^create case$/i }).click();
    await expect(dialog.getByText(/minimum 3 characters/i)).toBeVisible();

    const uniqueTitle = "Playwright Verified Credential Stuffing";
    await dialog.getByLabel(/incident title/i).fill(uniqueTitle);
    await dialog
      .getByLabel(/incident description/i)
      .fill("E2E automated verification case");
    await dialog.getByLabel(/severity/i).selectOption("critical");
    await dialog.getByLabel(/affected endpoint/i).fill("test-ubuntu (192.0.2.10)");
    await dialog.getByLabel(/tags/i).fill("e2e, brute-force");
    await dialog
      .getByLabel(/initial investigation notes/i)
      .fill("Captured during Playwright E2E suite.");

    await dialog.getByRole("button", { name: /^create case$/i }).click();

    await expect(page.getByText(uniqueTitle)).toBeVisible();
    await expect(page.getByText(/INC-\d{4}-0043/).first()).toBeVisible();
    await expect(page.getByText("Incident Response Cases (4)")).toBeVisible();
    await expect(page.getByRole("link", { name: /open case/i })).toBeVisible();

    // Reload verifies isolated browser Demo Mode persistence & refreshed counters
    await page.reload();
    await expect(page.getByText(uniqueTitle)).toBeVisible();
    await expect(page.getByText("Incident Response Cases (4)")).toBeVisible();

    // Verify opening the newly created Demo Mode case detail page
    await page
      .locator("tr", { hasText: uniqueTitle })
      .getByRole("link", { name: /investigate/i })
      .click();
    await expect(page).toHaveURL(/\/dashboard\/incidents\/demo-inc-/, { timeout: 15000 });
    await expect(page.getByText(uniqueTitle).first()).toBeVisible();
  });

  test("launches pre-filled Create Incident dialog from Alerts Queue", async ({
    page,
  }) => {
    await page.goto("/dashboard/alerts");

    const createFromAlertBtn = page
      .getByRole("button", { name: /create incident from alert/i })
      .first();
    await expect(createFromAlertBtn).toBeVisible();
    await createFromAlertBtn.click();

    await expect(page).toHaveURL(/\/dashboard\/incidents\?create=1/, { timeout: 15000 });
    await expect(
      page.getByRole("heading", { name: /create incident case/i })
    ).toBeVisible({ timeout: 10000 });
    const titleVal = await page.getByLabel(/incident title/i).inputValue();
    expect(titleVal.length).toBeGreaterThanOrEqual(3);
  });

  test("keeps Create Incident accessible on mobile viewport", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/dashboard/incidents");

    const createBtn = page.getByRole("button", { name: /^create incident$/i });
    await expect(createBtn).toBeVisible();
    await createBtn.click();
    await expect(
      page.getByRole("heading", { name: /create incident case/i })
    ).toBeVisible();
  });
});
