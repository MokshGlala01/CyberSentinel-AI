import { test, expect } from "@playwright/test";

test.describe("CyberSentinel AI Homepage", () => {
  test("should load the homepage successfully", async ({ page }) => {
    const response = await page.goto("/");

    expect(response?.ok()).toBeTruthy();
    await expect(page.locator("body")).toBeVisible();
  });

  test("should display CyberSentinel branding", async ({ page }) => {
    await page.goto("/");

    await expect(
      page.getByText("CyberSentinel AI", { exact: false }).first()
    ).toBeVisible();
  });
});
