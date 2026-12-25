import { type Page, expect } from "@playwright/test";

export async function signIn(page: Page, role: "admin" | "analyst" | "viewer", path = "/") {
  await page.goto(path);
  await page.getByLabel("Username").fill(role);
  await page.getByLabel("Password").fill(process.env[`SENTINEL_DEMO_${role.toUpperCase()}_PASSWORD`]!);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(path);
}

export async function runScenario(page: Page, name: string) {
  await page.goto("/simulation");
  await page.getByRole("button", { name: `Run ${name}` }).click();
  await expect(page.getByText("The result matches the expectation")).toBeVisible({ timeout: 20_000 });
}
