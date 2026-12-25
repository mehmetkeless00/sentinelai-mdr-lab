import { readFile } from "node:fs/promises";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { runScenario, signIn } from "./helpers";

test("sign in: wrong password is refused, the requested page opens after login, sign out ends the session", async ({ page }) => {
  await page.goto("/rules");
  await expect(page).toHaveURL("/login?next=%2Frules");
  await page.getByLabel("Username").fill("analyst");
  await page.getByLabel("Password").fill("wrong-password-123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert").filter({ hasText: /password/i })).toBeVisible();
  await signIn(page, "analyst", "/rules");
  await expect(page.getByRole("link", { name: "Brute force against a single account" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL("/login");
  expect((await page.request.get("/api/v1/alerts")).status()).toBe(401);
});

test("full case: scenario, triage, incident, simulated response, closure and report", async ({ page }) => {
  test.setTimeout(90_000);
  await signIn(page, "analyst");
  await runScenario(page, "Multi-stage intrusion");
  const incidentLinks = page.getByRole("link", { name: /^Open incident/ });
  await expect(incidentLinks).toHaveCount(1);

  await page.getByRole("link", { name: /^Successful logon after repeated failures/ }).click();
  await expect(page.getByRole("heading", { name: "Why it fired" })).toBeVisible();
  await expect(page.getByText(/measured, the rule needs 6/)).toBeVisible();
  await page.getByRole("button", { name: "Start triage" }).click();
  await expect(page.getByText("In progress")).toBeVisible();
  await page.getByRole("tab", { name: /^Notes/ }).click();
  await page.getByLabel("Add a note").fill("The user did not make this logon.");
  await page.getByRole("button", { name: "Add note" }).click();
  await expect(page.getByRole("listitem").filter({ hasText: "The user did not make this logon." })).toBeVisible();
  await page.getByRole("tab", { name: "Analysis" }).click();
  await page.getByRole("button", { name: "Run analysis" }).click();
  await expect(page.getByText("Rule-based analysis, no language model used")).toBeVisible();

  await page.getByRole("link", { name: /^Correlated activity/ }).click();
  await expect(page.getByText("It does not prove that one alert caused another.").first()).toBeVisible();
  await expect(page.getByRole("tab", { name: "Alerts (6)" })).toBeVisible();
  await page.getByRole("button", { name: "Start investigation" }).click();

  // A real threat cannot be closed without containment.
  await page.getByRole("button", { name: "Close incident" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Close incident" }).click();
  await expect(dialog.getByText("Choose a classification.")).toBeVisible();
  await dialog.getByLabel("Classification").selectOption("credential_compromise");
  await dialog.getByLabel("Resolution summary").fill("Too early.");
  await dialog.getByRole("button", { name: "Close incident" }).click();
  await expect(page.getByText(/must pass containment/)).toBeVisible();
  await dialog.getByRole("button", { name: "Close", exact: true }).click();

  await page.getByRole("tab", { name: /^Response/ }).click();
  await expect(page.getByText("Simulated response only.")).toBeVisible();
  await page.getByLabel("Action").selectOption("credential_reset");
  await page.getByLabel("Target").fill("demo-user");
  await page.getByLabel("Reason").fill("The password was guessed.");
  await page.getByRole("button", { name: "Propose action" }).click();
  const action = page.getByRole("listitem").filter({ hasText: "Credential reset: demo-user" });
  await action.getByRole("button", { name: "Approve" }).click();
  await action.getByRole("button", { name: "Simulate" }).click();
  await expect(action.getByText("Simulated, not executed")).toBeVisible();

  for (const step of ["Propose containment", "Mark contained", "Propose eradication", "Start recovery"]) {
    await page.getByRole("button", { name: step }).click();
    await expect(page.getByRole("button", { name: step })).toBeHidden();
  }
  await page.getByRole("button", { name: "Close incident" }).click();
  await dialog.getByLabel("Classification").selectOption("credential_compromise");
  await dialog.getByLabel("Resolution summary").fill("Account reset, no further activity.");
  await dialog.getByRole("button", { name: "Close incident" }).click();
  await expect(page.getByText("Outcome: Credential compromise")).toBeVisible();

  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Report", exact: true }).click()]);
  const report = await readFile(await download.path(), "utf8");
  expect(report).toContain("Account reset, no further activity.");
  expect(report).toMatch(/simulated/i);
});

test("a viewer can read but not change, in the interface and in the API", async ({ page, baseURL }) => {
  await signIn(page, "viewer", "/alerts");
  await page.getByRole("link", { name: /^Suspicious PowerShell/ }).first().click();
  await expect(page.getByRole("heading", { name: "Why it fired" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Close with verdict" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Start triage" })).toHaveCount(0);
  const id = page.url().split("/").pop();
  const headers = { origin: baseURL! };
  expect((await page.request.patch(`/api/v1/alerts/${id}`, { data: { status: "in_progress" }, headers })).status()).toBe(403);
  expect((await page.request.post("/api/v1/simulations", { data: { scenario_id: "brute-force" }, headers })).status()).toBe(403);
  expect((await page.request.get("/api/v1/audit")).status()).toBe(403);
  await page.goto("/settings");
  await expect(page.getByRole("tab", { name: "Audit trail" })).toHaveCount(0);
});

test("upload: bad lines are reported, a second upload adds nothing, markup in logs stays text", async ({ page }) => {
  await signIn(page, "analyst", "/events");
  const marker = `probe-${Date.now()}`;
  const lines = [
    JSON.stringify({ timestamp: new Date().toISOString(), query: `${marker}.example`, client_host: "ws-777", client_ip: "10.10.1.7" }),
    JSON.stringify({ timestamp: new Date().toISOString(), message: "no query here" }),
  ];
  const upload = async (source: string, content: string) => {
    await page.getByRole("button", { name: "Upload logs" }).click();
    await page.getByLabel("Log source").selectOption(source);
    await page.getByLabel("File").setInputFiles({ name: "sample.ndjson", mimeType: "application/x-ndjson", buffer: Buffer.from(content) });
    await page.getByRole("button", { name: "Upload", exact: true }).click();
  };
  await upload("dns", lines.join("\n"));
  await expect(page.getByText(/2 received, 1 accepted, 0 duplicates, 1 rejected/)).toBeVisible();
  await expect(page.getByText(/Line 2: .*query is missing/)).toBeVisible();
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await upload("dns", lines[0]!);
  await expect(page.getByText(/1 received, 0 accepted, 1 duplicates/)).toBeVisible();
  await page.getByRole("button", { name: "Close", exact: true }).click();

  const evil = `<img src=x onerror="window.__xss=1"> ${marker}`;
  await upload("identity", JSON.stringify({ timestamp: new Date().toISOString(), user: "w.fischer", event: "logon", result: "success", ip: "10.10.1.7", message: evil }));
  await expect(page.getByText(/1 accepted/)).toBeVisible();
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await page.getByLabel("Search events").fill(marker);
  await expect(page.getByRole("button", { name: `<img src=x onerror="window.__xss=1"> ${marker}` })).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
});

test("rule tuning: a backtest writes nothing, saving creates a version", async ({ page }) => {
  await signIn(page, "admin", "/rules/SAI-010");
  await page.getByLabel("Threshold").fill("90");
  await page.getByRole("button", { name: "Run backtest" }).click();
  await expect(page.getByText(/hits with the saved rule/)).toBeVisible();
  await expect(page.getByText("SAI-010, version 1")).toBeVisible();
  await page.getByRole("button", { name: "Save new version" }).click();
  await expect(page.getByText("Write a short reason.")).toBeVisible();
  await page.getByLabel("Reason for the change").fill("Browser test change");
  await page.getByRole("button", { name: "Save new version" }).click();
  await expect(page.getByText("SAI-010, version 2")).toBeVisible();
  await expect(page.getByRole("cell", { name: "Browser test change" })).toBeVisible();
});

test("security headers are set and internal metrics are not exposed", async ({ request }) => {
  const page = await request.get("/login");
  const policy = page.headers()["content-security-policy"] ?? "";
  expect(policy).toContain("frame-ancestors 'none'");
  expect(policy).toMatch(/script-src 'self' 'nonce-/);
  expect(policy).not.toContain("unsafe-eval");
  expect(page.headers()["x-content-type-options"]).toBe("nosniff");
  for (const path of ["/internal/metrics", "/api/internal/metrics", "/api/../internal/metrics", "/api/%2e%2e/internal/metrics", "/api/..%2finternal/metrics", "/api//internal/metrics"]) {
    const answer = await request.get(path);
    expect(await answer.text(), path).not.toContain("python_info");
    expect(answer.status(), path).toBeGreaterThanOrEqual(400);
  }
});

for (const [name, width] of [["desktop", 1366], ["phone", 390]] as const) {
  test(`every page opens on a ${name} without errors or sideways scrolling`, async ({ page }) => {
    test.setTimeout(60_000);
    await page.setViewportSize({ width, height: 844 });
    await signIn(page, "admin");
    const problems: string[] = [];
    page.on("console", (m) => { if (m.type() === "error") problems.push(`${page.url()} ${m.text()}`); });
    page.on("pageerror", (e) => problems.push(`${page.url()} ${e.message}`));
    const id = async (path: string) => (await (await page.request.get(`/api/v1/${path}?page_size=1`)).json()).items[0].id;
    for (const path of ["/", "/alerts", `/alerts/${await id("alerts")}`, "/incidents", `/incidents/${await id("incidents")}`, "/events", "/timeline?kind=hostname&value=ws-009", "/rules", "/rules/SAI-005", "/mitre", "/intel", "/analyst", "/reports", "/simulation", "/settings"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await page.waitForLoadState("networkidle");
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      if (name === "desktop") {
        const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
        for (const v of violations) problems.push(`${path} ${v.id}: ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ")}`);
      }
      if (wide > 0) problems.push(`${path} is ${wide}px too wide`);
    }
    expect(problems).toEqual([]);
  });
}
