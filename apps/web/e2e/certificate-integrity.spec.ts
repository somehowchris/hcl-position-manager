import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import { RAIL_HEADER, RAIL_REUSED_TYPE } from "../src/lib/api/reviewRail";
import { buildReviewLatestFixture, buildUnsignedExecuteFixture, FROZEN_ISO, FROZEN_UNIX_SECS, installFixtureRoutes } from "./fixtures/scenarios";

type Wire = Record<string, unknown>;

test.beforeEach(async ({ page }) => {
  // These tests control review changes explicitly. The default one-event stream
  // reconnects and can invalidate a pending export or repeat the simulated transit.
  await page.addInitScript(() => {
    class QuietStream extends EventTarget {
      onopen: (() => void) | null = null;
      constructor() {
        super();
        queueMicrotask(() => this.onopen?.());
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: QuietStream });
  });
});

test("Review counts transit and the shorter Execute lifetime before releasing cached JSON", async ({ page }) => {
  // The Execute fixture has just one second left. Only the simulated transit
  // and expiry below should consume certificate time on a busy runner.
  await page.clock.install({ time: new Date((FROZEN_UNIX_SECS - 60) * 1000) });
  await page.clock.pauseAt(new Date(FROZEN_ISO));
  await installFixtureRoutes(page);
  let reviews = 0;
  let executions = 0;
  await page.route("**/api/hpm/v1/review/latest", async route => {
    reviews++;
    await page.clock.fastForward(3100);
    await route.fulfill({ json: buildReviewLatestFixture("expiring", { ttlRemainingSecs: 6 }) });
  });
  await page.route("**/api/hpm/v1/execute", route => {
    executions++;
    const response = buildUnsignedExecuteFixture({ expiresAtUnixSecs: FROZEN_UNIX_SECS + 6 });
    (response.verification as Wire).remaining_validity_secs = 1;
    return route.fulfill({ json: response });
  });
  await page.goto("/");
  await expect(page.getByTestId("certificate-countdown-time")).toContainText("0:03");
  const download = page.getByTestId("download-unsigned-btn");
  await Promise.all([page.waitForEvent("download"), download.click()]);
  await expect(page.getByTestId("sealed-confirmation")).toBeVisible();
  await expect(page.getByTestId("certificate-countdown-time")).toContainText("0:01");
  await page.clock.fastForward(1100);
  await expect(page.getByTestId("sealed-confirmation")).toHaveCount(0);
  await expect(download).toBeDisabled();
  await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
  expect(reviews).toBe(1);
  expect(executions).toBe(1);
});

for (const change of ["identity", "missing certificate", "failed receipt", "guard conflict"]) {
  test("cached copy revalidates the latest review after " + change, async ({ page }) => {
    await page.clock.setFixedTime(new Date(FROZEN_ISO));
    await installFixtureRoutes(page);
    await page.context().grantPermissions(["clipboard-write", "clipboard-read"]);
    await page.goto("/");
    await Promise.all([page.waitForEvent("download"), page.getByTestId("download-unsigned-btn").click()]);
    await expect(page.getByTestId("unsigned-eip1559-json")).toBeVisible();
    await page.evaluate(() => navigator.clipboard.writeText("unchanged"));
    const latest = buildReviewLatestFixture(change === "identity" ? "caution" : "clean");
    const sim = latest.simulation as Wire;
    if (change === "missing certificate") {
      delete sim.certificate;
      delete (sim.report as Wire).certificate;
    }
    if (change === "failed receipt") sim.guard_pin_receipts = [{ status: "failed_revert" }];
    if (change === "guard conflict") latest.guard_verified_onchain = false;
    await page.route("**/api/hpm/v1/review/latest", route => route.fulfill({ json: latest }));
    await page.locator(".review-horizon-link").click();
    await expect(page.getByTestId("sealed-confirmation")).toHaveCount(0);
    await expect(page.getByTestId("download-unsigned-btn")).toBeDisabled();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("unchanged");
  });
}

test("native ETH does not trigger the high value tier and overlong pasted suffixes are rejected", async ({ page }) => {
  await installFixtureRoutes(page, { reviewKind: "caution" });
  const latest = buildReviewLatestFixture("clean");
  const valuation = (latest.simulation as Wire).dual_valuation as Wire;
  Object.assign(valuation, { base_currency: "8453:native", onchain_mark_base: "1000000000000000000",
    swap_realizable_base: "1000000000000000000" });
  await page.route("**/api/hpm/v1/review/latest", route => route.fulfill({ json: latest }), { times: 1 });
  await page.goto("/");
  await expect(page.getByTestId("rail-exit-figure")).toContainText(/1\.00\s*ETH/);
  await expect(page.getByTestId("sign-execute-btn")).toBeEnabled();
  await page.reload();
  const input = page.getByTestId("approval-digest-input");
  const suffix = await page.getByTestId("approval-digest-chip").locator('[data-slot="address-tail"]').innerText();
  await input.fill(suffix);
  await input.evaluate((element, value) => {
    const clipboardData = new DataTransfer();
    clipboardData.setData("text/plain", value + "\n");
    element.dispatchEvent(new ClipboardEvent("paste", { clipboardData, bubbles: true, cancelable: true }));
  }, suffix);
  await expect(input).toHaveValue("");
  await expect(input).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
});

test("a cached download with a reused Rail graph keeps exact bytes and still expires", async ({ page }) => {
  await page.clock.setFixedTime(new Date(FROZEN_ISO));
  await installFixtureRoutes(page);
  const tag = "a".repeat(43);
  const validators: (string | null)[] = [];
  let executions = 0;
  let downloads = 0;
  page.on("download", () => downloads++);
  await page.route("**/api/hpm/v1/execute", route => {
    executions++;
    return route.fulfill({ json: buildUnsignedExecuteFixture() });
  });
  await page.route("**/api/hpm/v1/review/latest", async route => {
    const validator = await route.request().headerValue(RAIL_HEADER);
    validators.push(validator);
    const latest = buildReviewLatestFixture("clean");
    if (validator === tag) {
      delete (latest.plan as Wire).dag;
      latest.server_unix_secs = FROZEN_UNIX_SECS + (validators.length === 2 ? 1 : 120);
    }
    return route.fulfill({
      headers: { "X-HPM-Source": "live", [RAIL_HEADER]: tag },
      contentType: validator === tag ? RAIL_REUSED_TYPE : "application/json",
      json: latest,
    });
  });
  await page.goto("/");
  const download = page.getByTestId("download-unsigned-btn");
  const save = async () => {
    const [file] = await Promise.all([page.waitForEvent("download"), download.click()]);
    return { name: file.suggestedFilename(), bytes: await readFile(await file.path()) };
  };
  const first = await save();
  await expect(page.getByTestId("sealed-confirmation")).toBeVisible();
  expect(await save()).toEqual(first);
  await download.click();
  await expect(download).toBeDisabled();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/expired/i);
  expect(validators).toEqual(["1", tag, tag]);
  expect(executions).toBe(1);
  expect(downloads).toBe(2);
});

test("a cached download is withdrawn when the server clock advances ahead of the browser", async ({ page }) => {
  await page.clock.setFixedTime(new Date(FROZEN_ISO));
  await installFixtureRoutes(page);
  const downloads: string[] = [];
  page.on("download", item => downloads.push(item.suggestedFilename()));
  await page.goto("/");
  const download = page.getByTestId("download-unsigned-btn");
  await Promise.all([page.waitForEvent("download"), download.click()]);
  await expect(page.getByTestId("sealed-confirmation")).toBeVisible();
  const expired = buildReviewLatestFixture("clean");
  expired.server_unix_secs = FROZEN_UNIX_SECS + 120;
  await page.route("**/api/hpm/v1/review/latest", route => route.fulfill({ json: expired }));
  await download.click();
  await expect(page.getByTestId("sealed-confirmation")).toHaveCount(0);
  await expect(download).toBeDisabled();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/expired/i);
  expect(downloads).toHaveLength(1);
});

test("copy feedback follows the last selected transaction and field", async ({ page }) => {
  await page.clock.install({ time: new Date((FROZEN_UNIX_SECS - 60) * 1000) });
  await page.clock.pauseAt(new Date(FROZEN_ISO));
  await installFixtureRoutes(page);
  await page.context().grantPermissions(["clipboard-write", "clipboard-read"]);
  const response = buildUnsignedExecuteFixture();
  const txs = response.unsigned_tx as Wire[];
  txs.push({ ...txs[0], tx_index: 1, nonce: Number(txs[0]?.nonce) + 1 });
  await page.route("**/api/hpm/v1/execute", route => route.fulfill({ json: response }));
  await page.goto("/");
  await Promise.all([page.waitForEvent("download"), page.getByTestId("download-unsigned-btn").click()]);

  const rows = page.getByTestId("sealed-tx-summary");
  const hashes = rows.getByTestId("sealed-eip1559-hash");
  const copied = rows.getByRole("button", { name: "Copied" });
  await expect(hashes).toHaveText([/^0x[0-9a-f]{64}$/, /^0x[0-9a-f]{64}$/]);
  expect(await hashes.first().textContent()).not.toBe(await hashes.last().textContent());
  const second = rows.last();
  for (const field of [hashes.first(), hashes.last(), second.getByTestId("sealed-tx-to"), second.getByTestId("sealed-tx-from")]) {
    const text = await field.textContent();
    await expect(field).toHaveAttribute("aria-label", new RegExp(`${text}$`));
    const button = field.locator("..").getByRole("button");
    await button.click();
    await expect(button).toHaveAccessibleName("Copied");
    await expect(copied).toHaveCount(1);
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(text);
  }

  await page.clock.fastForward(2_000);
  await expect(copied).toHaveCount(0);
  await page.clock.fastForward(120_000);
  await expect(rows).toHaveCount(0);
});
