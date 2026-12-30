import fs from "node:fs";
import { expect, test, type Download, type Page } from "@playwright/test";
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
    // Only the first read takes long. The one that ends the export would use up the certificate.
    if (++reviews === 1) await page.clock.fastForward(3100);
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
  expect(reviews).toBe(2);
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

const NEWER_EXECUTION = "0x" + "ab".repeat(32);
/** A second simulation, just as signable as the first. */
const newerReview = () => {
  const first = buildReviewLatestFixture("clean");
  return JSON.parse(JSON.stringify(first)
    .replaceAll((first.simulation as Wire).execution_id as string, NEWER_EXECUTION)) as Wire;
};

test.describe("the first export reads the latest review again", () => {
  /** Review with its event stream down, so nothing tells this tab what other tabs do. */
  async function openReview(page: Page, review: Wire = buildReviewLatestFixture("clean")) {
    await page.addInitScript(() => {
      class DeadStream extends EventTarget {
        onerror: (() => void) | null = null;
        constructor() {
          super();
          queueMicrotask(() => this.onerror?.());
        }
        close() {}
      }
      Object.defineProperty(window, "EventSource", { value: DeadStream });
    });
    await installFixtureRoutes(page);
    await page.context().grantPermissions(["clipboard-write", "clipboard-read"]);
    const api = {
      review,
      calls: [] as string[],
      suffixes: [] as unknown[],
      onExecute: () => {},
      /** What the read of the latest review waits for. */
      beforeReview: async (): Promise<"answer" | "fail"> => "answer",
    };
    await page.route("**/api/hpm/v1/review/latest", async route => {
      api.calls.push("review");
      const outcome = await api.beforeReview();
      await route.fulfill(outcome === "answer" ? { json: api.review } : { status: 503, json: {} }).catch(() => {});
    });
    // Like the API, this still answers for an execution that has been superseded.
    await page.route("**/api/hpm/v1/execute", route => {
      const body = route.request().postDataJSON() as Record<string, string>;
      api.calls.push("execute");
      api.suffixes.push(body.digest_confirmation_suffix);
      api.onExecute();
      return route.fulfill({ json: buildUnsignedExecuteFixture({
        executionId: body.execution_id, approvalDigest: body.approval_digest }) });
    });
    const downloads: Download[] = [];
    page.on("download", item => downloads.push(item));
    await page.goto("/");
    await expect(page.getByTestId("sse-mode-label")).toHaveText("Offline");
    await page.evaluate(() => navigator.clipboard.writeText("unchanged"));
    api.calls.length = 0;
    return {
      api,
      downloads,
      copy: page.getByTestId("sign-execute-btn"),
      download: page.getByTestId("download-unsigned-btn"),
      receipt: page.getByTestId("sealed-confirmation"),
      clipboard: () => page.evaluate(() => navigator.clipboard.readText()),
    };
  }

  for (const action of ["copy", "download"] as const) {
    test(`a ${action} stops if another tab has finished a newer simulation`, async ({ page }) => {
      await page.clock.setFixedTime(new Date(FROZEN_ISO));
      const tab = await openReview(page);
      // It finishes at the last possible moment: when the older execution has just been released.
      tab.api.onExecute = () => { tab.api.review = newerReview(); };
      await tab[action].click();
      await expect(page.getByText("this review has just changed")).toBeVisible();
      await expect(tab.receipt).toHaveCount(0);
      expect(await tab.clipboard()).toBe("unchanged");
      expect(tab.downloads).toHaveLength(0);

      await tab[action].click();
      await expect(tab.receipt).toBeVisible();
      await expect(page.getByText("this review has just changed")).toHaveCount(0);
      const exported = action === "copy" ? await tab.clipboard() : fs.readFileSync(await tab.downloads[0]!.path(), "utf8");
      expect(exported).toContain(NEWER_EXECUTION);
    });
  }

  for (const problem of ["fails", "hangs"] as const) {
    test(`nothing is exported if that read ${problem}, and the user can try again`, async ({ page }) => {
      await page.clock.install({ time: new Date(FROZEN_ISO) });
      const tab = await openReview(page);
      let asked = () => {};
      const reading = new Promise<void>(resolve => { asked = resolve; });
      tab.api.beforeReview = () => { asked(); return problem === "fails" ? Promise.resolve("fail") : new Promise(() => {}); };
      await tab.download.click();
      await reading;
      if (problem === "hangs") {
        await expect(tab.download).toBeDisabled();
        await page.clock.fastForward(10_000);
      }
      await expect(page.getByText("could not check that this is still the latest review")).toBeVisible();
      await expect(tab.receipt).toHaveCount(0);
      expect(tab.downloads).toHaveLength(0);

      tab.api.beforeReview = async () => "answer";
      await tab.download.click();
      await expect(tab.receipt).toBeVisible();
      expect(tab.downloads).toHaveLength(1);
    });
  }

  test("an unchanged review is exported once, even by a double click", async ({ page }) => {
    await page.clock.setFixedTime(new Date(FROZEN_ISO));
    const tab = await openReview(page);
    await tab.download.dblclick();
    await expect(tab.receipt).toBeVisible();
    expect(tab.api.calls).toEqual(["execute", "review"]);
    await page.waitForTimeout(200);
    expect(tab.downloads).toHaveLength(1);
  });

  test("a certificate that expires during that read is not exported", async ({ page }) => {
    await page.clock.install({ time: new Date(FROZEN_ISO) });
    const tab = await openReview(page);
    tab.api.beforeReview = async () => {
      await page.clock.fastForward(200_000);
      return "answer";
    };
    await tab.download.click();
    await expect(page.getByTestId("export-lock-reason")).toContainText("expired");
    await expect(tab.download).toBeDisabled();
    await expect(tab.receipt).toHaveCount(0);
    expect(tab.downloads).toHaveLength(0);
  });

  test("a digest confirmation exports the review it was typed for, and no newer one", async ({ page }) => {
    await page.clock.setFixedTime(new Date(FROZEN_ISO));
    const caution = buildReviewLatestFixture("caution");
    const tab = await openReview(page, caution);
    const digest = page.getByTestId("approval-digest-input");
    const suffix = await page.getByTestId("approval-digest-chip").locator('[data-slot="address-tail"]').innerText();
    tab.api.onExecute = () => {
      tab.api.review = JSON.parse(JSON.stringify(caution)
        .replaceAll((caution.simulation as Wire).execution_id as string, NEWER_EXECUTION)) as Wire;
    };
    await digest.fill(suffix);
    await tab.copy.click();
    await expect(page.getByText("this review has just changed")).toBeVisible();
    await expect(digest).toHaveValue("");
    await expect(tab.copy).toBeDisabled();
    expect(await tab.clipboard()).toBe("unchanged");

    tab.api.onExecute = () => {};
    await digest.fill(suffix);
    await tab.copy.click();
    await expect(tab.receipt).toBeVisible();
    expect(await tab.clipboard()).toContain(NEWER_EXECUTION);
    expect(tab.api.suffixes).toEqual([suffix, suffix]);
  });
});
