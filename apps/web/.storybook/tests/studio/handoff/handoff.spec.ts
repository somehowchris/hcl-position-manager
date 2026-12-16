import { expect, test, type Page } from "@playwright/test";
import {
  coSignerBrief, mismatchedPrompt, signGates, signingHandoff, signingIntents, STUDIO_NOW, walletVerification,
} from "../../../../stories/studio/shared/studioFixtures";
import {
  assertSingleGlowClaimant, assertZeroExternalTraffic, assertZeroOverflowAndClipping, captureStudioMatrix,
  isolateStudio, runStrictAxeAudit, studioViewports,
} from "../shared/auditHelpers";

const families = [
  "SigningSheet", "WalletVerification", "UnsignedReceipt", "SignatureProgress", "CoSignerBrief", "LinkSAS", "Reconciliation",
] as const;
const options = ["A", "B", "C"] as const;
type Family = typeof families[number];
type Option = typeof options[number];
const dir = "/tmp/studio-screenshots/w3-handoff";
const [mobile, desktop] = studioViewports;
const id = (family: Family, option: Option) => `studio-handoff-${family.toLowerCase()}--option-${option.toLowerCase()}`;
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
});
test.afterEach(async ({ page }) => {
  await assertZeroExternalTraffic(page);
});

async function open(page: Page, family: Family, option: Option, globals = "") {
  await page.goto(`/iframe.html?id=${id(family, option)}&viewMode=story&globals=${globals}`);
  await expect(page.locator(".studio-canvas .handoff")).toBeVisible();
  if (family === "SigningSheet") await expect(page.getByRole("dialog")).toBeVisible();
  await page.evaluate(async () => { await document.fonts.ready; });
}

async function audit(page: Page, file: string) {
  await page.screenshot({ path: `${dir}/${file}.png`, animations: "disabled", scale: "css", fullPage: true });
  await assertZeroOverflowAndClipping(page, page.viewportSize()!);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
}

for (const family of families) {
  for (const option of options) {
    test(`${family} ${option} | accessibility and reflow`, async ({ page }) => {
      await page.clock.setFixedTime(new Date(STUDIO_NOW));
      await page.setViewportSize(desktop);
      await open(page, family, option);
      await audit(page, `${family}-${option}-desktop`);
      await page.setViewportSize(mobile);
      const cdp = await page.context().newCDPSession(page);
      await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: true });
      await audit(page, `${family}-${option}-mobile`);
      if (family === "SigningSheet") {
        const sheet = page.getByRole("dialog");
        const bounds = await sheet.boundingBox();
        expect(bounds!.y).toBeGreaterThanOrEqual(0);
        expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(mobile.height);
        await expect(button(page, "View ledger")).toBeInViewport({ ratio: 1 });
        await expect(button(page, "Close signing handoff")).toBeInViewport({ ratio: 1 });
      }
      await open(page, family, option, "scheme:dark;contrast:more;cvd:plus;locale:de-CH");
      await audit(page, `${family}-${option}-contrast`);
      await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
      await page.setViewportSize({ width: 320, height: 568 });
      await assertZeroOverflowAndClipping(page, { width: 320 });
    });
  }
}

for (const option of options) {
  test(`SigningSheet ${option} | open portal, full ledger, focus containment, Escape and expiry`, async ({ page }) => {
    await page.setViewportSize(mobile);
    await open(page, "SigningSheet", option);
    const dialog = page.getByRole("dialog", { name: "Signing handoff" });
    const close = button(page, "Close signing handoff");
    const ledger = button(page, "View ledger");
    await expect(page.locator("#storybook-root dialog")).toHaveCount(0);
    await expect(close).toBeFocused();
    await page.keyboard.press("Shift+Tab");
    await expect(ledger).toBeFocused();
    await expect(ledger).toHaveCSS("outline-width", "2px");
    await page.keyboard.press("Tab");
    await expect(close).toBeFocused();
    await expect(dialog.locator("summary")).toBeInViewport({ ratio: 1 });
    await dialog.locator("summary").click();
    await expect(dialog).toContainText(signingHandoff.approval_digest);
    await dialog.getByRole("heading", { name: "HPM approval digest" }).scrollIntoViewIfNeeded();
    await audit(page, `SigningSheet-${option}-expanded`);
    await ledger.click();
    for (const text of ["Gas limit", "Calldata", "EIP-1559 signing hash", "0.012 gwei"]) {
      await expect(dialog).toContainText(text);
    }
    await audit(page, `SigningSheet-${option}-ledger`);
    await button(page, "Show expiry").click();
    await expect(dialog.getByRole("alert")).toContainText(signGates.Expired.recovery_hint);
    await expect(dialog.getByRole("button", { name: /export|copy|download|submit/i })).toHaveCount(0);
    await page.keyboard.press("Escape");
    const trigger = button(page, "Open signing handoff");
    await expect(trigger).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(close).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
  });

  test(`WalletVerification ${option} | four schemas, separate digest and fail-closed mismatches`, async ({ page }) => {
    await open(page, "WalletVerification", option);
    const mismatch = page.getByLabel("Show mismatched prompt");
    const next = button(page, "Continue review");
    const { Safe, EOA, "EIP-712": typed, Passkey } = walletVerification;
    const fields = {
      Safe: [Safe.safe_tx_hash, Safe.to_short, Safe.nonce, Safe.operation_label],
      EOA: [EOA.to_short, EOA.nonce, EOA.value_display, EOA.method_label],
      "EIP-712": [typed.domain_hash, typed.message_hash],
      Passkey: [Passkey.rp_id, Passkey.challenge_short],
    };
    for (const [kind, values] of Object.entries(fields)) {
      await button(page, kind).click();
      const wallet = page.locator(option === "A" ? ".ho-columns > section:first-child" : option === "B" ? ".ho-check" : ".ho-pair");
      for (const [i, value] of values.entries()) {
        const row = option === "B" ? wallet.nth(i) : wallet;
        await expect(row).toContainText(String(value));
        await expect(row).not.toContainText(signingHandoff.approval_digest);
        if (option === "C" && i < values.length - 1) await button(page, "Next field").click();
        if (option === "B") {
          await expect(next).toBeDisabled();
          await row.getByRole("checkbox").check();
        }
      }
      await expect(next).toBeEnabled();
      if (option !== "A") await page.locator("summary").click();
      await expect(page.locator(".ho-binding")).toContainText(signingHandoff.approval_digest);
      await expect(page.locator(".ho-binding")).toContainText("Internal plan binding");
      await mismatch.check();
      const alert = page.getByRole("alert");
      await expect(alert).toContainText("mismatch · Do not sign.");
      await expect(next).toBeDisabled();
      if (kind === "Safe") {
        await expect(alert).toContainText(`Nonce mismatch`);
        await expect(alert).toContainText(`Wallet shows ${mismatchedPrompt.presented.nonce}. Expected ${mismatchedPrompt.expected.nonce}.`);
        await page.setViewportSize(mobile);
        await audit(page, `WalletVerification-${option}-mismatch`);
        await page.setViewportSize(desktop);
      }
      await button(page, "Reject prompt").click();
      await expect(page.getByRole("status")).toContainText("Review stopped");
      await expect(next).toHaveCount(0);
      await mismatch.uncheck();
    }
    if (option === "B") {
      for (const box of await page.locator(".ho-check input").all()) await box.check();
    }
    if (option === "C") await button(page, "Next field").click();
    await next.click();
    await expect(page.getByRole("status")).toContainText("No signature requested.");
    await expect(page.locator(".ho-binding")).toHaveCount(1);
    await assertZeroOverflowAndClipping(page, desktop);
  });

  test(`UnsignedReceipt ${option} | two transaction hashes, clipboard denial and immediate expiry`, async ({ page }) => {
    await page.clock.install({ time: new Date(STUDIO_NOW) });
    await page.setViewportSize(mobile);
    await open(page, "UnsignedReceipt", option);
    const copy = button(page, "Copy JSON");
    const download = button(page, "Download JSON");
    const hash = page.locator(".ho-binding code");
    await expect(hash).toHaveText("0xd627fd5a2a302699e0da4a53b4c4663f983b65ea21fd350b21024a9b262f0e87");
    await button(page, option === "C" ? "Next transaction" : "Transaction 2").click();
    await expect(hash).toHaveText("0x123ef2e0cf9776b2ad0316506b7b63151ee2ab5b4caf6a48630cee5525134d73");
    if (option !== "A") await page.locator("summary").click();
    const raw = page.locator("article pre").first();
    const json = JSON.parse(await raw.innerText());
    expect(json.studio).toBe("preview-only");
    expect(json.unsignedPreview.nonce).toBe(43);
    await copy.click();
    const fallback = page.getByRole("region", { name: "Manual copy fallback" });
    await expect(fallback).toBeVisible();
    await expect(button(page, "Select preview text")).toBeFocused();
    await expect(page.locator("article pre")).toHaveCount(1);
    await expect(page.getByRole("alert")).toContainText("Clipboard denied. Nothing was copied.");
    await expect(page.getByText(/copied successfully|copied to clipboard/i)).toHaveCount(0);
    await button(page, "Select preview text").click();
    expect(await page.evaluate(() => window.getSelection()?.toString())).toBe(await raw.innerText());
    await audit(page, `UnsignedReceipt-${option}-denied`);
    await button(page, "Expire receipt").click();
    await expect(copy).toBeDisabled();
    await expect(download).toBeDisabled();
    await expect(page.locator("article pre")).toHaveCount(0);
    await expect(page.getByRole("alert")).toContainText(signGates.Expired.recovery_hint);
    await audit(page, `UnsignedReceipt-${option}-expired`);
    await button(page, "Reset preview").click();
    await page.getByLabel("Deny clipboard access").uncheck();
    await copy.click();
    await expect(page.getByRole("status")).toContainText("clipboard was unchanged");
    await download.click();
    await expect(page.getByRole("status")).toContainText("No file was written");
    await page.clock.fastForward(signGates.Ready.remaining_secs * 1000);
    await expect(copy).toBeDisabled();
    await expect(download).toBeDisabled();
  });

  test(`SignatureProgress ${option} | threshold is distinct from on-chain confirmation`, async ({ page }) => {
    await open(page, "SignatureProgress", option);
    const status = page.getByRole("status");
    const scenario = page.getByLabel("Proposal state");
    await expect(status).toHaveAttribute("data-status", "CollectingSignatures");
    await expect(page.getByText("1 of 2", { exact: true })).toBeVisible();
    if (option === "C") {
      await page.getByText(/1 review overdue/).click();
      await expect(page.getByText(/Pending · Due/)).toBeVisible();
    }
    await scenario.selectOption("twoOfTwo");
    await expect(page.getByText("2 of 2", { exact: true })).toBeVisible();
    await expect(status).toHaveAttribute("data-status", "ThresholdMet");
    await expect(status).toContainText("Ready for submission in Safe. No broadcast yet.");
    await page.getByText("View Safe proposal").click();
    await audit(page, `SignatureProgress-${option}-threshold`);
    for (const state of ["expired", "shelfLifeExpired", "superseded"] as const) {
      await scenario.selectOption(state);
      await expect(status).toHaveAttribute("data-status", signingIntents[state].status);
      await expect(status).not.toContainText("Ready for submission");
      await expect(page.getByRole("button", { name: /submit|retry|sign/i })).toHaveCount(0);
    }
  });

  test(`CoSignerBrief ${option} | exact Safe evidence and print layout`, async ({ page }) => {
    await open(page, "CoSignerBrief", option);
    await page.locator("summary").click();
    const brief = page.getByRole("article");
    for (const value of [
      coSignerBrief.safe_tx_hash, coSignerBrief.domain_hash, coSignerBrief.message_hash, walletVerification.Safe.operation_label,
      "2026-12-17 12:00:00 UTC", "0xcA11bde05977b3631167028862bE2a173976CA11", String(coSignerBrief.fixed_nonce),
    ]) await expect(brief).toContainText(value);
    await audit(page, `CoSignerBrief-${option}-expanded`);
    await page.emulateMedia({ media: "print" });
    await expect(button(page, "Print brief")).toBeHidden();
    await expect(page.getByText(coSignerBrief.safe_tx_hash)).toBeVisible();
    await assertZeroOverflowAndClipping(page, desktop);
  });

  test(`LinkSAS ${option} | requires an explicit choice and rejects a mismatch`, async ({ page }) => {
    await open(page, "LinkSAS", option);
    const match = button(page, "Codes match");
    const cancel = button(page, "Mismatch — cancel");
    await expect(page.getByRole("status")).toHaveCount(0);
    await expect(page.locator(".ho-code")).toHaveText(["a7f 4d9", "a7f 4d9"]);
    await expect(match).toBeEnabled();
    await cancel.click();
    await expect(page.getByRole("status")).toContainText("Pairing cancelled");
    await expect(match).toHaveCount(0);
    await button(page, "Reset preview").click();
    await page.getByLabel("Show different codes").check();
    await expect(match).toBeDisabled();
    await expect(page.locator(".ho-code")).toHaveText(["a7f 4d9", "a7f 4b9"]);
    await audit(page, `LinkSAS-${option}-mismatch`);
    await cancel.click();
    await expect(page.getByRole("status")).toContainText("Pairing cancelled. No devices linked.");
    await page.getByLabel("Show different codes").uncheck();
    await match.click();
    await expect(page.getByRole("status")).toContainText("No devices linked");
  });

  test(`Reconciliation ${option} | no repeat submission with unresolved nonce evidence`, async ({ page }) => {
    await page.setViewportSize(mobile);
    await open(page, "Reconciliation", option);
    const status = page.getByRole("status");
    const scenario = page.getByLabel("Recorded outcome");
    const states = {
      UnknownRpcOutcome: signingIntents.unknownRpc.status, Pending: "ReconcilingOnChain",
      WalletRejected: signingIntents.rejected.status, NonceConflict: signingIntents.nonceConflict.status,
      Expired: signingIntents.expired.status, Confirmed: "BroadcastConfirmed",
    };
    for (const [state, native] of Object.entries(states)) {
      await scenario.selectOption(state);
      await expect(status).toHaveAttribute("data-status", native);
      if (option === "A") await page.locator("summary").click();
      await expect(page.getByText("Reserved nonce")).toBeVisible();
      await expect(page.getByText(state === "Confirmed" ? "Intent closed" : "Resubmission locked")).toBeVisible();
      await expect(page.locator("article").getByRole("button", { name: /retry|submit|send|export|sign|broadcast|try again/i })).toHaveCount(0);
      await expect(page.locator("article a")).toHaveCount(0);
      if (state === "UnknownRpcOutcome" || state === "Pending") await expect(status).toContainText("Do not submit again.");
      if (state === "NonceConflict") await expect(page.getByText(signingIntents.nonceConflict.observed_tx_hash)).toBeVisible();
      if (state === "Confirmed") await expect(status).toContainText("Confirmed on-chain");
      await assertZeroOverflowAndClipping(page, mobile);
      if (state === "UnknownRpcOutcome" || state === "NonceConflict") await audit(page, `Reconciliation-${option}-${state}`);
    }
  });
}

for (const family of families) {
  test(`${family} | blinded comparison canvases`, async ({ page }) => {
    await page.goto(`/iframe.html?id=studio-handoff-${family.toLowerCase()}--compare&viewMode=story`);
    const frames = page.locator(".studio-frames iframe");
    await expect(frames).toHaveCount(3);
    for (const i of [0, 1, 2]) {
      await expect(frames.nth(i)).toHaveAttribute("title", `Candidate ${i + 1}`);
      await expect(frames.nth(i).contentFrame().locator("main.handoff")).toBeVisible();
    }
    await assertZeroOverflowAndClipping(page, desktop);
    await page.setViewportSize(mobile);
    await assertZeroOverflowAndClipping(page, mobile);
    await runStrictAxeAudit(page);
  });
}

// Optional full review packet in addition to the focused captures above.
if (process.env.STUDIO_CAPTURE_MATRIX === "1") {
  for (const family of families) {
    for (const option of options) {
      test(`${family} ${option} | complete preference matrix`, async ({ page }) => {
        test.setTimeout(90_000);
        const captures = await captureStudioMatrix(page, id(family, option), dir);
        expect(new Set(captures).size).toBe(16);
      });
    }
  }
}
