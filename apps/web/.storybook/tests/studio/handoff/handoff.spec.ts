import { expect, test, type Locator, type Page } from "@playwright/test";
import {
  coSignerBrief, mismatchedPrompt, signGates, signingHandoff, signingIntents, STUDIO_NOW, studioFixtures, walletVerification,
} from "../../../../stories/studio/shared/studioFixtures";
import {
  assertSingleGlowClaimant, assertZeroExternalTraffic, assertZeroOverflowAndClipping, captureStudioMatrix,
  isolateStudio, openStudioStory, runStrictAxeAudit, shouldCaptureStudioScreenshots, studioViewports, withManualAddonA11y,
} from "../shared/auditHelpers";

const families = [
  "SigningSheet", "WalletVerification", "UnsignedReceipt", "SignatureProgress", "CoSignerBrief", "LinkSAS", "Reconciliation",
] as const;
const options = ["A", "B", "C"] as const;
type Family = typeof families[number];
type Option = typeof options[number];
const target = "0xcA11bde05977b3631167028862bE2a173976CA11";
const challenge = "0xa1a1" + "58dc".repeat(14) + "a1a1";
const dir = "/tmp/studio-screenshots-r2/w3-handoff";
const [mobile, desktop] = studioViewports;
const id = (family: Family, option: Option) => `studio-handoff-${family.toLowerCase()}--option-${option.toLowerCase()}`;
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
});
test.afterEach(async ({ page }) => {
  await assertZeroExternalTraffic(page);
});

async function open(page: Page, family: Family, option: Option, globals = "", reuseStory = false) {
  if (reuseStory) {
    await openStudioStory(page, id(family, option), globals);
  } else {
    await page.goto(`/iframe.html?id=${id(family, option)}&viewMode=story&globals=${withManualAddonA11y(globals)}`);
  }
  await expect(page.locator(".studio-canvas .handoff")).toBeVisible();
  if (family === "SigningSheet") await expect(page.getByRole("dialog")).toBeVisible();
  await page.evaluate(async () => { await document.fonts.ready; });
}

async function audit(page: Page, file: string, fullPage = true) {
  if (shouldCaptureStudioScreenshots(dir)) {
    await page.screenshot({ path: `${dir}/${file}.png`, animations: "disabled", scale: "css", fullPage });
  }
  await assertZeroOverflowAndClipping(page, page.viewportSize()!);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
}

async function focused(control: Locator) {
  await expect(control).toBeFocused();
  await expect(control).toBeInViewport({ ratio: 1 });
  await expect(control).toHaveCSS("outline-style", "solid");
  await expect(control).toHaveCSS("outline-width", "2px");
}

async function fullIdentifier(code: Locator, value: string) {
  await expect(code).toBeVisible();
  await expect(code).toHaveText(value);
  // Spaces are visual only. Selecting the whole identifier must copy every byte intact.
  const selected = await code.evaluate(element => {
    const selection = window.getSelection()!;
    selection.selectAllChildren(element);
    const text = selection.toString();
    selection.removeAllRanges();
    return text;
  });
  expect(selected).toBe(value);
  expect(await code.locator("span").count()).toBeGreaterThan(1);
  expect(await code.evaluate(element => element.clientWidth >= element.scrollWidth)).toBe(true);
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
      await open(page, family, option, "scheme:dark", true);
      await expect(page.locator("html")).toHaveAttribute("data-scheme", "dark");
      await audit(page, `${family}-${option}-dark-mobile`);
      await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: false });
      await page.setViewportSize(desktop);
      await audit(page, `${family}-${option}-dark-desktop`);
      await page.setViewportSize(mobile);
      await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: true });
      await open(page, family, option, "scheme:dark;contrast:more;cvd:plus;locale:de-CH", true);
      await audit(page, `${family}-${option}-contrast`);
      await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
      await page.setViewportSize({ width: 320, height: 568 });
      await audit(page, `${family}-${option}-forced-colors`);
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
    await expect(dialog.locator(".ho-binding")).toBeHidden();
    const wallet = dialog.locator(".ho-evidence > section").first();
    await expect(wallet).toContainText("What your wallet will show");
    await expect(wallet).not.toContainText(signingHandoff.approval_digest);
    await fullIdentifier(wallet.locator("code").first(), walletVerification.Safe.safe_tx_hash);
    await fullIdentifier(wallet.locator("code").last(), target);
    await dialog.locator("summary").click();
    await fullIdentifier(dialog.locator(".ho-plan code").first(), signingHandoff.execution_id);
    await expect(dialog).toContainText(signingHandoff.approval_digest);
    await dialog.getByRole("heading", { name: "HPM approval digest" }).scrollIntoViewIfNeeded();
    await audit(page, `SigningSheet-${option}-expanded`);
    await ledger.click();
    for (const text of ["Gas limit", "Calldata", "EIP-1559 signing hash", "0.012 gwei"]) {
      await expect(dialog).toContainText(text);
    }
    const decoded = dialog.locator(".ho-evidence .ho-ledger");
    await expect(decoded).toContainText(studioFixtures.review.unsigned_tx_preview[0]!.data_hex);
    await expect(decoded).toContainText(target);
    const signingHash = dialog.locator(".ho-signing-hash");
    await expect(signingHash).toContainText("For EIP-1559 only");
    await expect(signingHash).toContainText("Safe uses safeTxHash");
    await signingHash.scrollIntoViewIfNeeded();
    await audit(page, `SigningSheet-${option}-ledger`);
    await button(page, "Show expiry").click();
    await expect(dialog.getByRole("alert")).toContainText(signGates.Expired.recovery_hint);
    await expect(dialog.getByRole("button", { name: /export|copy|download|submit/i })).toHaveCount(0);
    await ledger.click();
    await expect(signingHash).toContainText("Expired record");
    await expect(signingHash).not.toContainText("Compare");
    await page.keyboard.press("Escape");
    const trigger = button(page, "Open signing handoff");
    await expect(trigger).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(close).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
  });

  test(`SigningSheet ${option} | persistent controls at 200% zoom and with increased text spacing`, async ({ page }) => {
    await open(page, "SigningSheet", option);
    const dialog = page.getByRole("dialog");
    await expect(dialog.locator(".ho-plan details")).not.toHaveAttribute("open");
    await fullIdentifier(dialog.locator(".ho-evidence code").first(), walletVerification.Safe.safe_tx_hash);
    const style = await page.addStyleTag({ content: "html { zoom: 2; }" });
    for (const mode of ["zoom", "spacing"]) {
      if (mode === "spacing") {
        await style.evaluate(el => el.parentNode?.removeChild(el));
        await page.setViewportSize({ width: 720, height: 450 });
        await page.addStyleTag({ content: `.handoff * {
          line-height: 1.5 !important; letter-spacing: .12em !important; word-spacing: .16em !important;
        } .handoff p { margin-bottom: 2em !important; }` });
      }
      for (const name of ["Close signing handoff", "Show expiry", "View ledger"]) {
        await expect(button(page, name)).toBeInViewport({ ratio: 1 });
      }
      await audit(page, `SigningSheet-${option}-${mode}`, false);
    }
  });

  test(`WalletVerification ${option} | four schemas, separate digest and fail-closed mismatches`, async ({ page }) => {
    await page.clock.install({ time: new Date(STUDIO_NOW) });
    await open(page, "WalletVerification", option);
    const reject = button(page, "Reject prompt");
    const reset = button(page, "Reset review");
    await reject.focus();
    await page.keyboard.press("Enter");
    await page.clock.fastForward(700);
    await focused(reset);
    await audit(page, `WalletVerification-${option}-rejected`);
    await page.keyboard.press("Enter");
    await focused(reject);
    const mismatch = page.getByLabel("Show mismatched prompt");
    const next = button(page, "Continue review");
    const { Safe, EOA, "EIP-712": typed, Passkey } = walletVerification;
    const fields = {
      Safe: [Safe.safe_tx_hash, target, Safe.nonce, Safe.operation_label],
      EOA: [target, EOA.nonce, EOA.value_display, EOA.method_label, ...(option === "C" ? [
        studioFixtures.review.unsigned_tx_preview[0]!.data_hex,
        "0xd627fd5a2a302699e0da4a53b4c4663f983b65ea21fd350b21024a9b262f0e87",
      ] : [])],
      "EIP-712": [typed.domain_hash, typed.message_hash],
      Passkey: [Passkey.rp_id, challenge],
    };
    for (const [kind, values] of Object.entries(fields)) {
      await button(page, kind).click();
      const wallet = page.locator(option === "A" ? ".ho-columns > section:first-child" : option === "B" ? ".ho-check" : ".ho-field-row[data-active=true] .ho-pair");
      if (option === "C") {
        const rows = page.locator(".ho-field-row");
        await expect(rows).toHaveCount(values.length);
        if (kind === "Safe") await expect(rows.locator("button")).toHaveText(["safeTxHash", "Target", "Nonce", "Operation"]);
        if (kind === "EOA") await expect(rows.locator("button")).toHaveText([
          "Target", "Nonce", "Value", "Method", "Calldata", "EIP-1559 signing hash",
        ]);
        for (const [i, value] of values.entries()) {
          const pair = rows.nth(i).locator("dd");
          await expect(pair).toHaveText([String(value), String(value)]);
          for (const cell of await pair.all()) await expect(cell).toBeVisible();
        }
      }
      for (const [i, value] of values.entries()) {
        const row = option === "B" ? wallet.nth(i) : wallet;
        await expect(row).toContainText(String(value));
        await expect(row).not.toContainText(signingHandoff.approval_digest);
        if (option === "C") {
          const heading = await page.locator(".ho-field-row[data-active=true] button").innerText();
          if (String(value).startsWith("0x")) {
            const codes = wallet.locator("code");
            for (const code of await codes.all()) await fullIdentifier(code, String(value));
            const positions = await codes.evaluateAll(pair => pair.map(code =>
              [...code.children].map(group => group.getBoundingClientRect().left)));
            expect(positions).toHaveLength(2);
            expect(positions[0]).toEqual(positions[1]);
          }
          await expect(next).toHaveCount(0);
          if (heading === "Target" || heading === "Challenge") {
            await page.setViewportSize(mobile);
            await audit(page, `WalletVerification-${option}-${kind}-${heading}`);
            await page.setViewportSize(desktop);
          }
          await button(page, `${heading} matches`).click();
          await expect(page.getByText(`${i + 1} of ${values.length} reviewed`)).toBeVisible();
          await expect(page.getByRole("button", { name: `Reviewed ${heading}`, exact: true })).toBeVisible();
        }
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
        if (option === "C") {
          await expect(button(page, "Nonce")).toHaveAttribute("aria-pressed", "true");
          await expect(button(page, "Target")).toBeDisabled();
          await expect(wallet.locator("code")).toHaveText(["43", "42"]);
        }
        await expect(alert).toContainText(`Wallet shows ${mismatchedPrompt.presented.nonce}. Expected ${mismatchedPrompt.expected.nonce}.`);
        await page.setViewportSize(mobile);
        await audit(page, `WalletVerification-${option}-mismatch`);
        await page.setViewportSize(desktop);
      }
      await reject.focus();
      await page.keyboard.press("Enter");
      await expect(page.getByRole("status")).toContainText("Review stopped");
      await expect(next).toHaveCount(0);
      await focused(reset);
      await page.keyboard.press("Enter");
      await focused(reject);
      await expect(next).toBeDisabled();
      await mismatch.uncheck();
    }
    if (option === "B") {
      for (const box of await page.locator(".ho-check input").all()) await box.check();
    }
    if (option === "C") {
      await button(page, "Challenge").click();
      await fullIdentifier(page.locator(".ho-field-row[data-active=true] .ho-pair code").first(), challenge);
      await button(page, "Challenge matches").click();
      await button(page, "Relying party ID matches").click();
    }
    await next.click();
    await expect(page.getByRole("status")).toContainText("No signature requested.");
    await expect(button(page, "Reset review")).toBeFocused();
    await page.locator("summary").click();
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
    const first = button(page, "Transaction 1 Nonce 42");
    const second = button(page, "Transaction 2 Nonce 43");
    await expect(first).toHaveAttribute("aria-pressed", "true");
    await expect(second).toBeInViewport();
    await second.focus();
    await page.keyboard.press("Enter");
    await expect(second).toHaveAttribute("aria-pressed", "true");
    await expect(first).toHaveAttribute("aria-pressed", "false");
    await fullIdentifier(hash, "0x123ef2e0cf9776b2ad0316506b7b63151ee2ab5b4caf6a48630cee5525134d73");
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
    await expect(page.locator(".ho-signing-hash")).toContainText("Expired record");
    await expect(page.locator(".ho-signing-hash")).not.toContainText("Compare");
    await first.click();
    await expect(copy).toBeDisabled();
    await expect(page.locator(".ho-signing-hash")).toContainText("Expired record");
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
    await expect(status).toContainText("No broadcast yet.");
    if (option === "B") {
      await expect(status.locator(".ho-count")).toHaveText("1 of 2");
      await expect(page.locator(".ho-owners")).toContainText("Due 11:55 UTC");
      const size = (el: Locator) => el.evaluate(node => parseFloat(getComputedStyle(node).fontSize));
      expect(await size(status.locator(".ho-count"))).toBeGreaterThan(await size(page.getByText("Signer ledger")));
      for (const viewport of [mobile, desktop]) {
        await page.setViewportSize(viewport);
        const column = await page.locator(".ho-owners li > span").evaluateAll(nodes => nodes.map(n => n.getBoundingClientRect().left));
        expect(column[0]).toBe(column[1]);
      }
    }
    if (option === "C") {
      await page.getByText(/1 review overdue/).click();
      await expect(page.getByText(/Pending · Due/)).toBeVisible();
    }
    await scenario.selectOption("twoOfTwo");
    await expect(page.getByText("2 of 2", { exact: true })).toBeVisible();
    await expect(status).toHaveAttribute("data-status", "ThresholdMet");
    await expect(status).toContainText("Ready for submission in Safe.");
    await expect(status).toContainText("No broadcast yet.");
    await page.getByText("View Safe proposal").click();
    await audit(page, `SignatureProgress-${option}-threshold`);
    await scenario.selectOption("confirmed");
    await expect(status).toHaveAttribute("data-status", "BroadcastConfirmed");
    await expect(status).toContainText("Confirmed on-chain");
    await expect(status).not.toContainText("No broadcast yet");
    await audit(page, `SignatureProgress-${option}-confirmed`);
    for (const state of ["expired", "shelfLifeExpired", "superseded"] as const) {
      await scenario.selectOption(state);
      await expect(status).toHaveAttribute("data-status", signingIntents[state].status);
      await expect(status).not.toContainText("Ready for submission");
      await expect(page.getByRole("button", { name: /submit|retry|sign/i })).toHaveCount(0);
    }
  });

  test(`CoSignerBrief ${option} | exact Safe evidence and print layout`, async ({ page }) => {
    await open(page, "CoSignerBrief", option);
    const brief = page.getByRole("article");
    if (option === "B") {
      await expect(page.locator(".ho-mast")).toContainText("Base · Proposal № 42");
      await expect(brief.locator(".ho-instructions strong")).toContainText("Both Safe owners");
      await expect(brief.locator(".ho-instructions p")).toContainText("Compare the recipient");
    }
    for (const value of [
      coSignerBrief.safe_tx_hash, coSignerBrief.domain_hash, coSignerBrief.message_hash, walletVerification.Safe.operation_label,
      "2026-12-17 12:00:00 UTC", "0xcA11bde05977b3631167028862bE2a173976CA11", String(coSignerBrief.fixed_nonce),
    ]) await expect(brief).toContainText(value);
    const hashes = [coSignerBrief.safe_tx_hash, target, coSignerBrief.domain_hash, coSignerBrief.message_hash];
    const codes = brief.locator("code");
    await expect(codes).toHaveText(hashes);
    if (option === "B") {
      for (const size of [mobile, desktop]) {
        await page.setViewportSize(size);
        for (const code of await codes.all()) await expect(code).toBeInViewport({ ratio: 1 });
      }
    }
    await page.evaluate(() => window.dispatchEvent(new Event("beforeprint")));
    for (const code of await codes.all()) await expect(code).toBeVisible();
    await page.emulateMedia({ media: "print" });
    await expect(button(page, "Print brief")).toBeHidden();
    for (const [i, value] of hashes.entries()) await fullIdentifier(codes.nth(i), value);
    await audit(page, `CoSignerBrief-${option}-print`);
  });

  test(`LinkSAS ${option} | requires an explicit choice and rejects a mismatch`, async ({ page }) => {
    await page.clock.install({ time: new Date(STUDIO_NOW) });
    await open(page, "LinkSAS", option);
    const match = button(page, "Codes match");
    const cancel = button(page, "Mismatch — cancel");
    await expect(page.getByRole("status")).toHaveCount(0);
    await expect(page.locator(".ho-code")).toHaveText(["a7f 4d9", "a7f 4d9"]);
    await expect(match).toBeEnabled();
    if (option === "B") {
      for (const size of [desktop, mobile]) {
        await page.setViewportSize(size);
        const left = await page.locator(".ho-code").evaluateAll(rows => rows.map(row => row.getBoundingClientRect().left));
        expect(left[0]).toBe(left[1]);
      }
    }
    const reset = button(page, "Reset preview");
    await cancel.focus();
    await page.keyboard.press("Enter");
    await page.clock.fastForward(700);
    await focused(reset);
    await expect(page.getByRole("status")).toContainText("Pairing cancelled");
    await expect(match).toHaveCount(0);
    await page.keyboard.press("Enter");
    await focused(match);
    await page.getByLabel("Show different codes").check();
    await expect(match).toBeDisabled();
    await expect(page.locator(".ho-code")).toHaveText(["a7f 4d9", "a7f 4b9"]);
    await audit(page, `LinkSAS-${option}-mismatch`);
    await cancel.focus();
    await page.keyboard.press("Enter");
    await focused(reset);
    await expect(page.getByRole("status")).toContainText("Pairing cancelled. No devices linked.");
    await page.keyboard.press("Enter");
    await focused(cancel);
    await page.getByLabel("Show different codes").uncheck();
    await match.focus();
    await page.keyboard.press("Enter");
    await page.clock.fastForward(700);
    await focused(reset);
    await expect(page.getByRole("status")).toContainText("No devices linked");
    await audit(page, `LinkSAS-${option}-acknowledged`);
    await page.keyboard.press("Enter");
    await focused(match);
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
      await expect(status.getByText(state === "Confirmed" ? "Intent closed" : "Resubmission locked")).toBeVisible();
      await expect(status).toContainText("Last observed 12:00 UTC");
      if (option === "C") {
        await expect(page.locator(".ho-observation + details[open]")).toContainText("Reserved nonce");
        await expect(page.getByText("Latest observation")).toBeVisible();
      }
      await expect(page.locator("article").getByRole("button", { name: /retry|submit|send|export|sign|broadcast|try again/i })).toHaveCount(0);
      await expect(page.locator("article a")).toHaveCount(0);
      if (state === "UnknownRpcOutcome" || state === "Pending") await expect(status).toContainText("Do not submit again.");
      if (state === "NonceConflict") await fullIdentifier(page.locator(".ho-ledger code").first(), signingIntents.nonceConflict.observed_tx_hash);
      if (state === "Confirmed") await expect(status).toContainText("Confirmed on-chain");
      await assertZeroOverflowAndClipping(page, mobile);
      if (state === "UnknownRpcOutcome" || state === "Pending" || state === "NonceConflict") await audit(page, `Reconciliation-${option}-${state}`);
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

test("LinkSAS A keeps the mismatch toggle stationary above both codes and the alert", async ({ page }) => {
  await page.setViewportSize(desktop);
  await open(page, "LinkSAS", "A");
  const panels = page.locator(".ho-devices");
  expect((await panels.boundingBox())!.width).toBeLessThanOrEqual(520);
  await expect(panels).toHaveCSS("column-gap", "14px");
  for (const viewport of [{ width: 720, height: 450 }, mobile]) {
    await page.setViewportSize(viewport);
    await page.emulateMedia({ forcedColors: viewport.width === 375 ? "active" : "none" });
    await open(page, "LinkSAS", "A", "scheme:dark;contrast:more;cvd:plus", true);
    const toggle = page.getByLabel("Show different codes");
    await page.keyboard.press("Tab");
    await focused(toggle);
    const top = (await toggle.boundingBox())!.y;
    expect(top).toBeLessThan((await panels.boundingBox())!.y);
    for (const checked of [true, false]) {
      await page.keyboard.press("Space");
      await expect(toggle).toBeChecked({ checked });
      await focused(toggle);
      expect((await toggle.boundingBox())!.y).toBe(top);
      if (checked) {
        await expect(page.getByRole("alert")).toBeInViewport({ ratio: 1 });
        const codes = (await panels.boundingBox())!;
        expect((await page.getByRole("alert").boundingBox())!.y).toBeGreaterThanOrEqual(codes.y + codes.height);
        await expect(button(page, "Codes match")).toBeDisabled();
      }
    }
  }
});
