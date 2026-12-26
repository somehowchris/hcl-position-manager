import { expect, test, type Page } from "@playwright/test";
import { signGates, STUDIO_NOW, studioFixtures, walletVerification, webVerdicts } from "../../../../stories/studio/shared/studioFixtures";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic, assertZeroOverflowAndClipping,
  isolateStudio, openStudioStory, runStrictAxeAudit, shouldCaptureStudioScreenshots, studioViewports,
} from "../shared/auditHelpers";

const output = "/tmp/studio-screenshots-r2/w2-decision";
const families = ["Verdict", "Caution", "Hazard", "LockedStates", "SignRail", "CertificateLatch",
  "HoldToArm", "DigestConfirm", "GuardEvidence"];
const options = ["a", "b", "c"];
const dark = "scheme:dark;contrast:more;cvd:plus";
const now = new Date(STUDIO_NOW);
const root = "main[data-family]";

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
});
test.afterEach(async ({ page }) => {
  await assertZeroExternalTraffic(page);
});

async function open(page: Page, family: string, option: string, globals = "scheme:light", reuseStory = false) {
  const story = option === "compare" ? option : "option-" + option;
  const id = "studio-decision-" + family.toLowerCase() + "--" + story;
  if (reuseStory && story !== "compare") {
    await openStudioStory(page, id, globals);
  } else {
    await page.goto("/iframe.html?id=" + id + "&viewMode=story&globals=" + globals);
  }
  if (story === "compare") {
    await expect(page.locator(".studio-frames iframe")).toHaveCount(3);
    for (const frame of page.frames().slice(1)) await expect(frame.locator(root)).toBeVisible();
  } else {
    await expect(page.locator(root)).toHaveAttribute("data-family", family);
  }
  for (const frame of page.frames()) await frame.evaluate(async () => { await document.fonts.ready; });
}

async function capture(page: Page, name: string) {
  if (!shouldCaptureStudioScreenshots(output)) return;
  await page.screenshot({ path: output + "/" + name + ".png", animations: "disabled",
    caret: "hide", fullPage: true, scale: "css" });
}

async function audit(page: Page) {
  await assertZeroOverflowAndClipping(page, page.viewportSize()!);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
}

test("Certificate expiry preserves focus in another comparison frame", async ({ page }) => {
  await freeze(page);
  await open(page, "CertificateLatch", "compare");
  const first = page.frameLocator("iframe").nth(0);
  const second = page.frameLocator("iframe").nth(1);
  await first.getByRole("combobox").selectOption("final");
  await first.locator("[data-intent=export]").focus();
  await second.getByRole("combobox").focus();
  await page.clock.runFor(1000);
  await expect(first.locator("[data-lock=Expired]")).toBeVisible();
  await expect(second.getByRole("combobox")).toBeFocused();
});

for (const family of families) {
  test(family + " · blinded comparison", async ({ page }) => {
    test.setTimeout(60000);
    await page.clock.setFixedTime(now);
    for (const globals of ["scheme:light", dark]) {
      await open(page, family, "compare", globals);
      for (const viewport of studioViewports) {
        await page.setViewportSize(viewport);
        await capture(page, family + "-compare-" + (globals === dark ? "dark-hc-cvd" : "light") + "-" + viewport.width);
        await audit(page);
      }
    }
  });
}

async function freeze(page: Page) {
  await page.clock.install({ time: new Date(now.getTime() - 60000) });
  await page.clock.pauseAt(now);
}
async function scenario(page: Page, value: string) {
  await page.getByRole("combobox").selectOption({ value });
  await expect(page.getByRole("combobox")).toHaveValue(value);
}
async function locked(page: Page) {
  await expect(page.locator(root)).toHaveAttribute("data-eligible", "false");
  await expect(page.locator("[data-intent]:enabled")).toHaveCount(0);
  await expect(page.locator("[data-receipt]")).toHaveCount(0);
}
async function tokenColor(page: Page, token: string) {
  return page.evaluate((name) => {
    const sample = document.createElement("span");
    sample.style.color = "var(" + name + ")";
    document.body.append(sample);
    const color = getComputedStyle(sample).color;
    sample.remove();
    return color;
  }, token);
}

async function press(page: Page) {
  const button = page.getByRole("button", { name: /Hold to confirm/ });
  await button.scrollIntoViewIfNeeded();
  const box = (await button.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
}

for (const option of options) {
  test("Verdict " + option + " · nine web codes and six independent native states", async ({ page }) => {
    await page.clock.setFixedTime(now);
    await open(page, "Verdict", option);
    const main = page.locator(root);
    if (option === "c") await page.getByText("Exit breakdown").click();
    await assertTabularAlignment(page.locator(".d-ledger bdi"));
    for (const [key, value] of Object.entries(webVerdicts)) {
      await scenario(page, key);
      await expect(main).toHaveAttribute("data-web", value.code);
      if (key === "clean") {
        await expect(page.locator(".d-solo")).toContainText("42,630.50 USDC");
        await expect(page.locator("[data-intent=export]")).toBeEnabled();
      } else {
        await locked(page);
        await expect(main).not.toContainText(/Ready for (unsigned )?export/);
      }
      if (key === "incomplete") await expect(main).toContainText("No executable route");
      if (key === "hazard") await expect(main).toContainText("Do not sign.");
      await assertSingleGlowClaimant(page);
    }
    for (const value of Object.values(signGates)) {
      await scenario(page, value.state);
      await expect(main).toHaveAttribute("data-native", value.state);
      await expect(main).not.toHaveAttribute("data-web");
      if (value.state === "Ready") await expect(page.locator("[data-intent=export]")).toBeEnabled();
      else {
        await locked(page);
        await expect(main).toContainText(value.state === "BlockedByHazard" ? "Do not sign." :
          value.state === "Expired" ? value.label : value.state === "MissingCertificate" ? value.reason :
          value.state === "StaleBlockPin" ? "Stale block pin" : value.status_label);
      }
    }
  });

  test("CertificateLatch " + option + " · real deadline and threshold-only announcements", async ({ page }) => {
    await freeze(page);
    await open(page, "CertificateLatch", option);
    await scenario(page, "nominal");
    const timer = page.getByRole("timer");
    const latch = page.locator("[data-band]");
    const announcements = page.locator("[data-threshold]");
    await expect(timer).toHaveText("21s");
    await expect(latch).toHaveAttribute("data-band", "nominal");
    await expect(latch).toHaveCSS("color", await tokenColor(page, "--ink"));
    await expect(announcements).toBeEmpty();
    await capture(page, "CertificateLatch-" + option + "-21s");
    await expect(page.locator("[data-intent]:enabled")).toHaveCount(3);
    await page.clock.runFor(1000);
    await expect(timer).toHaveText("20s");
    await expect(latch).toHaveAttribute("data-band", "warning");
    await expect(latch.locator('[data-shape="caution"]')).toBeVisible();
    await expect(latch).toHaveCSS("background-color", await tokenColor(page, "--tone-saffron-bg"));
    await expect(announcements).toContainText("within 20 seconds");
    await capture(page, "CertificateLatch-" + option + "-20s");
    await page.clock.runFor(19000);
    await expect(timer).toHaveText("1s");
    await capture(page, "CertificateLatch-" + option + "-1s");
    await expect(latch).toHaveAttribute("data-band", "warning");
    await expect(announcements).toContainText("within 20 seconds");
    await expect(page.locator("[data-intent]:enabled")).toHaveCount(3);
    await page.clock.runFor(1000);
    await expect(timer).toHaveText("0s");
    await expect(latch).toHaveAttribute("data-band", "expired");
    await expect(latch).toHaveCSS("background-color", await tokenColor(page, "--tone-garnet-bg"));
    await expect(announcements).toContainText("expired");
    await locked(page);
    await capture(page, "CertificateLatch-" + option + "-0s");
    await scenario(page, "MissingCertificate");
    await expect(latch).toHaveCount(0);
    await expect(timer).toHaveCount(0);
    await locked(page);
  });

  if (option !== "c") {
    test("HoldToArm " + option + " · 719 cancels, 720 completes once, interrupts and expiry abort", async ({ page }) => {
      await page.emulateMedia({ reducedMotion: "no-preference" });
      await freeze(page);
      await open(page, "HoldToArm", option);
      const progress = page.locator("[data-progress]");
      const main = page.locator(root);
      await press(page);
      await page.clock.runFor(719);
      await expect(progress).toHaveAttribute("data-progress", "5");
      await capture(page, "HoldToArm-" + option + "-719ms");
      await page.mouse.up();
      await expect(progress).toHaveAttribute("data-progress", "0");
      await expect(main).toHaveAttribute("data-armed-count", "0");
      await locked(page);
      for (const interrupt of ["pointercancel", "blur", "window"]) {
        await press(page);
        await page.clock.runFor(240);
        await expect(progress).toHaveAttribute("data-progress", "2");
        if (interrupt === "window") await page.evaluate(() => window.dispatchEvent(new Event("blur")));
        else await page.locator(".d-hold").dispatchEvent(interrupt);
        await page.clock.runFor(720);
        await page.mouse.up();
        await expect(progress).toHaveAttribute("data-progress", "0");
        await expect(main).toHaveAttribute("data-armed-count", "0");
      }
      await press(page);
      await page.clock.runFor(720);
      await expect(progress).toHaveAttribute("data-progress", "6");
      await page.mouse.up();
      await page.clock.runFor(720);
      await expect(main).toHaveAttribute("data-armed-count", "1");
      await expect(page.locator("[data-intent=export]")).toBeEnabled();
      await scenario(page, "race");
      await press(page);
      await page.clock.runFor(500);
      await expect(progress).toHaveAttribute("data-progress", "0");
      await page.clock.runFor(220);
      await page.mouse.up();
      await expect(main).toHaveAttribute("data-armed-count", "0");
      await locked(page);
    });
  }

  test("HoldToArm " + option + " · accessible confirmation without timing", async ({ page }) => {
    await open(page, "HoldToArm", option);
    const once = page.locator(".d-once");
    await expect(once).toHaveAccessibleName(/Confirm matching hash · single press/);
    await expect(once).toHaveAccessibleDescription(/Nothing is signed or sent/);
    await expect(page.locator(".d-hold")).toBeHidden();
    await page.keyboard.press("Tab");
    await expect(once).toBeFocused();
    await expect(once).toHaveCSS("outline-width", "2px");
    await capture(page, "HoldToArm-" + option + "-reduced-keyboard");
    await page.keyboard.press("Enter");
    await expect(page.locator(root)).toHaveAttribute("data-armed-count", "1");
    await expect(once).toBeFocused();
    await expect(once).toBeDisabled();
    await page.keyboard.press("Tab");
    await expect(page.locator("[data-intent=export]")).toBeFocused();
    await expect(page.locator("[data-intent=export]")).toBeEnabled();
    await scenario(page, "changed");
    await locked(page);
  });

  test("DigestConfirm " + option + " · recoverable mismatch, paste, identity reset and late verification", async ({ page }) => {
    await freeze(page);
    await open(page, "DigestConfirm", option);
    const input = page.getByRole("textbox");
    const expected = studioFixtures.review.tier_2_caution.approval_digest_suffix;
    const submit = page.locator("[data-intent=export]");
    expect(await input.getAttribute("placeholder")).toBeNull();
    await expect(input).not.toHaveAccessibleDescription(new RegExp(expected, "i"));
    await input.fill(expected.slice(0, 5));
    await locked(page);
    await expect(input).toHaveAttribute("aria-invalid", "false");
    await input.fill("abcdef");
    await expect(input).toHaveAttribute("aria-invalid", "true");
    await expect(input).toHaveAccessibleDescription(/Mismatch/);
    await capture(page, "DigestConfirm-" + option + "-mismatch");
    await locked(page);
    for (const text of [expected.toUpperCase(), expected]) {
      await input.selectText();
      // Inject only into the isolated page. Preserve the browser's paste
      // cancellation semantics without writing to the operator clipboard.
      const allowed = await input.evaluate((element, value) => {
        const data = new DataTransfer();
        data.setData("text/plain", value);
        return element.dispatchEvent(new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: data }));
      }, text);
      expect(allowed).toBe(true);
      await page.keyboard.insertText(text);
      await expect(input).toHaveValue(text);
      await expect(submit).toBeEnabled();
      await expect(page.locator(".d-input")).toContainText("HPM suffix matched");
    }
    await submit.click();
    await page.clock.runFor(300);
    await expect(page.locator("[data-receipt]")).toBeVisible();
    await scenario(page, "changed");
    await expect(input).toHaveValue("");
    await locked(page);
    await scenario(page, "missingPlan");
    await locked(page);
    await scenario(page, "race");
    await input.fill(expected);
    await page.clock.runFor(250);
    await submit.click();
    await expect(submit).toHaveText("Verifying…");
    await page.clock.runFor(300);
    await expect(input).toHaveValue("");
    await expect(page.locator(root)).toHaveAttribute("data-export-count", "0");
    await locked(page);
  });

  test("LockedStates " + option + " · all lock reasons withdraw cached controls", async ({ page }) => {
    await freeze(page);
    await open(page, "LockedStates", option);
    for (const key of ["expired", "offline", "preview", "demo", "MissingCertificate", "StaleBlockPin", "SimulationPending", "changed"]) {
      await scenario(page, "clean");
      await page.locator("[data-intent=export]").click();
      await page.clock.runFor(300);
      await expect(page.locator("[data-receipt]")).toBeVisible();
      if (key === "expired") await page.clock.fastForward(120000);
      else await scenario(page, key);
      await locked(page);
      await expect(page.locator(".d-recovery")).toBeVisible();
      await expect(page.locator("[data-intent]:disabled")).toHaveCount(1);
      await expect(page.locator("[data-intent=export]")).toHaveText("Preview");
      await expect(page.locator("[data-intent=copy], [data-intent=download]")).toHaveCount(0);
      await expect(page.getByText("Export locked", { exact: true })).toHaveCount(1);
    }
  });
}


for (const family of families) {
  for (const option of options) {
    test(family + " " + option + " · presentation matrix and open disclosures", async ({ page }) => {
      test.setTimeout(90000);
      await page.clock.setFixedTime(now);
      const session = await page.context().newCDPSession(page);
      await page.emulateMedia({ reducedMotion: "no-preference" });
      for (const scheme of ["light", "dark"]) {
        for (const contrast of ["standard", "more"]) {
          for (const cvd of ["off", "plus"]) {
            const globals = "scheme:" + scheme + ";contrast:" + contrast + ";cvd:" + cvd;
            await open(page, family, option, globals, true);
            await expect(page.locator("html")).toHaveAttribute("data-scheme", scheme);
            await expect(page.locator("html")).toHaveAttribute("data-contrast", contrast);
            await expect(page.locator("html")).toHaveAttribute("data-cvd", cvd);
            for (const viewport of studioViewports) {
              await page.setViewportSize(viewport);
              await session.send("Emulation.setTouchEmulationEnabled", { enabled: viewport.width === 375 });
              if (family === "SignRail" && option === "a" && viewport.width === 375) {
                const selector = await page.getByRole("combobox").boundingBox();
                const rail = await page.locator(".d-rail").boundingBox();
                expect(selector!.y + selector!.height + 5).toBeLessThanOrEqual(rail!.y);
              }
              await capture(page, [family, option, scheme, contrast, cvd, viewport.width].join("-"));
              await assertZeroOverflowAndClipping(page, viewport);
              await assertSingleGlowClaimant(page);
              if (contrast === "standard" && cvd === "off") await runStrictAxeAudit(page);
            }
          }
        }
      }
      await session.detach();
      await page.setViewportSize(studioViewports[0]);
      await page.emulateMedia({ reducedMotion: "reduce", forcedColors: "active" });
      await page.locator("details").evaluateAll((items) => {
        for (const item of items) (item as HTMLDetailsElement).open = true;
      });
      await audit(page);
      await capture(page, family + "-" + option + "-forced-open");
      await page.setViewportSize({ width: 320, height: 568 });
      await assertZeroOverflowAndClipping(page, { width: 320 });
    });
  }
}


for (const option of options) {
  test("Hazard " + option + " · critical geometry and repair stay visible", async ({ page }) => {
    await open(page, "Hazard", option);
    const slab = page.locator(".d-hazard");
    for (const side of ["top", "bottom", "left", "right"]) {
      await expect(slab).toHaveCSS("border-" + side + "-width", "2px");
    }
    await expect(slab.locator(".d-hatch")).toHaveCSS("height", "6px");
    await expect(slab.locator(".d-hatch")).toHaveCSS("background-image", /45deg/);
    const heading = page.getByRole("heading", { name: "Do not sign." });
    await expect(heading).toHaveCSS("font-style", "normal");
    await expect(heading).toHaveCSS("font-size", "28px");
    await expect(heading).toHaveCSS("line-height", "32px");
    expect(await heading.locator("svg polygon").evaluate((node) => (node as SVGPolygonElement).points.length)).toBe(8);
    await expect(page.locator('[data-studio-art], [data-glow="true"]')).toHaveCount(0);
    await expect(slab).toContainText("USDC.approve");
    await expect(slab).toContainText("−1,560.00 USDC");
    await expect(slab).toContainText("Remove the flagged approval");
    await expect(slab.locator(".d-consequence")).toContainText("withdraw all your USDC");
    await expect(slab.locator(".d-offender")).toContainText("Unlimited USDC");
    await expect(slab.locator(".d-offender")).toContainText("Unverified call · DELEGATECALL");
    await expect(slab.getByText(/USDC.approve/)).toBeHidden();
    await expect(slab.locator(".d-recovery summary")).toHaveCount(1);
    await expect(slab.locator(".d-loss + .d-recovery")).toBeVisible();
    await locked(page);
    await page.getByText("Inspect repair steps").click();
    await slab.getByText(/Guard evidence/).click();
    await expect(slab.getByText(/USDC.approve/)).toBeVisible();
    await audit(page);
  });

  test("SignRail " + option + " · guarded evidence, focus clearance and sheet dismissal", async ({ page }) => {
    test.setTimeout(60000);
    await page.clock.setFixedTime(now);
    await open(page, "SignRail", option);
    const trigger = page.getByRole("button", { name: "Review evidence" });
    const dialog = page.getByRole("dialog");
    for (const viewport of studioViewports) {
      await page.setViewportSize(viewport);
      await page.locator(".d-scroll details").evaluateAll((items) => {
        for (const item of items) (item as HTMLDetailsElement).open = true;
      });
      const controls = page.locator("summary:visible, select:visible, button:visible:enabled");
      for (const element of await controls.all()) {
        await element.focus();
        await expect(element).toBeFocused();
        expect(await element.evaluate((node) => {
          const bounds = node.getBoundingClientRect();
          const top = document.elementFromPoint(bounds.left + bounds.width / 2, bounds.top + bounds.height / 2);
          return top && node.contains(top);
        })).toBe(true);
      }
      if (option === "c") {
        await trigger.focus();
        await page.keyboard.press("Enter");
        await expect(dialog).toBeVisible();
        await expect(dialog.getByRole("button", { name: "Close" })).toBeFocused();
        await dialog.locator("summary").first().click();
        await audit(page);
        await capture(page, "SignRail-c-open-" + viewport.width);
        await page.keyboard.press("Escape");
        await expect(trigger).toBeFocused();
      }
    }
    for (const key of ["failed", "conflict", "missingPlan", "changed", "expired", "hazard", "caution"]) {
      await scenario(page, key);
      await expect(page.locator(".d-rail")).toContainText("Export locked");
      if (option === "c") await trigger.click();
      await locked(page);
      if (option === "c") await page.keyboard.press("Escape");
    }
  });

  test("GuardEvidence and Caution " + option + " · conflicts fail closed, advisories require the digest", async ({ page }) => {
    await page.clock.setFixedTime(now);
    await open(page, "GuardEvidence", option);
    await expect(page.locator(".d-guards")).toContainText("Conflict");
    await locked(page);
    await scenario(page, "failed");
    await expect(page.locator(".d-guards")).toContainText("Failed");
    await locked(page);
    await scenario(page, "clean");
    await expect(page.locator(".d-guards")).toContainText("4 of 4 passed");
    await expect(page.locator("[data-intent=export]")).toBeEnabled();
    await open(page, "Caution", option);
    await expect(page.locator(".d-advice")).toContainText("139 bps");
    await expect(page.locator(".d-ttl")).toHaveAttribute("data-band", "nominal");
    await locked(page);
    await page.getByText("Inspect exit costs").click();
    await page.getByRole("textbox").fill(studioFixtures.review.tier_2_caution.approval_digest_suffix);
    await expect(page.locator("[data-intent=export]")).toBeEnabled();
    await capture(page, "Caution-" + option + "-matched");
    await audit(page);
  });
}

test("Refused clipboard simulation offers an inert manual fallback", async ({ page }) => {
  await open(page, "Verdict", "a");
  await scenario(page, "denied");
  await page.locator("[data-intent=export]").click();
  await page.locator("[data-intent=copy]").click();
  await expect(page.locator("[data-receipt]")).toContainText("Clipboard denied");
  await expect(page.locator(root)).toHaveAttribute("data-copy-count", "0");
});

const winners: Record<string, string> = {
  Verdict: "c", Caution: "b", Hazard: "b", LockedStates: "a", SignRail: "a",
  CertificateLatch: "b", HoldToArm: "a", DigestConfirm: "c", GuardEvidence: "b",
};

test("Round 2 winners · dark mobile and light desktop", async ({ page }) => {
  test.setTimeout(90000);
  await page.clock.setFixedTime(now);
  await page.emulateMedia({ reducedMotion: "no-preference" });
  for (const [family, option] of Object.entries(winners)) {
    for (const viewport of studioViewports) {
      await page.setViewportSize(viewport);
      await open(page, family, option, viewport.width === 375 ? "scheme:dark" : "scheme:light");
      await capture(page, family + "-winner-" + viewport.width);
      await assertZeroOverflowAndClipping(page, viewport);
      if (family === "Verdict" || family === "SignRail" || family === "CertificateLatch" || family === "Caution") {
        const key = family === "Verdict" ? "incomplete" : family === "SignRail" ? "hazard" :
          family === "CertificateLatch" ? "changed" : "warning";
        await scenario(page, key);
        await capture(page, family + "-" + key + "-" + viewport.width);
        await audit(page);
      }
    }
  }
});

const nextFixtures: Record<string, string> = {
  Verdict: "caution", Caution: "expired", Hazard: "BlockedByHazard", LockedStates: "offline",
  SignRail: "nominal", CertificateLatch: "nominal", HoldToArm: "nominal", DigestConfirm: "changed",
  GuardEvidence: "failed",
};

for (const option of options) {
  test("Keyboard " + option + " · every fixture change retains a visible focus ring", async ({ page }) => {
    await freeze(page);
    await page.setViewportSize(studioViewports[0]);
    await page.emulateMedia({ forcedColors: "active" });
    for (const family of families) {
      await open(page, family, option, dark);
      const select = page.getByRole("combobox", { name: "Fixture" });
      await select.focus();
      await page.keyboard.press("ArrowDown");
      await page.clock.runFor(800);
      await expect(select).toHaveValue(nextFixtures[family]!);
      await expect(select).toBeFocused();
      await expect(select).toHaveCSS("outline-width", "2px");
      await expect(select).toBeInViewport();
      await page.keyboard.press("ArrowUp");
      await expect(select).toBeFocused();
      await expect(select).toBeInViewport();
    }
  });

  test("Keyboard " + option + " · preview, copy and download retain focus through verification", async ({ page }) => {
    await freeze(page);
    await page.setViewportSize(studioViewports[0]);
    for (const family of ["Verdict", "SignRail", "CertificateLatch", "DigestConfirm", "Caution"]) {
      await open(page, family, option, dark);
      if (family === "Caution" || family === "DigestConfirm") {
        await page.getByRole("textbox").fill(studioFixtures.review.tier_2_caution.approval_digest_suffix);
      }
      if (family === "SignRail" && option === "c") await page.getByRole("button", { name: "Review evidence" }).click();
      const preview = page.locator("[data-intent=export]");
      await preview.focus();
      for (const intent of ["export", "copy", "download"]) {
        const control = page.locator("[data-intent=" + intent + "]");
        if (intent !== "export") await page.keyboard.press("Tab");
        await expect(control).toBeFocused();
        await page.keyboard.press("Enter");
        await expect(control).toBeFocused();
        await expect(control).toHaveAttribute("aria-disabled", "true");
        await page.keyboard.press("Enter");
        await page.clock.runFor(800);
        await expect(control).toBeFocused();
        await expect(control).toBeInViewport();
        await expect(control).toHaveCSS("outline-width", "2px");
        await expect(control).toBeEnabled();
        await expect(page.locator("[data-receipt]")).toBeVisible();
      }
      await expect(page.locator(root)).toHaveAttribute("data-export-count", "2");
      await expect(page.locator(root)).toHaveAttribute("data-copy-count", "1");
    }
  });

  test("Verdict " + option + " · matching a suffix never supplies missing route or certification", async ({ page }) => {
    await freeze(page);
    await open(page, "Verdict", option);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Ready for unsigned export");
    await expect(page.locator(".d-seal path")).toHaveAttribute("d", "M26 13v13l9 5");
    await scenario(page, "incomplete");
    const input = page.getByRole("textbox");
    await input.fill(studioFixtures.review.tier_1_clean.approval_digest_suffix);
    await expect(page.locator(".d-input")).toContainText("HPM suffix matched");
    await input.press("Enter");
    const preview = page.locator("[data-intent=export]");
    await expect(preview).toBeDisabled();
    await preview.dispatchEvent("click");
    await page.clock.runFor(1000);
    await locked(page);
    await expect(page.locator(".d-lead h1")).toHaveText("Exit incomplete");
    await expect(page.locator(".d-balance")).toContainText("No executable route");
    await expect(page.locator(".d-lead")).toHaveCSS("background-color", await tokenColor(page, "--tone-saffron-bg"));
    await expect(page.locator("[data-intent=copy], [data-intent=download]")).toHaveCount(0);
    await expect(page.locator(root)).not.toContainText(/Ready for|Check the Solo exit|Eligible for export/);
    await expect(page.locator(root)).toHaveAttribute("data-export-count", "0");
    await capture(page, "Verdict-" + option + "-matched-without-route");
    await page.clock.resume();
    await audit(page);
    for (const key of ["preview", "demo", "expired", "offline", "uncertified", "invalidDigest",
      "MissingCertificate", "StaleBlockPin", "changed", "missingPlan", "failed", "conflict", "hazard"]) {
      await scenario(page, key);
      await locked(page);
      await expect(page.locator("input:enabled, [data-glow=true], [data-intent=download]")).toHaveCount(0);
      await expect(page.locator(root)).not.toContainText(/Ready for|Eligible for export/);
    }
  });

  test("LockedStates " + option + " · no delayed download on expiry or a different execution", async ({ page }) => {
    await freeze(page);
    await open(page, "LockedStates", option);
    const downloads: string[] = [];
    page.on("download", (file) => downloads.push(file.suggestedFilename()));
    for (const change of ["expired", "changed"]) {
      await scenario(page, "clean");
      await page.locator("[data-intent=export]").click();
      await page.clock.runFor(300);
      await expect(page.locator("[data-receipt]")).toBeVisible();
      if (change === "expired") await page.clock.fastForward(119500);
      const download = page.locator("[data-intent=download]");
      await download.focus();
      await page.keyboard.press("Enter");
      if (change === "changed") await scenario(page, change);
      await page.clock.runFor(800);
      await locked(page);
      await expect(download).toHaveCount(0);
      await expect(page.locator("a[download]")).toHaveCount(0);
      await expect(page.locator(root)).toHaveAttribute("data-export-count", change === "expired" ? "1" : "0");
      if (change === "expired") await expect(page.locator("[data-lock] h2")).toBeFocused();
    }
    expect(downloads).toEqual([]);
    await scenario(page, "preview");
    await expect(page.locator(".d-lock")).toContainText("offline simulation");
    await expect(page.locator(".d-lock")).not.toContainText("witness");
  });
}

for (const option of ["a", "b"]) {
  test("HoldToArm " + option + " · Enter and Space require the full 720 ms and cancel independently", async ({ page }) => {
    await freeze(page);
    await page.emulateMedia({ reducedMotion: "no-preference", forcedColors: "active" });
    await open(page, "HoldToArm", option);
    const hold = page.locator(".d-hold");
    const progress = page.getByRole("progressbar");
    const main = page.locator(root);
    await expect(hold).toHaveAccessibleDescription(/Nothing is signed or sent.*Enter, Space.*720 ms/);
    await expect(page.locator(".d-full-hash span")).toHaveText(walletVerification.Safe.safe_tx_hash);
    await expect(page.locator(".d-fingerprint")).toHaveText(walletVerification.Safe.safe_tx_hash.slice(-6));
    await expect(page.locator(".d-or")).toHaveText("or");
    for (const key of ["Enter", "Space"]) {
      await hold.focus();
      for (const wait of [10, 719]) {
        await page.keyboard.down(key);
        await page.clock.runFor(wait);
        await expect(progress).toHaveAttribute("aria-valuemax", "720");
        await expect(progress).toHaveAttribute("aria-valuenow", wait === 719 ? "600" : "0");
        await expect(page.locator(".d-arm [data-lit=true]")).toHaveCount(wait === 719 ? 5 : 0);
        await expect(hold).toContainText("720 ms");
        await page.keyboard.up(key);
        await expect(progress).toHaveCount(0);
        await expect(main).toHaveAttribute("data-armed-count", "0");
        await locked(page);
      }
      for (const interrupt of ["Escape", "Tab", "visibilitychange"]) {
        await hold.focus();
        await page.keyboard.down(key);
        await page.clock.runFor(360);
        if (interrupt === "visibilitychange") await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
        else await page.keyboard.press(interrupt);
        await page.clock.runFor(800);
        await page.keyboard.up(key);
        await expect(main).toHaveAttribute("data-armed-count", "0");
        await expect(page.locator(".d-arm")).toHaveAttribute("data-progress", "0");
      }
      await hold.focus();
      await page.keyboard.down(key);
      await page.clock.runFor(360);
      await page.keyboard.down(key);
      await capture(page, "HoldToArm-" + option + "-" + key + "-forced-360ms");
      await page.clock.runFor(359);
      await locked(page);
      await page.clock.runFor(1);
      await expect(main).toHaveAttribute("data-armed-count", "1");
      await page.keyboard.up(key);
      await expect(hold).toBeFocused();
      await expect(hold).toBeDisabled();
      await page.keyboard.press("Tab");
      await expect(page.locator("[data-intent=export]")).toBeFocused();
      await scenario(page, "race");
      await hold.focus();
      await page.keyboard.down(key);
      await page.clock.runFor(720);
      await page.keyboard.up(key);
      await locked(page);
      await expect(main).toHaveAttribute("data-armed-count", "0");
      await expect(main).not.toContainText("Confirm that the Safe hash");
      await expect(hold).toHaveCount(0);
      await scenario(page, "clean");
    }
  });
}

test("CertificateLatch · prior execution, expiry, recovery and meter semantics", async ({ page }) => {
  await freeze(page);
  await open(page, "CertificateLatch", "b");
  const meter = page.getByRole("meter");
  await expect(meter).toHaveAttribute("aria-valuemax", "120");
  await scenario(page, "warning");
  await expect(meter).toHaveAttribute("aria-valuenow", "20");
  await expect(meter).toHaveAttribute("aria-valuetext", "20 of 120 seconds");
  await scenario(page, "changed");
  await expect(page.locator(".d-ttl")).toContainText("Prior certificate");
  await expect(page.getByRole("timer")).toHaveCount(0);
  await expect(meter).toHaveCount(0);
  await locked(page);
  await scenario(page, "expired");
  const recovery = page.locator(".d-recovery");
  await expect(recovery).toContainText("Dismiss any open wallet prompt");
  await expect(page.getByRole("button", { name: "Resimulate" })).toHaveCount(1);
  await recovery.getByRole("button", { name: "Resimulate" }).press("Enter");
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
  await expect(meter).toHaveAttribute("aria-valuenow", "120");
  await expect(page.locator("[data-intent=export]")).toBeEnabled();
});

test("DigestConfirm and Caution · exact suffix, unchanged text and separate plan and time warnings", async ({ page }) => {
  await page.clock.setFixedTime(now);
  const { approval_digest: digest, approval_digest_suffix: expected } = studioFixtures.review.tier_2_caution;
  await open(page, "DigestConfirm", "c");
  const hash = page.locator(".d-hash");
  await expect(hash).toHaveCSS("color", await tokenColor(page, "--ink"));
  await expect(hash).toHaveText(digest);
  await expect(hash.locator("mark")).toHaveText(expected);
  await expect(hash.locator("mark")).toHaveCSS("white-space", "nowrap");
  for (const width of [320, 375, 390, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 812 });
    await hash.selectText();
    expect(await page.evaluate(() => window.getSelection()?.toString())).toBe(digest);
    await assertZeroOverflowAndClipping(page, { width });
  }
  await page.setViewportSize(studioViewports[0]);
  await page.getByRole("textbox").fill(expected);
  await expect(page.locator(".d-input [role=status]")).toHaveText("HPM suffix matched");
  await expect(page.locator(".d-digest")).not.toContainText("Verified");
  await capture(page, "DigestConfirm-c-matched-375");
  await open(page, "Caution", "b", dark);
  await scenario(page, "warning");
  await expect(page.locator(".d-thresholds dt")).toHaveText(["Warning", "Exit cost", "Limit"]);
  await expect(page.locator(".d-thresholds dd")).toHaveText(["100 bps", "139 bps", "250 bps"]);
  await expect(page.locator(".d-thresholds strong")).toHaveText("139 bps");
  await expect(page.locator(".d-advice")).toHaveCSS("color", await tokenColor(page, "--ink-2"));
  await expect(page.locator(".d-ttl")).toContainText("Expires soon");
  await expect(page.locator(".d-advice")).not.toHaveCSS("background-color", await tokenColor(page, "--tone-saffron-bg"));
  await expect(page.locator(".d-advice")).toHaveCSS("border-left-width", "3px");
  await audit(page);
});

test("GuardEvidence · call number, floor shortfall and passed checks precede raw payload inspection", async ({ page }) => {
  await page.setViewportSize(studioViewports[0]);
  await open(page, "GuardEvidence", "b", dark);
  const checks = page.locator(".d-check");
  await expect(checks.first()).toContainText("Conflict");
  await expect(checks.last()).toContainText("Passed");
  await expect(checks.last().getByText("3 contract hashes pinned.")).toBeVisible();
  await expect(page.locator(".d-check .d-note")).toHaveText(Array(4).fill("· Call 3"));
  const floor = page.locator(".d-floor");
  await expect(floor).toBeVisible();
  await expect(floor.locator("dt")).toHaveText(["Expected floor", "Observed"]);
  await expect(floor.locator("dd")).toHaveText(["49,500.00 USDC", "48,440.00 USDC"]);
  await assertTabularAlignment(floor.locator("bdi"));
  await expect(page.getByText(/Shortfall/)).toContainText("1,060.00 USDC");
  const raw = page.getByText(/BalanceFloorNotMet/);
  await expect(raw).toBeHidden();
  await page.getByText("Guard payload").press("Enter");
  await expect(raw).toBeVisible();
  await locked(page);
  await audit(page);
});

test("SignRail · evidence before preview, evidence clearance and compact hazard recovery at short heights", async ({ page }) => {
  await page.clock.setFixedTime(now);
  await page.setViewportSize({ width: 375, height: 568 });
  await open(page, "SignRail", "a", "scheme:dark");
  const rail = page.locator(".d-rail");
  const preview = rail.locator("[data-intent=export]");
  await page.locator(".d-scroll summary").last().focus();
  await page.keyboard.press("Tab");
  await expect(preview).toBeFocused();
  await expect(rail).toContainText("Unsigned preview ready · 4/4 checks passed");
  await expect(rail).toHaveCSS("border-top-width", "2px");
  await preview.press("Enter");
  await expect(rail.locator("[data-receipt]")).toBeVisible();
  const last = page.getByRole("button", { name: "Reset fixture" });
  await last.focus();
  await expect(last).toBeInViewport({ ratio: 1 });
  expect((await last.boundingBox())!.y + (await last.boundingBox())!.height).toBeLessThan((await rail.boundingBox())!.y);
  await scenario(page, "hazard");
  await expect(rail).toContainText("Export locked · Do not sign.");
  expect((await rail.boundingBox())!.height).toBeLessThanOrEqual(60);
  await expect(rail.locator(".d-solo, .d-ttl, button")).toHaveCount(0);
  await page.locator(".d-scroll").evaluate((node) => node.scrollTop = 0);
  await expect(page.locator(".d-recovery p").first()).toBeInViewport({ ratio: 1 });
  await capture(page, "SignRail-a-hazard-375-short");
  await audit(page);
});

for (const [family, option] of [["Verdict", "b"], ["Caution", "b"], ["DigestConfirm", "b"], ["SignRail", "a"]] as const) {
  test(family + " rejects a seventh hex character and revokes a prior match", async ({ page }) => {
    await page.clock.setFixedTime(now);
    await page.setViewportSize(studioViewports[1]);
    await open(page, family, option);
    if (family === "Verdict" || family === "SignRail") await scenario(page, "caution");
    const input = page.getByRole("textbox");
    const { approval_digest: digest, approval_digest_suffix: expected } = studioFixtures.review.tier_2_caution;
    await expect(input).toHaveValue("");
    if (option === "b") {
      const hash = page.locator(".d-hash");
      await expect(hash).toHaveText(digest);
      await expect(hash.locator("mark")).toHaveText(expected);
      expect(await hash.evaluate(node => new Set([...node.children].map(span => span.getBoundingClientRect().top)).size)).toBe(1);
      expect((await hash.boundingBox())!.y + (await hash.boundingBox())!.height).toBeLessThan((await input.boundingBox())!.y);
      await expect(input).toHaveCSS("background-image", "none");
    }
    const preview = page.locator("[data-intent=export]");
    await input.fill(expected);
    await expect(preview).toBeEnabled();
    await input.selectText();
    const cancelled = await input.evaluate((node, text) => {
      const data = new DataTransfer();
      data.setData("text/plain", text);
      return !node.dispatchEvent(new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: data }));
    }, expected + "9");
    expect(cancelled).toBe(true);
    await expect(input).toHaveValue("");
    await expect(input).toHaveAccessibleDescription("Expected exactly 6 hex characters (received 7). Paste only the last 6 hex characters.");
    await expect(input).toBeFocused();
    await locked(page);
    for (const value of [expected + "9", expected.slice(0, 5) + "z"]) {
      await input.fill(value);
      await expect(input).toHaveAttribute("aria-invalid", "true");
      await expect(input).toHaveValue("");
      await locked(page);
    }
    await input.fill(expected);
    await expect(preview).toBeEnabled();
    if (family === "SignRail") {
      const heading = page.locator(".d-rail-heading h1");
      const ledger = page.locator(".d-rail-heading .d-ledger");
      expect((await ledger.boundingBox())!.x).toBeGreaterThan((await heading.boundingBox())!.x);
      await page.setViewportSize({ width: 720, height: 450 });
      await page.locator(".d-scroll summary").last().focus();
      await page.keyboard.press("Tab");
      await expect(input).toBeFocused();
      await expect(input).toBeInViewport({ ratio: 1 });
      await page.keyboard.press("Tab");
      await expect(preview).toBeFocused();
      await expect(preview).toBeInViewport({ ratio: 1 });
      expect((await page.locator(".d-rail").boundingBox())!.height).toBeLessThan(120);
      await page.setViewportSize(studioViewports[0]);
      await page.keyboard.press("Shift+Tab");
      await expect(input).toBeFocused();
      await input.fill(expected + "9");
      await expect(page.locator(".d-input")).toBeInViewport({ ratio: 1 });
      await locked(page);
    }
    await audit(page);
  });
}
