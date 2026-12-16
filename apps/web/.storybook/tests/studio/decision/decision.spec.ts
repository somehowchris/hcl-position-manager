import { expect, test, type Page } from "@playwright/test";
import { signGates, STUDIO_NOW, studioFixtures, webVerdicts } from "../../../../stories/studio/shared/studioFixtures";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic, assertZeroOverflowAndClipping,
  isolateStudio, runStrictAxeAudit, studioViewports,
} from "../shared/auditHelpers";

const output = "/tmp/studio-screenshots/w2-decision";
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

async function open(page: Page, family: string, option: string, globals = "scheme:light") {
  const story = option === "compare" ? option : "option-" + option;
  const id = "studio-decision-" + family.toLowerCase() + "--" + story;
  await page.goto("/iframe.html?id=" + id + "&viewMode=story&globals=" + globals);
  if (story === "compare") {
    await expect(page.locator(".studio-frames iframe")).toHaveCount(3);
    for (const frame of page.frames().slice(1)) await expect(frame.locator(root)).toBeVisible();
  } else {
    await expect(page.locator(root)).toHaveAttribute("data-family", family);
  }
  for (const frame of page.frames()) await frame.evaluate(async () => { await document.fonts.ready; });
}

async function capture(page: Page, name: string) {
  await page.screenshot({ path: output + "/" + name + ".png", animations: "disabled",
    caret: "hide", fullPage: true, scale: "css" });
}

async function audit(page: Page) {
  await assertZeroOverflowAndClipping(page, page.viewportSize()!);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
}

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
    await assertTabularAlignment(page.locator(".d-ledger bdi"));
    for (const [key, value] of Object.entries(webVerdicts)) {
      await scenario(page, key);
      await expect(main).toHaveAttribute("data-web", value.code);
      if (key === "clean") {
        await expect(page.locator(".d-solo")).toContainText("42,630.50 USDC");
        await expect(page.locator("[data-intent=export]")).toBeEnabled();
      } else {
        await locked(page);
        await expect(main).not.toContainText("Ready for export");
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
    const once = page.getByRole("button", { name: "Confirm matching hash" });
    await expect(once).toHaveAccessibleDescription(/Nothing is signed or sent/);
    await expect(page.locator(".d-hold")).toBeHidden();
    await page.keyboard.press("Tab");
    await expect(once).toBeFocused();
    await expect(once).toHaveCSS("outline-width", "2px");
    await capture(page, "HoldToArm-" + option + "-reduced-keyboard");
    await page.keyboard.press("Enter");
    await expect(page.locator(root)).toHaveAttribute("data-armed-count", "1");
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
      await expect(page.locator(".d-input")).toContainText("Digest matched");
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
      await expect(page.locator("[data-intent]:disabled")).toHaveCount(3);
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
            await open(page, family, option, globals);
            await expect(page.locator("html")).toHaveAttribute("data-scheme", scheme);
            await expect(page.locator("html")).toHaveAttribute("data-contrast", contrast);
            await expect(page.locator("html")).toHaveAttribute("data-cvd", cvd);
            for (const viewport of studioViewports) {
              await page.setViewportSize(viewport);
              await session.send("Emulation.setTouchEmulationEnabled", { enabled: viewport.width === 375 });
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
    await locked(page);
    await page.getByText("Inspect repair steps").click();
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
