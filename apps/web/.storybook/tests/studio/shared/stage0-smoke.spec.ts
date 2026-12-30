import { expect, test } from "@playwright/test";
import {
  createStudioSpies, destinationReorg, exitGapRuler, heartbeats, mismatchedPrompt,
  opWithdrawals, signGates, signingIntents, STUDIO_NOW_MS, strataPortfolio, studioFixtures, webVerdicts,
} from "../../../../stories/studio/shared/studioFixtures";
import { fleet, fleetPortfolio } from "../../../../stories/studio/shared/studioFleetFixture";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic,
  captureStudioMatrix, isolateStudio, runStrictAxeAudit, studioViewports,
} from "./auditHelpers";
import {
  assertFastOverflowAndClipping, assertFastOverflowAndGlow, openFastStudioStory,
  runFastStrictAxeAudit, runFastStudioAudit, runFastStudioMatrixSweep, withManualA11yGlobals,
} from "./fastAudit";

const family = "studio-shared-studio-smoke";
const ramp = `/iframe.html?id=${family}--option-a&viewMode=story&globals=${withManualA11yGlobals("")}`;
const preferences = "scheme:dark;contrast:more;cvd:plus;density:dense;locale:de-CH";

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
});

test.afterEach(async ({ page }) => {
  await assertZeroExternalTraffic(page);
});

test("Single-frame axe returns only violations and still rejects an image without alt text", async ({ page }) => {
  await page.setContent('<!doctype html><html lang="en"><title>Audit</title><main><h1>Fleet</h1></main></html>');
  await expect(runStrictAxeAudit(page)).resolves.toEqual({ violations: [] });
  await page.evaluate(() => {
    const image = document.createElement("img");
    image.src = "data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACADs=";
    document.body.appendChild(image);
  });
  await expect(runStrictAxeAudit(page)).rejects.toThrow(/image-alt/);
});

test("Stage 0 preserves native and web fixture distinctions without signing or clipboard access", async () => {
  expect(Object.keys(studioFixtures)).toHaveLength(9);
  expect(Object.keys({ ...studioFixtures, fleet })).toHaveLength(10);
  expect(fleetPortfolio.fleetRows).toHaveLength(520);
  const nested = strataPortfolio.strataTree[0]?.children[0]?.children[0]?.children[0];
  expect(nested?.positionId).toBe("strata.pendle_v4_pt");
  expect(Object.keys(signGates)).toHaveLength(6);
  expect(signGates.Ready.expires_at_unix_ms - STUDIO_NOW_MS).toBe(signGates.Ready.remaining_secs * 1000);
  expect(new Set(Object.values(webVerdicts).map((v) => v.code)).size).toBe(9);
  expect(webVerdicts.demo.canSign || webVerdicts.preview.canSign || webVerdicts.hazard.canSign).toBe(false);
  expect(webVerdicts.caution.requiresDigestSuffix).toBe(true);
  expect(signingIntents.twoOfTwo.status).toBe("ThresholdMet");
  expect(mismatchedPrompt.presented.nonce).not.toBe(mismatchedPrompt.expected.nonce);
  expect(heartbeats[599].status).toBe("Healthy");
  expect(heartbeats[600].stage).toBe("TenMinutes");
  expect(heartbeats[86400].stage).toBe("TwentyFourHours");
  expect(opWithdrawals.invalidated.slice(2, 4)).toEqual(["ProofInvalidated", "Prove"]);
  expect(destinationReorg.wave1_resim).toBeNull();
  expect([1, 10, 100, 1000, 10000, 20000].map((bps) => exitGapRuler(bps).percent)).toEqual([0, 25, 50, 75, 100, 100]);
  expect(exitGapRuler(0).kind).toBe("zero");
  expect(exitGapRuler(1).kind).toBe("gap");
  expect(exitGapRuler(null).percent).toBeNull();
  expect(exitGapRuler(125).positionBps).toBe(5242);
  const spies = createStudioSpies();
  spies.sign();
  spies.export();
  await spies.copy("sample");
  await expect(spies.clipboardDenied()).rejects.toMatchObject({ name: "NotAllowedError" });
  expect(spies.calls).toEqual({ sign: 1, export: 1, copy: 1, clipboardDenied: 1 });
});

test("Stage 0 renders a full-width ramp and audits the open portal, focus and accessibility modes", async ({ page }) => {
  await page.goto(ramp);
  const html = page.locator("html");
  const canvas = page.locator(".studio-canvas");
  const action = page.getByRole("button", { name: "Fixture details" });
  const token = (name: string) => html.evaluate((root, key) => getComputedStyle(root).getPropertyValue(key).trim(), name);
  await expect(html).toHaveAttribute("data-studio-theme", "swiss-panelo-lonser");
  await expect(canvas).toHaveCSS("width", "1440px");
  await expect(page.getByRole("listitem")).toHaveCount(8);
  await expect(page.locator(".studio-type-editorial")).toHaveCSS("font-style", "italic");
  await expect(page.locator("bdi")).toHaveText(["42,804.01", "42,630.50", "173.51"]);
  const paper = await token("--canvas");
  const field = await token("--field");
  expect(paper).toContain("oklch");
  expect(await token("--gain-mark")).toBe(await token("--tone-lagoon-solid"));
  await assertTabularAlignment(page.locator("bdi"));
  await assertFastOverflowAndClipping(page, studioViewports[1]);
  await runFastStrictAxeAudit(page);
  await page.keyboard.press("Tab");
  await expect(action).toBeFocused();
  await expect(action).toHaveAttribute("data-glow", "true");
  await assertSingleGlowClaimant(page);
  await expect(action).toHaveCSS("outline-style", "solid");
  await expect(action).toHaveCSS("outline-width", "2px");
  await expect(action).toHaveCSS("outline-offset", "3px");
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("520 positions · 11 recorded events");
  await expect(page.locator("#storybook-root dialog")).toHaveCount(0);
  await runFastStrictAxeAudit(page);
  await assertFastOverflowAndClipping(page, studioViewports[1]);
  await page.keyboard.press("Escape");
  await expect(action).toBeFocused();

  await openFastStudioStory(page, `${family}--option-a`, "scheme:dark;cvd:plus;density:calm");
  await expect(html).toHaveAttribute("data-density", "calm");
  await expect(html).toHaveAttribute("data-cvd", "plus");
  expect(await token("--hairline")).toBe(await token("--line-control"));
  expect(await token("--tone-lagoon-solid")).not.toBe(await token("--gain-mark"));
  await runFastStrictAxeAudit(page);

  await page.setViewportSize(studioViewports[0]);
  await openFastStudioStory(page, `${family}--option-a`, preferences);
  await expect(html).toHaveAttribute("data-scheme", "dark");
  await expect(html).toHaveAttribute("data-contrast", "more");
  await expect(html).toHaveAttribute("data-cvd", "plus");
  await expect(html).toHaveAttribute("data-density", "dense");
  await expect(html).toHaveAttribute("lang", "de-CH");
  await expect(canvas).toHaveCSS("width", "375px");
  expect(await token("--canvas")).not.toBe(paper);
  expect(await token("--field")).not.toBe(field);
  expect(await token("--hairline")).toBe(await token("--ink-2"));
  expect(await token("--tone-lagoon-fg")).toBe(await token("--ink"));
  expect(await token("--gain-mark")).toBe(await token("--cvd-gain-mark"));
  expect(await token("--loss-mark")).toBe(await token("--cvd-loss-mark"));
  await expect(action).toHaveCSS("box-shadow", "none");
  await assertTabularAlignment(page.locator("bdi"));
  await assertFastOverflowAndClipping(page, studioViewports[0]);
  await runFastStrictAxeAudit(page);
  await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
  await expect(action).toHaveCSS("transition-duration", "0s");
  expect((await token("--canvas")).toLowerCase()).toBe("canvas");
  await page.setViewportSize({ width: 320, height: 568 });
  await assertFastOverflowAndClipping(page, { width: 320 });
});

test("Stage 0 compares isolated, blinded canvases in columns and sequential phone panels", async ({ page }) => {
  await page.goto(`/iframe.html?id=${family}--compare&viewMode=story&globals=${withManualA11yGlobals(preferences)}`);
  const frames = page.locator(".studio-frames iframe");
  await expect(frames).toHaveCount(3);
  await Promise.all([0, 1, 2].map(async (i) => {
    await expect(frames.nth(i)).toHaveAttribute("title", `Candidate ${i + 1}`);
    const child = frames.nth(i).contentFrame();
    await expect(child.getByRole("button", { name: "Fixture details" })).toBeVisible();
    await expect(child.locator("html")).toHaveAttribute("data-density", "dense");
    await expect(child.locator("html")).toHaveAttribute("data-scheme", "dark");
    await expect(child.locator("html")).toHaveAttribute("lang", "de-CH");
  }));
  const boxes = () => frames.evaluateAll((nodes) => nodes.map((node) => node.getBoundingClientRect().toJSON()));
  const desktop = await boxes();
  expect(desktop[0].y).toBe(desktop[2].y);
  expect(desktop[0].right).toBeLessThanOrEqual(desktop[1].x);
  await assertFastOverflowAndGlow(page, studioViewports[1]);
  await runFastStrictAxeAudit(page);
  await page.getByRole("button", { name: "Show identities" }).click();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Option B", "Option C", "Option A"]);
  await page.getByRole("button", { name: "Hide identities" }).click();
  await page.setViewportSize(studioViewports[0]);
  const phone = await boxes();
  expect(phone.map((rect) => rect.width)).toEqual([375, 375, 375]);
  expect(phone[0].bottom).toBeLessThanOrEqual(phone[1].y);
  expect(phone[1].bottom).toBeLessThanOrEqual(phone[2].y);
  await assertFastOverflowAndClipping(page, studioViewports[0]);
  await frames.first().contentFrame().getByRole("button", { name: "Fixture details" }).click();
  await expect(frames.first().contentFrame().getByRole("dialog")).toBeVisible();
  await expect(frames.nth(1).contentFrame().getByRole("dialog")).toHaveCount(0);
  await expect(frames.nth(2).contentFrame().getByRole("dialog")).toHaveCount(0);
});

test("Stage 0 Compare updates child globals in place and fastAxe catches parent, child and extra-rule violations", async ({ page }) => {
  await openFastStudioStory(page, `${family}--compare`, "scheme:light");
  const frames = page.locator(".studio-frames iframe");
  await expect(frames).toHaveCount(3);
  await Promise.all([0, 1, 2].map(async (i) => {
    const child = frames.nth(i).contentFrame();
    await expect(child.getByRole("button", { name: "Fixture details" })).toBeVisible();
    await expect(child.locator("html")).toHaveAttribute("data-scheme", "light");
    await expect(frames.nth(i)).toHaveAttribute("src", /a11y\.manual:!true/);
  }));

  // Stamp each mounted child window so we can prove in-place theme updates do not reload frames.
  await Promise.all(
    page.frames().slice(1).map((child, idx) =>
      child.evaluate((n) => { (window as unknown as { __compareStamp?: number }).__compareStamp = 100 + n; }, idx),
    ),
  );
  await page.getByRole("button", { name: "Show identities" }).click();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Option B", "Option C", "Option A"]);

  await openFastStudioStory(page, `${family}--compare`, preferences, { forceFresh: false });
  await Promise.all(
    page.frames().slice(1).map(async (child, idx) => {
      await expect(child.locator("html")).toHaveAttribute("data-scheme", "dark");
      await expect(child.locator("html")).toHaveAttribute("data-contrast", "more");
      await expect(child.locator("html")).toHaveAttribute("data-cvd", "plus");
      await expect(child.locator("html")).toHaveAttribute("data-density", "dense");
      await expect(child.locator("html")).toHaveAttribute("lang", "de-CH");
      expect(await child.evaluate(() => (window as unknown as { __compareStamp?: number }).__compareStamp)).toBe(100 + idx);
    }),
  );
  // Reveal toggle state survives in-place preference switch.
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Option B", "Option C", "Option A"]);
  await runFastStrictAxeAudit(page);

  // Switching to a different Compare family keeps all three child iframes mounted
  // (zero iframe reload) while updating their loaded story and resetting reveal state.
  await openFastStudioStory(page, "studio-foundation-brandart--compare", "scheme:light");
  const brandOrder = ["c", "a", "b"] as const;
  await Promise.all(
    brandOrder.map(async (option, idx) => {
      const child = frames.nth(idx).contentFrame();
      await expect(child.locator("html")).toHaveAttribute(
        "data-story-id",
        `studio-foundation-brandart--option-${option}`,
      );
      await expect(child.locator("html")).toHaveAttribute("data-scheme", "light");
      const stamp = await child.locator("html").evaluate(() =>
        (window as unknown as { __compareStamp?: number }).__compareStamp,
      );
      expect(stamp).toBeGreaterThanOrEqual(100);
      expect(stamp).toBeLessThan(103);
    }),
  );
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Candidate 1", "Candidate 2", "Candidate 3"]);
  await openFastStudioStory(page, `${family}--compare`, preferences);

  // Verify fastAxe fails closed on an injected child-iframe violation.
  const child2 = page.frames()[2]!;
  await child2.evaluate(() => {
    const img = document.createElement("img");
    img.id = "injected-child-violation";
    img.src = "data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACADs=";
    document.body.appendChild(img);
  });
  await expect(runFastStrictAxeAudit(page)).rejects.toThrow(/image-alt/);
  await child2.evaluate(() => document.getElementById("injected-child-violation")?.remove());

  // Verify fastAxe fails closed on an injected parent-frame violation.
  await page.evaluate(() => {
    const img = document.createElement("img");
    img.id = "injected-parent-violation";
    img.src = "data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACADs=";
    document.body.appendChild(img);
  });
  await expect(runFastStrictAxeAudit(page)).rejects.toThrow(/image-alt/);
  await page.evaluate(() => document.getElementById("injected-parent-violation")?.remove());

  // Verify single-frame extraRules union catches `label-content-name-mismatch`.
  await openFastStudioStory(page, `${family}--option-a`, "scheme:light");
  expect(page.frames()).toHaveLength(1);
  await expect(page.getByRole("button", { name: "Fixture details" })).toBeVisible();
  await page.evaluate(() => {
    const btn = document.createElement("button");
    btn.id = "injected-label-mismatch";
    btn.type = "button";
    btn.setAttribute("aria-label", "Completely different accessible name");
    btn.textContent = "Visible button caption";
    document.getElementById("storybook-root")?.appendChild(btn);
  });
  await expect(
    runFastStrictAxeAudit(page, { include: "#storybook-root", extraRules: ["label-content-name-mismatch"] }),
  ).rejects.toThrow(/label-content-name-mismatch/);
  await page.evaluate(() => document.getElementById("injected-label-mismatch")?.remove());
  await runFastStrictAxeAudit(page, { include: "#storybook-root", extraRules: ["label-content-name-mismatch"] });

  // Verify runFastStudioAudit fails closed on clipped text, duplicate glow, and
  // CSS orientation lock (proving CSSOM preload cache invalidates on stylesheet changes).
  await runFastStudioAudit(page, studioViewports[1]);
  await page.evaluate(() => {
    const clipHost = document.createElement("div");
    clipHost.id = "injected-clip-host";
    clipHost.style.cssText = "width: 24px; overflow: hidden; white-space: nowrap;";
    const clippedBtn = document.createElement("button");
    clippedBtn.type = "button";
    clippedBtn.textContent = "This text intentionally overflows its narrow clip container";
    clipHost.appendChild(clippedBtn);
    document.body.appendChild(clipHost);
  });
  await expect(runFastStudioAudit(page, studioViewports[1])).rejects.toThrow();
  await page.evaluate(() => document.getElementById("injected-clip-host")?.remove());

  await page.evaluate(() => {
    const g1 = document.createElement("span");
    g1.id = "injected-glow-1";
    g1.dataset.glow = "true";
    const g2 = document.createElement("span");
    g2.id = "injected-glow-2";
    g2.dataset.glow = "true";
    document.body.append(g1, g2);
  });
  await expect(runFastStudioAudit(page, studioViewports[1])).rejects.toThrow();
  await page.evaluate(() => {
    document.getElementById("injected-glow-1")?.remove();
    document.getElementById("injected-glow-2")?.remove();
  });

  await page.evaluate(() => {
    const lockStyle = document.createElement("style");
    lockStyle.id = "injected-orientation-lock";
    lockStyle.textContent = "@media (orientation: landscape) { body { transform: rotate(90deg); } }";
    document.head.appendChild(lockStyle);
  });
  await expect(
    runFastStudioAudit(page, studioViewports[1], { extraRules: ["css-orientation-lock"] }),
  ).rejects.toThrow(/css-orientation-lock/);
  await page.evaluate(() => document.getElementById("injected-orientation-lock")?.remove());
  await runFastStudioAudit(page, studioViewports[1], { extraRules: ["css-orientation-lock"] });

  // Verify runFastStudioMatrixSweep covers all modes and fails closed with exact
  // selector diagnostics when a violation is introduced.
  await runFastStudioMatrixSweep(page, studioViewports[1], [
    { scheme: "light", contrast: "standard", cvd: "off", label: "smoke-light" },
    { scheme: "dark", contrast: "more", cvd: "plus", label: "smoke-dark-hc" },
  ]);
  await page.evaluate(() => {
    const img = document.createElement("img");
    img.id = "injected-matrix-violation";
    img.src = "data:image/gif;base64,R0lGODlhAQABAAD/ACwAAAAAAQABAAACADs=";
    document.body.appendChild(img);
  });
  await expect(
    runFastStudioMatrixSweep(page, studioViewports[1], [
      { scheme: "light", contrast: "standard", cvd: "off", label: "smoke-fail" },
    ]),
  ).rejects.toThrow(/image-alt/);
  await page.evaluate(() => document.getElementById("injected-matrix-violation")?.remove());
});

test("Stage 0 captures all independent scheme, contrast, CVD and viewport combinations", async ({ page }, info) => {
  test.setTimeout(90_000);
  const files = await captureStudioMatrix(page, `${family}--option-a`, info.outputPath("matrix"));
  expect(new Set(files).size).toBe(16);
});
