import { expect, test } from "@playwright/test";
import {
  createStudioSpies, destinationReorg, exitGapRuler, heartbeats, mismatchedPrompt,
  opWithdrawals, signGates, signingIntents, STUDIO_NOW_MS, strataPortfolio, studioFixtures, webVerdicts,
} from "../../../../stories/studio/shared/studioFixtures";
import { fleet, fleetPortfolio } from "../../../../stories/studio/shared/studioFleetFixture";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic, assertZeroOverflowAndClipping,
  captureStudioMatrix, isolateStudio, runStrictAxeAudit, studioViewports,
} from "./auditHelpers";

const family = "studio-shared-studio-smoke";
const ramp = `/iframe.html?id=${family}--option-a&viewMode=story`;
const preferences = "scheme:dark;contrast:more;cvd:plus;density:dense;locale:de-CH";

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
});

test.afterEach(async ({ page }) => {
  await assertZeroExternalTraffic(page);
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
  await assertZeroOverflowAndClipping(page, studioViewports[1]);
  await runStrictAxeAudit(page);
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
  await runStrictAxeAudit(page);
  await assertZeroOverflowAndClipping(page, studioViewports[1]);
  await page.keyboard.press("Escape");
  await expect(action).toBeFocused();

  await page.goto(`${ramp}&globals=scheme:dark;cvd:plus;density:calm`);
  await expect(html).toHaveAttribute("data-density", "calm");
  await expect(html).toHaveAttribute("data-cvd", "plus");
  expect(await token("--hairline")).toBe(await token("--line-control"));
  expect(await token("--tone-lagoon-solid")).not.toBe(await token("--gain-mark"));
  await runStrictAxeAudit(page);

  await page.setViewportSize(studioViewports[0]);
  await page.goto(`${ramp}&globals=${preferences}`);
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
  await assertZeroOverflowAndClipping(page, studioViewports[0]);
  await runStrictAxeAudit(page);
  await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
  await expect(action).toHaveCSS("transition-duration", "0s");
  expect((await token("--canvas")).toLowerCase()).toBe("canvas");
  await page.setViewportSize({ width: 320, height: 568 });
  await assertZeroOverflowAndClipping(page, { width: 320 });
});

test("Stage 0 compares isolated, blinded canvases in columns and sequential phone panels", async ({ page }) => {
  await page.goto(`/iframe.html?id=${family}--compare&viewMode=story&globals=${preferences}`);
  const frames = page.locator(".studio-frames iframe");
  await expect(frames).toHaveCount(3);
  for (let i = 0; i < 3; i++) {
    await expect(frames.nth(i)).toHaveAttribute("title", `Candidate ${i + 1}`);
    const child = frames.nth(i).contentFrame();
    await expect(child.getByRole("button", { name: "Fixture details" })).toBeVisible();
    await expect(child.locator("html")).toHaveAttribute("data-density", "dense");
    await expect(child.locator("html")).toHaveAttribute("data-scheme", "dark");
    await expect(child.locator("html")).toHaveAttribute("lang", "de-CH");
  }
  const boxes = () => frames.evaluateAll((nodes) => nodes.map((node) => node.getBoundingClientRect().toJSON()));
  const desktop = await boxes();
  expect(desktop[0].y).toBe(desktop[2].y);
  expect(desktop[0].right).toBeLessThanOrEqual(desktop[1].x);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
  await page.getByRole("button", { name: "Show identities" }).click();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Option B", "Option C", "Option A"]);
  await page.getByRole("button", { name: "Hide identities" }).click();
  await page.setViewportSize(studioViewports[0]);
  const phone = await boxes();
  expect(phone.map((rect) => rect.width)).toEqual([375, 375, 375]);
  expect(phone[0].bottom).toBeLessThanOrEqual(phone[1].y);
  expect(phone[1].bottom).toBeLessThanOrEqual(phone[2].y);
  await assertZeroOverflowAndClipping(page, studioViewports[0]);
  await frames.first().contentFrame().getByRole("button", { name: "Fixture details" }).click();
  await expect(frames.first().contentFrame().getByRole("dialog")).toBeVisible();
  await expect(frames.nth(1).contentFrame().getByRole("dialog")).toHaveCount(0);
  await expect(frames.nth(2).contentFrame().getByRole("dialog")).toHaveCount(0);
});

test("Stage 0 captures all independent scheme, contrast, CVD and viewport combinations", async ({ page }, info) => {
  test.setTimeout(90_000);
  const files = await captureStudioMatrix(page, `${family}--option-a`, info.outputPath("matrix"));
  expect(new Set(files).size).toBe(16);
});
