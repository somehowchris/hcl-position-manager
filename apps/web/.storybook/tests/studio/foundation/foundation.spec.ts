import { expect, type Page } from "@playwright/test";
import {
  assertTabularAlignment, shouldCaptureStudioScreenshots, studioViewports,
} from "../shared/auditHelpers";
import {
  assertFastOverflowAndClipping, assertFastOverflowAndGlow, assertFastZeroExternalTraffic,
  openFastStudioStory, runFastStudioAudit, runFastStudioMatrixSweep, setFastTouchEmulation,
  studioFixedTest as test,
} from "../shared/fastAudit";

const families = [
  "Typography", "BrandArt", "Surfaces", "Actions", "Selection", "Status", "Navigation",
  "Preferences", "SnapshotPin", "CommandPalette", "Onboarding", "Recovery",
] as const;
type Family = typeof families[number];
const options = ["A", "B", "C"] as const;
type Option = typeof options[number];
const captures = "/tmp/studio-screenshots-r2/w1-foundation";

const MATRIX_MODES: ReadonlyArray<{
  readonly scheme: "light" | "dark";
  readonly contrast: "standard" | "more";
  readonly cvd: "off" | "plus";
}> = [
  { scheme: "light", contrast: "standard", cvd: "off" },
  { scheme: "light", contrast: "standard", cvd: "plus" },
  { scheme: "light", contrast: "more", cvd: "off" },
  { scheme: "light", contrast: "more", cvd: "plus" },
  { scheme: "dark", contrast: "standard", cvd: "off" },
  { scheme: "dark", contrast: "standard", cvd: "plus" },
  { scheme: "dark", contrast: "more", cvd: "off" },
  { scheme: "dark", contrast: "more", cvd: "plus" },
];
const MATRIX_MODES_REVERSED = [...MATRIX_MODES].reverse();

async function visit(page: Page, family: Family, variant: Option | "Compare", globals = "", reuseStory = false) {
  const story = variant === "Compare" ? "compare" : "option-" + variant.toLowerCase();
  const storyId = `studio-foundation-${family.toLowerCase()}--${story}`;
  await openFastStudioStory(page, storyId, globals, { forceFresh: !reuseStory });
  if (variant === "Compare") {
    const frames = page.locator(".studio-frames iframe");
    await expect(frames).toHaveCount(3);
    await Promise.all(
      page.frames().slice(1).map((frame) => expect(frame.locator(".fd")).toBeVisible()),
    );
  } else {
    await expect(page.locator(".fd")).toBeVisible();
  }
}

async function audit(page: Page, file: string) {
  const viewport = page.viewportSize()!;
  if (shouldCaptureStudioScreenshots(captures)) {
    await page.screenshot({
      path: `${captures}/${file}-${viewport.width}.png`, animations: "disabled", caret: "hide", scale: "css", fullPage: true,
    });
  }
  await runFastStudioAudit(page, viewport);
}

async function focusRing(page: Page) {
  const focused = page.locator(":focus-visible").first();
  await expect(focused).toBeVisible();
  expect(await focused.evaluate((element) => {
    const style = getComputedStyle(element);
    const r = element.getBoundingClientRect();
    return {
      outlineWidth: style.outlineWidth,
      outlineStyle: style.outlineStyle,
      outlineOffset: style.outlineOffset,
      unobscured: element.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)),
    };
  })).toEqual({
    outlineWidth: "2px",
    outlineStyle: "solid",
    outlineOffset: "3px",
    unobscured: true,
  });
}

async function walkScore(page: Page) {
  const main = page.getByRole("main");
  await expect(main).toBeFocused();
  await expect(main.getByRole("heading", { name: "Score" })).toBeVisible();
  await expect(main.getByRole("heading", { name: /Demo strategy/ })).toBeVisible();
  await expect(main.getByRole("listitem")).toHaveText(["01Compile", "02Plan", "03Simulate", "04Review"]);
  await expect(main.getByRole("button", { name: "Open Review" })).toHaveCount(0);
  await page.keyboard.press("Tab");
  for (const stage of ["Compile", "Plan", "Simulate", "Open Review"]) {
    const action = main.getByRole("button", { name: stage, exact: true });
    await expect(action).toBeFocused();
    await focusRing(page);
    await page.keyboard.press("Enter");
  }
  await expect(main).toBeFocused();
  await expect(main.getByRole("heading", { name: "Review" })).toBeVisible();
  await expect(main).toContainText("Export is locked");
  await expect(main).toContainText("42,630.50");
}

// Exercise each option at its actual viewport width. A Compare frame is narrower
// than a desktop and cannot substitute for these captures or sidebar audits.
for (const viewport of studioViewports) {
  test.describe(`Matrix ${viewport.width}px`, () => {
    test.use({ viewport, hasTouch: viewport.width === 375 });
    for (const family of families) {
      test(family, async ({ page }) => {
        test.setTimeout(120_000);
        const captureEnabled = shouldCaptureStudioScreenshots(captures);
        for (const option of options) {
          // Alternate mode order across options so A->B and B->C keep identical
          // globals across the story transition (1 render instead of 2) while
          // still exercising every (option, scheme, contrast, cvd) combination.
          const modes = option === "B" ? MATRIX_MODES_REVERSED : MATRIX_MODES;
          const storyId = `studio-foundation-${family.toLowerCase()}--option-${option.toLowerCase()}`;
          if (captureEnabled) {
            for (let modeIdx = 0; modeIdx < modes.length; modeIdx++) {
              const { scheme, contrast, cvd } = modes[modeIdx]!;
              const mode = `${family}-${option}-${scheme}-${contrast}-cvd-${cvd}`;
              await test.step(mode, async () => {
                await openFastStudioStory(
                  page,
                  storyId,
                  `scheme:${scheme};contrast:${contrast};cvd:${cvd}`,
                  { forceFresh: false },
                );
                if (modeIdx === 0) {
                  await expect(page.locator(".fd")).toBeVisible();
                }
                if (family === "CommandPalette" && !(await page.getByRole("dialog").isVisible())) {
                  await page.getByRole("button", { name: /Commands/ }).click();
                }
                if (family === "Preferences" && option === "B" && !(await page.getByRole("dialog").isVisible())) {
                  await page.getByRole("button", { name: "Preferences" }).click();
                }
                await audit(page, mode);
                await assertFastZeroExternalTraffic(page);
              });
            }
          } else {
            const firstMode = modes[0]!;
            await openFastStudioStory(
              page,
              storyId,
              `scheme:${firstMode.scheme};contrast:${firstMode.contrast};cvd:${firstMode.cvd}`,
              { forceFresh: false },
            );
            await expect(page.locator(".fd")).toBeVisible();
            const needsDialog =
              family === "CommandPalette" || (family === "Preferences" && option === "B");
            if (family === "CommandPalette" && !(await page.getByRole("dialog").isVisible())) {
              await page.getByRole("button", { name: /Commands/ }).click();
            }
            if (family === "Preferences" && option === "B" && !(await page.getByRole("dialog").isVisible())) {
              await page.getByRole("button", { name: "Preferences" }).click();
            }
            await runFastStudioMatrixSweep(
              page,
              viewport,
              modes.map((m) => ({
                ...m,
                label: `${family}-${option}-${m.scheme}-${m.contrast}-cvd-${m.cvd}`,
              })),
            );
            if (needsDialog) {
              await expect(page.getByRole("dialog")).toBeVisible();
            }
            await assertFastZeroExternalTraffic(page);
          }
        }
      });
    }
  });
}

// Audit each Compare story across both desktop and mobile viewports on the
// same mounted three-iframe host, avoiding duplicate cold child-iframe boots
// while running every single desktop and phone layout, glow, and axe assertion.
for (const family of families) {
  test(`${family} Compare`, async ({ comparePage: page }) => {
    await page.setViewportSize(studioViewports[1]);
    await visit(page, family, "Compare");
    if (family === "CommandPalette" || family === "Preferences") {
      const frames = page.locator(".studio-frames iframe");
      for (let i = 0; i < 3; i++) {
        const child = frames.nth(i).contentFrame();
        const trigger = child.getByRole("button", { name: /Commands|Preferences/ });
        if (await trigger.count() && !await child.getByRole("dialog").isVisible()) await trigger.click();
      }
      await page.evaluate(() => window.scrollTo(0, 0));
    }
    await audit(page, `${family}-Compare`);

    await Promise.all([
      page.setViewportSize(studioViewports[0]),
      setFastTouchEmulation(page, true),
    ]);
    await audit(page, `${family}-Compare`);
  });
}

for (const viewport of studioViewports) {
  test.describe(`${viewport.width}px`, () => {
    test.use({ viewport, hasTouch: viewport.width === 375 });
    for (const family of families) {
      for (const option of options) {
        test(`${family} ${option} interaction`, async ({ page }) => {
          await visit(page, family, option);
          await page.keyboard.press("Tab");
          await focusRing(page);
          const dialog = page.getByRole("dialog");
          const button = (name: string | RegExp) => page.getByRole("button", { name });
          const inspect = (state: string) => audit(page, `${family}-${option}-${state}`);
          switch (family) {
            case "BrandArt":
            case "Typography":
            case "Surfaces":
              if (family === "BrandArt" && option === "A") {
                await expect(page.locator(".fd-brand")).toHaveCount(1);
                await expect(page.locator(".fd-ridge > svg")).toHaveCount(1);
                await expect(page.locator(".fd-ridge pattern")).toHaveCount(1);
                const mark = (await page.locator(".fd-waymark").boundingBox())!;
                expect(mark.x + mark.width / 2).toBeCloseTo(viewport.width / 2);
                await expect(page.locator("dt").first()).toHaveText("Solo exit");
                await expect(page.locator("dd").first()).toBeInViewport();
              }
              if (family === "Typography" && option === "C") {
                const scope = page.getByText("for review.", { exact: true });
                await expect(scope).toHaveCSS("font-style", "normal");
                await expect(scope).toHaveCSS("font-weight", "600");
                await expect(page.locator("bdi.studio-type-figure-xl span")).toHaveCSS("font-size", "16px");
              }
              if (family === "Surfaces" && option === "C") {
                await expect(page.locator(".fd-planes > header")).toContainText("Base #54,218,400");
                await expect(page.locator(".fd-planes > header p")).toHaveText("2026-11-28 14:30:00 UTC");
                const alignment = await page.locator(".fd-planes h2, .fd-planes > header strong, .fd-planes dt")
                  .evaluateAll((items) => items.map((el) => el.getBoundingClientRect().left));
                expect(new Set(alignment).size).toBe(1);
              }
              await page.keyboard.press("Enter");
              await expect(page.getByText("Slippage", { exact: true })).toBeVisible();
              await assertTabularAlignment(page.locator(".fd-ledger:visible").last().locator("dd bdi"));
              await inspect("costs");
              break;
            case "Actions":
              await expect(button("Export")).toBeDisabled();
              await expect(button("Export")).toHaveAccessibleDescription(/verified plan outside the demo/);
              await expect(button(/Open Review/)).toHaveCount(1);
              await expect(button(/Inspect costs/)).toHaveCount(1);
              await expect(page.getByRole("region", { name: "Review actions on cobalt" }).getByRole("button")).toHaveCount(2);
              await expect(page.getByRole("region", { name: "Export on paper" })).toContainText("Demo locked");
              if (option === "A") {
                const primary = await button(/Open Review/).evaluate((el) => getComputedStyle(el).backgroundColor);
                await expect(button(/Inspect costs/)).not.toHaveCSS("background-color", primary);
                const lock = (await button("Export").boundingBox())!;
                const reason = (await page.locator(".fd-export p").boundingBox())!;
                expect(reason.x - lock.x - lock.width).toBeCloseTo(16);
                expect(reason.y).toBeLessThan(lock.y + lock.height);
              }
              await page.locator(".studio-field").getByRole("button", { name: /Open Review/ }).click();
              await expect(dialog).toBeVisible();
              await inspect("review");
              await page.keyboard.press("Escape");
              if (option === "C") {
                await page.keyboard.press("Alt+c");
                await expect(dialog).toContainText("Slippage");
              }
              break;
            case "Selection":
              await page.keyboard.press("ArrowRight");
              await expect(page.getByRole("tab", { selected: true })).toBeFocused();
              await expect(page.getByRole("tabpanel")).toContainText("Slippage");
              await page.keyboard.press("Home");
              await page.keyboard.press("Tab");
              await expect(page.getByRole("radio", { name: "Solo" })).toBeFocused();
              await page.keyboard.press("ArrowRight");
              await expect(page.getByRole("radio", { name: /Joint.*Estimate/ })).toBeChecked();
              await expect(page.getByText("Exit basis")).toBeVisible();
              await expect(page.getByRole("tablist")).toHaveAccessibleName("Evidence view");
              await expect(page.getByText("Estimate", { exact: true })).toBeVisible();
              if (option === "B") {
                await focusRing(page);
                const controls = await page.locator("fieldset label").evaluateAll((els) => els.map((el) => el.getBoundingClientRect()));
                expect(controls[1]!.left - controls[0]!.right).toBeGreaterThanOrEqual(8);
              }
              await expect(page.getByRole("tabpanel")).toContainText("42,692.15");
              await inspect("joint");
              break;
            case "Status": {
              const shapes = await page.locator(".fd-states svg").evaluateAll((icons) => icons.map((i) => i.innerHTML));
              expect(new Set(shapes).size).toBe(8);
              const selected = page.getByRole("button", { pressed: true });
              await expect(selected).toHaveText("Demo running");
              const critical = button("Critical anomaly");
              const tone = await critical.locator("span").evaluate(el => getComputedStyle(el).color);
              await critical.click();
              if (option === "A") {
                await expect(page.locator(".fd-tier h2")).toHaveText(["Blocking / Attention", "Active / Verified", "Neutral / Standby"]);
                await expect(critical.locator("span")).toHaveCSS("color", tone);
                await expect(critical).toHaveCSS("border-color", tone);
                await expect(critical).toHaveCSS("border-left-width", "2px");
                await expect(critical.locator("span")).toHaveCSS("white-space", "nowrap");
                expect(await critical.evaluate(el => getComputedStyle(el, "::before").borderLeftWidth)).toBe("4px");
              }
              await expect(selected).toHaveText("Critical anomaly");
              await expect(page.getByText(/Do not sign/)).toBeVisible();
              if (option === "C") {
                const glow = page.locator('[data-glow="true"]');
                await expect(glow).toHaveText("Demo running");
                await button("Pause simulation").press("Enter");
                await expect(button("Resume simulation")).toBeFocused();
                await expect(glow).toHaveCount(0);
                await expect(page.getByRole("status")).toHaveText("Demo paused · Recorded data");
                await expect(page.getByText(/Live|Demo running/i)).toHaveCount(0);
                await inspect("paused");
                await page.keyboard.press("Enter");
                await expect(button("Pause simulation")).toBeFocused();
                await expect(glow).toHaveText("Demo running");
              }
              await inspect("critical");
              break;
            }
            case "Navigation":
              await page.keyboard.press("Enter");
              await expect(page.getByRole("main")).toBeFocused();
              await expect(page.getByRole("heading", { name: "Fleet" })).toBeVisible();
              await expect(page.getByText("Recorded demo")).toBeVisible();
              await expect(page.locator(".fd-launcher kbd")).toBeVisible();
              if (viewport.width === 375 && option === "C") {
                expect((await page.locator(".fd-location").boundingBox())!.height).toBeLessThan(80);
              }
              await expect(page.locator(".fd-launcher kbd")).toHaveText(await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘ K" : "Ctrl K"));
              await page.keyboard.press("Tab");
              await expect(button("Open Review")).toBeFocused();
              await expect(page.getByText("Base #54,218,400")).toBeVisible();
              await expect(button("Open Review")).toBeVisible();
              if (viewport.width === 375) {
                await button("Menu").click();
                await expect(dialog).toBeVisible();
                await inspect("drawer");
                await page.keyboard.press("Escape");
                await expect(button("Menu")).toBeFocused();
                await button("Menu").click();
              } else if (option === "B") {
                const slider = page.getByRole("slider");
                await slider.press("ArrowRight");
                await expect(slider).toHaveValue("232");
              }
              await expect(page.getByRole("navigation").locator('[aria-current="page"]')).toHaveText("Fleet");
              await button("History").click();
              await expect(page.getByRole("heading", { name: "History" })).toBeVisible();
              await button("Open Review").click();
              await inspect("review");
              if (viewport.width === 375 && option !== "C") await button("Menu").click();
              if (viewport.width === 375 && option === "C") {
                await expect(page.getByRole("group", { name: "Quick destinations" }).getByRole("button")).toHaveText(["Score", "Review"]);
                await expect(page.getByRole("main").getByRole("button").first()).toHaveText("Inspect costs");
              }
              if (viewport.width === 1440 && option === "C") {
                await expect(button("Score")).toHaveCSS("font-size", "15px");
              }
              await button("Score").press("Enter");
              await inspect("score");
              await walkScore(page);
              break;
            case "Preferences":
              if (option !== "A") {
                if (option === "B") await button("Preferences").press("Enter");
                await expect(dialog).toBeVisible();
                await inspect("open");
              }
              if (option === "C") {
                const modal = (await dialog.boundingBox())!;
                const preview = (await dialog.getByRole("status").boundingBox())!;
                expect(modal.y + modal.height - preview.y - preview.height).toBeLessThanOrEqual(28);
              }
              await expect(page.getByLabel("CVD+")).toHaveAccessibleDescription(/Larger symbols/);
              await expect(page.getByLabel("Locale")).toHaveAccessibleDescription(/Swiss 1’234.50/);
              for (const [label, value] of [["Scheme", "dark"], ["Contrast", "more"], ["CVD+", "plus"], ["Locale", "de-CH"], ["Density", "dense"]] as const) {
                const control = page.getByLabel(label);
                await control.focus();
                await control.selectOption(value);
                await expect(control).toBeFocused();
              }
              await expect(page.locator('html[data-scheme="dark"][data-contrast="more"][data-cvd="plus"][data-density="dense"]')).toHaveCount(1);
              await expect(page.locator(".fd-ledger").first()).toContainText("42’630.50");
              await inspect("preview");
              if (option !== "A") {
                await page.keyboard.press("Escape");
                await expect(dialog).toBeHidden();
                await expect(button("Preferences")).toBeFocused();
                if (option === "C") {
                  await page.keyboard.press("Enter");
                  await expect(page.getByLabel("Scheme")).toBeFocused();
                  await expect(page.getByLabel("Density")).toHaveValue("dense");
                  await page.keyboard.press("Escape");
                  await expect(button("Preferences")).toBeFocused();
                }
              }
              break;
            case "SnapshotPin":
              await expect(page.locator("[data-pin]")).toHaveText("Recorded · 4s old at capture");
              if (option === "C") {
                await expect(page.locator(".fd-pin")).toContainText("Recorded");
                await expect(page.locator(".fd-pin")).toContainText("2026-11-28 14:30:00 UTC");
                await expect(page.locator(".fd-pin")).toHaveCSS("border-left-width", "0px");
                await page.keyboard.press("Tab");
                await expect(page.locator(".fd-pin")).toBeFocused();
                await page.keyboard.press("Enter");
                await expect(page.locator(".fd-pin-details")).toContainText("Chain ID 8453");
              }
              for (const scenario of ["Stale", "Offline"]) {
                await page.getByRole("combobox").focus();
                await page.getByRole("combobox").selectOption(scenario);
                await expect(page.getByText(/Fresh at capture/)).toHaveCount(0);
                await expect(page.locator("[data-pin]")).toContainText(scenario === "Stale" ? "121s old" : "Age unknown");
                await expect(page.getByRole("combobox")).toBeFocused();
                if (scenario === "Stale") await expect(page.locator("[data-pin]")).toContainText("121s old · 120s limit");
                if (option === "C") {
                  const block = (await page.locator(".fd-pin > span").first().boundingBox())!;
                  const chevron = (await page.locator(".fd-pin > svg").boundingBox())!;
                  const state = (await page.locator("[data-pin]").boundingBox())!;
                  expect(Math.abs(block.y - chevron.y)).toBeLessThanOrEqual(2);
                  expect(state.y).toBeGreaterThan(chevron.y + chevron.height);
                }
                await inspect(scenario);
              }
              break;
            case "CommandPalette": {
              await page.keyboard.press("Control+k");
              const search = page.getByRole("combobox");
              await expect(search).toBeFocused();
              await focusRing(page);
              await expect(page.getByRole("status")).toHaveText("8 results");
              await expect(dialog).toContainText("Demo · Export locked");
              await expect(dialog.getByRole("group")).toHaveCount(2);
              await expect(dialog.getByRole("option", { name: /Open Review/ })).toHaveCount(1);
              await expect(dialog.getByRole("group", { name: "Plan actions" }).getByRole("option")).toHaveText(
                option === "C" ? [/Inspect exit costs/, /Check export lock/] : [/Check export lock/, /Inspect exit costs/],
              );
              if (option === "B") await expect(dialog.getByRole("option").first()).toHaveAccessibleName("Open Review Recent");
              await inspect("open");
              const previous = await search.getAttribute("aria-activedescendant");
              await page.keyboard.press("ArrowDown");
              await expect(search).not.toHaveAttribute("aria-activedescendant", previous!);
              await search.fill("strategy");
              await expect(page.getByRole("option")).toContainText("Open Score");
              await expect(search).toBeFocused();
              await search.fill("missing");
              await expect(page.getByRole("status")).toHaveText("0 results");
              await page.keyboard.press("Escape");
              await expect(button(/Commands/)).toBeFocused();
              await page.keyboard.press("Meta+k");
              await search.fill("export");
              await page.keyboard.press("Enter");
              await expect(dialog).toBeHidden();
              await expect(page.getByRole("heading", { name: "Review" })).toBeVisible();
              await expect(page.getByRole("main").getByText(/Export locked/)).toBeVisible();
              await expect(page.getByRole("heading", { name: "Review", exact: true })).toBeFocused();
              await page.keyboard.press("Control+k");
              await search.fill("strategy");
              await page.keyboard.press("Enter");
              await expect(button("Compile")).toBeVisible();
              const score = page.getByRole("heading", { name: "Score", exact: true });
              await expect(score).toBeFocused();
              await page.keyboard.press("Control+k");
              await search.fill("Score");
              await page.getByRole("option").click();
              await expect(score).toBeFocused();
              await page.keyboard.press("Control+k");
              await page.keyboard.press("Escape");
              await expect(button(/Commands/)).toBeFocused();
              break;
            }
            case "Onboarding":
              if (option === "A") {
                await page.keyboard.press("Enter");
                await expect(page.getByRole("heading", { name: "Choose a starting point" })).toBeFocused();
                await focusRing(page);
                await page.keyboard.press("Tab");
                await expect(button(/Demo portfolio/)).toBeFocused();
              }
              await page.locator("summary").press("Enter");
              await expect(page.getByText(/cannot pair devices/)).toBeVisible();
              await page.locator("summary").press("Enter");
              await expect(page.getByText(/never holds signing keys/)).toBeVisible();
              await button(/Watch only/).click();
              await expect(page.getByRole("textbox")).toHaveValue("");
              await page.getByRole("textbox").fill("0x123");
              await button("Check address").press("Enter");
              await expect(button("Go to Local node")).toHaveCount(0);
              await page.getByRole("textbox").clear();
              await inspect("watch");
              await page.getByRole("textbox").fill("0x" + "a".repeat(40));
              await button("Check address").press("Enter");
              await expect(page.getByRole("status")).toContainText("Address format accepted");
              await page.getByRole("textbox").clear();
              await expect(button("Go to Local node")).toHaveCount(0);
              await page.getByRole("textbox").fill("0x" + "b".repeat(40));
              await button("Check address").press("Enter");
              await button("Go to Local node").press("Enter");
              if (option === "A") await expect(page.getByRole("heading", { name: "Local node" })).toBeFocused();
              else await expect(button(/^Local node/)).toBeFocused();
              await expect(page.getByText(/eRPC reads blockchain data/)).toBeVisible();
              await button("Check local gateway").click();
              await expect(page.getByRole("status")).toContainText("local eRPC");
              if (option === "A") await button("Back").click();
              if (option !== "C") await button(/Demo portfolio/).click();
              await expect(page.getByText(/Export locked/).first()).toBeVisible();
              await inspect("demo");
              await button("Open demo in Score").press("Enter");
              await walkScore(page);
              await button("Back to setup").press("Enter");
              await expect(button("Open demo in Score")).toBeFocused();
              break;
            case "Recovery":
              await expect(page.getByText("HTTP 503 · Offline")).toBeVisible();
              await expect(page.getByText("Last snapshot · Read only")).toBeVisible();
              await expect(page.getByText("2026-11-28 14:30:00 UTC")).toBeVisible();
              await expect(page.getByText(/Current values are unknown/)).toBeVisible();
              if (option === "B" && viewport.width === 1440) {
                expect((await page.locator(".fd-repair").boundingBox())!.width).toBeGreaterThan(600);
              }
              await button("Select to copy").click();
              expect(await page.evaluate(() => window.getSelection()?.toString())).toBe("hpm serve");
              await button("Retry connection").click();
              await expect(page.getByText(/Demo retry 1/)).toContainText("503");
              await page.getByRole("combobox").selectOption("401");
              await expect(page.getByText("hpm serve")).toHaveCount(0);
              await expect(page.getByText("HTTP 401 · Service reachable")).toBeVisible();
              await expect(page.getByText(/local terminals.*HPM_SESSION_TOKEN/)).toBeVisible();
              await expect(page.getByText(/Demo retry 1/)).toHaveCount(0);
              await expect(page.getByText(/Export locked/)).toBeVisible();
              await button("Retry session").click();
              await expect(page.getByText(/Demo retry 1/)).toContainText("401");
              await inspect("401");
          }
          await Promise.all([
            page.setViewportSize({ width: 320, height: 568 }),
            page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" }),
          ]);
          if (family === "Actions") {
            await page.keyboard.press("Escape");
            const actions = page.locator(".fd-action:visible:enabled");
            await expect(actions).toHaveCount(2);
            // System colors can be remapped independently. Compare to a native
            // reference in the same environment instead of assuming black/white.
            const pairs = await actions.evaluateAll((buttons) => {
              const reference = document.createElement("button");
              reference.style.cssText = "color: ButtonText; background: ButtonFace";
              document.body.append(reference);
              const pair = (el: Element) => [getComputedStyle(el).color, getComputedStyle(el).backgroundColor];
              const expected = pair(reference);
              reference.remove();
              return { actual: buttons.map(pair), expected };
            });
            for (const pair of pairs.actual) expect(pair).toEqual(pairs.expected);
            if (shouldCaptureStudioScreenshots(captures)) {
              await page.screenshot({ path: `${captures}/Actions-${option}-forced-320.png`, fullPage: true, scale: "css" });
            }
          }
          await assertFastOverflowAndGlow(page, { width: 320 });
        });
      }
    }
  });
}

test.describe("Forced colors", () => {
  test.use({ viewport: studioViewports[0], forcedColors: "active", reducedMotion: "reduce" });
  test("Skip link stays readable and moves focus inside each Compare frame", async ({ comparePage: page }) => {
    await visit(page, "Navigation", "Compare");
    const url = page.url();
    const identities = page.getByRole("button", { name: "Show identities" });
    expect(await identities.evaluate((el) => getComputedStyle(el).color !== getComputedStyle(el).backgroundColor)).toBe(true);
    for (const iframe of await page.locator(".studio-frames iframe").all()) {
      const child = iframe.contentFrame();
      const skip = child.getByRole("link", { name: "Skip to workspace" });
      await skip.focus();
      await expect(skip).toBeFocused();
      await expect(skip).toBeInViewport();
      expect(await skip.evaluate((el) => {
        const style = getComputedStyle(el);
        return style.color !== style.backgroundColor && style.borderTopWidth === "2px";
      })).toBe(true);
      await page.keyboard.press("Enter");
      await expect(page).toHaveURL(url);
      await expect(child.getByRole("main")).toBeFocused();
      await page.keyboard.press("Tab");
      await expect(child.getByRole("button", { name: "Open Review" })).toBeFocused();
    }
  });

  for (const option of options) {
    test(`Navigation ${option} first Tab`, async ({ page }) => {
      await visit(page, "Navigation", option);
      await page.keyboard.press("Tab");
      await focusRing(page);
      const skip = page.getByRole("link", { name: "Skip to workspace" });
      await expect(skip).toBeFocused();
      expect(await skip.evaluate((el) => getComputedStyle(el).color !== getComputedStyle(el).backgroundColor)).toBe(true);
      await audit(page, `Navigation-${option}-forced-skip`);
      await page.keyboard.press("Enter");
      await expect(page.getByRole("main")).toBeFocused();
      await page.keyboard.press("Tab");
      await expect(page.getByRole("button", { name: "Open Review" })).toBeFocused();
      await page.getByRole("button", { name: "Menu" }).press("Enter");
      const current = page.getByRole("navigation").locator("[aria-current]");
      await expect(current).toHaveCSS("text-decoration-line", "underline");
      await expect(current).toHaveCSS("border-left-width", "6px");
      await audit(page, `Navigation-${option}-forced-menu`);
    });
  }

  for (const family of families) {
    test(`${family} controls and selected state`, async ({ page }) => {
      for (const option of options) {
        await visit(page, family, option);
        if (family === "CommandPalette") await page.getByRole("button", { name: /Commands/ }).press("Enter");
        if (family === "Preferences" && option === "B") await page.getByRole("button", { name: "Preferences" }).press("Enter");
        if (family === "Onboarding" && option === "A") await page.getByRole("button", { name: /Get started/ }).press("Enter");
        if (family === "Onboarding" && option !== "C") await page.getByRole("button", { name: /Demo portfolio/ }).press("Enter");
        if (family === "Selection") {
          await page.getByRole("radio", { name: "Solo" }).press("ArrowRight");
          await expect(page.locator("label:has(input:checked)")).toHaveCSS("text-decoration-line", "underline");
        }
        if (family === "Status" || family === "Selection" || family === "CommandPalette") {
          await expect(page.locator('[aria-selected="true"], [aria-pressed="true"]')).toHaveCSS("text-decoration-line", "underline");
        }
        if (family === "Surfaces" && option === "C") {
          expect(await page.locator(".fd-planes h2").first().evaluate((el) =>
            getComputedStyle(el, "::before").borderInlineStartWidth)).toBe("4px");
        }
        await expect(page.locator("[data-studio-art]:visible")).toHaveCount(0);
        // A transparent button inherits the first opaque surface behind it.
        const invisible = await page.locator(".fd :is(button, select, summary, [role=option]):visible").evaluateAll((controls) => {
          const reference = document.createElement("span");
          reference.style.backgroundColor = "transparent";
          document.body.append(reference);
          const transparent = getComputedStyle(reference).backgroundColor;
          reference.remove();
          return controls.filter((control) => {
            const style = getComputedStyle(control);
            let parent: Element | null = control;
            while (parent && getComputedStyle(parent).backgroundColor === transparent) {
              parent = parent.parentElement;
            }
            const blank = parent && style.color === getComputedStyle(parent).backgroundColor;
            return blank || (control.matches("button, select") && parseFloat(style.borderTopWidth) < 1);
          }).map((el) => el.outerHTML.slice(0, 100));
        });
        expect(invisible, family + option).toEqual([]);
        await audit(page, `${family}-${option}-forced`);
      }
    });
  }
});

const winners = {
  Actions: "A", BrandArt: "A", CommandPalette: "B", Navigation: "C", Onboarding: "B", Preferences: "C",
  Recovery: "B", Selection: "B", SnapshotPin: "C", Status: "A", Surfaces: "C", Typography: "C",
} as const;

for (const family of families) {
  test(`${family} 200% reflow`, async ({ page }) => {
    const option = winners[family];
    // Desktop zoom halves the available CSS viewport. Also exercise the
    // equivalent narrow phone width and doubled root text at 375 CSS px.
    await page.setViewportSize({ width: 720, height: 450 });
    await visit(page, family, option, "scheme:dark;contrast:more;cvd:plus;locale:de-CH");
    if (family === "CommandPalette") await page.getByRole("button", { name: /Commands/ }).press("Enter");
    if (family === "Selection") await page.getByRole("radio", { name: "Solo" }).press("ArrowRight");
    if (family === "Onboarding") await page.getByRole("button", { name: /Demo portfolio/ }).press("Enter");
    if (family === "SnapshotPin") {
      await page.getByRole("combobox").selectOption("Offline");
      await page.locator("summary").press("Enter");
    }
    await assertFastOverflowAndClipping(page, { width: 720 });
    await page.setViewportSize({ width: 188, height: 406 });
    await assertFastOverflowAndClipping(page, { width: 188 });
    await page.setViewportSize(studioViewports[0]);
    await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
    await assertFastOverflowAndClipping(page, { width: 375 });
    if (shouldCaptureStudioScreenshots(captures)) {
      await page.screenshot({ path: `${captures}/${family}-${option}-text200-375.png`, fullPage: true, scale: "css" });
    }
  });
}
