import { expect, test, type Page } from "@playwright/test";
import { STUDIO_NOW } from "../../../../stories/studio/shared/studioFixtures";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic, assertZeroOverflowAndClipping,
  isolateStudio, runStrictAxeAudit, studioViewports,
} from "../shared/auditHelpers";

const families = [
  "Typography", "BrandArt", "Surfaces", "Actions", "Selection", "Status", "Navigation",
  "Preferences", "SnapshotPin", "CommandPalette", "Onboarding", "Recovery",
] as const;
type Family = typeof families[number];
const options = ["A", "B", "C"] as const;
type Option = typeof options[number];
const captures = "/tmp/studio-screenshots/w1-foundation";

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
  await page.clock.setFixedTime(new Date(STUDIO_NOW));
});

test.afterEach(async ({ page }) => {
  await assertZeroExternalTraffic(page);
});

async function visit(page: Page, family: Family, variant: Option | "Compare", globals = "") {
  const story = variant === "Compare" ? "compare" : "option-" + variant.toLowerCase();
  await page.goto(`/iframe.html?id=studio-foundation-${family.toLowerCase()}--${story}&viewMode=story&globals=${globals}`);
  if (variant === "Compare") {
    const frames = page.locator(".studio-frames iframe");
    await expect(frames).toHaveCount(3);
    for (let i = 0; i < 3; i++) await expect(frames.nth(i).contentFrame().locator(".fd")).toBeVisible();
  } else {
    await expect(page.locator(".fd")).toBeVisible();
  }
  await Promise.all(page.frames().map((frame) => frame.evaluate(async () => { await document.fonts.ready; })));
}

async function audit(page: Page, file: string) {
  const viewport = page.viewportSize()!;
  await page.screenshot({
    path: `${captures}/${file}-${viewport.width}.png`, animations: "disabled", caret: "hide", scale: "css", fullPage: true,
  });
  await assertZeroOverflowAndClipping(page, viewport);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
}

async function focusRing(page: Page) {
  const focused = page.locator(":focus-visible").first();
  await expect(focused).toBeVisible();
  await expect(focused).toHaveCSS("outline-width", "2px");
  await expect(focused).toHaveCSS("outline-style", "solid");
  await expect(focused).toHaveCSS("outline-offset", "3px");
  expect(await focused.evaluate((element) => {
    const r = element.getBoundingClientRect();
    return element.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2));
  })).toBe(true);
}

// Exercise each option at its actual viewport width. A Compare frame is narrower
// than a desktop and cannot substitute for these captures or sidebar audits.
for (const viewport of studioViewports) {
  test.describe(`Matrix ${viewport.width}px`, () => {
    test.use({ viewport, hasTouch: viewport.width === 375 });
    for (const family of families) {
      test(family, async ({ page, context }) => {
        test.setTimeout(120_000);
        const pages = [page, await context.newPage(), await context.newPage()];
        await Promise.all(pages.map(async (candidate, index) => {
          await isolateStudio(candidate);
          const option = options[index]!;
          for (const scheme of ["light", "dark"]) {
            for (const contrast of ["standard", "more"]) {
              for (const cvd of ["off", "plus"]) {
                const mode = `${family}-${option}-${scheme}-${contrast}-cvd-${cvd}`;
                await test.step(mode, async () => {
                  await visit(candidate, family, option, `scheme:${scheme};contrast:${contrast};cvd:${cvd}`);
                  await expect(candidate.locator(`html[data-scheme="${scheme}"][data-contrast="${contrast}"][data-cvd="${cvd}"]`)).toHaveCount(1);
                  if (family === "CommandPalette") await candidate.getByRole("button", { name: /Commands/ }).click();
                  if (family === "Preferences" && option !== "A") await candidate.getByRole("button", { name: "Preferences" }).click();
                  await audit(candidate, mode);
                  await assertZeroExternalTraffic(candidate);
                });
              }
            }
          }
        }));
      });
    }
  });
}

for (const viewport of studioViewports) {
  test.describe(`${viewport.width}px`, () => {
    test.use({ viewport, hasTouch: viewport.width === 375 });
    for (const family of families) {
      test(`${family} Compare`, async ({ page }) => {
        await visit(page, family, "Compare");
        if (family === "CommandPalette" || family === "Preferences") {
          const frames = page.locator(".studio-frames iframe");
          for (let i = 0; i < 3; i++) {
            const child = frames.nth(i).contentFrame();
            const trigger = child.getByRole("button", { name: /Commands|Preferences/ });
            if (await trigger.count()) await trigger.click();
          }
          await page.evaluate(() => window.scrollTo(0, 0));
        }
        await audit(page, `${family}-Compare`);
      });
    }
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
              await page.keyboard.press("Enter");
              await expect(page.getByText("Slippage", { exact: true })).toBeVisible();
              await assertTabularAlignment(page.locator(".fd-ledger:visible").last().locator("dd bdi"));
              await inspect("costs");
              break;
            case "Actions":
              await expect(button("Export")).toBeDisabled();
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
              await expect(page.getByRole("radio", { name: "Joint" })).toBeChecked();
              await expect(page.getByRole("tabpanel")).toContainText("42,692.15");
              await inspect("joint");
              break;
            case "Status": {
              const shapes = await page.locator(".fd-states svg").evaluateAll((icons) => icons.map((i) => i.innerHTML));
              expect(new Set(shapes).size).toBe(8);
              await button("Critical anomaly").click();
              await expect(page.getByText(/Do not sign/)).toBeVisible();
              if (option === "C") {
                const glow = page.locator('[data-glow="true"]');
                await expect(glow).toHaveText("Live");
                await button("Pause simulation").click();
                await expect(glow).toHaveText("Live observation");
              }
              await inspect("critical");
              break;
            }
            case "Navigation":
              await page.keyboard.press("Enter");
              await expect(page.getByRole("main")).toBeFocused();
              await expect(page.getByRole("heading", { name: "Fleet" })).toBeVisible();
              await expect(page.getByText("Connected · Demo")).toBeVisible();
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
              break;
            case "Preferences":
              if (option !== "A") {
                await button("Preferences").press("Enter");
                await expect(dialog).toBeVisible();
                await inspect("open");
              }
              await page.getByLabel("Scheme").selectOption("dark");
              await page.getByLabel("Contrast").selectOption("more");
              await page.getByLabel("CVD+").selectOption("plus");
              await page.getByLabel("Locale").selectOption("de-CH");
              await page.getByLabel("Density").selectOption("dense");
              await expect(page.locator('html[data-scheme="dark"][data-contrast="more"][data-cvd="plus"][data-density="dense"]')).toHaveCount(1);
              await expect(page.locator(".fd-ledger").first()).toContainText("42’630.50");
              await inspect("preview");
              if (option !== "A") {
                await page.keyboard.press("Escape");
                await expect(dialog).toBeHidden();
                await expect(button("Preferences")).toBeFocused();
              }
              break;
            case "SnapshotPin":
              if (option === "C") await button(/Fresh at capture/).click();
              for (const scenario of ["Stale", "Offline"]) {
                await page.getByRole("combobox").selectOption(scenario);
                await expect(page.getByText(/Fresh at capture/)).toHaveCount(0);
                await expect(page.locator("[data-pin]")).toContainText(scenario === "Stale" ? "121s old" : "Age unknown");
                await inspect(scenario);
              }
              break;
            case "CommandPalette": {
              await page.keyboard.press("Control+k");
              const search = page.getByRole("combobox");
              await expect(search).toBeFocused();
              await focusRing(page);
              await expect(page.getByRole("status")).toHaveText("8 results");
              await inspect("open");
              const previous = await search.getAttribute("aria-activedescendant");
              await page.keyboard.press("ArrowDown");
              await expect(search).not.toHaveAttribute("aria-activedescendant", previous!);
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
              break;
            }
            case "Onboarding":
              if (option === "A") await button(/Get started/).click();
              await expect(button(/Companion pairing/)).toBeDisabled();
              await button(/Watch only/).click();
              await expect(page.getByRole("textbox")).toHaveValue("");
              await inspect("watch");
              if (option === "A") await button("Back").click();
              await button(/Local node/).click();
              await button("Check local gateway").click();
              await expect(page.getByRole("status")).toContainText("local eRPC");
              if (option === "A") await button("Back").click();
              if (option !== "C") await button(/Demo portfolio/).click();
              await expect(page.getByText(/Export locked/).first()).toBeVisible();
              await inspect("demo");
              break;
            case "Recovery":
              await button("Select to copy").click();
              expect(await page.evaluate(() => window.getSelection()?.toString())).toBe("hpm serve");
              await button("Retry connection").click();
              await expect(page.getByText(/Demo retry 1/)).toContainText("503");
              await page.getByRole("combobox").selectOption("401");
              await expect(page.getByText("hpm serve")).toHaveCount(0);
              await button("Retry session").click();
              await expect(page.getByText(/Demo retry 1/)).toContainText("401");
              await inspect("401");
          }
          await page.setViewportSize({ width: 320, height: 568 });
          await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
          if (family === "Actions") {
            await page.keyboard.press("Escape");
            const actions = page.locator(".fd-action:visible:enabled");
            await expect(actions).toHaveCount(4);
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
            await page.screenshot({ path: `${captures}/Actions-${option}-forced-320.png`, fullPage: true, scale: "css" });
          }
          await assertZeroOverflowAndClipping(page, { width: 320 });
          await assertSingleGlowClaimant(page);
        });
      }
    }
  });
}
