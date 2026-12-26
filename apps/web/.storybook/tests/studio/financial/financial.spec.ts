import { expect, test, type Page } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";
import { STUDIO_NOW, studioFixtures, exitGapRuler } from "../../../../stories/studio/shared/studioFixtures";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic,
  assertZeroOverflowAndClipping, isolateStudio, openStudioStory, runStrictAxeAudit,
  shouldCaptureStudioScreenshots, studioViewports,
} from "../shared/auditHelpers";

const screenshots = "/tmp/studio-screenshots-r2/w4-financial";
const families = [
  "AmountProvenance", "Address", "FigureStrip", "DualValuation", "ExitGap",
  "ProceedsBridge", "AssetFlow", "HistoryQuery", "HistoryChart", "Attribution",
] as const;
const options = ["A", "B", "C"] as const;
const [phone, desktop] = studioViewports;
const accessible = "scheme:dark;contrast:more;cvd:plus;locale:de-CH;density:dense";
const winners = {
  Address: "C", AmountProvenance: "B", AssetFlow: "B", Attribution: "C", DualValuation: "C",
  ExitGap: "C", FigureStrip: "C", HistoryChart: "A", HistoryQuery: "A", ProceedsBridge: "B",
};
const numericColumns: Partial<Record<keyof typeof winners, string[]>> = {
  AmountProvenance: ["button[data-proof] bdi", ".fin-paper > dl bdi"],
  AssetFlow: ["tbody bdi", ".fin-ledger.fin-note bdi"],
  Attribution: [".fin-contributions dd bdi"],
  DualValuation: [".fin-value > bdi"],
  ExitGap: [".fin-scale-row > div:last-child > strong > bdi"],
  FigureStrip: [".fin-figures bdi"],
  HistoryChart: [".fin-checkpoints tbody td:nth-child(2) bdi", ".fin-checkpoints tbody td:nth-child(3) bdi"],
  ProceedsBridge: [".fin-running", ".fin-change"],
};

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
  await page.clock.setFixedTime(new Date(STUDIO_NOW));
});
test.afterEach(async ({ page }) => { await assertZeroExternalTraffic(page); });

async function open(page: Page, family: string, option: string, globals = "", reuseStory = false) {
  const id = "studio-financial-" + family.toLowerCase() + "--option-" + option.toLowerCase();
  if (reuseStory) {
    await openStudioStory(page, id, globals);
  } else {
    await page.goto(`/iframe.html?id=${id}&viewMode=story&globals=${globals}`);
  }
  await expect(page.locator("html[data-studio-theme] main.fin")).toBeVisible();
  await page.evaluate(async () => { await document.fonts.ready; });
}

async function audit(page: Page, name: string) {
  const size = page.viewportSize()!;
  if (shouldCaptureStudioScreenshots(screenshots)) {
    await page.screenshot({ path: `${screenshots}/${name}-${size.width}.png`, fullPage: true, scale: "css", caret: "hide", animations: "disabled" });
  }
  await assertZeroOverflowAndClipping(page, size);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
}

test.describe("Financial baseline", () => {
  test.describe.configure({ mode: "parallel", timeout: 100_000 });
  for (const family of families) for (const option of options) {
    test(`${family} ${option} · 16 theme and viewport combinations`, async ({ page }) => {
      const session = await page.context().newCDPSession(page);
      for (const size of studioViewports) {
        await page.setViewportSize(size);
        await session.send("Emulation.setTouchEmulationEnabled", { enabled: size.width === phone.width });
        for (const scheme of ["light", "dark"]) for (const contrast of ["standard", "more"]) for (const cvd of ["off", "plus"]) {
          await open(page, family, option, `scheme:${scheme};contrast:${contrast};cvd:${cvd};locale:en-US;density:standard`, true);
          await expect(page.locator(`html[data-scheme="${scheme}"][data-contrast="${contrast}"][data-cvd="${cvd}"]`)).toHaveCount(1);
          await audit(page, `${family}-${option}-${scheme}-${contrast}-cvd-${cvd}`);
          if (winners[family] === option) {
            for (const selector of numericColumns[family] ?? []) await assertTabularAlignment(page.locator(selector));
          }
          if (family === "Address") {
            const audit = await new AxeBuilder({ page }).withRules(["label-content-name-mismatch"]).analyze();
            expect(audit.violations).toEqual([]);
          }
        }
      }
      await session.detach();
      await page.setViewportSize({ width: 320, height: 568 });
      await assertZeroOverflowAndClipping(page, { width: 320 });
    });
  }
});

test.describe("Financial interactions", () => {
  test.describe.configure({ mode: "parallel", timeout: 60_000 });
  for (const option of options) {
    test(`AmountProvenance ${option} · exact money, exclusive states, open source and focus`, async ({ page }) => {
      for (const size of studioViewports) for (const globals of ["", accessible]) {
        await page.setViewportSize(size);
        await open(page, "AmountProvenance", option, globals);
        const separator = globals ? "’" : ",";
        const amounts = page.locator("button[data-proof] bdi");
        await expect(amounts).toHaveText([`42${separator}630.50`, `42${separator}804.01`, "−173.51", "0.00"]);
        await assertTabularAlignment(amounts);
        const units = page.locator(".fin-paper > dl bdi");
        await expect(units).toHaveText([`42${separator}630.500000`, "−0.000097282200000000", "0.00000001"]);
        await assertTabularAlignment(units);
        await expect(page.locator('[data-outcome="unpriced"] dd')).toHaveText("— Unpriced · missing price");
        await expect(page.locator('[data-outcome="no_executable_route"] dd')).toHaveText("— Unavailable · no route");
        await expect(page.locator("bdi[data-ui-number]:not([dir=ltr])")).toHaveCount(0);
        const trigger = page.locator("button[data-proof]").first();
        await page.keyboard.press("Tab");
        await expect(trigger).toBeFocused();
        await expect(trigger).toHaveCSS("outline-width", "2px");
        await trigger.press("i");
        const source = page.getByRole(option === "C" ? "region" : "dialog", { name: "Solo exit source" });
        await expect(source).toBeVisible();
        await expect(source).toContainText(`54${separator}218${separator}400`);
        await expect(source).toContainText("Simulated unwind");
        await expect(source).toContainText("4s at capture");
        await expect(source).toContainText("Fork simulation");
        if (option === "B") {
          await expect(page.getByText(/Tap a figure/)).toBeVisible();
          await expect(page.locator("[data-proof] > span:last-child").last()).toHaveCSS("border-top-width", "2px");
          const button = await trigger.boundingBox();
          const popover = await source.boundingBox();
          expect(Math.abs(popover!.y - button!.y - button!.height)).toBeLessThanOrEqual(9);
          expect(Math.abs(popover!.x + popover!.width - button!.x - button!.width)).toBeLessThanOrEqual(24);
        }
        await audit(page, `Provenance-${option}-open-${globals ? "swiss-plus" : "normal"}`);
        await page.keyboard.press("Escape");
        await expect(source).toBeHidden();
        await expect(trigger).toBeFocused();
        await trigger.press("Enter");
        await expect(source).toBeVisible();
        await page.keyboard.press("Escape");
        const secondary = page.locator("button[data-proof]").nth(2);
        await secondary.click();
        await expect(page.getByRole(option === "C" ? "region" : "dialog", { name: "Exit costs source" })).toBeVisible();
        await page.keyboard.press("Escape");
        await expect(secondary).toBeFocused();
      }
    });

    test(`Address ${option} · checksum, disclosure and simulated copy fallback`, async ({ page }) => {
      const address = studioFixtures.review.unsigned_tx_preview[0]!.to;
      await page.setViewportSize(phone);
      await open(page, "Address", option, accessible);
      const verify = page.getByRole("button", { name: /Verify address/ });
      if (option === "A") {
        const chip = page.locator(".fin-chip");
        const expanded = chip.locator("bdi");
        await expect(chip).toHaveAccessibleName(await chip.innerText());
        await expect(expanded).toBeHidden();
        await chip.hover();
        await expect(expanded).toBeVisible();
        await page.mouse.move(1, 1);
        await expect(expanded).toBeHidden();
        await page.keyboard.press("Tab");
        await expect(chip).toBeFocused();
        await expect(expanded).toHaveText(address);
        await expect(expanded).toBeVisible();
        await expect(chip).toHaveCSS("outline-width", "2px");
        await expect(chip).toHaveAttribute("aria-expanded", "true");
      } else if (option === "B") {
        await expect(page.locator(".fin-blocks")).toHaveText(address);
        await expect(page.locator(".fin-recipient")).toContainText("Base · Unsigned preview · Nonce 42");
      } else {
        await expect(page.locator(".fin-full")).toHaveText(address);
        await expect(page.locator(".fin-network")).toContainText("Base · Chain 8453");
        await expect(page.getByText("Transaction nonce")).toBeHidden();
        await page.keyboard.press("Tab");
        await page.keyboard.press("Tab");
        await expect(verify).toBeFocused();
        await expect(verify).toHaveCSS("outline-width", "2px");
        await verify.press("Enter");
        await expect(verify).toHaveAttribute("aria-expanded", "true");
        await expect(page.getByText("Transaction nonce")).toBeVisible();
        await expect(page.getByText("Unsigned preview")).toBeVisible();
      }
      await expect(page.locator(".fin-half > span")).toHaveText(address.slice(2).match(/.{4}/g)!);
      await audit(page, `Checksum-${option}-focus`);
      if (option !== "B") {
        await page.keyboard.press("Escape");
        const control = option === "C" ? verify : page.locator(".fin-chip");
        await expect(control).toBeFocused();
        await expect(control).toHaveAttribute("aria-expanded", "false");
      }
      const copy = page.getByRole("button", { name: "Copy address" });
      await copy.click();
      await expect(page.getByRole("status")).toContainText("Copy simulated");
      await page.getByRole("button", { name: "Deny" }).click();
      if (option === "C") await verify.click();
      await copy.click();
      await expect(page.getByRole("status")).toContainText("Clipboard denied");
      const manual = page.getByLabel("Full address for manual copy");
      await expect(manual).toHaveValue(address);
      await expect(page.locator(".fin-full, .fin-blocks, .fin-chip")).toHaveCount(0);
      await expect(manual).toBeFocused();
      await expect(manual).toHaveJSProperty("readOnly", true);
      expect(await manual.evaluate((el: HTMLInputElement) => el.value.slice(el.selectionStart!, el.selectionEnd!))).toBe(address);
      await page.keyboard.press("Shift+Tab");
      await expect(copy).toBeFocused();
      await page.keyboard.press("Tab");
      await expect(manual).toBeFocused();
      await audit(page, `Checksum-${option}-denied`);
    });

    test(`FigureStrip ${option} · column alignment and full precision`, async ({ page }) => {
      await open(page, "FigureStrip", option, accessible);
      const values = page.locator(".fin-figures bdi");
      await expect(values).toHaveText(["42’804.01", "42’630.50", "−173.51", "−4.82"]);
      if (option === "C") {
        await assertTabularAlignment(values);
        const exit = page.locator(".fin-figures > div").nth(1);
        await expect(exit.locator(".fin-seal")).toContainText("Certified Solo");
        const note = await exit.locator(".fin-seal").boundingBox();
        const amount = await values.nth(1).boundingBox();
        expect(amount!.x - note!.x - note!.width).toBeLessThan(60);
        const gas = page.locator("[data-subset=true] dt");
        await expect(gas).toHaveCSS("padding-left", "24px");
        expect(await values.nth(1).evaluate(el => parseFloat(getComputedStyle(el).fontSize))).toBeGreaterThan(
          await values.last().evaluate(el => parseFloat(getComputedStyle(el).fontSize)));
      }
      if (option === "B") {
        for (const parity of ["even", "odd"]) await assertTabularAlignment(page.locator(`.fin-figures > div:nth-child(${parity}) bdi`));
      }
      if (option === "A") {
        const edges = await values.evaluateAll(items => items.map(item => item.getBoundingClientRect().bottom));
        expect(Math.max(...edges) - Math.min(...edges)).toBeLessThanOrEqual(0.5);
      }
      await page.getByRole("button", { name: "Exact" }).click();
      await expect(values).toHaveText(["42’804.010000", "42’630.500000", "−173.510000", "−4.820000"]);
      for (const size of [desktop, phone, { width: 320, height: 568 }]) {
        await page.setViewportSize(size);
        await audit(page, `FigureStrip-${option}-exact`);
        if (option === "C") await assertTabularAlignment(values);
      }
    });

    test(`DualValuation and ProceedsBridge ${option} · certified basis, proportional tracks and honest Joint cost`, async ({ page }) => {
      for (const family of ["DualValuation", "ProceedsBridge"]) {
        await open(page, family, option);
        const paper = page.locator(".fin-paper");
        await expect(paper).toContainText("42,804.01");
        await expect(paper).toContainText("42,630.50");
        await expect(paper.locator(".fin-seal")).toContainText("Certified Solo");
        await expect(paper.locator(".fin-tools").first().locator(".fin-seal")).toHaveCount(0);
        await expect(paper).toContainText("−173.51");
        if (family === "DualValuation") {
          const track = page.locator('[data-track="exit"] span');
          await expect(track).toHaveAttribute("style", /99.5946%/);
          await expect(page.locator('[data-track="mark"] span')).toHaveCSS("background-image", /radial-gradient/);
          await expect(track).toHaveCSS("background-image", "none");
          await assertTabularAlignment(page.locator(".fin-value > bdi"));
          await expect(page.locator(".fin-value").last().locator(".fin-seal")).toBeVisible();
          await expect(page.locator(".fin-comparison .studio-type-figure")).toHaveText("−173.51");
        } else {
          if (option === "C") await page.locator("summary").click();
          for (const cost of ["−134.20", "−34.49", "−4.82"]) await expect(paper).toContainText(cost);
          if (option === "B") {
            await assertTabularAlignment(page.locator(".fin-running"));
            await expect(page.locator(".fin-running")).toHaveText(["42,804.01", "42,669.81", "42,635.32", "42,630.50"]);
            await expect(page.locator(".fin-endpoint .fin-span")).toHaveCount(0);
            await expect(page.locator(".fin-span")).toHaveCount(3);
            await expect(page.locator(".fin-cost-head")).toContainText("Costs only · enlarged scale");
          }
        }
        if (option === "B") {
          const axis = await page.locator(".fin-dimension").boundingBox();
          const plot = await page.locator(".fin-track, .fin-span").first().boundingBox();
          expect(Math.abs(axis!.x - plot!.x)).toBeLessThanOrEqual(0.5);
          expect(Math.abs(axis!.width - plot!.width)).toBeLessThanOrEqual(0.5);
        }
        await page.getByRole("button", { name: "Joint" }).click();
        await expect(paper).toContainText("42,692.15");
        await expect(paper).toContainText("−111.86");
        await expect(paper).not.toContainText("−173.51");
        if (family === "ProceedsBridge") {
          await expect(paper.locator(".fin-seal")).toHaveCount(0);
          await expect(paper.locator(".fin-endpoint, .fin-step").last()).toContainText("Joint estimate");
          await expect(paper).toContainText("No itemized fees");
          await expect(paper).not.toContainText("−134.20");
        } else {
          await expect(page.locator(".fin-value").last()).toContainText("Joint estimate");
          await expect(page.locator(".fin-value .fin-seal")).toHaveCount(0);
          await expect(page.locator(".fin-comparison dd").last()).toContainText("Certified Solo42,630.50");
        }
        await audit(page, `${family}-${option}-joint`);
        await page.getByRole("button", { name: "Solo" }).click();
        await expect(paper).toContainText("−173.51");
      }
    });

    test(`ExitGap ${option} · canonical axis, hard cap and off-scale cases`, async ({ page }) => {
      await open(page, "ExitGap", option);
      if (option === "C") {
        const breach = page.locator(".fin-breach");
        await expect(breach).toContainText("▲ 60 bp over cap");
        await expect(breach).toHaveCSS("font-weight", "700");
        await expect(page.locator(".fin-position-name .studio-type-hash")).toHaveText(["pos-001", "pos-002"]);
        await expect(page.locator(".fin-position-name .studio-type-hash").first()).toHaveCSS("display", "block");
        for (const size of [phone, desktop]) {
          await page.setViewportSize(size);
          const ticks = await page.locator(".fin-ruler").evaluateAll(items => items.map(item => {
            const box = item.getBoundingClientRect();
            const dot = item.querySelector("[data-dot]")?.getBoundingClientRect();
            return { bp: item.getAttribute("data-gap"), left: box.left, width: box.width,
              x: dot && dot.left + dot.width / 2 - box.left };
          }));
          for (const tick of ticks) {
            expect(tick.width).toBe(ticks[0]!.width);
            expect(tick.left).toBe(ticks[0]!.left);
            if (tick.bp === "unavailable") expect(tick.x).toBeUndefined();
            else expect(Math.abs(tick.x! - tick.width * exitGapRuler(Number(tick.bp)).percent! / 100)).toBeLessThan(0.5);
          }
        }
      }
      await page.getByRole("button", { name: "Scale key" }).click();
      for (const [i, gap] of ["0", "below", "1", "10", "100", "1000", "10000", "unavailable"].entries()) {
        if (option === "A") await page.getByRole("combobox").selectOption({ index: i });
        const row = page.locator(`[data-gap="${gap}"]`);
        await expect(row).toHaveCount(1);
        const dot = row.locator("[data-dot]");
        if (gap === "unavailable") {
          await expect(dot).toHaveCount(0);
          await expect(page.locator(".fin-paper")).toContainText("Exit unavailable");
          continue;
        }
        const kind = gap === "0" ? "zero" : gap === "below" ? "below" : "gap";
        await expect(dot).toHaveAttribute("data-dot", kind);
        await expect(dot).toHaveCSS("width", "6px");
        await expect(row.locator(".fin-cap")).toHaveCSS("border-left-style", "dashed");
        await expect(row.locator(".fin-cap")).toHaveCSS("border-left-width", "1px");
        const [actual, policy] = await row.evaluate(el => {
          const rect = el.getBoundingClientRect();
          return ["[data-dot]", ".fin-cap"].map(selector => {
            const box = el.querySelector(selector)!.getBoundingClientRect();
            return (box.left + box.width / 2 - rect.left) * 100 / rect.width;
          });
        });
        expect(actual).toBeCloseTo(Math.max(0, i - 2) * 25, 1);
        expect(policy).toBeCloseTo(exitGapRuler(250).percent!, 1);
        if (i < 2) await expect(page.locator(".fin-paper")).toContainText(i === 0 ? "0 bp" : "<1 bp");
      }
      await audit(page, `ExitGap-${option}-key`);
    });

    test(`AssetFlow ${option} · native quantities and aggregate proceeds`, async ({ page }) => {
      await open(page, "AssetFlow", option);
      const native = page.locator(option === "A" ? ".fin-topology bdi" : "tbody bdi");
      await expect(native).toHaveText(["−12.500000000000000000", "+11.428100000000000000", "+148.200000000000000000"]);
      if (option !== "A") await assertTabularAlignment(native);
      if (option === "B") {
        await expect(page.locator("tbody .fin-chain")).toHaveText(["Chain 1", "Chain 8453", "Chain 8453"]);
        await expect(page.locator(".fin-path > span:first-child")).toHaveText(["Wallet", "Wallet", "Wallet"]);
        await expect(page.locator(".fin-path > span:last-child")).toHaveText(["Bundle", "Bundle", "Bundle"]);
        await expect(page.locator(".fin-path svg").first()).toHaveCSS("transform", "none");
        for (const i of [1, 2]) await expect(page.locator(".fin-path svg").nth(i)).toHaveCSS("transform", /^matrix\(-1,/);
        await expect(page.locator("tbody .fin-muted")).toHaveText(["Sent", "Received", "Received"]);
        await expect(page.locator("tbody .fin-triplet")).toHaveCount(18);
        await expect(page.locator("tbody td").first()).toHaveCSS("border-bottom-style", "solid");
      }
      await expect(page.locator(".fin-paper")).toContainText("42,630.50");
      await expect(page.locator(".fin-paper")).toContainText("−173.51");
      await expect(page.locator(".fin-topology, tbody, .fin-selection")).not.toContainText(["42,630.50"]);
      if (option === "C") {
        await page.getByRole("button", { name: "AERO" }).click();
        await expect(page.locator(".fin-selection")).toContainText("+148.200000000000000000");
      }
      await page.setViewportSize(phone);
      if (option === "B") {
        await expect(page.locator(".fin-asset-table thead")).toHaveCSS("clip-path", "inset(50%)");
        await expect(page.locator(".fin-path svg").first()).toHaveCSS("width", "32px");
      }
      await page.locator("summary").click();
      await audit(page, `AssetFlow-${option}-identifiers`);
    });

    test(`HistoryQuery ${option} · empty wallet, retained provenance and fail-closed edits`, async ({ page }) => {
      await page.setViewportSize(phone);
      await open(page, "HistoryQuery", option, accessible);
      const edit = page.getByRole("button", { name: "Edit query" });
      await expect(page.locator(".fin-heading")).toContainText("30 of 31 priced · sample");
      const result = page.getByRole("region", { name: "Result provenance" });
      await expect(result.getByRole("heading")).toHaveText("Sample result");
      await expect(result.locator(".studio-type-figure")).toHaveText("30 of 31 priced");
      await expect(result.locator(".fin-warning strong")).toContainText("19 Oct · missing oracle price");
      await expect(result.locator(".fin-warning strong")).toBeInViewport();
      await expect(result.locator("details p")).toBeHidden();
      await result.locator("summary").click();
      await expect(result.locator("details p")).toContainText("AaveV3Oracle");
      await result.locator("summary").click();
      if (option !== "A") await edit.click();
      const input = page.getByLabel("Public address");
      await expect(input).toHaveValue("");
      await expect(page.locator(".fin-result")).toContainText("Accounting warning");
      const downloads = page.locator(".fin-record button");
      await expect(downloads.first()).toBeDisabled();
      await expect(downloads.last()).toBeDisabled();
      await page.getByRole("button", { name: "Use sample query" }).click();
      await expect(input).toHaveValue(studioFixtures.history.analysis.address);
      await page.getByLabel("Cost basis").focus();
      await page.keyboard.press("Tab");
      await expect(page.locator(".fin-window summary")).toBeFocused();
      await page.keyboard.press("Tab");
      await expect(page.getByRole("button", { name: "Run query" })).toBeFocused();
      await audit(page, `HistoryQuery-${option}-edit`);
      await page.keyboard.press("Enter");
      await expect(input).toBeHidden();
      await expect(edit).toBeFocused();
      await expect(downloads.first()).toBeEnabled();
      await expect(downloads.last()).toBeEnabled();
      await downloads.first().click();
      await expect(page.locator(".fin-record")).toContainText("CSV download simulated");
      await edit.click();
      await page.locator(".fin-window summary").click();
      const from = page.getByLabel("From · UTC");
      await expect(from).toBeVisible();
      await from.fill("2026-12-01T00:00");
      await page.locator(".fin-window summary").click();
      await page.getByRole("button", { name: "Run query" }).click();
      await expect(page.getByLabel("To · UTC")).toBeVisible();
      await expect(downloads.first()).toBeDisabled();
      await page.getByRole("button", { name: "Use sample query" }).click();
      await page.getByLabel("Cost basis").selectOption("weighted_average");
      await expect(downloads.first()).toBeDisabled();
      await expect(downloads.last()).toBeDisabled();
      await page.getByLabel("Cost basis").selectOption("fifo");
      await expect(downloads.first()).toBeDisabled();
      await input.fill("0x" + "de".repeat(20));
      await page.getByRole("button", { name: "Run query" }).click();
      await expect(page.locator(".fin-result")).toContainText("No recording");
      if (option === "A") await expect(result.getByRole("status")).toBeFocused();
      await expect(page.locator(".fin-record")).toContainText(studioFixtures.history.analysis.address);
      await expect(downloads.first()).toBeDisabled();
      await expect(downloads.last()).toBeDisabled();
      await audit(page, `HistoryQuery-${option}-stale`);
    });

    test(`HistoryChart ${option} · real-time geometry, keyboard and pointer inspection`, async ({ page }) => {
      await open(page, "HistoryChart", option);
      const chart = page.getByRole("slider");
      const series = studioFixtures.history.analysis.export.series;
      const missing = series.findIndex(c => c.onchain_mark_base_raw === null);
      const checkSegments = async (metric: string) => {
        const paths = chart.locator(`[data-series="${metric}"]`);
        await expect(paths).toHaveCount(2);
        const [before, after] = await paths.evaluateAll(nodes => nodes.map(node =>
          [...node.getAttribute("d")!.matchAll(/[ML]([\d.]+)/g)].map(match => Number(match[1]))));
        expect(before!).toHaveLength(missing - (metric === "twr" ? 1 : 0));
        expect(after!).toHaveLength(series.length - missing - 1);
        const x = Number(await chart.locator("[data-break]").getAttribute("x")) + 4;
        expect(before!.at(-1)!).toBeLessThan(x);
        expect(after![0]!).toBeGreaterThan(x);
        const last = after!.at(-1)!;
        const distanceRatio = (last - after!.at(-2)!) / (last - after!.at(-3)!);
        const seconds = series.at(-1)!.timestamp_unix_secs;
        expect(distanceRatio).toBeCloseTo((seconds - series.at(-2)!.timestamp_unix_secs) /
          (seconds - series.at(-3)!.timestamp_unix_secs), 5);
      };
      await checkSegments("mark");
      await checkSegments("exit");
      if (option === "A") {
        const bars = chart.locator("[data-gap-bar]");
        await expect(bars).toHaveCount(series.length - 1);
        const breakX = Number(await chart.locator("[data-break]").getAttribute("x")) + 4;
        await expect(chart.locator(".fin-break-label")).toHaveText("19 Oct · missing price");
        expect(Number(await chart.locator(".fin-break-label").getAttribute("x"))).toBeCloseTo(breakX);
        await expect(chart.locator(".fin-gap-label")).toHaveText("Exit gap · 0–80 bp");
        for (const bar of await bars.evaluateAll(nodes => nodes.map(el => ({
          x: Number(el.getAttribute("x1")), value: Number(el.getAttribute("data-gap-bar")),
          height: Number(el.getAttribute("y1")) - Number(el.getAttribute("y2")),
        })))) {
          expect(bar.x).not.toBeCloseTo(breakX);
          expect(bar.height).toBe(bar.value / 2);
        }
      }
      await chart.press("Home");
      await chart.press("ArrowRight");
      await expect(chart).toHaveAttribute("aria-valuenow", "2");
      await chart.press("ArrowLeft");
      await expect(chart).toHaveAttribute("aria-valuenow", "1");
      for (let i = 0; i < missing; i++) await chart.press("ArrowRight");
      await expect(page.locator(".fin-readout")).toContainText("Unpriced");
      await expect(page.locator(".fin-readout")).toContainText("Unavailable");
      await expect(chart).toHaveAttribute("aria-valuetext", /exit Unavailable, mark Unpriced/);
      await expect(chart.locator("circle")).toHaveCount(0);
      await expect(chart).toHaveCSS("outline-width", "2px");
      await chart.press("Enter");
      await expect(page.locator(".fin-pin")).toContainText(series[missing]!.block_hash);
      await chart.hover({ position: { x: 80, y: 64 } });
      await expect(chart).toHaveAttribute("aria-valuenow", String(missing + 1));
      await page.setViewportSize(phone);
      await expect(page.locator(".fin-pin")).toContainText("2026-10-19");
      await audit(page, `HistoryChart-${option}-pinned`);
      await chart.press("Escape");
      await expect(chart).toHaveAttribute("aria-valuenow", String(series.length));
      await expect(page.locator(".fin-pin")).toHaveCount(0);
      await chart.click({ position: { x: 60, y: 40 } });
      await expect(page.locator(".fin-pin")).toContainText(series[0]!.block_hash);
      await chart.press("Escape");
      if (option === "C") {
        await page.getByRole("button", { name: "TWR" }).click();
        await checkSegments("twr");
        await expect(page.locator(".fin-readout")).toContainText("+8.90%");
      } else {
        if (option === "A") {
          await expect(page.locator(".fin-checkpoints")).toBeVisible();
          await page.locator("summary").click();
          await expect(page.locator(".fin-checkpoints")).toBeHidden();
        }
        await page.locator("summary").click();
      }
      await expect(page.locator(".fin-checkpoints tbody tr")).toHaveCount(series.length);
      await expect(page.locator(".fin-checkpoints tbody tr").nth(missing)).toContainText("Unpriced");
      await audit(page, `HistoryChart-${option}-table`);
    });

    test(`Attribution ${option} · final totals, period deltas, reconciliation and partial exports`, async ({ page }) => {
      await open(page, "Attribution", option);
      const paper = page.locator(".fin-paper");
      await expect(paper).toContainText("+4,832.00");
      if (option === "B") {
        await expect(paper).toContainText("+185.00");
        await expect(paper).toContainText("−2.85");
        await page.getByRole("button", { name: /Next/ }).click();
        await expect(paper).toContainText("Price unavailable");
      } else {
        for (const value of ["+5,550.00", "+1,860.00", "+1,350.00", "−85.50", "−3,842.50"]) {
          await expect(paper).toContainText(value);
        }
      }
      if (option === "C") {
        await expect(page.locator(".fin-tools .fin-partial")).toContainText("1 partial checkpoint");
        await expect(page.locator(".fin-contributions dt").last()).toContainText("Price residual · computed");
        await expect(page.locator(".fin-residual")).toContainText("What remains of P&L");
        await expect(page.locator(".fin-key").first()).toHaveCSS("width", "24px");
      }
      await expect(page.locator(".fin-warning strong")).toContainText("19 Oct · missing oracle price");
      await expect(page.locator(".fin-warning p")).toBeHidden();
      await page.locator(".fin-warning summary").click();
      await expect(page.locator(".fin-warning p")).toContainText("AaveV3Oracle");
      await page.getByText(/Discrepancies ·/).click();
      await expect(paper).toContainText("NAV difference 0.00");
      await expect(paper).toContainText("Accounting warning");
      await expect(paper).toContainText("31 CSV records · 31 JSON checkpoints");
      await page.getByRole("button", { name: "Preview CSV" }).click();
      await expect(page.locator(".fin-preview")).toContainText(",,,,0,");
      await page.getByRole("button", { name: "Preview JSON" }).click();
      await expect(page.locator(".fin-preview")).toContainText('"swap_realizable_base_raw": null');
      await page.setViewportSize(phone);
      await audit(page, `Attribution-${option}-disclosure`);
    });
  }
});

test.describe("Comparison and financial graphics", () => {
  test.describe.configure({ mode: "parallel" });
  for (const family of families) {
    test(`${family} · leading option in forced colors and Swiss locale`, async ({ page }) => {
      await page.emulateMedia({ forcedColors: "active" });
      for (const size of studioViewports) {
        await page.setViewportSize(size);
        await open(page, family, winners[family], accessible);
        if (family === "ExitGap") {
          await expect(page.locator(".fin-cap").first()).toHaveCSS("border-left-width", "2px");
          await expect(page.locator(".fin-breach")).toContainText("▲ 60 bp over cap");
        } else if (family === "HistoryChart") {
          await expect(page.locator('[data-series="mark"]').first()).toHaveAttribute("stroke-dasharray", "6 4");
          await expect(page.locator(".fin-break-label")).toBeVisible();
        } else if (family === "FigureStrip") {
          await page.getByRole("button", { name: "Exact" }).click();
        }
        for (const selector of numericColumns[family] ?? []) await assertTabularAlignment(page.locator(selector));
        await audit(page, `${family}-winner-forced-swiss`);
      }
    });
  }
  for (const family of ["ProceedsBridge", "DualValuation"] as const) {
    test(`${family} · adjacent basis labels and a shared axis on mobile`, async ({ page }) => {
      await page.setViewportSize(phone);
      await open(page, family, winners[family], accessible);
      for (const basis of ["Solo", "Joint"] as const) {
        await page.getByRole("button", { name: basis }).click();
        const isSolo = basis === "Solo";
        const endpoint = page.locator(".fin-value, .fin-endpoint").last();
        await expect(endpoint).toContainText(isSolo ? "Certified Solo" : "Joint estimate");
        await expect(endpoint.locator("bdi")).toHaveText(isSolo ? "42’630.50" : "42’692.15");
        await expect(endpoint.locator(".fin-seal")).toHaveCount(isSolo ? 1 : 0);
        const axis = (await page.locator(".fin-dimension").boundingBox())!;
        const strips = await page.locator(".fin-track, .fin-span").evaluateAll(items =>
          items.map(el => el.getBoundingClientRect().toJSON()));
        for (const strip of strips) {
          expect(Math.abs(strip.x - axis.x)).toBeLessThanOrEqual(0.5);
          expect(Math.abs(strip.width - axis.width)).toBeLessThanOrEqual(0.5);
        }
        if (family === "ProceedsBridge") {
          expect(axis.y + axis.height).toBeLessThan(strips[0].y);
          await expect(page.getByText("42’804.01", { exact: true })).toHaveCount(1);
          await expect(page.getByText(isSolo ? "42’630.50" : "42’692.15", { exact: true })).toHaveCount(1);
          const percent = await page.locator(".fin-span span").evaluateAll(items =>
            items.reduce((sum, item) => sum + parseFloat((item as HTMLElement).style.width), 0));
          expect(percent).toBeCloseTo(100, 2);
        } else {
          await expect(endpoint.locator(".fin-track")).toHaveAttribute("data-track", "exit");
          const label = (await endpoint.locator(".fin-row").boundingBox())!;
          const amount = (await endpoint.locator("bdi").boundingBox())!;
          expect(Math.abs(label.x + label.width - amount.x - amount.width)).toBeLessThanOrEqual(0.5);
          expect(amount.y - label.y - label.height).toBeLessThanOrEqual(8);
        }
        await audit(page, `${family}-winner-${basis}-swiss`);
      }
    });
  }
  for (const family of families) {
    test(`${family} · three isolated candidates`, async ({ page }) => {
      await page.goto(`/iframe.html?id=studio-financial-${family.toLowerCase()}--compare&viewMode=story&globals=${accessible}`);
      const frames = page.locator(".studio-frames iframe");
      await expect(frames).toHaveCount(3);
      for (const [index, option] of options.entries()) {
        await expect(frames.nth(index)).toHaveAttribute("title", "Candidate " + (index + 1));
        await expect(frames.nth(index)).toHaveAttribute("src", new RegExp("--option-" + option.toLowerCase()));
        await expect(frames.nth(index).contentFrame().locator('html[lang="de-CH"] .fin-paper')).toBeVisible();
      }
      await assertZeroOverflowAndClipping(page, desktop);
      await runStrictAxeAudit(page);
      await page.setViewportSize(phone);
      await assertZeroOverflowAndClipping(page, phone);
    });
  }
  for (const option of options) {
    test(`Financial graphics ${option} · CVD+ changes fills without changing amounts`, async ({ page }) => {
      const track = page.locator('[data-track="exit"] span');
      const graphic = () => track.evaluate(node => getComputedStyle(node).backgroundColor);
      await open(page, "DualValuation", option);
      const normal = await graphic();
      await open(page, "DualValuation", option, "cvd:plus;contrast:more");
      expect(await graphic()).not.toBe(normal);
      await expect(page.locator(".fin-value > bdi")).toHaveText(["42,804.01", "42,630.50"]);
      await expect(page.locator('[data-track="mark"] span')).toHaveCSS("background-image", /radial-gradient/);
      await open(page, "ProceedsBridge", option, "cvd:plus;contrast:more");
      await expect(page.locator('[data-paint="cost"]').first()).toHaveCSS("background-image", /repeating-linear-gradient/);
      await page.emulateMedia({ forcedColors: "active" });
      await audit(page, `ProceedsBridge-${option}-forced`);
    });
  }
});

test("HistoryQuery A fits the recording on phones and the entire address focus ring at 200% zoom", async ({ page }) => {
  await page.setViewportSize(phone);
  await open(page, "HistoryQuery", "A");
  await expect(page.getByRole("button", { name: "Run query" })).toBeInViewport({ ratio: 1 });
  await expect(page.getByRole("region", { name: "Recorded sample" })).toBeInViewport({ ratio: 1 });
  for (const button of await page.locator(".fin-record button").all()) await expect(button).toBeInViewport({ ratio: 1 });
  await page.setViewportSize({ width: 720, height: 450 });
  await open(page, "HistoryQuery", "A");
  const address = page.getByLabel("Public address");
  for (let i = 0; i < 5 && !await address.evaluate(node => node.matches(":focus")); i++) await page.keyboard.press("Tab");
  await expect(address).toBeFocused();
  await expect(address).toHaveCSS("outline-style", "solid");
  expect(await address.evaluate(node => {
    const style = getComputedStyle(node);
    return node.getBoundingClientRect().bottom + parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
  })).toBeLessThan(430);
  await expect(address).toBeInViewport({ ratio: 1 });
  await runStrictAxeAudit(page);
});
