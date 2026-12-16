import { expect, test, type Page } from "@playwright/test";
import { STUDIO_NOW, studioFixtures, exitGapRuler } from "../../../../stories/studio/shared/studioFixtures";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic,
  assertZeroOverflowAndClipping, isolateStudio, runStrictAxeAudit, studioViewports,
} from "../shared/auditHelpers";

const screenshots = "/tmp/studio-screenshots/w4-financial";
const families = [
  "AmountProvenance", "Address", "FigureStrip", "DualValuation", "ExitGap",
  "ProceedsBridge", "AssetFlow", "HistoryQuery", "HistoryChart", "Attribution",
] as const;
const options = ["A", "B", "C"] as const;
const [phone, desktop] = studioViewports;
const accessible = "scheme:dark;contrast:more;cvd:plus;locale:de-CH;density:dense";

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
  await page.clock.setFixedTime(new Date(STUDIO_NOW));
});
test.afterEach(async ({ page }) => { await assertZeroExternalTraffic(page); });

async function open(page: Page, family: string, option: string, globals = "") {
  const id = "studio-financial-" + family.toLowerCase() + "--option-" + option.toLowerCase();
  await page.goto(`/iframe.html?id=${id}&viewMode=story&globals=${globals}`);
  await expect(page.locator("html[data-studio-theme] main.fin")).toBeVisible();
  await page.evaluate(async () => { await document.fonts.ready; });
}

async function audit(page: Page, name: string) {
  const size = page.viewportSize()!;
  await page.screenshot({ path: `${screenshots}/${name}-${size.width}.png`, fullPage: true, scale: "css", caret: "hide", animations: "disabled" });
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
          await open(page, family, option, `scheme:${scheme};contrast:${contrast};cvd:${cvd};locale:en-US;density:standard`);
          await expect(page.locator(`html[data-scheme="${scheme}"][data-contrast="${contrast}"][data-cvd="${cvd}"]`)).toHaveCount(1);
          await audit(page, `${family}-${option}-${scheme}-${contrast}-cvd-${cvd}`);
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
        await expect(page.locator('[data-outcome="unpriced"] dd')).toHaveText("— Missing price");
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
        await audit(page, `Provenance-${option}-open-${globals ? "swiss-plus" : "normal"}`);
        await page.keyboard.press("Escape");
        await expect(source).toBeHidden();
        await expect(trigger).toBeFocused();
        await trigger.press("Enter");
        await expect(source).toBeVisible();
        await page.keyboard.press("Escape");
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
        await expect(expanded).toBeHidden();
        await chip.hover();
        await expect(expanded).toBeVisible();
        await page.mouse.move(1, 1);
        await expect(expanded).toBeHidden();
        await page.keyboard.press("Tab");
        await expect(chip).toBeFocused();
        await expect(expanded).toHaveText(address);
        await expect(expanded).toBeVisible();
      } else if (option === "B") {
        await expect(page.locator(".fin-blocks")).toHaveText(address);
      } else {
        await verify.click();
        await expect(page.getByRole("dialog").locator("bdi")).toHaveText(address);
      }
      await audit(page, `Checksum-${option}-focus`);
      const copy = page.getByRole("button", { name: "Copy address" });
      await copy.click();
      await expect(page.getByRole("status")).toContainText("Copy simulated");
      if (option === "C") {
        await page.keyboard.press("Escape");
        await expect(verify).toBeFocused();
      }
      await page.getByRole("button", { name: "Deny" }).click();
      if (option === "C") await verify.click();
      await copy.click();
      await expect(page.getByRole("status")).toContainText("Clipboard denied");
      await expect(page.getByRole("status")).toContainText(address);
      await audit(page, `Checksum-${option}-denied`);
    });

    test(`FigureStrip ${option} · column alignment and full precision`, async ({ page }) => {
      await open(page, "FigureStrip", option, accessible);
      const values = page.locator(".fin-figures bdi");
      await expect(values).toHaveText(["42’804.01", "42’630.50", "−173.51", "−4.82"]);
      if (option === "C") await assertTabularAlignment(values);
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
        await expect(paper).toContainText("Solo certified");
        await expect(paper).toContainText("−173.51");
        if (family === "DualValuation") {
          const track = page.locator('[data-track="exit"] span');
          await expect(track).toHaveAttribute("style", /99.5946%/);
          await expect(page.locator('[data-track="mark"] span')).toHaveCSS("background-image", /radial-gradient/);
          await expect(track).toHaveCSS("background-image", "none");
          if (option !== "C") await assertTabularAlignment(page.locator(".fin-value > bdi"));
        } else {
          if (option === "C") await page.locator("summary").click();
          for (const cost of ["−134.20", "−34.49", "−4.82"]) await expect(paper).toContainText(cost);
          if (option === "B") {
            await assertTabularAlignment(page.locator(".fin-running"));
            await expect(page.locator(".fin-running")).toHaveText(["42,804.01", "42,669.81", "42,635.32", "42,630.50", "42,630.50"]);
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
          await expect(paper).toContainText("No itemized fees");
          await expect(paper).not.toContainText("−134.20");
        }
        await audit(page, `${family}-${option}-joint`);
        await page.getByRole("button", { name: "Solo" }).click();
        await expect(paper).toContainText("−173.51");
      }
    });

    test(`ExitGap ${option} · canonical axis, hard cap and off-scale cases`, async ({ page }) => {
      await open(page, "ExitGap", option);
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
      await expect(page.locator(".fin-paper")).toContainText("42,630.50");
      await expect(page.locator(".fin-paper")).toContainText("−173.51");
      await expect(page.locator(".fin-topology, tbody, .fin-selection")).not.toContainText(["42,630.50"]);
      if (option === "C") {
        await page.getByRole("button", { name: "AERO" }).click();
        await expect(page.locator(".fin-selection")).toContainText("+148.200000000000000000");
      }
      await page.setViewportSize(phone);
      await page.locator("summary").click();
      await audit(page, `AssetFlow-${option}-identifiers`);
    });

    test(`HistoryQuery ${option} · empty wallet, retained provenance and fail-closed edits`, async ({ page }) => {
      await page.setViewportSize(phone);
      await open(page, "HistoryQuery", option, accessible);
      const edit = page.getByRole("button", { name: "Edit query" });
      if (option !== "A") await edit.click();
      const input = page.getByLabel("Public address");
      await expect(input).toHaveValue("");
      await expect(page.locator(".fin-result")).toContainText("Accounting warning");
      await expect(page.locator(".fin-result")).toContainText("30 / 31");
      const downloads = page.locator(".fin-result button");
      await expect(downloads.first()).toBeDisabled();
      await expect(downloads.last()).toBeDisabled();
      await page.getByRole("button", { name: "Use sample query" }).click();
      await expect(input).toHaveValue(studioFixtures.history.analysis.address);
      await audit(page, `HistoryQuery-${option}-edit`);
      await page.getByRole("button", { name: "Run query" }).click();
      await expect(downloads.first()).toBeEnabled();
      await expect(downloads.last()).toBeEnabled();
      await downloads.first().click();
      await expect(page.locator(".fin-result")).toContainText("CSV download simulated");
      if (option !== "A") await edit.click();
      await page.getByLabel("Cost basis").selectOption("weighted_average");
      await expect(downloads.first()).toBeDisabled();
      await expect(downloads.last()).toBeDisabled();
      await page.getByLabel("Cost basis").selectOption("fifo");
      await expect(downloads.first()).toBeDisabled();
      await input.fill("0x" + "de".repeat(20));
      await page.getByRole("button", { name: "Run query" }).click();
      await expect(page.locator(".fin-result")).toContainText("No recording");
      await expect(page.locator(".fin-result")).toContainText(studioFixtures.history.analysis.address);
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
      if (option === "A") await expect(chart.locator("[data-gap-bar]")).toHaveCount(series.length - 1);
      await chart.press("Home");
      await chart.press("ArrowRight");
      await expect(chart).toHaveAttribute("aria-valuenow", "2");
      await chart.press("ArrowLeft");
      await expect(chart).toHaveAttribute("aria-valuenow", "1");
      for (let i = 0; i < missing; i++) await chart.press("ArrowRight");
      await expect(page.locator(".fin-readout")).toContainText("Unpriced");
      await expect(page.locator(".fin-readout")).toContainText("Unavailable");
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
      await page.locator("summary").click();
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
