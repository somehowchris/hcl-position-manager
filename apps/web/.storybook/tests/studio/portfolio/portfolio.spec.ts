import { expect, test, type Locator, type Page } from "@playwright/test";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic, assertZeroOverflowAndClipping,
  captureStudioMatrix, isolateStudio, openStudioStory, runStrictAxeAudit, shouldCaptureStudioScreenshots, studioViewports, withManualAddonA11y,
} from "../shared/auditHelpers";
import { sentinelTriage } from "../../../../stories/studio/shared/studioFixtures";

const out = "/tmp/studio-screenshots-r2/w5-portfolio";
const families = [
  "fleet-toolbar", "fleet-ledger", "fleet-scatter", "claim-tree",
  "return-microbar", "position-inspector", "sentinel-triage", "heartbeat",
] as const;
type Family = typeof families[number];
const options = ["a", "b", "c"] as const;
type Option = typeof options[number];

function story(family: Family, option: Option) {
  return "studio-portfolio-" + family + "--option-" + option;
}

async function visit(page: Page, family: Family, option: Option, scheme = "light", reuseStory = false) {
  const globals = "scheme:" + scheme;
  if (reuseStory) {
    await openStudioStory(page, story(family, option), globals);
  } else {
    await page.goto("/iframe.html?id=" + story(family, option) + "&viewMode=story&globals=" + withManualAddonA11y(globals));
  }
  await expect(page.locator(".studio-canvas main")).toBeVisible();
  await page.evaluate(async () => { await document.fonts.ready; });
}

async function audit(page: Page) {
  await assertZeroOverflowAndClipping(page, page.viewportSize()!);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
}

async function capture(page: Page, name: string, fullPage = true) {
  if (!shouldCaptureStudioScreenshots(out)) return;
  await page.screenshot({ path: out + "/" + name + ".png", fullPage, animations: "disabled", caret: "hide", scale: "css" });
}

async function visibleFocus(target: Locator) {
  await expect(target).toBeFocused();
  await expect(target).toBeInViewport({ ratio: 1 });
  await expect(target).toHaveCSS("outline-style", "solid");
  expect(await target.evaluate(element => {
    const { top, bottom, left, right } = element.getBoundingClientRect();
    const css = getComputedStyle(element);
    const ring = Math.max(0, parseFloat(css.outlineWidth) + parseFloat(css.outlineOffset));
    const center = document.elementFromPoint((left + right) / 2, (top + bottom) / 2);
    return element.matches(":focus-visible") && element.contains(center) &&
      top >= ring && bottom <= innerHeight - ring && left >= ring && right <= innerWidth - ring;
  })).toBe(true);
}

async function textSpacing(page: Page, zoom = false) {
  await page.addStyleTag({ content: `
    html { zoom: ${zoom ? 2 : 1}; }
    * { letter-spacing: .12em !important; word-spacing: .16em !important; line-height: 1.5 !important; }
    p { margin-bottom: 2em !important; }
  ` });
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
}

test.beforeEach(async ({ page }) => { await isolateStudio(page); });
test.afterEach(async ({ page }) => { await assertZeroExternalTraffic(page); });

test("Compare keeps all three candidates in isolated canvases", async ({ page }) => {
  test.setTimeout(90000);
  for (const family of families) {
    await page.goto("/iframe.html?id=studio-portfolio-" + family + "--compare&viewMode=story");
    const canvases = page.locator(".studio-frames iframe");
    await expect(canvases).toHaveCount(3);
    for (const [index, option] of options.entries()) {
      const frame = canvases.nth(index);
      await expect(frame).toHaveAttribute("src", new RegExp(story(family, option)));
      await expect(frame.contentFrame().locator("main.pf")).toBeVisible();
    }
    await assertZeroOverflowAndClipping(page, page.viewportSize()!);
  }
});

for (const option of options) {
  for (const family of families) {
    test(family + " " + option + " | layout, semantics and visual matrix", async ({ page }) => {
      test.setTimeout(120000);
      const session = await page.context().newCDPSession(page);
      for (const viewport of studioViewports) {
        await page.setViewportSize(viewport);
        await session.send("Emulation.setTouchEmulationEnabled", { enabled: viewport.width === 375 });
        await visit(page, family, option, viewport.width === 375 ? "dark" : "light", true);
        await capture(page, family + "-" + option + "-" + viewport.width);
        await audit(page);
        if (viewport.width === 375) {
          await page.setViewportSize({ width: 320, height: 568 });
          await assertZeroOverflowAndClipping(page, { width: 320 });
        }
      }
      await session.detach();
      if (process.env.STUDIO_CAPTURE_MATRIX === "1" || process.env.STUDIO_CAPTURE_SCREENSHOTS === "1") {
        expect(await captureStudioMatrix(page, story(family, option), out)).toHaveLength(16);
      }
    });
  }
}

for (const option of options) {
  test("Fleet filters and partial coverage " + option, async ({ page }) => {
    await visit(page, "fleet-toolbar", option);
    const summary = page.locator(".pf-strip");
    const snapshot = await summary.innerText();
    await expect(summary).toContainText("517 / 520");
    await expect(page.locator(".pf-head")).toContainText("Stale coverage");
    if (option === "a") {
      await expect(page.getByRole("button", { name: "Review 45", exact: true })).toHaveAttribute("aria-pressed", "true");
      await expect(page.locator(".pf-views")).toContainText("42 quoted");
    }
    await page.getByText("3 exits excluded", { exact: false }).click();
    if (option === "c") await page.getByRole("button", { name: "Filters" }).click();
    await page.getByRole("button", { name: /No exit|exit:missing/ }).click();
    const filtered = page.getByRole("status");
    await expect(filtered).toContainText("3 matching positions");
    await expect(filtered).toContainText("None quoted");
    await expect(page.locator(".pf-preview")).toHaveCount(3);
    await page.getByRole("searchbox").fill("pos-003");
    await expect(filtered).toContainText("1 matching");
    await expect(page.locator(".pf-preview")).toContainText("Locked");
    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(filtered).toContainText("520 matching positions");
    await page.getByLabel("Chain", { exact: true }).selectOption("Base");
    await expect(filtered).toContainText("171 matching positions");
    if (option === "b") {
      await page.getByRole("searchbox").fill("chain:base gap>250");
      await expect(filtered).toContainText("4 matching positions");
    }
    expect(await summary.innerText()).toBe(snapshot);
    await audit(page);
  });

  test("Virtual ledger, inspection and stable identity " + option, async ({ page }) => {
    await page.clock.install({ time: new Date("2026-12-16T12:00:00Z") });
    await visit(page, "fleet-ledger", option);
    const grid = page.getByRole("grid");
    const selected = grid.getByRole("row", { selected: true });
    await expect(grid).toHaveAttribute("aria-rowcount", "521");
    await expect(selected).toHaveCSS("height", { a: "42px", b: "36px", c: "40px" }[option]);
    await assertTabularAlignment(grid.locator('[role="gridcell"]:nth-child(5) bdi'));
    await selected.press("End");
    await expect(selected).toHaveAttribute("aria-rowindex", "521");
    await expect(selected).toBeFocused();
    await expect(selected).toBeInViewport();
    expect(await grid.getByRole("row").count()).toBeLessThan(32);
    await selected.press("Home");
    await expect(selected).toHaveAttribute("aria-rowindex", "2");
    await selected.press("ArrowDown");
    await selected.press("ArrowDown");
    await selected.press("ArrowDown");
    const identity = await selected.getAttribute("data-position");
    expect(identity).toContain("0004");
    const mark = selected.locator('[role="gridcell"]').nth(2);
    const before = await mark.innerText();
    await page.clock.pauseAt(new Date("2026-12-16T12:01:00Z"));
    await selected.press("u");
    await expect(mark).not.toHaveText(before);
    await expect(page.getByRole("status")).toHaveText(/^[1-9]\d* moves pending$/);
    if (option === "c") await capture(page, "ledger-pending", false);
    await page.clock.runFor(1000);
    await expect(selected).toHaveAttribute("aria-rowindex", "5");
    await expect(selected).toBeFocused();
    await selected.press("Escape");
    await page.clock.runFor(799);
    await expect(selected).toHaveAttribute("aria-rowindex", "5");
    await page.clock.runFor(1);
    await expect(selected).not.toHaveAttribute("aria-rowindex", "5");
    await expect(selected).toHaveAttribute("data-position", identity!);
    await expect(selected).toBeFocused();
    await expect(selected).toBeInViewport({ ratio: 1 });
    await expect(page.getByRole("status")).toHaveText("Order current");
    await page.clock.resume();
    await page.getByRole("button", { name: "Low first" }).click();
    await expect(selected).toHaveAttribute("data-position", identity!);
    await expect(selected).toBeInViewport();
    await page.getByRole("searchbox").fill("pos-004");
    await expect(grid).toHaveAttribute("aria-rowcount", "2");
    await expect(selected).toHaveAttribute("data-position", identity!);
    await page.getByRole("searchbox").fill("unmatched");
    await expect(grid.getByRole("row")).toHaveCount(1);
    await page.getByRole("searchbox").fill("");
    await expect(selected).toHaveAttribute("data-position", identity!);
    await page.getByRole("button", { name: "Partial snapshot" }).click();
    await page.getByRole("searchbox").fill("unassessed");
    await expect(grid).toContainText("— No route");
    await expect(grid).toContainText("— Unpriced");
    await expect(grid).toContainText("— Locked");
    await expect(grid.locator('[role="gridcell"]:nth-child(5) bdi')).toHaveCount(0);
    await audit(page);
  });

  test("Scatter touch and keyboard selection " + option, async ({ page }) => {
    await page.setViewportSize(studioViewports[0]);
    const session = await page.context().newCDPSession(page);
    await session.send("Emulation.setTouchEmulationEnabled", { enabled: true });
    await visit(page, "fleet-scatter", option);
    const plot = page.getByRole("slider");
    const selected = page.getByRole("row", { selected: true });
    await expect(selected).toContainText("pos-517");
    await plot.press("Home");
    await expect(selected).toContainText("pos-001");
    await plot.press("ArrowRight");
    await expect(selected).toContainText("pos-002");
    const diamond = plot.locator("g path").first();
    const box = (await diamond.boundingBox())!;
    // A tap 20px from the center is outside the glyph, within the 44px target.
    const x = box.x + box.width / 2, y = box.y + box.height / 2 + 20;
    await session.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
    await session.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    await expect(selected).toContainText("pos-001");
    await expect(page.getByLabel("Selected point")).toContainText("pos-001");
    await page.getByRole("button", { name: /Next outlier/ }).click();
    await expect(selected).toContainText("pos-044");
    await selected.press("ArrowDown");
    await expect(plot).toHaveAttribute("aria-valuenow", "45");
    await expect(selected).toBeFocused();
    await session.detach();
  });

  test("Claim tree ownership and collapse focus " + option, async ({ page }) => {
    await visit(page, "claim-tree", option);
    const tree = page.getByRole("treegrid");
    const selected = tree.getByRole("row", { selected: true });
    const summary = page.locator(".pf-strip");
    await expect(summary.locator("dd")).toHaveText(["73,989.12", "73,708.40", "2", "3"]);
    await expect(tree.getByRole("row")).toHaveCount(6);
    await selected.press("Home");
    for (let level = 1; level < 4; level++) await selected.press("ArrowRight");
    await expect(selected).toHaveAttribute("aria-level", "4");
    await expect(selected).toBeFocused();
    await tree.getByRole("button", { name: /Collapse/ }).first().click();
    await expect(selected).toBeFocused();
    await expect(selected).toHaveAttribute("aria-level", "1");
    await expect(selected).toHaveAttribute("aria-expanded", "false");
    await expect(tree.getByRole("row")).toHaveCount(3);
    await expect(summary.locator("dd")).toHaveText(["73,989.12", "73,708.40", "2", "3"]);
    await expect(page.locator(".pf-claim-detail")).toContainText("27 days");
    await selected.press("ArrowRight");
    await selected.press("ArrowRight");
    await expect(selected).toHaveAttribute("aria-level", "2");
    await page.getByRole("button", { name: "Collapse all" }).click();
    await expect(selected).toBeFocused();
    await expect(selected).toHaveAttribute("aria-level", "1");
    await audit(page);
  });

  test("Sliver threshold and exact signs " + option, async ({ page }) => {
    await visit(page, "return-microbar", option);
    const vault = page.locator(".pf-return").filter({ hasText: "Vault yield" });
    const track = vault.locator(".pf-track");
    const legend = page.locator(".pf-return-key");
    await expect(legend).toContainText(/Fixed zero.*2 px.*167 bp/);
    expect((await legend.boundingBox())!.y).toBeLessThan((await page.locator(".pf-track").first().boundingBox())!.y);
    await expect(vault.locator(".pf-net-loss")).toHaveText("Net −774 bp");
    await expect(vault.locator(".pf-net-loss")).toHaveCSS("font-weight", "650");
    await expect(track).toHaveCSS("width", "120px");
    await expect(page.locator(".pf-returns").getByRole("img")).toHaveCount(0);
    await expect(page.locator('.pf-track[aria-hidden=true]')).toHaveCount(5);
    const tree = await vault.ariaSnapshot();
    for (const amount of ["−2010 bp", "+1070 bp", "+166 bp"]) expect(tree.split(amount)).toHaveLength(2);
    if (option === "b") expect(await track.evaluate(node => getComputedStyle(node).backgroundColor ===
      getComputedStyle(node.parentElement!).backgroundColor)).toBe(true);
    await expect(vault).toContainText("+166 bp");
    await expect(track.locator("[data-part=incentive]")).toHaveCount(0);
    await expect(page.locator(".pf-return").filter({ hasText: "Staking" }).locator(".pf-track [data-part=cost]")).toHaveCount(0);
    await expect(page.locator(".pf-return").filter({ hasText: "Lending" }).locator(".pf-track [data-part=earned]")).toHaveCount(0);
    await page.getByRole("combobox").selectOption("167");
    const box = await track.locator("[data-part=incentive]").boundingBox();
    expect(box!.width).toBeGreaterThanOrEqual(2);
    expect((await vault.ariaSnapshot()).split("+167 bp")).toHaveLength(2);
    const idle = page.locator(".pf-track").last();
    await expect(idle.locator("i")).toHaveCount(0);
    await expect(page.locator(".pf-return").last().locator(".pf-amount bdi")).toHaveText(["0 bp", "0 bp", "0 bp"]);
    expect(await idle.evaluate(el => {
      const tick = getComputedStyle(el, "::before");
      return { width: tick.width, center: parseFloat(tick.left) + parseFloat(tick.width) / 2 };
    })).toEqual({ width: "4px", center: 60 });
    await expect(page.locator(".pf-return").nth(3).locator(".pf-amount bdi")).toHaveText(["−1580 bp", "+166 bp", "+430 bp"]);
    await capture(page, "returns-boundary-167-" + option);
  });

  test("Position evidence, disclosure and focus return " + option, async ({ page }) => {
    await page.setViewportSize(studioViewports[0]);
    await visit(page, "position-inspector", option);
    const evidence = page.locator(".pf-evidence");
    await expect(evidence).toContainText("27 days at pin");
    await expect(evidence).toContainText("— Not reported");
    await expect(evidence).toContainText("42,418.40");
    await evidence.getByText("Source and block").click();
    await expect(evidence).toContainText("54,218,400");
    await audit(page);
    if (option === "c") await page.keyboard.press("Escape");
    else await page.getByRole("button", { name: /Close/ }).click();
    await expect(evidence).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Pendle/ })).toBeFocused();
    await page.getByRole("button", { name: /Aave/ }).click();
    await expect(evidence).toContainText("1.84");
    await expect(evidence).toContainText("31,290.00");
    await expect(evidence).toContainText("Owned");
    await audit(page);
  });

  test("03:14 responsibility, risk and privacy " + option, async ({ page }) => {
    await page.setViewportSize(studioViewports[0]);
    await visit(page, "sentinel-triage", option, "dark");
    const first = page.locator(".pf-decision");
    await expect(first.locator("time")).toHaveText("03:14 UTC");
    await expect(first.locator("time")).toHaveCSS("font-size", "14px");
    await expect(first.locator(".pf-kicker")).toHaveCSS("font-size", "14px");
    await capture(page, "sentinel-dark-0314-" + option, false);
    for (const incident of Object.values(sentinelTriage)) {
      await page.getByLabel("Demo incident").selectOption(incident.who_must_act);
      await expect(first).toContainText(incident.outcome_label);
      await expect(first).toContainText(incident.at_risk_display);
      await expect(first.locator("article > *")).toHaveCount(4);
      const action = first.getByRole("button", { name: incident.action });
      await expect(action).toBeInViewport({ ratio: 1 });
      for (const selector of ["h1", ".pf-response h2", ".pf-incident-state", ".pf-impact"]) {
        await expect(first.locator(selector)).toBeInViewport({ ratio: 1 });
      }
      if (option === "a") {
        const state = (await first.locator(".pf-incident-state").boundingBox())!;
        const owner = (await first.locator(".pf-response h2").boundingBox())!;
        expect(owner.y - state.y - state.height).toBeLessThanOrEqual(10);
        expect(owner.y).toBeLessThan(300);
        const summary = (await page.getByText("Incident details", { exact: true }).boundingBox())!;
        const primary = (await action.boundingBox())!;
        expect(Math.abs(summary.x - primary.x)).toBeLessThan(1);
        expect(summary.y - primary.y - primary.height).toBeLessThan(48);
        await capture(page, "sentinel-dark-" + incident.who_must_act, false);
      }
      await expect(page.locator(".pf-trace")).not.toBeInViewport();
      await first.getByRole("button", { name: "Hide amount" }).click();
      await expect(first).toContainText("••••");
      const main = page.getByRole("main");
      expect(await main.innerHTML()).not.toMatch(/1,?560/);
      expect(await main.ariaSnapshot()).not.toMatch(/1,?560/);
      await expect(main.getByText("Amount hidden")).toHaveCount(1);
      if (option === "a") await capture(page, "masked-" + incident.who_must_act, false);
      await action.click();
      await expect(page.locator(".pf-trace h2")).toHaveText(incident.action);
      await page.getByRole("button", { name: "Acknowledge alert" }).click();
      await expect(first).toContainText("Acknowledged");
      if (incident.who_must_act !== "GuardianHandled") {
        await expect(first).toContainText("Risk active");
        await expect(first.locator(".pf-protected")).toHaveCount(0);
      }
      await first.getByRole("button", { name: "Show amount" }).click();
    }
    await page.getByText("Trace and model evidence").click();
    await page.getByRole("button", { name: "Pause automation" }).click();
    await expect(page.locator(".pf-trace")).toContainText("1 position only");
    await expect(page.locator(".pf-trace")).toContainText("1 hour");
    await expect(page.locator(".pf-trace")).toContainText("Does not cancel sent transactions");
    await expect(page.getByRole("status")).toContainText("04:14 UTC");
    await audit(page);
  });

  test("Heartbeat announcements at each escalation " + option, async ({ page }) => {
    await page.setViewportSize(studioViewports[0]);
    await visit(page, "heartbeat", option, "dark");
    const status = page.getByRole("status");
    await expect(status).toBeEmpty();
    await expect(page.locator(".pf-heartbeat")).toContainText("Nominal");
    await expect(page.locator(".pf-age")).toContainText(/599 s.*600 s \(10 min\) threshold · 1 s left/);
    await expect(page.locator(".pf-observed")).toHaveCSS("font-size", "15px");
    await status.evaluate(node => {
      const observer = new MutationObserver(() => {
        if (node.textContent) node.dataset.emissions = String(Number(node.dataset.emissions ?? 0) + 1);
      });
      observer.observe(node, { childList: true, characterData: true, subtree: true });
    });
    for (const [label, severity, count] of [["600 s", "Degraded", "1"], ["86,400 s", "Critical blind spot", "2"]] as const) {
      const advance = page.getByRole("button", { name: label, exact: true });
      await advance.click();
      await expect(status).toContainText(severity);
      await expect(status).toContainText("Not being watched");
      await expect(page.locator(".pf-heartbeat h2").first()).toHaveText("Not being watched");
      await expect(page.locator(".pf-age")).toContainText(label);
      await expect(page.locator(".pf-age")).toContainText(count === "1" ? "10 minutes" : "24 hours");
      await expect(page.locator(".pf-heartbeat")).toBeInViewport({ ratio: 1 });
      if (count === "2" && option === "c") await expect(page.locator(".pf-incident")).toHaveCSS("border-top-width", "8px");
      await capture(page, "heartbeat-dark-" + option + "-" + count, false);
      await advance.click();
      await expect(status).toHaveAttribute("data-emissions", count);
    }
    await page.getByRole("button", { name: "Restore monitoring" }).click();
    await expect(status).toHaveAttribute("data-emissions", "2");
    await expect(status).toContainText("Critical blind spot");
    await expect(page.locator(".pf-heartbeat")).toContainText("verify a fresh heartbeat");
    await capture(page, "heartbeat-critical-" + option);
    await audit(page);
    await page.getByRole("button", { name: "Restart" }).click();
    await expect(status).toBeEmpty();
    await page.getByRole("button", { name: "600 s", exact: true }).click();
    await expect(status).toHaveAttribute("data-emissions", "3");
  });
}

for (const option of options) {
  test("Keyboard targets stay visible at 720 × 450 " + option, async ({ page }) => {
    await page.setViewportSize({ width: 720, height: 450 });
    for (const family of ["fleet-ledger", "fleet-scatter"] as const) {
      await visit(page, family, option);
      await textSpacing(page);
      const row = page.getByRole("row", { selected: true });
      if (family === "fleet-scatter") await expect(row).toHaveAttribute("aria-rowindex", "518");
      await row.focus();
      // Keyboard events must go to the actual active element, even after a
      // previous page of rows unmounts. Locator.press would refocus the target.
      const sequence: [string, string][] = family === "fleet-ledger" ?
        [["End", "521"], ["ArrowUp", "520"], ["Home", "2"]] :
        [["Home", "2"], ["ArrowDown", "3"], ["End", "521"], ["ArrowUp", "520"]];
      for (const [key, index] of sequence) {
        await page.keyboard.press(key);
        await expect(row).toHaveAttribute("aria-rowindex", index);
        await visibleFocus(row);
        if (key === "End") {
          await capture(page, family + "-end-" + option, false);
          if (family === "fleet-ledger") {
            await page.waitForTimeout(800);
            await visibleFocus(row);
          }
        }
        if (family === "fleet-scatter") {
          const id = "pos-" + String(Number(index) - 1).padStart(3, "0");
          await expect(page.locator(".pf-pin text")).toHaveText(id);
          await expect(page.getByLabel("Selected point")).toContainText(id);
          await expect(page.getByRole("slider")).toHaveAttribute("aria-valuenow", String(Number(index) - 1));
        }
      }
      await assertZeroOverflowAndClipping(page, { width: 720 });
    }

    await visit(page, "fleet-toolbar", option);
    await textSpacing(page);
    const more = page.getByRole("button", { name: "Show more" });
    await more.focus();
    for (const count of [15, 25, 35, 45]) {
      await page.keyboard.press("Enter");
      await expect(page.locator(".pf-preview")).toHaveCount(count);
      await visibleFocus(count < 45 ? more : page.locator(".pf-preview").nth(35));
      if (count === 15) await capture(page, "toolbar-more-" + option, false);
    }
    await expect(more).toHaveCount(0);
    await assertZeroOverflowAndClipping(page, { width: 720 });
  });

  test("Claim exits, maturity and ancestor focus on phones " + option, async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 450 });
    await visit(page, "claim-tree", option, "dark");
    const tree = page.getByRole("treegrid");
    const selected = tree.getByRole("row", { selected: true });
    await expect(tree.getByRole("columnheader", { name: "Solo exit" })).toBeVisible();
    await expect(tree.getByRole("columnheader", { name: "Ownership" })).toHaveCount(1);
    await expect(selected.getByText("Owned")).toBeVisible();
    await expect(selected.getByText("42,418.40")).toBeVisible();
    await expect(selected.getByText("Matures in 27 days")).toBeVisible();
    await expect(page.locator(".pf-strip + .pf-exclusions")).toContainText("exclude all look-through");
    if (option === "b") {
      await expect(page.locator(".pf-indent i:last-child")).toHaveCount(3);
      await expect(page.locator(".pf-indent i").first()).toHaveCSS("border-bottom-style", "solid");
    }
    await selected.focus();
    await page.keyboard.press("Home");
    for (let depth = 1; depth < 4; depth++) await page.keyboard.press("ArrowRight");
    await expect(selected).toHaveAttribute("aria-level", "4");
    await page.keyboard.press("ArrowLeft");
    await page.keyboard.press("ArrowLeft");
    await expect(selected).toHaveAttribute("aria-level", "3");
    await expect(selected).toHaveAttribute("aria-expanded", "false");
    await visibleFocus(selected);
    await page.getByRole("button", { name: "Collapse all" }).press("Enter");
    await expect(selected).toHaveAttribute("aria-level", "1");
    await visibleFocus(selected);
    await expect(tree.locator('[tabindex="0"]')).toHaveCount(1);
    await page.keyboard.press("End");
    await page.getByRole("button", { name: "Expand all" }).press("Enter");
    await expect(tree.getByRole("row")).toHaveCount(6);
  });
}

test("Forced colors preserve the selected breadcrumb before and during focus", async ({ page }) => {
  await page.setViewportSize({ width: 720, height: 450 });
  await page.emulateMedia({ forcedColors: "active" });
  await visit(page, "claim-tree", "c");
  const path = page.getByRole("navigation", { name: "Selected branch" });
  const current = path.locator("[aria-current]");
  await expect(current).toHaveAccessibleName(/Pendle/);
  for (const focused of [false, true]) {
    if (focused) {
      await page.getByRole("row", { selected: true }).focus();
      await page.keyboard.press("Shift+Tab");
      await visibleFocus(current);
    }
    const colors = await current.evaluate(button => {
      const style = getComputedStyle(button);
      return [style.color, style.backgroundColor, style.forcedColorAdjust];
    });
    expect(colors[0]).not.toEqual(colors[1]);
    expect(colors[2]).toBe("none");
    await capture(page, focused ? "breadcrumb-forced-focus" : "breadcrumb-forced", false);
  }
  await page.keyboard.press("Enter");
  await visibleFocus(page.getByRole("row", { selected: true }));
  await audit(page);
});

for (const zoom of [false, true]) {
  test("Reflow and inspector controls with text spacing " + (zoom ? "200% CSS zoom" : "720 × 450"), async ({ page }) => {
    const viewport = zoom ? { width: 1440, height: 900 } : { width: 720, height: 450 };
    await page.setViewportSize(viewport);
    for (const [family, option] of [
      ["fleet-toolbar", "a"], ["fleet-ledger", "c"], ["claim-tree", "b"], ["fleet-scatter", "b"],
      ["return-microbar", "a"], ["sentinel-triage", "a"], ["heartbeat", "c"], ["position-inspector", "c"],
    ] as const) {
      await visit(page, family, option);
      await textSpacing(page, zoom);
      await assertZeroOverflowAndClipping(page, viewport);
      if (zoom) await capture(page, "zoom-" + family, false);
      if (family === "position-inspector") {
        const dialog = page.getByRole("dialog");
        const close = dialog.getByRole("button", { name: /Close/ });
        const source = dialog.getByText("Source and block");
        await expect(close).toBeInViewport({ ratio: 1 });
        await expect(source).toBeInViewport({ ratio: 1 });
        await source.press("Enter");
        await visibleFocus(source);
        await expect(close).toBeInViewport({ ratio: 1 });
        await expect(dialog.getByText(/54,218,400/)).toBeInViewport({ ratio: 1 });
      }
    }
  });
}

test("Inspect adjacent and named claims without closing the sheet", async ({ page }) => {
  await visit(page, "position-inspector", "c");
  const dialog = page.getByRole("dialog");
  const compare = dialog.getByRole("navigation", { name: "Compare claims" });
  await expect(compare.getByRole("button")).toHaveCount(5);
  await compare.getByRole("button", { name: /Aave/ }).click();
  await expect(dialog).toHaveAccessibleName(/Aave/);
  await expect(dialog.locator(".pf-exit")).toContainText("31,290.00");
  await expect(dialog.locator(".pf-ruler i")).toHaveCSS("border-left-style", "dashed");
  expect((await dialog.locator(".pf-ruler > span").boundingBox())!.width).toBeGreaterThan(160);
  await page.setViewportSize(studioViewports[0]);
  const previous = dialog.getByRole("button", { name: "Previous claim" });
  await previous.press("Enter");
  await visibleFocus(previous);
  await expect(dialog).toHaveAccessibleName(/Pendle/);
  await dialog.getByRole("button", { name: "Next claim" }).press("Enter");
  await expect(dialog).toHaveAccessibleName(/Aave/);
  await capture(page, "inspector-next-claim", false);
  await page.keyboard.press("Escape");
  await visibleFocus(page.getByRole("button", { name: /Aave/ }));
});

test("Mobile ledger shows measured risk and scatter keeps precise figures", async ({ page }) => {
  await page.setViewportSize(studioViewports[0]);
  await visit(page, "fleet-ledger", "c", "dark");
  const critical = page.getByRole("row", { selected: true });
  await expect(critical.getByText("310 bp / 250 cap")).toBeInViewport({ ratio: 1 });
  await expect(critical.locator(".pf-risk")).toContainText("critical");
  await expect(page.getByRole("grid")).not.toContainText("Within exit policy");
  await expect(critical.locator(".pf-risk-gap")).toHaveCSS("font-size", "13px");
  await visit(page, "fleet-scatter", "b", "dark");
  const slider = page.getByRole("slider");
  const groups = await slider.locator("[data-count]").evaluateAll(nodes => nodes.map(el => Number(el.getAttribute("data-count"))));
  expect(groups.length).toBeLessThan(150);
  const total = groups.reduce((a, b) => a + b, 0);
  await expect(page.locator(".pf-key")).toContainText("Nominal " + total);
  await expect(page.locator(".pf-map")).toContainText("Up to " + Math.max(...groups) + " per dot");
  await expect(slider.locator(".pf-pin text")).toHaveText("pos-517");
  await expect(slider).toHaveAttribute("aria-valuetext", /pos-517.*mark.*exit.*310 bp/);
  await expect(page.getByLabel("Selected point")).toContainText("138,380.087652 USDC");
  await slider.locator(".pf-pin text").click();
  await expect(slider).toHaveAttribute("aria-valuenow", "517");
  await slider.press("Home");
  await expect(slider.locator(".pf-pin text")).toHaveText("pos-001");
  await slider.press("End");
  await expect(slider.locator(".pf-pin text")).toHaveText("pos-520");
  await expect(page.getByLabel("Selected point")).toContainText("pos-520");
});

test("Heartbeat C withdraws nominal telemetry immediately on client disconnect at 599 s", async ({ page, context }) => {
  for (const viewport of studioViewports) {
    await page.setViewportSize(viewport);
    await visit(page, "heartbeat", "c");
    const panel = page.locator(".pf-heartbeat");
    await expect(panel).toHaveAttribute("data-elapsed", "599");
    await expect(panel).toContainText("Nominal");
    await page.waitForLoadState("networkidle");
    await context.setOffline(true);
    try {
      await expect(panel.getByRole("alert")).toHaveText("Client offline — telemetry unverified (last observation may be stale)");
      await expect(panel).not.toContainText("Nominal");
      await expect(panel.getByRole("alert")).toBeInViewport({ ratio: 1 });
    } finally {
      await context.setOffline(false);
    }
    await expect(panel).toContainText("Nominal");
    await expect(panel.getByRole("alert")).toHaveCount(0);
  }
  await page.addInitScript(() => Object.defineProperty(navigator, "onLine", { value: false }));
  await visit(page, "heartbeat", "c");
  await expect(page.getByRole("alert")).toContainText("Client offline");
  await audit(page);
});

test("Heartbeat C keeps the active threshold still and focused at 720 × 450", async ({ page }) => {
  await page.setViewportSize({ width: 720, height: 450 });
  await visit(page, "heartbeat", "c");
  for (const name of ["600 s", "86,400 s"]) {
    const button = page.getByRole("button", { name, exact: true });
    await button.focus();
    const before = (await button.boundingBox())!.y;
    await page.keyboard.press("Space");
    await expect(button).toHaveAttribute("aria-pressed", "true");
    await visibleFocus(button);
    expect((await button.boundingBox())!.y).toBe(before);
  }
});
