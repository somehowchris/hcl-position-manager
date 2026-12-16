import { expect, test, type Page } from "@playwright/test";
import {
  assertSingleGlowClaimant, assertTabularAlignment, assertZeroExternalTraffic, assertZeroOverflowAndClipping,
  captureStudioMatrix, isolateStudio, runStrictAxeAudit, studioViewports,
} from "../shared/auditHelpers";
import { sentinelTriage } from "../../../../stories/studio/shared/studioFixtures";

const out = "/tmp/studio-screenshots/w5-portfolio";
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

async function visit(page: Page, family: Family, option: Option, scheme = "light") {
  await page.goto("/iframe.html?id=" + story(family, option) + "&viewMode=story&globals=scheme:" + scheme);
  await expect(page.locator(".studio-canvas main")).toBeVisible();
  await page.evaluate(async () => { await document.fonts.ready; });
}

async function audit(page: Page) {
  await assertZeroOverflowAndClipping(page, page.viewportSize()!);
  await assertSingleGlowClaimant(page);
  await runStrictAxeAudit(page);
}

async function capture(page: Page, name: string, fullPage = true) {
  await page.screenshot({ path: out + "/" + name + ".png", fullPage, animations: "disabled", caret: "hide", scale: "css" });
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
        await visit(page, family, option, viewport.width === 375 ? "dark" : "light");
        await capture(page, family + "-" + option + "-" + viewport.width);
        await audit(page);
        if (viewport.width === 375) {
          await page.setViewportSize({ width: 320, height: 568 });
          await assertZeroOverflowAndClipping(page, { width: 320 });
        }
      }
      await session.detach();
      expect(await captureStudioMatrix(page, story(family, option), out)).toHaveLength(16);
    });
  }
}

for (const option of options) {
  test("Fleet filters and partial coverage " + option, async ({ page }) => {
    await visit(page, "fleet-toolbar", option);
    const summary = page.locator(".pf-strip");
    const snapshot = await summary.innerText();
    await expect(summary).toContainText("517 / 520");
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
    await expect(selected).toHaveCSS("height", { a: "42px", b: "36px", c: "52px" }[option]);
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
    const x = box.x + box.width / 2, y = box.y + box.height / 2;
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
    const track = vault.getByRole("img");
    await expect(track).toHaveCSS("width", "120px");
    await expect(track).toHaveAccessibleName("Costs −2010 bp, Earned +1070 bp, Incentives +166 bp");
    await expect(vault).toContainText("+166 bp");
    await expect(track.locator("[data-part=incentive]")).toHaveCount(0);
    await expect(page.locator(".pf-return").filter({ hasText: "Staking" }).getByRole("img").locator("[data-part=cost]")).toHaveCount(0);
    await expect(page.locator(".pf-return").filter({ hasText: "Lending" }).getByRole("img").locator("[data-part=earned]")).toHaveCount(0);
    await page.getByRole("combobox").selectOption("167");
    const box = await track.locator("[data-part=incentive]").boundingBox();
    expect(box!.width).toBeGreaterThanOrEqual(2);
    await expect(track).toHaveAccessibleName(/\+167 bp/);
    await expect(page.getByRole("img").last().locator("i")).toHaveCount(0);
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
    await capture(page, "sentinel-dark-0314-" + option, false);
    for (const incident of Object.values(sentinelTriage)) {
      await page.getByLabel("Demo incident").selectOption(incident.who_must_act);
      await expect(first).toContainText(incident.outcome_label);
      await expect(first).toContainText(incident.at_risk_display);
      await expect(first.locator("article > *")).toHaveCount(4);
      const action = first.getByRole("button", { name: incident.action });
      await expect(action).toBeInViewport({ ratio: 1 });
      await expect(page.locator(".pf-trace")).not.toBeInViewport();
      await first.getByRole("button", { name: "Hide amount" }).click();
      await expect(first).toContainText("••••");
      const main = page.getByRole("main");
      expect(await main.innerHTML()).not.toMatch(/1,?560/);
      expect(await main.ariaSnapshot()).not.toMatch(/1,?560/);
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
    await visit(page, "heartbeat", option);
    const status = page.getByRole("status");
    await expect(status).toBeEmpty();
    await expect(page.locator(".pf-heartbeat")).toContainText("Nominal");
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
