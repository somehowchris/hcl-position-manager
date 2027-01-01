import { expect, test, type Page } from "@playwright/test";
import { buildReviewLatestFixture, installFixtureRoutes } from "./fixtures/scenarios";

type ReviewHarness = Window & {
  events: EventTarget;
  reads: { signal?: AbortSignal | null; finish: (response: Response) => void }[];
};

test.beforeEach(async ({ page }) => {
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    const harness = window as unknown as ReviewHarness;
    class TestStream extends EventTarget {
      onopen?: () => void;
      constructor() {
        super();
        harness.events = this;
        queueMicrotask(() => this.onopen?.());
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: TestStream });
  });
  await page.goto("/");
  await expect(page.getByTestId("sign-execute-btn")).toBeEnabled();
  await page.evaluate(() => {
    const harness = window as unknown as ReviewHarness;
    harness.reads = [];
    const fetch = window.fetch;
    window.fetch = (input, init) => {
      if (input !== "/api/hpm/v1/review/latest") return fetch(input, init);
      // Allow a late completion even after cancellation to exercise the generation guard.
      return new Promise<Response>((finish) => harness.reads.push({ signal: init?.signal, finish }));
    };
  });
});

async function invalidate(page: Page, ...topics: string[]) {
  await page.evaluate((topics) => {
    const { events } = window as unknown as ReviewHarness;
    for (const topic of topics) events.dispatchEvent(new MessageEvent(topic, { data: "{}" }));
  }, topics);
}

async function aborted(page: Page) {
  return page.evaluate(() =>
    (window as unknown as ReviewHarness).reads.map((read) => read.signal?.aborted),
  );
}

async function settle(page: Page, index: number, kind: "clean" | "hazard" | "failure") {
  const body = kind === "failure" ? null : buildReviewLatestFixture(kind);
  await page.evaluate(async ({ index, body }) => {
    const { reads } = window as unknown as ReviewHarness;
    reads[index]!.finish(Response.json(body, { status: body ? 200 : 503 }));
    await new Promise(requestAnimationFrame);
    await new Promise(requestAnimationFrame);
  }, { index, body });
}

test("Review groups topics, cancels superseded reads and ignores late success", async ({ page }) => {
  await invalidate(page, "plan.created", "simulation.completed");
  await expect.poll(() => aborted(page)).toEqual([false]);
  await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
  await invalidate(page, "stream.resync_required");
  await expect.poll(() => aborted(page)).toEqual([true, false]);
  await settle(page, 1, "hazard");
  await expect(page.getByTestId("hazard-slab")).toBeVisible();
  await settle(page, 0, "clean");
  await expect(page.getByTestId("hazard-slab")).toBeVisible();
  await expect(page.getByTestId("sign-execute-btn")).toHaveCount(0);
});

test("Review handles fresh failure and cancels a retry on leaving", async ({ page }) => {
  await invalidate(page, "simulation.completed");
  await expect.poll(() => aborted(page)).toEqual([false]);
  await settle(page, 0, "failure");
  await page.getByTestId("retry-backend-btn").click();
  await expect.poll(() => aborted(page)).toEqual([false, false]);
  await page.getByRole("link", { name: "History", exact: true }).click();
  await expect(page).toHaveURL(/\/analytics\/history$/);
  await expect.poll(() => aborted(page)).toEqual([false, true]);
});
