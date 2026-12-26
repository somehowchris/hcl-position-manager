import assert from "node:assert/strict";
import test from "node:test";
import { classifyZoomTier, formatViewportTransform } from "./useRailViewport";

test("formatViewportTransform emits GPU-composited translate3d + scale transform", () => {
  assert.equal(
    formatViewportTransform({ x: 16, y: 12, zoom: 1 }),
    "translate3d(16.00px, 12.00px, 0) scale(1.0000)",
  );
  assert.equal(
    formatViewportTransform({ x: -124.5, y: 8.25, zoom: 0.45 }),
    "translate3d(-124.50px, 8.25px, 0) scale(0.4500)",
  );
});

test("classifyZoomTier preserves metro/compact/full semantic thresholds", () => {
  assert.equal(classifyZoomTier(0.45), "metro");
  assert.equal(classifyZoomTier(0.5), "compact");
  assert.equal(classifyZoomTier(0.89), "compact");
  assert.equal(classifyZoomTier(0.9), "full");
  assert.equal(classifyZoomTier(2.0), "full");
});
