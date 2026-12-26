import assert from "node:assert/strict";
import test from "node:test";
import { advanceClock } from "./certificate";

test("review transit and sleep consume lifetime even if either clock stalls", () => {
  const start = { wall: 10000, monotonic: 100 };
  assert.equal(advanceClock(100, start, { wall: 13100, monotonic: 3200 }), 103100);
  assert.equal(advanceClock(100, start, { wall: 9999, monotonic: 6100 }), 106000);
  assert.equal(advanceClock(100, start, { wall: 16000, monotonic: 100 }), 106000);
});
