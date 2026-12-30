import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import { ReviewContext, type Lock, type Option, type Review } from "../decision/Review";
import {
  Verdict,
  buildVerdictContours,
  getVerdictContours,
  isVerdictContoursInitialized,
} from "../decision/Verdict";
import { MAX_FIXED1_BYTES, decodeAscii, ensureByteCapacity, writeFixed1 } from "../fixed1";
import { Landscape, buildBrandArtPlates, getBrandArtPlates } from "../foundation/BrandArt";

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function referenceEngrave(): [string, string, string] {
  let seed = 8453;
  const random = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 4294967296);
  const plates: [string, string, string] = ["", "", ""];
  for (const radius of [58, 94, 112, 165, 200, 216, 274, 292, 352, 425, 448, 505, 584, 665, 710, 804]) {
    for (let i = 0; i < radius * 5; i++) {
      const t = random() * Math.PI * 2;
      const wave = Math.sin(5 * t + radius) + Math.sin(11 * t + radius * 0.1);
      const scatter = Math.pow(random(), 3) * (random() - 0.5);
      const r = radius + wave * 3 + scatter * (80 + radius * 0.1) + random() * 7;
      const x = 720 + r * Math.cos(t);
      const y = 110 + r * 0.141 * Math.sin(t) + scatter * 7;
      const size = random() + wave * 0.12 - Math.abs(scatter) - radius / 3200;
      const plate = size > 0.6 ? 2 : size > 0.2 ? 1 : 0;
      plates[plate] += `M${x.toFixed(1)} ${y.toFixed(1)}h.1`;
    }
  }
  return plates;
}

function referenceContourMarkup(): string {
  const nodes = Array.from({ length: 94 }, (_, index) => {
    const radius = 26 + index * 9;
    const d = Array.from({ length: 101 }, (_, i) => {
      const angle = (i * Math.PI) / 50;
      const ripple = Math.sin(9 * angle + index * 0.12) + Math.cos(5 * angle - index * 0.08);
      const r = radius + ripple * 7 + 2 * Math.sin(index * 1.7 + angle * 19);
      const x = 720 + r * Math.cos(angle);
      const y = 108 + r * Math.sin(angle) * 0.146 + ripple * 1.1;
      return (i === 0 ? "M" : "L") + x.toFixed(1) + " " + y.toFixed(1);
    }).join("");
    const strong = (index + Math.round(2 * Math.sin(index / 8))) % 9 < 4;
    return React.createElement("path", {
      key: index,
      d,
      strokeWidth: strong ? 1.5 : 0.8,
      strokeDasharray: strong ? ".15 2.8 .4 4 .2 1.9" : ".2 5 .1 7 .3 3",
      strokeDashoffset: index * 7,
    });
  });
  return renderToStaticMarkup(React.createElement("g", null, ...nodes));
}

function makeReview(overrides: Partial<Review> = {}): Review {
  return {
    option: "B",
    lock: null,
    execution: "0x1111222233334444555566667777888899990000",
    plan: "plan_studio_01",
    digest: "0xdeadbeef0000000000000000000000000000000000000000000000000039b4f2",
    block: 21_000_000,
    walletHash: "0xabcd1234",
    valuation: {
      onchain_mark_base: "10000000000",
      swap_realizable_base: "9950000000",
      inefficiency_gap_base: "50000000",
    },
    incomplete: false,
    advisory: false,
    warningCount: 0,
    spread: 50,
    threshold: 100,
    hazard: {
      spender: "0x0000000000000000000000000000000000000001",
      reason: "",
      diagnostic: "",
      loss: "0",
      bps: 0,
    },
    guards: [
      {
        label: "Minimum output",
        detail: "Verified on local REVM",
        operation: "swap",
        evidence: "exact",
        result: "Passed",
      },
    ],
    seconds: 120,
    deadline: 1_800_000_000_000,
    lifetime: 180,
    sealGap: 0,
    suffix: "39b4f2",
    setSuffix: () => {},
    matched: true,
    needsDigest: false,
    armed: true,
    arm: () => {},
    eligible: true,
    verifying: false,
    receipt: false,
    feedback: "",
    intent: () => {},
    ...overrides,
  };
}

function renderVerdictHtml(option: Option, incomplete = false, lock: Lock | null = null): string {
  return renderToStaticMarkup(
    React.createElement(
      PreferencesProvider,
      {
        initial: {
          scheme: "light",
          cvd: "off",
          contrast: "standard",
          density: "standard",
          locale: "en-US",
          baseCurrency: "USDC",
        },
        children: React.createElement(
          GlowProvider,
          null,
          React.createElement(
            ReviewContext.Provider,
            { value: makeReview({ option, incomplete, lock }) },
            React.createElement(Verdict),
          ),
        ),
      },
    ),
  );
}

test("Verdict defers 94-ring contour construction across module import and non-Horizon renders", () => {
  assert.equal(isVerdictContoursInitialized(), false);

  const htmlB = renderVerdictHtml("B");
  const htmlC = renderVerdictHtml("C");
  const htmlIncomplete = renderVerdictHtml("A", true);
  const htmlLocked = renderVerdictHtml("A", false, "Expired");

  assert.equal(htmlB.includes("d-horizon"), false);
  assert.equal(htmlC.includes("d-horizon"), false);
  assert.equal(htmlIncomplete.includes("d-horizon"), false);
  assert.equal(htmlLocked.includes("d-horizon"), false);
  assert.equal(isVerdictContoursInitialized(), false);
});

test("Verdict lazily builds and caches 94 contour paths with bit-exact SHA-256 parity on Option A render", () => {
  const htmlA = renderVerdictHtml("A");
  assert.equal(isVerdictContoursInitialized(), true);
  assert.ok(htmlA.includes("d-horizon"));

  const first = getVerdictContours();
  const second = getVerdictContours();
  assert.equal(first, second);
  assert.equal(first.length, 94);

  const actualGroup = renderToStaticMarkup(React.createElement("g", null, ...first));
  const expectedGroup = referenceContourMarkup();
  assert.equal(sha256Hex(actualGroup), sha256Hex(expectedGroup));
  assert.equal(actualGroup, expectedGroup);
});

test("BrandArt getBrandArtPlates memoizes across mounts with byte-exact SHA-256 parity", () => {
  const expected = referenceEngrave();
  const first = getBrandArtPlates();
  const second = getBrandArtPlates();

  assert.equal(first, second);
  assert.equal(first.length, 3);
  assert.equal(first[0].length + first[1].length + first[2].length, 435_895);
  assert.equal(sha256Hex(first.join("|")), sha256Hex(expected.join("|")));
  assert.deepEqual(first, expected);

  const mount1 = renderToStaticMarkup(React.createElement(Landscape, { option: "B" }))
    .replace(/id="[^"]*"/g, 'id="X"')
    .replace(/url\(#[^)]*\)/g, "url(#X)");
  const mount2 = renderToStaticMarkup(React.createElement(Landscape, { option: "B" }))
    .replace(/id="[^"]*"/g, 'id="X"')
    .replace(/url\(#[^)]*\)/g, "url(#X)");
  assert.equal(mount1, mount2);
  assert.ok(mount1.includes(expected[0]));
  assert.ok(mount1.includes(expected[1]));
  assert.ok(mount1.includes(expected[2]));
});

test("writeFixed1 and decodeAscii match Number.prototype.toFixed(1) across adversarial IEEE-754 boundaries", () => {
  const edgeCases = [
    0,
    -0,
    0.04,
    -0.04,
    0.049_999_999,
    -0.049_999_999,
    0.05,
    -0.05,
    0.15,
    -0.15,
    0.25,
    -0.25,
    0.35,
    -0.35,
    1.25,
    -1.25,
    2.55,
    -2.55,
    9.94,
    9.95,
    9.96,
    -9.95,
    99.94,
    99.95,
    99.96,
    -99.95,
    999.94,
    999.95,
    999.96,
    -999.95,
    9_999.94,
    9_999.95,
    9_999.96,
    -9_999.94,
    -9_999.95,
    -9_999.96,
    10_000,
    -10_000,
    123_456.78,
    -123_456.78,
    9.999_999_999_999_999e20,
    -9.999_999_999_999_999e20,
    1e21,
    -1e21,
    Number.MAX_VALUE,
    -Number.MAX_VALUE,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
  ];
  const scratch = new Uint8Array(MAX_FIXED1_BYTES);
  for (const value of edgeCases) {
    const written = writeFixed1(scratch, 0, value);
    assert.ok(written <= MAX_FIXED1_BYTES, `overflow for ${String(value)}: ${written}`);
    assert.equal(decodeAscii(scratch, written), value.toFixed(1), `mismatch for ${String(value)}`);
  }

  // Dense sweep across coordinate range including exact tenths and half-tenths.
  for (let k = -2_500; k <= 17_500; k++) {
    const value = k * 0.05;
    const written = writeFixed1(scratch, 0, value);
    assert.equal(decodeAscii(scratch, written), value.toFixed(1), `sweep mismatch at k=${k}`);
  }
});

test("ensureByteCapacity grows empty and small buffers without losing prefix bytes", () => {
  let buf = ensureByteCapacity(new Uint8Array(0), 0, 16);
  assert.ok(buf.length >= 16);
  buf[0] = 77;
  buf[1] = 49;
  const grown = ensureByteCapacity(buf, 2, buf.length);
  assert.ok(grown.length >= buf.length + 2);
  assert.equal(decodeAscii(grown, 2), "M1");
});

test("buildBrandArtPlates and buildVerdictContours are deterministic across repeated fresh builds", () => {
  const platesA = buildBrandArtPlates();
  const platesB = buildBrandArtPlates();
  assert.deepEqual(platesA, platesB);
  assert.equal(
    sha256Hex(platesA.join("|")),
    "5f4ded8cd8f79cd184fcbbd9cbbc2a4cbf8773ab5bd61770dbadcfae8eaad9a4",
  );

  const contoursA = renderToStaticMarkup(React.createElement("g", null, ...buildVerdictContours()));
  const contoursB = renderToStaticMarkup(React.createElement("g", null, ...buildVerdictContours()));
  assert.equal(contoursA, contoursB);
  assert.equal(contoursA, referenceContourMarkup());
  assert.equal(
    sha256Hex(contoursA),
    "b877a6823ef6923df270296ef429a0c1d72ecc9a133d6e627e9cc5146abe1fbb",
  );
});
