import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider, type PreferenceState } from "@/components/providers/PreferencesProvider";
import { GlowArbitrator, type GlowClaimKind } from "@/components/glacier/GlowProvider";
import {
  humanizeIdentifier,
  humanizeUint256Max,
  splitDecodedCall,
  UINT256_MAX_DECIMAL,
  UNLIMITED_UINT256_LABEL,
} from "@/lib/format/evm";
import {
  computeWaterfallGeometry,
  HairlineWaterfall,
  StepStrip,
  type StepItem,
} from "@/components/glacier/Surfaces";
import { GlyphSetProvider, StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import {
  AddressChip,
  Amount,
  ExitGap,
  SvgPatternsDefs,
} from "@/components/glacier/FinancialPrimitives";
import {
  filterPaletteCommands,
  groupPaletteCommands,
  orderPaletteCommands,
  type Destination,
  type PaletteCommand,
} from "@/components/studio/foundation/CommandPalette";
import {
  groupDiagnosticsByCode,
  sliceSourceLineWindow,
} from "@/components/studio/execution/Diagnostics";
import {
  findNearestOptionInSnapshot,
  findNearestOptionIndex,
  type OptionBoundsSnapshot,
} from "@/components/affectui/segmented-control-clean";
import { STATUS_GLYPH_META, type StatusGlyphState } from "@/lib/domain/glyphForState";

const LIGHT_PREFS: PreferenceState = {
  scheme: "light",
  cvd: "off",
  contrast: "standard",
  density: "standard",
  locale: "en-US",
  baseCurrency: "USDC",
};

const CVD_PLUS_PREFS: PreferenceState = {
  ...LIGHT_PREFS,
  cvd: "plus",
};

// ---------------------------------------------------------------------------
// 1. GlowArbitrator (GlowProvider.tsx)
// ---------------------------------------------------------------------------

const REFERENCE_GLOW_PRIORITY: Record<GlowClaimKind, number> = {
  "armed-sign": 4,
  "live-node": 3,
  "now-marker": 2,
  "active-selection": 1,
};

function referenceGlowWinner(claims: readonly { id: string; kind: GlowClaimKind }[]): string | null {
  if (claims.length === 0) return null;
  let best = claims[0]!;
  for (let i = 1; i < claims.length; i += 1) {
    const c = claims[i]!;
    if (REFERENCE_GLOW_PRIORITY[c.kind] > REFERENCE_GLOW_PRIORITY[best.kind]) {
      best = c;
    }
  }
  return best.id;
}

test("GlowArbitrator enforces strict 4-tier priority, FIFO tie-breaking, and O(1) parity across 2,000 claims", () => {
  const arb = new GlowArbitrator();
  assert.equal(arb.winnerId, null);

  assert.equal(arb.register("sel-1", "active-selection"), "sel-1");
  assert.equal(arb.register("sel-2", "active-selection"), "sel-1");
  assert.equal(arb.register("now-1", "now-marker"), "now-1");
  assert.equal(arb.register("live-1", "live-node"), "live-1");
  assert.equal(arb.register("live-2", "live-node"), "live-1");
  assert.equal(arb.register("sign-1", "armed-sign"), "sign-1");

  // Re-registering with the same kind preserves FIFO rank.
  assert.equal(arb.register("live-1", "live-node"), "sign-1");

  // Re-registering with a new kind moves the claimant to the new tier's tail.
  assert.equal(arb.register("sel-2", "armed-sign"), "sign-1");
  assert.equal(arb.unregister("sign-1"), "sel-2");
  assert.equal(arb.unregister("sel-2"), "live-1");
  assert.equal(arb.unregister("live-1"), "live-2");
  assert.equal(arb.unregister("live-2"), "now-1");
  assert.equal(arb.unregister("now-1"), "sel-1");
  assert.equal(arb.unregister("sel-1"), null);
  assert.equal(arb.unregister("missing"), null);

  // Stress parity against the naive array scan across 2,000 interleaved operations.
  const kinds: readonly GlowClaimKind[] = [
    "active-selection",
    "now-marker",
    "live-node",
    "armed-sign",
  ];
  let refClaims: { id: string; kind: GlowClaimKind }[] = [];
  const stressArb = new GlowArbitrator();

  for (let i = 0; i < 2000; i += 1) {
    const id = `node-${i % 400}`;
    const kind = kinds[(i * 7 + 3) % kinds.length]!;
    if (i % 5 === 4) {
      const got = stressArb.unregister(id);
      refClaims = refClaims.filter((c) => c.id !== id);
      assert.equal(got, referenceGlowWinner(refClaims));
    } else {
      const got = stressArb.register(id, kind);
      const existing = refClaims.find((c) => c.id === id);
      if (!existing) {
        refClaims = [...refClaims, { id, kind }];
      } else if (existing.kind !== kind) {
        refClaims = [...refClaims.filter((c) => c.id !== id), { id, kind }];
      }
      assert.equal(got, referenceGlowWinner(refClaims));
    }
  }
});

// ---------------------------------------------------------------------------
// 2. evm.ts (humanizeIdentifier, splitDecodedCall, humanizeUint256Max)
// ---------------------------------------------------------------------------

test("humanizeIdentifier preserves acronyms and respects bounded 512-entry FIFO cache", () => {
  assert.equal(humanizeIdentifier("clmm_narrow_tick_band"), "CLMM narrow tick band");
  assert.equal(humanizeIdentifier("onchain_weth"), "Onchain WETH");
  assert.equal(humanizeIdentifier("aave_v3_ltv_bps"), "Aave v3 LTV bps");
  assert.equal(humanizeIdentifier("camelCaseNavApy"), "Camel case NAV APY");
  assert.equal(humanizeIdentifier("   "), "   ");

  // Exercise cache eviction well past the 512-entry cap.
  for (let i = 0; i < 700; i += 1) {
    assert.equal(humanizeIdentifier(`custom_weth_metric_${i}`), `Custom WETH metric ${i}`);
  }
  assert.equal(humanizeIdentifier("clmm_narrow_tick_band"), "CLMM narrow tick band");
});

test("splitDecodedCall matches nested tuples, arrays, structs, quotes, apostrophes, and key separators", () => {
  assert.equal(splitDecodedCall("not_a_call"), null);
  assert.equal(splitDecodedCall("(leading_paren)"), null);
  assert.equal(splitDecodedCall("unclosed(a=1"), null);

  assert.deepEqual(splitDecodedCall("Vault.ping()"), {
    fn: "Vault.ping",
    args: [],
    trailing: "",
  });

  const complex =
    'Router.swap(recipient=0x1111111111111111111111111111111111111111, path=[USDC, WETH], memo="alice, bob(1)", note=owner\'s vault, tuple=(1, (2, 3)), cfg.fee : 500, rawArg) {value: 1 ETH}';
  assert.deepEqual(splitDecodedCall(complex), {
    fn: "Router.swap",
    args: [
      { key: "recipient", value: "0x1111111111111111111111111111111111111111" },
      { key: "path", value: "[USDC, WETH]" },
      { key: "memo", value: '"alice, bob(1)"' },
      { key: "note", value: "owner's vault" },
      { key: "tuple", value: "(1, (2, 3))" },
      { key: "cfg.fee", value: "500" },
      { key: null, value: "rawArg" },
    ],
    trailing: "{value: 1 ETH}",
  });

  const quotedComma = 'Registry.tag(label="a, b", single=\'c, d\', escaped="x\\"y,z")';
  assert.deepEqual(splitDecodedCall(quotedComma), {
    fn: "Registry.tag",
    args: [
      { key: "label", value: '"a, b"' },
      { key: "single", value: "'c, d'" },
      { key: "escaped", value: '"x\\"y,z"' },
    ],
    trailing: "",
  });
});

test("humanizeUint256Max fast-rejects plain strings and replaces every uint256.max spelling", () => {
  assert.equal(humanizeUint256Max("Approve 100.00 USDC to router"), "Approve 100.00 USDC to router");
  assert.equal(
    humanizeUint256Max("allowance=type(uint256).max"),
    `allowance=${UNLIMITED_UINT256_LABEL}`,
  );
  assert.equal(
    humanizeUint256Max("allowance=2^256 - 1 and 2**256-1"),
    `allowance=${UNLIMITED_UINT256_LABEL} and ${UNLIMITED_UINT256_LABEL}`,
  );
  assert.equal(
    humanizeUint256Max(`hex=0x${"F".repeat(64)}`),
    `hex=${UNLIMITED_UINT256_LABEL}`,
  );
  assert.equal(
    humanizeUint256Max(`dec=${UINT256_MAX_DECIMAL}`),
    `dec=${UNLIMITED_UINT256_LABEL}`,
  );
  const nonMax78 = `1${"0".repeat(77)}`;
  assert.equal(humanizeUint256Max(nonMax78), nonMax78);
});

// ---------------------------------------------------------------------------
// 3. Surfaces.tsx (computeWaterfallGeometry + 150k-step no-stack-overflow + SSR)
// ---------------------------------------------------------------------------

function referenceWaterfallGeometry(steps: readonly { readonly delta: number }[]) {
  let running = 0;
  const spans = steps.map((step) => {
    const from = running;
    const to = running + step.delta;
    running = to;
    return { from, to };
  });
  const points = [0, ...spans.flatMap((s) => [s.from, s.to])];
  const lo = Math.min(...points);
  const hi = Math.max(...points);
  const isDeductionCascade = hi <= 0 && lo < 0;
  const normLo = isDeductionCascade ? -hi : lo;
  const normHi = isDeductionCascade ? -lo : hi;
  const range = normHi - normLo > 0 ? normHi - normLo : 1;
  const zeroPct = ((0 - normLo) / range) * 100;
  return { spans, isDeductionCascade, normLo, range, zeroPct };
}

test("computeWaterfallGeometry matches reference math and handles 150,000 steps without RangeError", () => {
  const cases: readonly (readonly { delta: number }[])[] = [
    [],
    [{ delta: 0 }],
    [{ delta: 120 }, { delta: -45 }, { delta: 30 }, { delta: -15 }],
    [{ delta: -12.5 }, { delta: -3.25 }, { delta: -0.75 }],
    [{ delta: 50 }, { delta: -100 }, { delta: 25 }],
  ];

  for (const steps of cases) {
    const got = computeWaterfallGeometry(steps);
    const ref = referenceWaterfallGeometry(steps);
    assert.equal(got.isDeductionCascade, ref.isDeductionCascade);
    assert.equal(got.normLo, ref.normLo);
    assert.equal(got.range, ref.range);
    assert.equal(got.zeroPct, ref.zeroPct);
    assert.equal(got.totals.length, steps.length + 1);
    assert.equal(got.totals[0], 0);
    for (let i = 0; i < steps.length; i += 1) {
      assert.equal(got.totals[i], ref.spans[i]!.from);
      assert.equal(got.totals[i + 1], ref.spans[i]!.to);
    }
  }

  // NaN propagation parity.
  const nanGeom = computeWaterfallGeometry([{ delta: 10 }, { delta: Number.NaN }, { delta: 5 }]);
  assert.ok(Number.isNaN(nanGeom.normLo));
  assert.equal(nanGeom.range, 1);

  // 150,000 steps would throw `RangeError: Maximum call stack size exceeded` with `Math.min(...points)`.
  const hugeSteps = Array.from({ length: 150_000 }, (_, i) => ({
    delta: i % 3 === 0 ? -2.5 : 1.5,
  }));
  const hugeGeom = computeWaterfallGeometry(hugeSteps);
  assert.equal(hugeGeom.totals.length, 150_001);
  assert.equal(hugeGeom.isDeductionCascade, false);
  assert.ok(hugeGeom.range > 0);
});

// ---------------------------------------------------------------------------
// 4 & 5. StatusGlyph, FinancialPrimitives, Surfaces SSR exactness
// ---------------------------------------------------------------------------

test("StatusGlyph decorative fast-path works standalone and matches PreferencesProvider output", () => {
  const allStates = Object.keys(STATUS_GLYPH_META) as StatusGlyphState[];
  assert.equal(allStates.length, 16);

  for (const state of allStates) {
    // Explicit size + decorative renders identically without needing PreferencesProvider.
    const standaloneHtml = renderToStaticMarkup(
      <StatusGlyph state={state} size={14} decorative className="me-1" />,
    );
    const wrappedHtml = renderToStaticMarkup(
      <PreferencesProvider initial={CVD_PLUS_PREFS}>
        <StatusGlyph state={state} size={14} decorative className="me-1" />
      </PreferencesProvider>,
    );
    assert.equal(standaloneHtml, wrappedHtml);
    assert.ok(standaloneHtml.includes(`data-state="${state}"`));
    assert.ok(standaloneHtml.includes('aria-hidden="true"'));
    assert.equal(standaloneHtml.includes('role="img"'), false);
    assert.equal(standaloneHtml.includes("aria-label="), false);
  }

  // Omitting size still respects CVD+ 16 -> 20 enlargement even when decorative=true.
  const cvdDecorative = renderToStaticMarkup(
    <PreferencesProvider initial={CVD_PLUS_PREFS}>
      <GlyphSetProvider variant="filled">
        <StatusGlyph state="live" decorative />
      </GlyphSetProvider>
    </PreferencesProvider>,
  );
  assert.ok(cvdDecorative.includes('width="20"'));
  assert.ok(cvdDecorative.includes('height="20"'));
  assert.ok(cvdDecorative.includes('data-glyph-variant="filled"'));
  assert.ok(cvdDecorative.includes('aria-hidden="true"'));

  // Non-decorative renders accessible role="img" + aria-label.
  const semanticHtml = renderToStaticMarkup(
    <PreferencesProvider initial={LIGHT_PREFS}>
      <StatusGlyph state="critical" />
    </PreferencesProvider>,
  );
  assert.ok(semanticHtml.includes('role="img"'));
  assert.ok(semanticHtml.includes("aria-label="));
  assert.equal(semanticHtml.includes('aria-hidden="true"'), false);
});

test("FinancialPrimitives & Surfaces render exact plain/provenance Amount, ExitGap, SvgPatternsDefs, StepStrip, and HairlineWaterfall SSR", () => {
  const steps: StepItem[] = [
    { id: "s1", label: "Parse", state: "succeeded" },
    { id: "s2", label: "Simulate", state: "live" },
    { id: "s3", label: "Sign", state: "not-started" },
  ];
  const html = renderToStaticMarkup(
    <PreferencesProvider initial={LIGHT_PREFS}>
      <div>
        <Amount value="1234.56" denom="USDC" signed data-testid="plain-amt" />
        <Amount
          value="99.5"
          denom="USDC"
          provenance={{ source: "RPC", block: "123", method: "quote", freshness: "1s" }}
          data-testid="prov-amt"
        />
        <Amount value={null} outcome="unpriced" />
        <Amount value="10" outcome="incomplete" />
        <Amount value="10" outcome="locked" />
        <AddressChip address="0x1111111111111111111111111111111111111111" />
        <ExitGap bps={42} />
        <ExitGap bps={null} />
        <svg>
          <SvgPatternsDefs idPrefix="test" />
        </svg>
        <StatusBadge state="caution" label="Check" tone="saffron" />
        <StepStrip steps={steps} />
        <HairlineWaterfall
          openLabel="Open"
          openValue="100"
          steps={[
            { id: "w1", label: "Gas", delta: -4, value: "-4" },
            { id: "w2", label: "Yield", delta: 12, value: "+12" },
          ]}
          closeLabel="Close"
          closeValue="108"
        />
      </div>
    </PreferencesProvider>,
  );

  // PlainAmount renders a <span> wrapper, ProvenanceAmount renders a <button> trigger.
  assert.ok(html.includes('<span data-testid="plain-amt" class="inline-flex items-baseline">'));
  assert.ok(html.includes('<button type="button" data-testid="prov-amt" aria-expanded="false"'));
  assert.ok(html.includes('id="test-firn"'));
  assert.ok(html.includes('id="test-critical"'));
  assert.ok(html.includes('aria-current="step"'));
  assert.ok(html.includes('data-slot="hairline-waterfall"'));
});

// ---------------------------------------------------------------------------
// 6. CommandPalette.tsx (ordering, filtering, grouping)
// ---------------------------------------------------------------------------

test("CommandPalette ordering, filtering, and grouping match reference semantics across options A/B/C", () => {
  const sample: PaletteCommand[] = [
    { label: "Open Fleet", destination: "Fleet", group: "Destinations", shortcut: "1" },
    { label: "Open Strata", destination: "Strata", group: "Destinations", shortcut: "2" },
    { label: "Open History", destination: "History", group: "Destinations", shortcut: "3" },
    { label: "Open Review", destination: "Review", group: "Destinations", shortcut: "6" },
    { label: "Check export lock", destination: "Review", group: "Plan actions", shortcut: "7", detail: "export" },
    { label: "Inspect exit costs", destination: "Review", group: "Plan actions", shortcut: "8", detail: "costs" },
  ];
  const recent: Destination[] = ["Review", "History"];
  const recentRankMap = new Map<Destination, number>(recent.map((d, i) => [d, i]));

  // Option A preserves order.
  assert.deepEqual(
    orderPaletteCommands(sample, "A", recentRankMap).map((c) => c.label),
    sample.map((c) => c.label),
  );

  // Option B hoists recent destinations (excluding `detail` items) in recency order.
  const orderedB = orderPaletteCommands(sample, "B", recentRankMap);
  assert.deepEqual(
    orderedB.map((c) => c.label),
    [
      "Open Review",
      "Open History",
      "Open Fleet",
      "Open Strata",
      "Check export lock",
      "Inspect exit costs",
    ],
  );

  // Option C reverses.
  assert.deepEqual(
    orderPaletteCommands(sample, "C", recentRankMap).map((c) => c.label),
    [...sample].reverse().map((c) => c.label),
  );

  // Filtering is trimmed and case-insensitive.
  const filtered = filterPaletteCommands(orderedB, "  rEvIeW  ");
  assert.deepEqual(
    filtered.map((c) => c.label),
    ["Open Review"],
  );

  // Grouping preserves first-seen group order, flat indices, and `isRecent` flag.
  const grouped = groupPaletteCommands(orderedB, recentRankMap);
  assert.deepEqual(
    grouped.map((g) => g.group),
    ["Destinations", "Plan actions"],
  );
  const flatIndices = grouped.flatMap((g) => g.entries.map((e) => e.index));
  assert.deepEqual(flatIndices, [0, 1, 2, 3, 4, 5]);
  assert.equal(grouped[0]!.entries[0]!.isRecent, true);
  assert.equal(grouped[0]!.entries[2]!.isRecent, false);
  // Plan actions with `detail` are never flagged as recent.
  assert.equal(grouped[1]!.entries[0]!.isRecent, false);
});

// ---------------------------------------------------------------------------
// 7. Diagnostics.tsx (sliceSourceLineWindow + groupDiagnosticsByCode)
// ---------------------------------------------------------------------------

test("sliceSourceLineWindow is byte-identical to source.split('\\n').slice(a, b).join('\\n') across edge cases and 20k lines", () => {
  const sources = [
    "",
    "single line without newline",
    "single line with newline\n",
    "a\nb\nc\nd\ne",
    "a\r\nb\r\nc\r\n",
    "\n\n\n",
  ];
  const ranges: readonly (readonly [number, number])[] = [
    [0, 0],
    [0, 1],
    [0, 3],
    [1, 3],
    [2, 5],
    [4, 10],
    [10, 12],
    [3, 1],
    [-2, 2],
    [0, -1],
  ];

  for (const src of sources) {
    for (const [start, end] of ranges) {
      const expected = src.split("\n").slice(start, end).join("\n");
      assert.equal(
        sliceSourceLineWindow(src, start, end),
        expected,
        `mismatch for src=${JSON.stringify(src)} [${start}, ${end})`,
      );
    }
  }

  // 20,000-line stress parity check.
  const big = Array.from({ length: 20_000 }, (_, i) => `line_${i} = ${i * 2}`).join("\n");
  assert.equal(
    sliceSourceLineWindow(big, 15_432, 15_435),
    "line_15432 = 30864\nline_15433 = 30866\nline_15434 = 30868",
  );
  assert.equal(sliceSourceLineWindow(big, 19_998, 20_010), "line_19998 = 39996\nline_19999 = 39998");
});

test("groupDiagnosticsByCode preserves first-seen code order and per-code item order", () => {
  assert.deepEqual(groupDiagnosticsByCode([]), []);
  const items = [
    { code: "E3013", id: 1 },
    { code: "E3023", id: 2 },
    { code: "E3013", id: 3 },
    { code: "W1001", id: 4 },
    { code: "E3023", id: 5 },
  ];
  assert.deepEqual(groupDiagnosticsByCode(items), [
    ["E3013", [{ code: "E3013", id: 1 }, { code: "E3013", id: 3 }]],
    ["E3023", [{ code: "E3023", id: 2 }, { code: "E3023", id: 5 }]],
    ["W1001", [{ code: "W1001", id: 4 }]],
  ]);
});

// ---------------------------------------------------------------------------
// 8. segmented-control-clean.tsx (findNearestOptionIndex)
// ---------------------------------------------------------------------------

function referenceNearestOption(bounds: Float64Array, count: number, clientX: number): number {
  let best = -1;
  let bestDist = Infinity;
  for (let i = 0; i < count; i += 1) {
    const left = bounds[i * 2]!;
    const right = bounds[i * 2 + 1]!;
    const d = clientX < left ? left - clientX : clientX > right ? clientX - right : 0;
    if (d < bestDist) {
      bestDist = d;
      best = i;
    }
  }
  return best;
}

test("findNearestOptionIndex matches linear scan across 201 X-coordinates for LTR, RTL, ties, and edge counts", () => {
  assert.equal(findNearestOptionIndex(new Float64Array(0), 0, 50), -1);
  assert.equal(findNearestOptionIndex(new Float64Array([10, 60]), 1, 999), 0);

  // LTR with gaps (including exact midpoints at 64, 144, 214, 264).
  const ltr = new Float64Array([
    10, 60,
    68, 140,
    148, 210,
    218, 260,
    268, 320,
  ]);
  for (let i = 0; i < 201; i += 1) {
    const x = -50 + i * 2;
    assert.equal(
      findNearestOptionIndex(ltr, 5, x),
      referenceNearestOption(ltr, 5, x),
      `LTR mismatch at x=${x}`,
    );
  }

  // Tightly adjacent LTR (zero gap, shared edges).
  const tight = new Float64Array([0, 50, 50, 100, 100, 150, 150, 200]);
  for (let x = -10; x <= 210; x += 5) {
    assert.equal(findNearestOptionIndex(tight, 4, x), referenceNearestOption(tight, 4, x));
  }

  // RTL descending layout.
  const rtl = new Float64Array([
    268, 320,
    218, 260,
    148, 210,
    68, 140,
    10, 60,
  ]);
  for (let i = 0; i < 201; i += 1) {
    const x = -50 + i * 2;
    assert.equal(
      findNearestOptionIndex(rtl, 5, x),
      referenceNearestOption(rtl, 5, x),
      `RTL mismatch at x=${x}`,
    );
  }
});

test("findNearestOptionInSnapshot tracks horizontal overflow scrollLeft and windowScrollX displacement during drag", () => {
  // Initial viewport rects at scrollLeft = 0, windowScrollX = 0 (5 overflowing segments).
  const initialBounds = new Float64Array([
    10, 90,
    98, 178,
    186, 266,
    274, 354,
    362, 442,
  ]);
  const snapshot: OptionBoundsSnapshot = {
    bounds: initialBounds,
    count: 5,
    scrollLeft: 0,
    windowScrollX: 0,
    isLtr: true,
  };

  // Simulate reveal() scrolling scroller.scrollLeft from 0 -> 120 (and also backward from 120 -> 40)
  // plus window horizontal scroll displacement: live viewport bounds shift left by -(dScroll + dWin).
  for (const [scrollLeft, windowScrollX] of [
    [0, 0],
    [40, 0],
    [120, 0],
    [220, 0],
    [120, 30],
    [0, 60],
  ] as const) {
    const shift = scrollLeft + windowScrollX;
    const liveViewportBounds = new Float64Array(initialBounds.length);
    for (let i = 0; i < initialBounds.length; i += 1) {
      liveViewportBounds[i] = initialBounds[i]! - shift;
    }
    for (let i = 0; i < 201; i += 1) {
      const clientX = -50 + i * 2;
      const got = findNearestOptionInSnapshot(snapshot, clientX, scrollLeft, windowScrollX);
      const expected = referenceNearestOption(liveViewportBounds, 5, clientX);
      assert.equal(
        got,
        expected,
        `scroll mismatch at scrollLeft=${scrollLeft} windowScrollX=${windowScrollX} clientX=${clientX}`,
      );
    }
  }

  // Concrete regression scenario: at scrollLeft=120, clientX=200 sits over option 3 ([154, 234]),
  // NOT option 2 (which occupied [186, 266] before reveal() scrolled).
  assert.equal(findNearestOptionInSnapshot(snapshot, 200, 120, 0), 3);
  // Scrolling back left from a non-zero start snapshot (scrollLeft 120 -> 20) translates cleanly too.
  const midDragSnapshot: OptionBoundsSnapshot = {
    bounds: new Float64Array([-110, -30, -22, 58, 66, 146, 154, 234, 242, 322]),
    count: 5,
    scrollLeft: 120,
    windowScrollX: 0,
    isLtr: true,
  };
  assert.equal(findNearestOptionInSnapshot(midDragSnapshot, 200, 20, 0), 2);
});
