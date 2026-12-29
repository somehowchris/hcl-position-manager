/**
 * Single Source of Truth for Client Fallback Mandate Risk Thresholds (Fable P1-8).
 *
 * Shared across `adapters.ts`, `deriveVerdict.ts`, `ReviewDeskView.tsx`, `StrataView.tsx`,
 * and `LedgerWallView.tsx` so risk classifications, Gap Lens policy ticks, and copy never drift.
 */

export const RISK_THRESHOLDS = {
  /** Exit friction caution threshold (100 bps = 1.00%). */
  spreadCautionBps: 100,
  /** Exit friction elevated warning threshold (150 bps = 1.50%). */
  spreadElevatedBps: 150,
  /** Exit friction client default mandate cap / critical threshold (250 bps = 2.50%). */
  spreadCapBps: 250,
  /** Health factor caution threshold (1.50 = 15,000 bps). */
  healthCautionBps: 15_000,
  /** Health factor critical threshold (1.30 = 13,000 bps). */
  healthCriticalBps: 13_000,
  /** High-value Tier-2 confirmation threshold in base currency (USDC). */
  highValueBase: 100_000,
} as const;

const POW10_NUM = [
  1,
  10,
  100,
  1_000,
  10_000,
  100_000,
  1_000_000,
  10_000_000,
  100_000_000,
  1_000_000_000,
  10_000_000_000,
  100_000_000_000,
  1_000_000_000_000,
  10_000_000_000_000,
  100_000_000_000_000,
  1_000_000_000_000_000,
] as const;

const SAFE_SCALE_LIMIT = [
  9_007_199_254_740_991,
  900_719_925_474_099,
  90_071_992_547_409,
  9_007_199_254_740,
  900_719_925_474,
  90_071_992_547,
  9_007_199_254,
  900_719_925,
  90_071_992,
  9_007_199,
  900_719,
  90_071,
  9_007,
  900,
  90,
  9,
] as const;

const POW10_BIGINT: readonly bigint[] = Array.from({ length: 37 }, (_, i) => 10n ** BigInt(i));

function pow10BigInt(exp: number): bigint {
  return exp < POW10_BIGINT.length ? POW10_BIGINT[exp]! : 10n ** BigInt(exp);
}

// Synchronous scratch registers populated by `parseDecimalIntoRegisters` (zero heap allocations on fast path).
let pSafe = 0;
let pScale = 0;
let pNeg = false;
let pBig = 0n;

/**
 * Zero-regex char-code decimal parser preserving exact `/^-?\d+(?:\.\d+)?$/` and `trim()` semantics.
 * Returns `0` (invalid), `1` (exact safe non-negative integer magnitude in `pSafe`, sign in `pNeg`,
 * scale in `pScale`), or `2` (exact signed BigInt in `pBig`, scale in `pScale`).
 */
function parseDecimalIntoRegisters(raw: string): 0 | 1 | 2 {
  let s = raw;
  let end = s.length;
  if (end === 0) return 0;
  const c0 = s.charCodeAt(0);
  const cLast = s.charCodeAt(end - 1);
  if (c0 <= 0x20 || c0 >= 0x7f || cLast <= 0x20 || cLast >= 0x7f) {
    s = raw.trim();
    end = s.length;
    if (end === 0) return 0;
  }

  let i = 0;
  let neg = false;
  if (s.charCodeAt(0) === 45) {
    neg = true;
    i = 1;
    if (i === end) return 0;
  }

  let intDigits = 0;
  let sigDigits = 0;
  let lo = 0;
  let hi = 0;
  let loDigits = 0;
  let dotIdx = -1;

  for (; i < end; i += 1) {
    const ch = s.charCodeAt(i);
    if (ch >= 48 && ch <= 57) {
      const d = ch - 48;
      intDigits += 1;
      if (sigDigits > 0 || d !== 0) {
        sigDigits += 1;
        if (sigDigits <= 15) {
          lo = lo * 10 + d;
        } else if (sigDigits === 16) {
          hi = lo;
          lo = d;
          loDigits = 1;
        } else if (sigDigits <= 30) {
          lo = lo * 10 + d;
          loDigits += 1;
        }
      }
    } else if (ch === 46) {
      dotIdx = i;
      break;
    } else {
      return 0;
    }
  }
  if (intDigits === 0) return 0;

  let scale = 0;
  let fracEffEnd = end;
  if (dotIdx !== -1) {
    const fracStart = dotIdx + 1;
    if (fracStart === end) return 0;
    while (fracEffEnd > fracStart && s.charCodeAt(fracEffEnd - 1) === 48) {
      fracEffEnd -= 1;
    }
    if (fracEffEnd === fracStart + 1 && s.charCodeAt(fracStart) === 48) {
      fracEffEnd = fracStart;
    }
    for (let j = fracStart; j < fracEffEnd; j += 1) {
      const ch = s.charCodeAt(j);
      if (ch < 48 || ch > 57) return 0;
      const d = ch - 48;
      if (sigDigits > 0 || d !== 0) {
        sigDigits += 1;
        if (sigDigits <= 15) {
          lo = lo * 10 + d;
        } else if (sigDigits === 16) {
          hi = lo;
          lo = d;
          loDigits = 1;
        } else if (sigDigits <= 30) {
          lo = lo * 10 + d;
          loDigits += 1;
        }
      }
    }
    scale = fracEffEnd - fracStart;
  }

  if (sigDigits === 0) {
    pSafe = 0;
    pScale = 0;
    pNeg = false;
    return 1;
  }
  if (sigDigits <= 15) {
    pSafe = lo;
    pScale = scale;
    pNeg = neg;
    return 1;
  }
  if (sigDigits <= 30) {
    const mag = BigInt(hi) * POW10_BIGINT[loDigits]! + BigInt(lo);
    pBig = neg ? -mag : mag;
    pScale = scale;
    return 2;
  }

  const intStart = neg ? 1 : 0;
  const intEnd = dotIdx === -1 ? end : dotIdx;
  let mag: bigint;
  if (scale === 0) {
    mag = BigInt(s.slice(intStart, intEnd));
  } else {
    const intBig = BigInt(s.slice(intStart, intEnd));
    const fracBig = BigInt(s.slice(dotIdx + 1, fracEffEnd));
    mag = intBig === 0n ? fracBig : intBig * pow10BigInt(scale) + fracBig;
  }
  pBig = neg ? -mag : mag;
  pScale = scale;
  return 2;
}

/**
 * Policy-boundary upward/ceiling integer bps calculation matching `hpm-kernel/src/risk_guards.rs:105`:
 * `ceil((mark - exit) * 10_000 / mark) = (loss * 10_000n + mark - 1n) / mark`.
 * Uses exact IEEE-754 integer remainder fast path (`<= 2^53 - 1`, zero rounding error) with
 * exact BigInt decimal fallback so the UI NEVER understates exit friction near policy boundaries.
 */
export function computeCeilBpsFromDecimals(
  markStr: string | null | undefined,
  exitStr: string | null | undefined,
): number | null {
  if (!markStr || !exitStr) return null;
  const mKind = parseDecimalIntoRegisters(markStr);
  if (mKind === 0) return null;
  const mSafe = pSafe;
  const mScale = pScale;
  const mNeg = pNeg;
  const mBig = mKind === 2 ? pBig : 0n;
  if (mKind === 1 ? mNeg || mSafe === 0 : mBig <= 0n) return null;

  const eKind = parseDecimalIntoRegisters(exitStr);
  if (eKind === 0) return null;
  const eSafe = pSafe;
  const eScale = pScale;
  const eNeg = pNeg;
  const eBig = eKind === 2 ? pBig : 0n;

  if (mKind === 1 && eKind === 1) {
    const scale = mScale >= eScale ? mScale : eScale;
    const mShift = scale - mScale;
    const eShift = scale - eScale;
    if (
      mShift <= 15 &&
      eShift <= 15 &&
      mSafe <= SAFE_SCALE_LIMIT[mShift]! &&
      eSafe <= SAFE_SCALE_LIMIT[eShift]!
    ) {
      const markScaled = mSafe * POW10_NUM[mShift]!;
      const exitAbs = eSafe * POW10_NUM[eShift]!;
      if (!eNeg && exitAbs >= markScaled) return 0;
      if (markScaled <= 1_000_000_000_000_000 && (!eNeg || exitAbs <= 1_000_000_000_000_000)) {
        const loss = eNeg ? markScaled + exitAbs : markScaled - exitAbs;
        if (loss <= 800_000_000_000) {
          // Exact integer ceiling division: IEEE-754 `%` is exact for integers <= 2^53 - 1,
          // and `loss * 10_000 + markScaled - 1 <= 9e15 < Number.MAX_SAFE_INTEGER`.
          const num = loss * 10_000 + markScaled - 1;
          return (num - (num % markScaled)) / markScaled;
        }
      }
      const markBig = BigInt(markScaled);
      const lossBig = eNeg ? markBig + BigInt(exitAbs) : markBig - BigInt(exitAbs);
      return Number((lossBig * 10_000n + markBig - 1n) / markBig);
    }
  }

  const mDigits = mKind === 1 ? BigInt(mSafe) : mBig;
  const eDigits = eKind === 1 ? (eNeg ? -BigInt(eSafe) : BigInt(eSafe)) : eBig;
  const scale = mScale >= eScale ? mScale : eScale;
  const markScaled = scale === mScale ? mDigits : mDigits * pow10BigInt(scale - mScale);
  const exitScaled = scale === eScale ? eDigits : eDigits * pow10BigInt(scale - eScale);
  const loss = markScaled - exitScaled;
  if (loss <= 0n) return 0;
  return Number((loss * 10_000n + markScaled - 1n) / markScaled);
}
