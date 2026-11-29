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

function parseDecimalParts(raw: string): { readonly digits: bigint; readonly scale: number } | null {
  const s = raw.trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(s)) return null;
  const neg = s.startsWith("-");
  const unsigned = neg ? s.slice(1) : s;
  const dot = unsigned.indexOf(".");
  if (dot === -1) {
    const val = BigInt(unsigned);
    return { digits: neg ? -val : val, scale: 0 };
  }
  const intPart = unsigned.slice(0, dot);
  const fracPart = unsigned.slice(dot + 1);
  const val = BigInt(`${intPart}${fracPart}`);
  return { digits: neg ? -val : val, scale: fracPart.length };
}

/**
 * Policy-boundary upward/ceiling integer bps calculation matching `hpm-kernel/src/risk_guards.rs:105`:
 * `ceil((mark - exit) * 10_000 / mark) = (loss * 10_000n + mark - 1n) / mark`.
 * Uses exact BigInt decimal scaling so the UI NEVER understates exit friction near policy boundaries.
 */
export function computeCeilBpsFromDecimals(
  markStr: string | null | undefined,
  exitStr: string | null | undefined,
): number | null {
  if (!markStr || !exitStr) return null;
  const m = parseDecimalParts(markStr);
  const e = parseDecimalParts(exitStr);
  if (!m || !e) return null;
  const scale = Math.max(m.scale, e.scale);
  const markScaled = m.digits * 10n ** BigInt(scale - m.scale);
  const exitScaled = e.digits * 10n ** BigInt(scale - e.scale);
  if (markScaled <= 0n) return null;
  const loss = markScaled - exitScaled;
  if (loss <= 0n) return 0;
  return Number((loss * 10_000n + markScaled - 1n) / markScaled);
}
