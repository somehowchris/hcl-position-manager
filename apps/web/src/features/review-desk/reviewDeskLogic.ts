/**
 * Pure TypeScript clock-store, TTL phase, and EIP-55 address normalization helpers
 * for Review Desk (`/`). Zero React / Next.js dependencies for direct Node unit testing.
 */

import type { RiskAlertItem } from "@/lib/api/types";
import { toChecksumAddress } from "@/lib/evm/eip1559Hash";

export type TtlPhase = "fresh" | "expiring_soon" | "expired";

export function computeTtlPhase(nowUnixSecs: number, expiresAtUnixSecs: number | null): TtlPhase {
  if (expiresAtUnixSecs === null) return "fresh";
  const remaining = expiresAtUnixSecs - nowUnixSecs;
  if (remaining <= 0) return "expired";
  if (remaining <= 20) return "expiring_soon";
  return "fresh";
}

export interface ReviewClockStore {
  subscribe(listener: () => void): () => void;
  getSnapshot(): number;
  getServerSnapshot(): number;
  setNowUnixSecs(next: number): void;
}

export function createReviewClockStore(initialUnixSecs: number): ReviewClockStore {
  let current = initialUnixSecs;
  const listeners = new Set<() => void>();

  return {
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getSnapshot() {
      return current;
    },
    getServerSnapshot() {
      return initialUnixSecs;
    },
    setNowUnixSecs(next) {
      if (next === current) return;
      current = next;
      for (const listener of listeners) {
        listener();
      }
    },
  };
}

export const REVIEW_VIRTUALIZE_THRESHOLD = 60;

const MAX_EIP55_CACHE = 2048;
const EIP55_CACHE = new Map<string, string>();
const FULL_ADDR_RE = /0x[0-9a-fA-F]{40}\b/g;
const EXACT_FULL_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const TRUNCATED_ADDR_RE = /0x[0-9a-fA-F]{4}(?:…|\.\.\.)[0-9a-fA-F]{4}\b/g;

export function toChecksumAddressCached(addr: string): string {
  const lower = addr.toLowerCase();
  const cached = EIP55_CACHE.get(lower);
  if (cached !== undefined) return cached;
  if (EIP55_CACHE.size >= MAX_EIP55_CACHE) {
    const oldest = EIP55_CACHE.keys().next().value;
    if (oldest !== undefined) EIP55_CACHE.delete(oldest);
  }
  const checksum = toChecksumAddress(addr);
  EIP55_CACHE.set(lower, checksum);
  return checksum;
}

export function buildAlertChecksumMap(knownFullAddresses: readonly string[]): ReadonlyMap<string, string> {
  const checksumMap = new Map<string, string>();
  for (const addr of knownFullAddresses) {
    if (EXACT_FULL_ADDR_RE.test(addr)) {
      const c = toChecksumAddressCached(addr);
      const key = `${c.slice(0, 6).toLowerCase()}…${c.slice(-4).toLowerCase()}`;
      checksumMap.set(key, `${c.slice(0, 6)}…${c.slice(-4)}`);
    }
  }
  return checksumMap;
}

export function normalizeAddressesEip55WithMap(
  text: string,
  checksumMap: ReadonlyMap<string, string>,
): string {
  if (!text.includes("0x") && !text.includes("0X")) return text;
  const withFull = text.replace(FULL_ADDR_RE, (m) => toChecksumAddressCached(m));
  if (checksumMap.size === 0 && !withFull.includes("...")) return withFull;
  return withFull.replace(TRUNCATED_ADDR_RE, (m) => {
    const normalized = m.replace("...", "…");
    return checksumMap.get(normalized.toLowerCase()) ?? normalized;
  });
}

/** Normalizes every full EVM address to canonical EIP-55 and aligns matching truncated forms. */
export function normalizeAddressesEip55(text: string, knownFullAddresses: readonly string[]): string {
  return normalizeAddressesEip55WithMap(text, buildAlertChecksumMap(knownFullAddresses));
}

export function collectAlertAddresses(alert: RiskAlertItem): string[] {
  const pool = [
    alert.summary,
    alert.counterfactual ?? "",
    alert.decodedCall ?? "",
    alert.stateDiff ?? "",
    ...alert.evidence.map((e) => e.value),
  ].join(" ");
  return pool.match(FULL_ADDR_RE) ?? [];
}

export interface ParsedStateDiffLine {
  readonly id: string;
  readonly rawTerm: string;
  readonly rawDetail: string;
}

export function parseStateDiffLines(stateDiff: string, fallbackTermPrefix: string): ParsedStateDiffLine[] {
  const rawLines = stateDiff.split(/\n|;\s*/);
  const out: ParsedStateDiffLine[] = [];
  let idx = 0;
  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i]?.trim() ?? "";
    if (!line) continue;
    const bracketSep = line.lastIndexOf("]: ");
    const sep = bracketSep >= 0 ? bracketSep + 1 : line.indexOf(": ");
    const rawTerm = sep > 0 ? line.slice(0, sep) : `${fallbackTermPrefix} ${idx + 1}`;
    const rawDetail = sep > 0 ? line.slice(sep + 1).replace(/^:\s*/, "") : line;
    out.push({ id: `diff-${idx}`, rawTerm, rawDetail });
    idx++;
  }
  return out;
}

const VALID_DIGEST_INPUT_RE = /^[a-f0-9]{0,6}$/i;
const VALID_DIGEST_PASTE_RE = /^[a-f0-9]{1,6}$/i;

export function evaluateDigestEdit(
  rawValue: string,
  expectedSuffix: string,
): { readonly nextValue: string; readonly rejected: boolean; readonly matched: boolean } {
  const rejected = !VALID_DIGEST_INPUT_RE.test(rawValue);
  const nextValue = rejected ? "" : rawValue;
  const typed = nextValue.toLowerCase();
  const matched = expectedSuffix.length === 6 && typed === expectedSuffix;
  return { nextValue, rejected, matched };
}

export function isValidDigestPaste(rawPaste: string): boolean {
  return VALID_DIGEST_PASTE_RE.test(rawPaste);
}
