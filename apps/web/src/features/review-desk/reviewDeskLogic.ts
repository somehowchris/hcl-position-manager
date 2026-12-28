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

const MAX_EIP55_CACHE = 16_384;
const EIP55_CACHE = new Map<string, string>();
const EMPTY_CHECKSUM_MAP: ReadonlyMap<string, string> = new Map();
const FULL_ADDR_RE = /0x[0-9a-fA-F]{40}\b/g;
const EXACT_FULL_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const TRUNCATED_ADDR_RE = /0x[0-9a-fA-F]{4}(?:…|\.\.\.)[0-9a-fA-F]{4}\b/g;

function cacheChecksumEntry(key: string, value: string): void {
  if (EIP55_CACHE.size >= MAX_EIP55_CACHE) {
    const oldest = EIP55_CACHE.keys().next().value;
    if (oldest !== undefined) EIP55_CACHE.delete(oldest);
  }
  EIP55_CACHE.set(key, value);
}

export function toChecksumAddressCached(addr: string): string {
  const direct = EIP55_CACHE.get(addr);
  if (direct !== undefined) return direct;
  const lower = addr.toLowerCase();
  const cached = EIP55_CACHE.get(lower);
  if (cached !== undefined) return cached;
  const checksum = toChecksumAddress(lower);
  cacheChecksumEntry(lower, checksum);
  if (checksum !== lower) {
    cacheChecksumEntry(checksum, checksum);
  }
  return checksum;
}

function truncatedKeyFromFull(addr: string): string {
  return `${addr.slice(0, 6).toLowerCase()}…${addr.slice(-4).toLowerCase()}`;
}

function collectTruncatedKeysFromText(text: string, out: Set<string>): void {
  if (!text || (!text.includes("…") && !text.includes("..."))) return;
  if (!text.includes("0x")) return;
  TRUNCATED_ADDR_RE.lastIndex = 0;
  let match: RegExpExecArray | null = TRUNCATED_ADDR_RE.exec(text);
  while (match !== null) {
    const raw = match[0];
    const key = `${raw.slice(0, 6).toLowerCase()}…${raw.slice(-4).toLowerCase()}`;
    out.add(key);
    match = TRUNCATED_ADDR_RE.exec(text);
  }
}

function buildFilteredChecksumMap(
  knownFullAddresses: readonly string[],
  neededKeys: ReadonlySet<string>,
): ReadonlyMap<string, string> {
  if (neededKeys.size === 0 || knownFullAddresses.length === 0) {
    return EMPTY_CHECKSUM_MAP;
  }
  const checksumMap = new Map<string, string>();
  let remaining = neededKeys.size;
  // Walk backwards to preserve exact last-address-wins semantics on key collisions
  // while exiting early as soon as every needed truncated key has been resolved.
  for (let i = knownFullAddresses.length - 1; i >= 0 && remaining > 0; i -= 1) {
    const addr = knownFullAddresses[i];
    if (!addr || addr.length !== 42) continue;
    const key = truncatedKeyFromFull(addr);
    if (!neededKeys.has(key) || checksumMap.has(key)) continue;
    if (!EXACT_FULL_ADDR_RE.test(addr)) continue;
    const c = toChecksumAddressCached(addr);
    checksumMap.set(key, `${c.slice(0, 6)}…${c.slice(-4)}`);
    remaining -= 1;
  }
  return checksumMap;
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

/**
 * Builds the truncated-address EIP-55 lookup map for an alert by hashing ONLY full addresses
 * whose `(prefix, suffix)` actually appears as a truncated address somewhere in the alert.
 * Avoids eager Keccak-256 over thousands of full addresses in large `stateDiff` payloads.
 */
export function buildTargetedAlertChecksumMap(alert: RiskAlertItem): ReadonlyMap<string, string> {
  const neededKeys = new Set<string>();
  collectTruncatedKeysFromText(alert.summary, neededKeys);
  if (alert.counterfactual) collectTruncatedKeysFromText(alert.counterfactual, neededKeys);
  if (alert.decodedCall) collectTruncatedKeysFromText(alert.decodedCall, neededKeys);
  if (alert.stateDiff) collectTruncatedKeysFromText(alert.stateDiff, neededKeys);
  for (let i = 0; i < alert.evidence.length; i += 1) {
    const ev = alert.evidence[i];
    if (ev) collectTruncatedKeysFromText(ev.value, neededKeys);
  }
  if (neededKeys.size === 0) {
    return EMPTY_CHECKSUM_MAP;
  }

  // Scan fields in reverse order of `collectAlertAddresses` to preserve exact last-wins semantics.
  const checksumMap = new Map<string, string>();
  let remaining = neededKeys.size;
  const resolveFieldBackwards = (field: string | undefined): void => {
    if (!field || remaining === 0 || !field.includes("0x")) return;
    const matches = field.match(FULL_ADDR_RE);
    if (!matches) return;
    for (let i = matches.length - 1; i >= 0 && remaining > 0; i -= 1) {
      const addr = matches[i]!;
      const key = truncatedKeyFromFull(addr);
      if (!neededKeys.has(key) || checksumMap.has(key)) continue;
      const c = toChecksumAddressCached(addr);
      checksumMap.set(key, `${c.slice(0, 6)}…${c.slice(-4)}`);
      remaining -= 1;
    }
  };

  for (let i = alert.evidence.length - 1; i >= 0 && remaining > 0; i -= 1) {
    resolveFieldBackwards(alert.evidence[i]?.value);
  }
  resolveFieldBackwards(alert.stateDiff);
  resolveFieldBackwards(alert.decodedCall);
  resolveFieldBackwards(alert.counterfactual);
  resolveFieldBackwards(alert.summary);

  return checksumMap;
}

export function normalizeAddressesEip55WithMap(
  text: string,
  checksumMap: ReadonlyMap<string, string>,
): string {
  if (!text.includes("0x") && !text.includes("0X")) return text;
  const withFull = text.replace(FULL_ADDR_RE, (m) => toChecksumAddressCached(m));
  if (
    (checksumMap.size === 0 && !withFull.includes("...")) ||
    (!withFull.includes("…") && !withFull.includes("..."))
  ) {
    return withFull;
  }
  return withFull.replace(TRUNCATED_ADDR_RE, (m) => {
    const normalized = m.replace("...", "…");
    return checksumMap.get(normalized.toLowerCase()) ?? normalized;
  });
}

/** Normalizes every full EVM address to canonical EIP-55 and aligns matching truncated forms. */
export function normalizeAddressesEip55(text: string, knownFullAddresses: readonly string[]): string {
  if (!text.includes("0x") && !text.includes("0X")) return text;
  const withFull = text.replace(FULL_ADDR_RE, (m) => toChecksumAddressCached(m));
  if (!withFull.includes("…") && !withFull.includes("...")) return withFull;
  const neededKeys = new Set<string>();
  collectTruncatedKeysFromText(withFull, neededKeys);
  if (neededKeys.size === 0) return withFull;
  const checksumMap = buildFilteredChecksumMap(knownFullAddresses, neededKeys);
  return withFull.replace(TRUNCATED_ADDR_RE, (m) => {
    const normalized = m.replace("...", "…");
    return checksumMap.get(normalized.toLowerCase()) ?? normalized;
  });
}

function appendFullAddresses(field: string | undefined, out: string[]): void {
  if (!field || !field.includes("0x")) return;
  FULL_ADDR_RE.lastIndex = 0;
  let match: RegExpExecArray | null = FULL_ADDR_RE.exec(field);
  while (match !== null) {
    out.push(match[0]);
    match = FULL_ADDR_RE.exec(field);
  }
}

export function collectAlertAddresses(alert: RiskAlertItem): string[] {
  const out: string[] = [];
  appendFullAddresses(alert.summary, out);
  appendFullAddresses(alert.counterfactual, out);
  appendFullAddresses(alert.decodedCall, out);
  appendFullAddresses(alert.stateDiff, out);
  for (let i = 0; i < alert.evidence.length; i += 1) {
    appendFullAddresses(alert.evidence[i]?.value, out);
  }
  return out;
}

export interface ParsedStateDiffLine {
  readonly id: string;
  readonly rawTerm: string;
  readonly rawDetail: string;
}

export function parseStateDiffLines(stateDiff: string, fallbackTermPrefix: string): ParsedStateDiffLine[] {
  const out: ParsedStateDiffLine[] = [];
  const len = stateDiff.length;
  let segStart = 0;
  let idx = 0;

  for (let i = 0; i <= len; i += 1) {
    if (i < len) {
      const code = stateDiff.charCodeAt(i);
      if (code !== 10 /* '\n' */ && code !== 59 /* ';' */) {
        continue;
      }
    }
    const line = stateDiff.slice(segStart, i).trim();
    segStart = i + 1;
    if (line.length === 0) continue;

    const bracketSep = line.lastIndexOf("]: ");
    const sep = bracketSep >= 0 ? bracketSep + 1 : line.indexOf(": ");
    if (sep > 0) {
      const rawTerm = line.slice(0, sep);
      let detailStart = sep + 1;
      if (line.charCodeAt(detailStart) === 58 /* ':' */) {
        detailStart += 1;
        while (detailStart < line.length && line.charCodeAt(detailStart) <= 32) {
          detailStart += 1;
        }
      }
      out.push({
        id: `diff-${idx}`,
        rawTerm,
        rawDetail: line.slice(detailStart),
      });
    } else {
      out.push({
        id: `diff-${idx}`,
        rawTerm: `${fallbackTermPrefix} ${idx + 1}`,
        rawDetail: line,
      });
    }
    idx += 1;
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
