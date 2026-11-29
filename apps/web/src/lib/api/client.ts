/**
 * Strictly Fail-Closed Typed HPM Backend API Client targeting `/api/hpm/v1/*` (SPEC-09 / SPEC-11).
 *
 * - ZERO production fixture fallbacks!
 * - Missing or unreachable `hpm-api` returns `{ ok: false, offline: true, status: 503 }`.
 * - Missing `passed` / `can_approve` booleans strictly default to `false` (fail-closed).
 */

import {
  normalizeAnalyzeResponse,
  normalizeLatestReviewResponse,
  normalizePortfolioResponse,
} from "@/lib/api/adapters";
import type {
  ApiResult,
  CostBasisMethod,
  DataSourceKind,
  HclDiagnosticItem,
  HistoricalAnalyticsPayload,
  LatestReviewPayload,
  PortfolioData,
  ProtocolModuleEntry,
} from "@/lib/api/types";

export interface CompileApiResult {
  readonly ok: boolean;
  readonly programId: string;
  readonly diagnostics: readonly HclDiagnosticItem[];
  readonly positionsCount: number;
  readonly actionsCount: number;
  readonly contractCallsCount: number;
  readonly summary: string;
}

export interface PlanApiResult {
  readonly planId: string;
  readonly waves: number;
  readonly bundles: number;
  readonly summary: string;
}

export interface SimulateApiResult {
  readonly passed: boolean;
  readonly planId: string;
  readonly executionId: string;
  readonly approvalDigest: string;
  readonly gasUsed: number;
  readonly spreadBps: number | null;
  readonly simulationMode: string;
  readonly summary: string;
}

function sourceFromResponse(res: Response, body?: Record<string, unknown>): DataSourceKind {
  if (res.headers.get("x-hpm-source") === "demo" || body?.source === "demo") {
    return "demo";
  }
  return "live";
}

async function parseErrorResult(res: Response): Promise<ApiResult<never>> {
  let code = res.status === 503 ? "HPM-API-OFFLINE" : `HTTP-${res.status}`;
  let title =
    res.status === 503 ? "Backend offline — nothing to sign" : `Request failed (${res.status})`;
  let detail = `Server returned HTTP ${res.status}.`;
  try {
    const json = (await res.json()) as Record<string, unknown>;
    if (typeof json.code === "string") code = json.code;
    if (typeof json.title === "string") title = json.title;
    if (typeof json.detail === "string") detail = json.detail;
  } catch {
    // Keep status fallback
  }
  return {
    ok: false,
    offline: res.status === 503 || code === "HPM-API-OFFLINE",
    status: res.status,
    code,
    title,
    detail,
  };
}

function networkOfflineResult(): ApiResult<never> {
  return {
    ok: false,
    offline: true,
    status: 503,
    code: "HPM-API-OFFLINE",
    title: "Backend offline — nothing to sign",
    detail: "Unable to reach /api/hpm proxy. Start hpm serve to simulate plans locally.",
  };
}

export async function fetchLatestReview(): Promise<ApiResult<LatestReviewPayload>> {
  try {
    const res = await fetch("/api/hpm/v1/review/latest", { cache: "no-store" });
    if (!res.ok) return parseErrorResult(res);
    const body = (await res.json()) as Record<string, unknown>;
    const source = sourceFromResponse(res, body);
    const data = normalizeLatestReviewResponse({ ...body, source });
    return { ok: true, source, data };
  } catch {
    return networkOfflineResult();
  }
}

export async function fetchPortfolioPositions(): Promise<ApiResult<PortfolioData>> {
  try {
    const res = await fetch("/api/hpm/v1/positions", { cache: "no-store" });
    if (!res.ok) return parseErrorResult(res);
    const body = (await res.json()) as Record<string, unknown>;
    const source = sourceFromResponse(res, body);
    const data = normalizePortfolioResponse(body);
    return { ok: true, source, data };
  } catch {
    return networkOfflineResult();
  }
}

interface RawProtocolModuleDto {
  readonly id: string;
  readonly kind: string;
  readonly path: string;
  readonly version: string;
  readonly sha256: string;
  readonly depends_on?: readonly string[];
  readonly dependsOn?: readonly string[];
  readonly protocols?: readonly string[];
  readonly import_snippet?: string;
}

export async function fetchProtocolCatalog(): Promise<
  ApiResult<readonly ProtocolModuleEntry[]>
> {
  try {
    const res = await fetch("/api/hpm/v1/protocols", { cache: "no-store" });
    if (!res.ok) return parseErrorResult(res);
    const body = (await res.json()) as {
      source?: string;
      modules?: readonly RawProtocolModuleDto[];
    };
    const source = sourceFromResponse(res, body as Record<string, unknown>);
    const list = Array.isArray(body.modules) ? body.modules : [];
    const mapped: ProtocolModuleEntry[] = list.map((m) => ({
      id: m.id,
      kind: m.kind === "archetype" || m.kind === "catalog" ? m.kind : "protocol",
      path: m.path,
      version: m.version,
      sha256: m.sha256,
      dependsOn: m.depends_on ?? m.dependsOn ?? [],
      protocols: m.protocols ?? [],
      importSnippet: m.import_snippet,
    }));
    return { ok: true, source, data: mapped };
  } catch {
    return networkOfflineResult();
  }
}

interface RawDiagnosticDto {
  readonly code?: string;
  readonly hpm_code?: string;
  readonly severity?: string;
  readonly message?: string;
  readonly help?: string | null;
  readonly line?: number;
  readonly col?: number;
  readonly primary_span?: {
    readonly start_line?: number | null;
    readonly start_col?: number | null;
    readonly start?: number;
    readonly end?: number;
  } | null;
}

export async function compileHclSource(hcl: string): Promise<ApiResult<CompileApiResult>> {
  try {
    const res = await fetch("/api/hpm/v1/compile", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: "strategy.hcl", source: hcl }),
    });
    if (!res.ok) return parseErrorResult(res);
    const data = (await res.json()) as {
      source?: string;
      success?: boolean;
      program_id?: string | null;
      positions?: readonly unknown[];
      actions?: readonly unknown[];
      contract_calls?: readonly unknown[];
      diagnostics?:
        | readonly RawDiagnosticDto[]
        | { readonly diagnostics?: readonly RawDiagnosticDto[] };
    };
    const source = sourceFromResponse(res, data as Record<string, unknown>);
    const rawDiag = data.diagnostics;
    const rawList: readonly RawDiagnosticDto[] = Array.isArray(rawDiag)
      ? rawDiag
      : rawDiag &&
          typeof rawDiag === "object" &&
          "diagnostics" in rawDiag &&
          Array.isArray(rawDiag.diagnostics)
        ? rawDiag.diagnostics
        : [];

    const diagnostics: HclDiagnosticItem[] = rawList.map((d, idx) => {
      const span = d.primary_span;
      const length =
        span && typeof span.end === "number" && typeof span.start === "number"
          ? Math.max(4, Math.min(48, span.end - span.start))
          : 12;
      return {
        id: `diag-${idx}`,
        code: d.hpm_code ?? d.code ?? "HPM-E0001",
        severity: d.severity === "warning" ? "warning" : "error",
        line: span?.start_line ?? d.line ?? 1,
        col: span?.start_col ?? d.col ?? 1,
        length,
        message: d.message ?? "Diagnostic reported by hpm-hcl",
        help: d.help ?? "Inspect HCL module reference and contract constraints.",
      };
    });

    // Fail-closed: require explicit success === true
    const ok = data.success === true;
    return {
      ok: true,
      source,
      data: {
        ok,
        programId: data.program_id ?? "—",
        diagnostics,
        positionsCount: Array.isArray(data.positions) ? data.positions.length : 0,
        actionsCount: Array.isArray(data.actions) ? data.actions.length : 0,
        contractCallsCount: Array.isArray(data.contract_calls) ? data.contract_calls.length : 0,
        summary: ok
          ? `Stage 1 compile passed cleanly (${diagnostics.length} diagnostics).`
          : `Stage 1 compile reported ${diagnostics.length} ${diagnostics.length === 1 ? "diagnostic" : "diagnostics"}.`,
      },
    };
  } catch {
    return networkOfflineResult();
  }
}

export async function planHclSource(hcl: string): Promise<ApiResult<PlanApiResult>> {
  try {
    const res = await fetch("/api/hpm/v1/plan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: "strategy.hcl", source: hcl }),
    });
    if (!res.ok) return parseErrorResult(res);
    const data = (await res.json()) as {
      source?: string;
      plan_id?: string;
      wave_count?: number;
      dag?: { readonly atomic_bundles?: readonly unknown[] };
    };
    const source = sourceFromResponse(res, data as Record<string, unknown>);
    const waves = typeof data.wave_count === "number" ? data.wave_count : 0;
    const bundles = data.dag?.atomic_bundles?.length ?? 0;
    const planId = data.plan_id ?? "—";
    return {
      ok: true,
      source,
      data: {
        planId,
        waves,
        bundles,
        summary: `Flow DAG planned across ${waves} ${waves === 1 ? "wave" : "waves"} and ${bundles} atomic ${bundles === 1 ? "bundle" : "bundles"}.`,
      },
    };
  } catch {
    return networkOfflineResult();
  }
}

export async function simulateHclSource(
  hcl: string,
  chain: "base" | "mainnet" = "base",
): Promise<ApiResult<SimulateApiResult>> {
  try {
    const res = await fetch("/api/hpm/v1/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: "strategy.hcl", source: hcl, chain }),
    });
    if (!res.ok) return parseErrorResult(res);
    const data = (await res.json()) as {
      source?: string;
      can_approve?: boolean;
      passed?: boolean;
      plan_id?: string;
      execution_id?: string;
      approval_digest?: string;
      simulation_mode?: string;
      report?: {
        readonly gas_breakdown?: { readonly tx_gas_used?: number };
      };
      dual_valuation?: { readonly inefficiency_gap_bps?: number | null };
    };
    const source = sourceFromResponse(res, data as Record<string, unknown>);
    // Strictly fail-closed: NEVER default passed to true!
    const passed = data.can_approve === true || data.passed === true;
    const gasUsed = data.report?.gas_breakdown?.tx_gas_used ?? 0;
    const spreadBps =
      typeof data.dual_valuation?.inefficiency_gap_bps === "number"
        ? data.dual_valuation.inefficiency_gap_bps
        : null;
    return {
      ok: true,
      source,
      data: {
        passed,
        planId: data.plan_id ?? "—",
        executionId: data.execution_id ?? "",
        approvalDigest: data.approval_digest ?? "",
        gasUsed,
        spreadBps,
        simulationMode: data.simulation_mode ?? "local_revm",
        summary: passed
          ? `Local REVM certification passed (${gasUsed.toLocaleString("en-US")} gas).`
          : "Local REVM simulation blocked or reverted — inspect Review Desk.",
      },
    };
  } catch {
    return networkOfflineResult();
  }
}

export interface VerifiedUnsignedExecution {
  /** Allowlist-sanitized unsigned EIP-1559 transactions (zero unverified passthrough keys). */
  readonly unsignedTransactions: readonly Record<string, unknown>[];
  /** Pretty-printed JSON of the canonical reconstructed allowlist-only payload. */
  readonly json: string;
  /** `ExecutionId` the backend explicitly echoed and bound (verified equal to the requested one). */
  readonly executionId: string;
  /** Approval digest the backend bound this payload to (verified equal to the requested one). */
  readonly approvalDigest: string;
  /** Finite certificate expiry echoed by the backend (verified equal to expected and unexpired). */
  readonly expiresAtUnixSecs: number;
}

const HEX_32_BYTES = /^0x[0-9a-f]{64}$/;
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HEX_BYTES = /^0x(?:[0-9a-fA-F]{2})*$/;
const DECIMAL_UINT = /^\d+$/;
const HEX_UINT = /^0x[0-9a-fA-F]+$/;
/** Any of these keys present on the envelope, verification, or tx (regardless of value) fails closed. */
const SIGNED_PAYLOAD_KEYS = [
  "signature",
  "raw_signed",
  "signed_tx",
  "signedTransaction",
  "raw_transaction",
  "rawTransaction",
] as const;
const SIGNATURE_COMPONENT_KEYS = ["r", "s", "v", "yParity", "y_parity"] as const;

function normalizeHex(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  return trimmed.startsWith("0x") ? trimmed : `0x${trimmed}`;
}

function parseFiniteSafeInt(v: unknown): number | null {
  if (typeof v === "number") {
    return Number.isSafeInteger(v) ? v : null;
  }
  if (typeof v === "string") {
    const t = v.trim();
    if (!DECIMAL_UINT.test(t)) return null;
    const n = Number(t);
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
}

/** Non-negative integer as a JSON number, base-10 string or `0x` hex string → bigint. */
function parseUint(v: unknown): bigint | null {
  if (typeof v === "number") {
    return Number.isSafeInteger(v) && v >= 0 ? BigInt(v) : null;
  }
  if (typeof v === "string") {
    const t = v.trim();
    if (DECIMAL_UINT.test(t) || HEX_UINT.test(t)) return BigInt(t);
  }
  return null;
}

function hasOwnKey(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined;
}

/**
 * Strictly rejects ANY forbidden signed-payload or signature-component key present on the object,
 * regardless of value (`null`, `0`, `"0x0"`, `false`, or `""` all fail closed!).
 */
function hasForbiddenSignedKey(obj: Record<string, unknown>): boolean {
  for (const key of SIGNED_PAYLOAD_KEYS) {
    if (hasOwnKey(obj, key)) return true;
  }
  for (const key of SIGNATURE_COMPONENT_KEYS) {
    if (hasOwnKey(obj, key)) return true;
  }
  return false;
}

/** Requires >= 1 present candidate (`!== undefined`, explicit `null` fails closed!) and unanimous 32-byte hex. */
function resolveConsistentHex32(candidates: readonly unknown[]): string | null {
  const present = candidates.filter((v) => v !== undefined);
  if (present.length === 0) return null;
  let resolved: string | null = null;
  for (const v of present) {
    if (typeof v !== "string") return null;
    const norm = normalizeHex(v);
    if (!HEX_32_BYTES.test(norm)) return null;
    if (resolved !== null && resolved !== norm) return null;
    resolved = norm;
  }
  return resolved;
}

/** Requires >= 1 present candidate (`!== undefined`, explicit `null` fails closed!) and unanimous finite safe int. */
function resolveConsistentSafeInt(candidates: readonly unknown[]): number | null {
  const present = candidates.filter((v) => v !== undefined);
  if (present.length === 0) return null;
  let resolved: number | null = null;
  for (const v of present) {
    const parsed = parseFiniteSafeInt(v);
    if (parsed === null) return null;
    if (resolved !== null && resolved !== parsed) return null;
    resolved = parsed;
  }
  return resolved;
}

/** Requires >= 1 present candidate (`!== undefined`, explicit `null` fails closed!) and unanimous uint. */
function resolveConsistentUint(candidates: readonly unknown[]): bigint | null {
  const present = candidates.filter((v) => v !== undefined);
  if (present.length === 0) return null;
  let resolved: bigint | null = null;
  for (const v of present) {
    const parsed = parseUint(v);
    if (parsed === null) return null;
    if (resolved !== null && resolved !== parsed) return null;
    resolved = parsed;
  }
  return resolved;
}

/** Requires >= 1 present candidate (`!== undefined`, explicit `null` fails closed!) and unanimous 0x hex bytes. */
function resolveConsistentHexBytes(candidates: readonly unknown[]): string | null {
  const present = candidates.filter((v) => v !== undefined);
  if (present.length === 0) return null;
  let resolved: string | null = null;
  for (const v of present) {
    if (typeof v !== "string") return null;
    const trimmed = v.trim();
    if (!HEX_BYTES.test(trimmed)) return null;
    const norm = trimmed.toLowerCase();
    if (resolved !== null && resolved !== norm) return null;
    resolved = norm;
  }
  return resolved;
}

/**
 * Strict unsigned EIP-1559 validation AND allowlist reconstruction (GPT-6.2-sol Round-5 `M6`):
 * - Rejects any disagreeing or explicit-`null` alias pair (`chain_id`/`chainId`, `value_wei`/`value`,
 *   `data_hex`/`data`/`input`, `gas_limit`/`gasLimit`/`gas`, `max_fee_per_gas_wei`/...,
 *   `max_priority_fee_per_gas_wei`/...).
 * - Rejects ANY signature/signed key (even `null`, `0`, `"0x0"`, `false`), explicit `null` on any
 *   optional field, or unexpected tx type (!= 2).
 * - Returns a brand-new sanitized object containing ONLY verified allowlisted EIP-1559 fields.
 */
function validateAndSanitizeUnsignedEip1559(
  tx: Record<string, unknown>,
): Record<string, unknown> | null {
  if (hasForbiddenSignedKey(tx)) return null;

  if (typeof tx.to !== "string" || !EVM_ADDRESS.test(tx.to)) return null;

  let verifiedFrom: string | undefined;
  if (hasOwnKey(tx, "from")) {
    if (typeof tx.from !== "string" || !EVM_ADDRESS.test(tx.from)) return null;
    verifiedFrom = tx.from;
  }

  if (hasOwnKey(tx, "type")) {
    const parsedType = parseUint(tx.type);
    if (parsedType !== 2n) return null;
  }

  const dataHex = resolveConsistentHexBytes([tx.data_hex, tx.data, tx.input]);
  if (dataHex === null) return null;

  const chainId = resolveConsistentUint([tx.chain_id, tx.chainId]);
  if (chainId === null || chainId <= 0n || chainId > BigInt(Number.MAX_SAFE_INTEGER)) return null;

  const nonce = resolveConsistentUint([tx.nonce]);
  if (nonce === null || nonce > BigInt(Number.MAX_SAFE_INTEGER)) return null;

  const valueWei = resolveConsistentUint([tx.value_wei, tx.value]);
  if (valueWei === null) return null;

  const gasLimit = resolveConsistentUint([tx.gas_limit, tx.gasLimit, tx.gas]);
  if (gasLimit === null || gasLimit <= 0n) return null;

  const maxFee = resolveConsistentUint([
    tx.max_fee_per_gas_wei,
    tx.maxFeePerGasWei,
    tx.max_fee_per_gas,
    tx.maxFeePerGas,
  ]);
  const maxPriority = resolveConsistentUint([
    tx.max_priority_fee_per_gas_wei,
    tx.maxPriorityFeePerGasWei,
    tx.max_priority_fee_per_gas,
    tx.maxPriorityFeePerGas,
  ]);
  if (maxFee === null || maxPriority === null || maxPriority > maxFee) return null;

  const sanitized: Record<string, unknown> = {
    type: 2,
    chain_id: Number(chainId),
    nonce: Number(nonce),
    to: tx.to,
    value_wei: valueWei.toString(10),
    data_hex: dataHex,
    gas_limit:
      gasLimit <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(gasLimit) : gasLimit.toString(10),
    max_fee_per_gas_wei: maxFee.toString(10),
    max_priority_fee_per_gas_wei: maxPriority.toString(10),
  };

  if (verifiedFrom !== undefined) sanitized.from = verifiedFrom;

  if (hasOwnKey(tx, "tx_index")) {
    const txIndex = parseFiniteSafeInt(tx.tx_index);
    if (txIndex === null || txIndex < 0) return null;
    sanitized.tx_index = txIndex;
  }
  if (hasOwnKey(tx, "bundle_id")) {
    const bInt = parseFiniteSafeInt(tx.bundle_id);
    if (bInt !== null && bInt >= 0) {
      sanitized.bundle_id = bInt;
    } else if (typeof tx.bundle_id === "string" && tx.bundle_id.trim() !== "") {
      sanitized.bundle_id = tx.bundle_id.trim();
    } else {
      return null;
    }
  }
  if (hasOwnKey(tx, "wave")) {
    const wave = parseFiniteSafeInt(tx.wave);
    if (wave === null || wave < 0) return null;
    sanitized.wave = wave;
  }
  if (hasOwnKey(tx, "chain")) {
    if (typeof tx.chain !== "string" || tx.chain.trim() === "" || tx.chain.trim().length > 64) {
      return null;
    }
    sanitized.chain = tx.chain.trim();
  }
  if (hasOwnKey(tx, "calldata_blake3")) {
    if (typeof tx.calldata_blake3 !== "string") return null;
    const hash = normalizeHex(tx.calldata_blake3);
    if (!HEX_32_BYTES.test(hash)) return null;
    sanitized.calldata_blake3 = hash;
  }

  return sanitized;
}

function extractSanitizedUnsignedTransactions(
  body: Record<string, unknown>,
): Record<string, unknown>[] | null {
  const hasTxList = hasOwnKey(body, "unsigned_transactions");
  const hasSingleTx = hasOwnKey(body, "unsigned_tx");
  // Fail closed on dual transaction keys (even when one is explicit JSON `null`!).
  if (hasTxList && hasSingleTx) return null;
  if (!hasTxList && !hasSingleTx) return null;

  const raw = hasTxList ? body.unsigned_transactions : body.unsigned_tx;
  if (raw === null) return null;
  const list = Array.isArray(raw) ? raw : typeof raw === "object" ? [raw] : [];
  if (list.length === 0) return null;

  const sanitized: Record<string, unknown>[] = [];
  for (const item of list) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
    const clean = validateAndSanitizeUnsignedEip1559(item as Record<string, unknown>);
    if (!clean) return null;
    sanitized.push(clean);
  }
  return sanitized;
}

function invalidExecuteResult(detail: string): ApiResult<never> {
  return {
    ok: false,
    offline: false,
    status: 502,
    code: "HPM-INVALID-EXECUTE",
    title: "No verified unsigned transaction",
    detail,
  };
}

/**
 * Requests a certificate-bound unsigned EIP-1559 payload from `POST /v1/execute`.
 *
 * Fail-closed (GPT-6.2-sol Round-5 `M6`):
 * - Inspects ALL present aliases for `execution_id`, `approval_digest`, and certificate expiry
 *   (rejects ANY missing, explicit-`null`, or conflicting sibling across `verification` and `body`).
 * - Rejects dual `unsigned_transactions` + `unsigned_tx` (even when one is explicit `null`),
 *   conflicting or `null` per-tx field aliases, ANY forbidden signed/signature-component key
 *   regardless of value (`null`, `0`, `"0x0"`, `false`, `""`), explicit `null` on optional fields,
 *   and unexpected custody modes.
 * - Reconstructs a canonical allowlist-only JSON payload from verified fields so NO unverified
 *   passthrough key or shadowed alias can ever reach copy, download, or the sealed preview.
 * Tier-2 plans MUST pass the operator-typed 6-character `digest_confirmation_suffix`.
 */
export async function requestUnsignedExecution(params: {
  readonly executionId: string;
  readonly approvalDigest: string;
  readonly certificate: Record<string, unknown>;
  /** Exact certificate expiry (Unix seconds) that the backend MUST echo back verbatim. */
  readonly expectedExpiresAtUnixSecs: number;
  readonly digestConfirmationSuffix?: string;
  /** Server-anchored live clock reader (immune to throttled timers); falls back to nowUnixSecs. */
  readonly getCurrentAnchoredUnixSecs?: () => number;
  readonly nowUnixSecs?: number;
}): Promise<ApiResult<VerifiedUnsignedExecution>> {
  const requestedExecutionId = normalizeHex(params.executionId);
  const requestedDigest = normalizeHex(params.approvalDigest);
  if (!HEX_32_BYTES.test(requestedExecutionId) || !HEX_32_BYTES.test(requestedDigest)) {
    return invalidExecuteResult("The review carries no well-formed ExecutionId and approval digest.");
  }
  if (
    !Number.isSafeInteger(params.expectedExpiresAtUnixSecs) ||
    params.expectedExpiresAtUnixSecs <= 0
  ) {
    return invalidExecuteResult("The review carries no finite simulation certificate expiry.");
  }
  const readNow = () =>
    params.getCurrentAnchoredUnixSecs?.() ?? params.nowUnixSecs ?? Math.floor(Date.now() / 1000);
  if (readNow() >= params.expectedExpiresAtUnixSecs) {
    return invalidExecuteResult("The simulation certificate has expired.");
  }
  try {
    const res = await fetch("/api/hpm/v1/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        execution_id: params.executionId,
        approval_digest: params.approvalDigest,
        certificate: params.certificate,
        ...(params.digestConfirmationSuffix
          ? { digest_confirmation_suffix: params.digestConfirmationSuffix }
          : {}),
      }),
    });
    if (!res.ok) return parseErrorResult(res);
    const rawJson: unknown = await res.json();
    if (typeof rawJson !== "object" || rawJson === null || Array.isArray(rawJson)) {
      return invalidExecuteResult("Malformed execute response envelope.");
    }
    const body = rawJson as Record<string, unknown>;
    const headerSource = res.headers.get("x-hpm-source");
    if (headerSource !== null && headerSource !== "live") {
      return invalidExecuteResult("Non-live execute responses never carry an exportable payload.");
    }
    if (hasOwnKey(body, "source") && body.source !== "live") {
      return invalidExecuteResult("Demo or non-live responses never carry an exportable payload.");
    }
    if (hasOwnKey(body, "signable") && body.signable !== true) {
      return invalidExecuteResult("Demo or non-signable responses never carry an exportable payload.");
    }
    const source: DataSourceKind = "live";
    if (hasForbiddenSignedKey(body)) {
      return invalidExecuteResult("Execute response contained forbidden signature fields.");
    }
    if (
      hasOwnKey(body, "custody_policy") &&
      body.custody_policy !== "zero_key_custody_unsigned_only" &&
      body.custody_policy !== "unsigned_client_side_only"
    ) {
      return invalidExecuteResult("Unexpected custody policy on the execute response.");
    }

    // 1. A verification object with an explicit `verified_binding: true` is mandatory.
    const verification =
      typeof body.verification === "object" && body.verification !== null && !Array.isArray(body.verification)
        ? (body.verification as Record<string, unknown>)
        : null;
    if (!verification || verification.verified_binding !== true || hasForbiddenSignedKey(verification)) {
      return invalidExecuteResult("The backend did not prove a strictly unsigned certificate binding.");
    }
    if (
      hasOwnKey(verification, "custody_mode") &&
      verification.custody_mode !== "unsigned_client_side_only"
    ) {
      return invalidExecuteResult("Unexpected custody mode on the execute response.");
    }

    // 2. ALL present `execution_id` and `approval_digest` aliases MUST agree and match this request.
    const boundExecutionId = resolveConsistentHex32([
      verification.execution_id,
      body.execution_id,
    ]);
    if (boundExecutionId === null || boundExecutionId !== requestedExecutionId) {
      return invalidExecuteResult("The payload is missing or bound to a conflicting ExecutionId.");
    }
    const boundDigest = resolveConsistentHex32([
      verification.approval_digest,
      body.approval_digest,
    ]);
    if (boundDigest === null || boundDigest !== requestedDigest) {
      return invalidExecuteResult("The payload is missing or bound to a conflicting approval digest.");
    }

    // 3. ALL present expiry aliases MUST agree, match expected verbatim, and exceed live server time.
    const now = readNow();
    const expiresAt = resolveConsistentSafeInt([
      verification.certificate_expires_at_unix_secs,
      verification.expires_at_unix_secs,
      body.certificate_expires_at_unix_secs,
      body.expires_at_unix_secs,
    ]);
    if (expiresAt === null || expiresAt !== params.expectedExpiresAtUnixSecs) {
      return invalidExecuteResult("The payload is missing or bound to a conflicting certificate expiry.");
    }
    if (!(expiresAt > now)) {
      return invalidExecuteResult("The simulation certificate has expired.");
    }

    let verifiedRemaining: number | undefined;
    if (hasOwnKey(verification, "remaining_validity_secs")) {
      const rem = parseFiniteSafeInt(verification.remaining_validity_secs);
      if (rem === null || rem <= 0) {
        return invalidExecuteResult("The simulation certificate has no remaining validity.");
      }
      verifiedRemaining = rem;
    }

    // 4. Extract & sanitize strictly allowlisted unsigned EIP-1559 transactions (no dual tx keys!).
    const sanitizedTxs = extractSanitizedUnsignedTransactions(body);
    if (!sanitizedTxs) {
      return invalidExecuteResult(
        "The backend response did not contain a verified unsigned EIP-1559 transaction.",
      );
    }

    // 5. Reconstruct a canonical, allowlist-only JSON payload (NEVER re-export raw `body`!).
    let schemaVersion = "1.0.0";
    if (hasOwnKey(body, "schema_version")) {
      if (typeof body.schema_version !== "string" || body.schema_version.trim() === "") {
        return invalidExecuteResult("Invalid schema version on execute response.");
      }
      schemaVersion = body.schema_version.trim();
    }
    const canonicalVerification: Record<string, unknown> = {
      verified_binding: true,
      custody_mode: "unsigned_client_side_only",
      execution_id: boundExecutionId,
      approval_digest: boundDigest,
      certificate_expires_at_unix_secs: expiresAt,
    };
    if (verifiedRemaining !== undefined) {
      canonicalVerification.remaining_validity_secs = verifiedRemaining;
    }
    if (hasOwnKey(verification, "pinned_block_number")) {
      const blockNum = parseFiniteSafeInt(verification.pinned_block_number);
      if (blockNum === null || blockNum < 0) {
        return invalidExecuteResult("Invalid pinned block number on verification metadata.");
      }
      canonicalVerification.pinned_block_number = blockNum;
    }
    if (hasOwnKey(verification, "pinned_block_hash")) {
      if (typeof verification.pinned_block_hash !== "string") {
        return invalidExecuteResult("Invalid pinned block hash on verification metadata.");
      }
      const blockHash = normalizeHex(verification.pinned_block_hash);
      if (!HEX_32_BYTES.test(blockHash)) {
        return invalidExecuteResult("Invalid pinned block hash on verification metadata.");
      }
      canonicalVerification.pinned_block_hash = blockHash;
    }

    const canonicalPayload: Record<string, unknown> = {
      schema_version: schemaVersion,
      verification: canonicalVerification,
      unsigned_transactions: sanitizedTxs,
    };
    if (hasOwnKey(body, "signing_instructions")) {
      if (
        typeof body.signing_instructions !== "string" ||
        body.signing_instructions.trim() === ""
      ) {
        return invalidExecuteResult("Invalid signing instructions on execute response.");
      }
      canonicalPayload.signing_instructions = body.signing_instructions;
    }

    return {
      ok: true,
      source,
      data: {
        unsignedTransactions: sanitizedTxs,
        json: JSON.stringify(canonicalPayload, null, 2),
        executionId: boundExecutionId,
        approvalDigest: boundDigest,
        expiresAtUnixSecs: expiresAt,
      },
    };
  } catch {
    return networkOfflineResult();
  }
}

function normalizeChainSlug(chainLabel: string): "mainnet" | "base" | "optimism" | "arbitrum" {
  const lower = chainLabel.toLowerCase();
  if (lower.includes("optimism")) return "optimism";
  if (lower.includes("arbitrum")) return "arbitrum";
  if (lower === "mainnet" || lower === "ethereum mainnet") return "mainnet";
  return "base";
}

function dateToUnixSecs(isoDate: string, fallback: number): number {
  const parsed = Date.parse(`${isoDate}T00:00:00Z`);
  return Number.isFinite(parsed) ? Math.floor(parsed / 1000) : fallback;
}

export async function analyzeWalletHistory(params: {
  readonly address: string;
  readonly chain: string;
  readonly fromDate: string;
  readonly toDate: string;
  readonly costBasisMethod: CostBasisMethod;
}): Promise<ApiResult<HistoricalAnalyticsPayload>> {
  const fromUnix = dateToUnixSecs(params.fromDate, 1788220800);
  const toUnix = Math.max(fromUnix + 86400, dateToUnixSecs(params.toDate, 1795824000));
  // 1:1 wire mapping (`fifo` | `weighted_average` | `specific_id`) — never relabel methods.
  const apiCostBasis: CostBasisMethod = params.costBasisMethod;

  try {
    const res = await fetch("/api/hpm/v1/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        address: params.address,
        chain: normalizeChainSlug(params.chain),
        from_unix_secs: fromUnix,
        to_unix_secs: toUnix,
        cost_basis_method: apiCostBasis,
      }),
    });
    if (!res.ok) return parseErrorResult(res);
    const body = (await res.json()) as Record<string, unknown>;
    const source = sourceFromResponse(res, body);
    const normalized = normalizeAnalyzeResponse(body);
    if (!normalized) {
      return {
        ok: false,
        offline: false,
        status: 502,
        code: "HPM-INVALID-ANALYZE",
        title: "Invalid historical analytics payload",
        detail: "Backend returned an unrecognized analytics response shape.",
      };
    }
    return { ok: true, source, data: normalized };
  } catch {
    return networkOfflineResult();
  }
}
