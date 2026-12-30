// Private workbench representation. The upstream always receives application/json.
export const SCORE_PLAN_TYPE = "application/vnd.hpm.score-plan+json";
export const SCORE_PLAN_ACCEPT = `${SCORE_PLAN_TYPE}, application/json;q=0.9`;

// Only the negotiated representation carries a count. Ordinary JSON always
// derives it from the DAG, even if an unrelated count is present.
export function readScorePlan(plan: Record<string, unknown> | null, format: "full" | "summary") {
  if (!plan) return null;
  const { plan_id, wave_count, dag } = plan;
  if (
    typeof plan_id !== "string" || !/^0x[0-9a-f]{64}$/i.test(plan_id) ||
    typeof wave_count !== "number" || !Number.isInteger(wave_count) ||
    wave_count < 0 || wave_count > 65535
  ) return null;

  if (format === "summary") {
    const count = plan.atomic_bundle_count;
    if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0) return null;
    return { plan_id, wave_count, atomic_bundle_count: count };
  }
  if (!dag || typeof dag !== "object" || !("atomic_bundles" in dag)) return null;
  if (!Array.isArray(dag.atomic_bundles)) return null;
  return { plan_id, wave_count, atomic_bundle_count: dag.atomic_bundles.length };
}

// The proxy has already read the complete response. Bound the synchronous
// parse on the Next server and leave small replies on their ordinary path.
export function scorePlanSummary(body: ArrayBuffer): string | null {
  if (body.byteLength < 16 * 1024 || body.byteLength > 8 * 1024 * 1024) return null;
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(body);
    const plan = JSON.parse(text) as Record<string, unknown>;
    if (
      plan?.schema_version !== "1.0.0" ||
      (plan.source !== undefined && plan.source !== "live")
    ) return null;
    const summary = readScorePlan(plan, "full");
    return summary && JSON.stringify(summary);
  } catch {
    // Preserve the client's normal handling of malformed responses.
    return null;
  }
}
