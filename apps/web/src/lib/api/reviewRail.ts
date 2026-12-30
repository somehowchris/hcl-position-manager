// A shared graph is an optional part of the workbench representation only.
// The upstream still returns the full latest review on every read.
export const RAIL_HEADER = "X-HPM-Review-Rail";
export const RAIL_REUSED_TYPE = "application/vnd.hpm.review-reuse-rail+json";

export function isRailTag(value: string | null): value is string {
  return value !== null && /^[a-zA-Z0-9_-]{43}$/.test(value);
}

// Exclude pre-normalized views and unsupported wire formats on both ends.
export function hasRailInputs(body: Record<string, unknown>): body is Record<string, unknown> & {
  plan: Record<string, unknown>;
} {
  return body?.schema_version === "1.0.0" &&
    !("review" in body) && !("railDag" in body) &&
    (!("source" in body) || body.source === "live") &&
    typeof body.simulation === "object" && body.simulation !== null && !Array.isArray(body.simulation) &&
    typeof body.plan === "object" && body.plan !== null && !Array.isArray(body.plan) &&
    !("nodes" in body.plan);
}
