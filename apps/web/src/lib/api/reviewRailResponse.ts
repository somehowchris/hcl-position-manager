import { createHmac, randomBytes } from "node:crypto";
import { hasRailInputs, isRailTag, RAIL_HEADER, RAIL_REUSED_TYPE } from "./reviewRail";

// Replica changes and restarts simply cause a full response.
const key = randomBytes(32);

// Only the graph can be reused. Its adapter reads both plan and simulation
// (including guard pins). Always return every review field and the current
// server clock, even if those two inputs are identical.
export function reviewRailResponse(
  body: ArrayBuffer,
  session: string,
  url: string,
  requested: string,
  headers: Headers,
): Response | null {
  // Limit synchronous parsing on the proxy and bypass small plans.
  if (body.byteLength < 64 * 1024 || body.byteLength > 4 * 1024 * 1024) return null;
  if (requested !== "1" && !isRailTag(requested)) return null;
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(body);
    const latest = JSON.parse(text);
    if (
      !Array.isArray(latest?.plan?.dag?.nodes) || !latest.plan.dag.nodes.length ||
      !hasRailInputs(latest) ||
      // Never rewrite numbers, unknown fields or ambiguous JSON.
      JSON.stringify(latest) !== text
    ) return null;

    const tag = createHmac("sha256", key)
      .update(JSON.stringify([session, url, latest.plan, latest.simulation]))
      .digest("base64url");
    headers.set(RAIL_HEADER, tag);
    headers.append("Vary", RAIL_HEADER);
    if (requested !== tag) return null;
    delete latest.plan.dag;
    headers.set("Content-Type", RAIL_REUSED_TYPE);
    return new Response(JSON.stringify(latest), { headers });
  } catch {
    return null;
  }
}
