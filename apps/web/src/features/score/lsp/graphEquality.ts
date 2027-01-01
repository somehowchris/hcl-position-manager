import type { LiveGraphDto } from "./types";

// The worker sends plain JSON with bounded nesting. Analysis reuse requires
// an exact match, including all source spans and diagnostic markers.
export function sameGraphValue(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a)) {
    if (!Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!sameGraphValue(a[i], b[i])) return false;
    }
    return true;
  }
  return !Array.isArray(b) && sameFields(a, b);
}

// Skip only a field in this object. All nested values still compare exactly.
function sameFields(a: object, b: object, skipKey?: "span" | "nodes"): boolean {
  const left = a as Record<string, unknown>;
  const right = b as Record<string, unknown>;
  let count = 0;
  for (const key in left) {
    if (!Object.hasOwn(left, key)) continue;
    if (!Object.hasOwn(right, key)) return false;
    if (key !== skipKey && !sameGraphValue(left[key], right[key])) return false;
    count += 1;
  }
  return count === Object.keys(right).length;
}

// Line badges sync separately. Adding or removing one still requires React.
// Never reuse analysis data, cursor indexes or navigation targets on this basis.
export function sameGraphLayout(a: LiveGraphDto, b: LiveGraphDto): boolean {
  if (a === b) return true;
  if (
    a.mode !== b.mode ||
    a.plan_id !== b.plan_id ||
    a.nodes.length !== b.nodes.length ||
    a.edges.length !== b.edges.length
  ) {
    return false;
  }

  let moved = false;
  for (let i = 0; i < a.nodes.length; i += 1) {
    const left = a.nodes[i]!;
    const right = b.nodes[i]!;
    if (Boolean(left.span) !== Boolean(right.span) || !sameFields(left, right, "span")) return false;
    moved ||= left.span?.line !== right.span?.line;
  }
  // An incomplete draft can repeat a declaration. The ID-to-layout map
  // cannot identify which of those badges moved.
  if (moved && new Set(a.nodes.map((node) => node.id)).size !== a.nodes.length) return false;
  return sameFields(a, b, "nodes");
}
