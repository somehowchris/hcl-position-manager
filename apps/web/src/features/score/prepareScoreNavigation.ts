import { fetchProtocolCatalog } from "@/lib/api/client";
import {
  fetchProtocolCatalogCached,
  getCachedProtocolCatalog,
  isWorkbenchCacheSseDegraded,
} from "@/lib/api/workbenchCache";

// Next calls onNavigate only for a same-tab transition. Request the catalog
// alongside the route, then load editor code only for a usable live catalog.
// A slow read is shared with Score and invalidation still wins before mount.
export function prepareScoreNavigation(): void {
  if (isWorkbenchCacheSseDegraded()) return;
  const ready = getCachedProtocolCatalog()
    ? Promise.resolve()
    : fetchProtocolCatalogCached(fetchProtocolCatalog);
  void ready.then(async () => {
    if (getCachedProtocolCatalog()) await import("@/features/score/HclCodeMirror");
  }).catch(() => {
    // Score retries failed loads on demand.
  });
}
