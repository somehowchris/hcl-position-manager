import type { NextConfig } from "next";

const IMMUTABLE_FONT_CACHE_CONTROL = "public, max-age=31536000, immutable";
/**
 * `/wasm/*` serves unversioned filenames (`hcl-worker.js`, `hpm_wasm.js`, `hpm_wasm_bg.wasm`,
 * `hpm-catalog.gz.bin`) overwritten in place on rebuild, so browsers must revalidate via ETag/304
 * rather than pinning them as 1-year `immutable` (prevents stale/mismatched JS+WASM after deploy).
 */
const REVALIDATE_WASM_CACHE_CONTROL = "public, max-age=0, must-revalidate";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  typedRoutes: false,
  async headers() {
    return [
      {
        source: "/fonts/:path*",
        headers: [
          {
            key: "Cache-Control",
            value: IMMUTABLE_FONT_CACHE_CONTROL,
          },
        ],
      },
      {
        source: "/wasm/:path*",
        headers: [
          {
            key: "Cache-Control",
            value: REVALIDATE_WASM_CACHE_CONTROL,
          },
        ],
      },
    ];
  },
};

export default nextConfig;
