import type { NextConfig } from "next";

const IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable";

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
            value: IMMUTABLE_CACHE_CONTROL,
          },
        ],
      },
      {
        source: "/wasm/:path*",
        headers: [
          {
            key: "Cache-Control",
            value: IMMUTABLE_CACHE_CONTROL,
          },
        ],
      },
    ];
  },
};

export default nextConfig;
