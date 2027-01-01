import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

export function GET(): NextResponse {
  return NextResponse.json({
    apiBaseUrl: "/api/hpm",
    upstreamConfigured:
      process.env.HPM_API_INTERNAL_URL ||
      process.env.NEXT_PUBLIC_HPM_API_URL ||
      "http://127.0.0.1:8787",
    sseUrl: "/api/hpm/v1/events",
    clusterMode: Boolean(process.env.HPM_API_INTERNAL_URL),
  }, { headers: { "X-HPM-Plan-Upload": "gzip" } });
}
