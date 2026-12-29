/** Next.js startup hook. The Edge runtime (middleware) has no Node HTTP server to attach to. */
export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { enableProxyCompression } = await import("@/lib/api/proxy-compression");
    enableProxyCompression();
  }
}
