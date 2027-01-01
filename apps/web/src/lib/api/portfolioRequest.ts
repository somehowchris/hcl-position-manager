// A shared fill can outlive the view that started it. Only its initiating
// view can retry it, and only until the proxy starts sending its response.
const awaitingHeaders = new WeakSet<AbortSignal>();

export function awaitingPortfolioHeaders(signal: AbortSignal): boolean {
  return awaitingHeaders.has(signal);
}

export async function fetchPortfolioResponse(signal: AbortSignal | undefined, headers: Headers) {
  if (signal) awaitingHeaders.add(signal);
  try {
    return await fetch("/api/hpm/v1/positions", { cache: "no-store", signal, headers });
  } finally {
    if (signal) awaitingHeaders.delete(signal);
  }
}
