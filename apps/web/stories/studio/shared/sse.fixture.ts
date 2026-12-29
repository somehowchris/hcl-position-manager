import { createContext, useContext } from "react";
import type { SseStoreSnapshot, WorkbenchSseTopic } from "@/lib/api/sse-store";
import transcript from "../../../../../fixtures/ui/10-live-sse-transcript.json";

export type { SseStoreSnapshot, WorkbenchSseTopic };

// Replay a snapshot, never instantiate EventSource. Wrap a story in
// <StudioConnection value={offlineConnection}> for a disconnected shell.
export const offlineConnection: SseStoreSnapshot = {
  connected: false, mode: "offline", lastEventId: null,
  latestBlock: null, latestChain: null, eventCount: 0, recentEvents: [],
};

const events = transcript.events.map(({ seq, event, data, timestamp_unix_ms }) => ({
  id: String(seq),
  topic: event,
  summary: event,
  timestampUnixSecs: Math.floor(timestamp_unix_ms / 1000),
  blockNumber: data.block_number,
  chain: data.chain,
})).reverse();
const pin = events.find((event) => event.blockNumber !== undefined);

export const studioConnection: SseStoreSnapshot = {
  connected: true,
  mode: "live",
  lastEventId: events[0]?.id ?? null,
  latestBlock: pin?.blockNumber ?? null,
  latestChain: pin?.chain ?? null,
  eventCount: events.length,
  recentEvents: events,
};

export const StudioConnection = createContext(studioConnection);

export function useSseStore(): SseStoreSnapshot {
  return useContext(StudioConnection);
}

// Static transcripts have no subsequent events or live stream to unsubscribe.
export function onWorkbenchEvent(
  _topic?: WorkbenchSseTopic,
  _callback?: () => void,
): () => void {
  return () => {};
}

export function onWorkbenchDisconnect(_callback?: () => void): () => void {
  return () => {};
}

export function onWorkbenchReconnect(_callback?: () => void): () => void {
  return () => {};
}

export function isWorkbenchSseConnected(): boolean {
  return true;
}

export function isWorkbenchSseReleased(): boolean {
  return false;
}

export function hasWorkbenchSseDisconnected(): boolean {
  return false;
}
