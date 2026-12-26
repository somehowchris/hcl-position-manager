import type { ReviewDeskData } from "@/lib/api/types";

const HASH = /^0x[0-9a-f]{64}$/i;

export function hasCertificate(review: ReviewDeskData): boolean {
  const cert = review.rawCertificate;
  return !!cert && HASH.test(review.planId) && HASH.test(review.executionId) &&
    HASH.test(review.approvalDigest) && review.approvalDigestSuffix === review.approvalDigest.slice(-6).toLowerCase() &&
    cert.execution_id === review.executionId && cert.approval_digest === review.approvalDigest &&
    Number.isSafeInteger(review.certificateExpiresAtUnixSecs) &&
    cert.expires_at_unix_secs === review.certificateExpiresAtUnixSecs &&
    review.certificateExpiresAtUnixSecs !== null && review.certificateExpiresAtUnixSecs > 0;
}

export function hasVerifiedEvidence(review: ReviewDeskData): boolean {
  return review.passed && review.signable && review.simulationMode === "live_fork" &&
    hasCertificate(review) && review.guards.some(g => g.id === "g-postcond" && g.status === "pass") &&
    !review.guards.some(g => g.status === "critical") && review.postConditionPins.length > 0 &&
    review.postConditionPins.every(pin => pin.status === "enforced_verified");
}

// Count the entire round trip against validity. The monotonic clock catches a
// backwards system-clock adjustment, and the wall clock catches laptop sleep.
export function clockSample() {
  return { wall: Date.now(), monotonic: performance.now() };
}

export type ClockSample = ReturnType<typeof clockSample>;

export function elapsedMs(start: ClockSample, now: ClockSample) {
  return Math.max(0, now.wall - start.wall, now.monotonic - start.monotonic);
}

export function advanceClock(serverSecs: number, start: ClockSample, now: ClockSample) {
  return serverSecs * 1000 + elapsedMs(start, now);
}
