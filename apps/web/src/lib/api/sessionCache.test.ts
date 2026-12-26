import assert from "node:assert/strict";
import test from "node:test";
import {
  VERIFIED_SESSION_CACHE_MAX_ENTRIES,
  VERIFIED_SESSION_CACHE_TTL_MS,
  mintSignedSessionCookie,
  verifySignedSessionCookie,
} from "./session";

async function withSignSpy<T>(fn: (getSignCount: () => number, resetSignCount: () => void) => Promise<T>): Promise<T> {
  const subtle = globalThis.crypto.subtle;
  const origSign = subtle.sign.bind(subtle);
  let count = 0;
  subtle.sign = (async (...args: Parameters<SubtleCrypto["sign"]>) => {
    count += 1;
    return origSign(...args);
  }) as SubtleCrypto["sign"];
  try {
    return await fn(
      () => count,
      () => {
        count = 0;
      },
    );
  } finally {
    subtle.sign = origSign;
  }
}

test("verifySignedSessionCookie caches valid sessions, respects exact TTL boundary, and invalidates on secret rotation", async () => {
  const secretA = `secret-a-${Date.now()}-${Math.random()}`;
  const secretB = `secret-b-${Date.now()}-${Math.random()}`;
  const minted = await mintSignedSessionCookie(secretA);

  const origNow = Date.now;
  let fakeNow = 1_750_000_000_000;
  Date.now = () => fakeNow;

  try {
    await withSignSpy(async (getSigns, resetSigns) => {
      // Cold miss -> cryptographic HMAC runs once and populates cache
      assert.equal(await verifySignedSessionCookie(minted.cookieValue, secretA), minted.sid);
      assert.equal(getSigns(), 1);

      // Warm cache hit (including whitespace-padded cookie) -> 0 HMAC calls
      assert.equal(await verifySignedSessionCookie(`  ${minted.cookieValue}  `, secretA), minted.sid);
      assert.equal(getSigns(), 1);

      // 1ms BEFORE exact TTL expiry -> still a cache hit (0 HMAC calls)
      fakeNow += VERIFIED_SESSION_CACHE_TTL_MS - 1;
      assert.equal(await verifySignedSessionCookie(minted.cookieValue, secretA), minted.sid);
      assert.equal(getSigns(), 1);

      // AT exact TTL expiry (`now >= expiresAtMs`) -> immediately evicted & re-verified!
      fakeNow += 1;
      assert.equal(await verifySignedSessionCookie(minted.cookieValue, secretA), minted.sid);
      assert.equal(getSigns(), 2);

      // Secret rotation: exact same cookie under secretB MUST miss cache and fail closed (`null`)
      resetSigns();
      assert.equal(await verifySignedSessionCookie(minted.cookieValue, secretB), null);
      assert.equal(getSigns(), 1);
    });
  } finally {
    Date.now = origNow;
  }
});

test("forged cookies are NEVER cached and cannot evict valid sessions (DoS resistance)", async () => {
  const secret = `secret-dos-${Date.now()}-${Math.random()}`;
  const valid = await mintSignedSessionCookie(secret);
  const sigPart = valid.cookieValue.slice(33);

  await withSignSpy(async (getSigns, resetSigns) => {
    // Seed valid session into cache
    assert.equal(await verifySignedSessionCookie(valid.cookieValue, secret), valid.sid);
    assert.equal(getSigns(), 1);
    resetSigns();

    // Flood 600 distinct forged cookies (> 512 cache capacity): every one must reject & run HMAC
    for (let i = 0; i < VERIFIED_SESSION_CACHE_MAX_ENTRIES + 88; i += 1) {
      const forgedSid = i.toString(16).padStart(32, "0");
      if (forgedSid === valid.sid) continue;
      const res = await verifySignedSessionCookie(`${forgedSid}.${sigPart}`, secret);
      assert.equal(res, null);
    }
    assert.ok(getSigns() >= VERIFIED_SESSION_CACHE_MAX_ENTRIES);

    // Repeating a forged cookie must STILL run full HMAC (never negatively cached)
    const beforeRepeat = getSigns();
    const forgedOne = `${"f".repeat(32)}.${sigPart}`;
    assert.equal(await verifySignedSessionCookie(forgedOne, secret), null);
    assert.equal(getSigns(), beforeRepeat + 1);

    // Valid session MUST STILL be cached (0 additional HMAC calls -> forged flood never evicted it!)
    const beforeValid = getSigns();
    assert.equal(await verifySignedSessionCookie(valid.cookieValue, secret), valid.sid);
    assert.equal(getSigns(), beforeValid);
  });
});

test("capacity bound evicts oldest LRU valid entry beyond 512 entries and concurrent bursts stay exact", async () => {
  const secret = `secret-cap-${Date.now()}-${Math.random()}`;
  const total = VERIFIED_SESSION_CACHE_MAX_ENTRIES + 1;
  const minted = await Promise.all(
    Array.from({ length: total }, () => mintSignedSessionCookie(secret)),
  );

  await withSignSpy(async (getSigns, resetSigns) => {
    // Fill cache sequentially with 513 distinct valid cookies -> cookie[0] must be evicted
    for (const item of minted) {
      assert.equal(await verifySignedSessionCookie(item.cookieValue, secret), item.sid);
    }
    assert.equal(getSigns(), total);
    resetSigns();

    // Most recent entry (`minted[512]`) hits cache (0 HMAC calls)
    const newest = minted[total - 1]!;
    assert.equal(await verifySignedSessionCookie(newest.cookieValue, secret), newest.sid);
    assert.equal(getSigns(), 0);

    // Evicted oldest entry (`minted[0]`) misses cache and re-verifies (1 HMAC call)
    const oldest = minted[0]!;
    assert.equal(await verifySignedSessionCookie(oldest.cookieValue, secret), oldest.sid);
    assert.equal(getSigns(), 1);

    // Concurrent burst mixing valid, forged, and wrong-secret cookies
    const forged = `${oldest.sid}.${oldest.cookieValue.slice(33, -1)}${oldest.cookieValue.endsWith("A") ? "B" : "A"}`;
    const burst = await Promise.all(
      Array.from({ length: 180 }, (_, idx) => {
        if (idx % 3 === 0) return verifySignedSessionCookie(minted[(idx % 32) + 10]!.cookieValue, secret);
        if (idx % 3 === 1) return verifySignedSessionCookie(forged, secret);
        return verifySignedSessionCookie(newest.cookieValue, `${secret}-wrong`);
      }),
    );
    for (let idx = 0; idx < burst.length; idx += 1) {
      if (idx % 3 === 0) {
        assert.equal(burst[idx], minted[(idx % 32) + 10]!.sid);
      } else {
        assert.equal(burst[idx], null);
      }
    }
  });
});
