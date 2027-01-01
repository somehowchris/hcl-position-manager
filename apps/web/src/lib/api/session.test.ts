import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import test from "node:test";
import {
  mintSignedSessionCookie,
  scopedSessionHeader,
  serializeSessionCookie,
  verifySignedSessionCookie,
} from "./session";

function referenceCookieValue(sid: string, secret: string): string {
  const sig = createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(`hpm_sid.v1:${sid}`, "utf8")
    .digest("base64url");
  return `${sid}.${sig}`;
}

async function webCryptoCookieValue(sid: string, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(
    await globalThis.crypto.subtle.sign("HMAC", key, enc.encode(`hpm_sid.v1:${sid}`)),
  );
  let bin = "";
  for (const b of mac) bin += String.fromCharCode(b);
  const sig = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${sid}.${sig}`;
}

test("mintSignedSessionCookie and verifySignedSessionCookie match WebCrypto and Node HMAC-SHA256 across all secret lengths and UTF-8", async () => {
  const secrets = [
    "a",
    "short-secret",
    "hpm-session-secret-0123456789abcdef0123456789",
    "k".repeat(55),
    "k".repeat(56),
    "k".repeat(63),
    "k".repeat(64),
    "k".repeat(65),
    "k".repeat(119),
    "k".repeat(120),
    "k".repeat(127),
    "k".repeat(128),
    "k".repeat(257),
    "Zürich-🔐-glacier-ledger-session-key",
    "Zürich-🔐-glacier-".repeat(6),
  ];

  for (const secret of secrets) {
    const minted = await mintSignedSessionCookie(secret);
    assert.match(minted.sid, /^[a-f0-9]{32}$/);
    assert.equal(minted.cookieValue, referenceCookieValue(minted.sid, secret));
    assert.equal(minted.cookieValue, await webCryptoCookieValue(minted.sid, secret));
    assert.equal(await verifySignedSessionCookie(minted.cookieValue, secret), minted.sid);

    // Leading/trailing ASCII and Unicode whitespace trimming parity.
    assert.equal(
      await verifySignedSessionCookie(` \t\r\n${minted.cookieValue}\u00a0 `, secret),
      minted.sid,
    );
  }
});

test("verifySignedSessionCookie rejects every 1-bit tamper in sid or MAC, wrong secret, and malformed inputs", async () => {
  const secret = "glacier-ledger-primary-secret-9f8e7d6c";
  const otherSecret = "glacier-ledger-foreign-secret-9f8e7d6c";
  const sid = "0123456789abcdef0123456789abcdef";
  const valid = referenceCookieValue(sid, secret);

  assert.equal(await verifySignedSessionCookie(valid, secret), sid);
  assert.equal(await verifySignedSessionCookie(valid, otherSecret), null);

  // Flip every single character in the 32-char sid.
  for (let i = 0; i < 32; i += 1) {
    const flipped = `${valid.slice(0, i)}${valid[i] === "a" ? "b" : "a"}${valid.slice(i + 1)}`;
    assert.equal(
      await verifySignedSessionCookie(flipped, secret),
      null,
      `tampered sid index ${i} must fail closed`,
    );
  }

  // Flip every meaningful character in the 43-char base64url MAC (indices 0..41 affect all 256 bits;
  // index 42 carries the top 4 data bits so changing by >=4 flips a real MAC bit).
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  for (let i = 0; i < 43; i += 1) {
    const pos = 33 + i;
    const origIdx = alphabet.indexOf(valid[pos]!);
    const nextChar = alphabet[(origIdx + 4) & 63]!;
    const tampered = `${valid.slice(0, pos)}${nextChar}${valid.slice(pos + 1)}`;
    assert.equal(
      await verifySignedSessionCookie(tampered, secret),
      null,
      `tampered MAC char ${i} must fail closed`,
    );
  }

  // Malformed cookies and missing inputs fail closed.
  const malformed = [
    null,
    undefined,
    "",
    "   ",
    valid.slice(0, -1),
    `${valid}a`,
    valid.replace(".", ":"),
    `${sid.toUpperCase()}${valid.slice(32)}`,
    `${valid.slice(0, 40)}+${valid.slice(41)}`,
    `${valid.slice(0, 40)}/${valid.slice(41)}`,
    `${valid.slice(0, 40)}=${valid.slice(41)}`,
    `${valid.slice(0, 40)}é${valid.slice(41)}`,
  ];
  for (const bad of malformed) {
    assert.equal(await verifySignedSessionCookie(bad, secret), null);
  }
  assert.equal(await verifySignedSessionCookie(valid, ""), null);
  assert.equal(await verifySignedSessionCookie(valid, null), null);
});

test("mintSignedSessionCookie rejects empty secret matching WebCrypto fail-closed behavior", async () => {
  await assert.rejects(() => mintSignedSessionCookie(""));
});

test("serializeSessionCookie and scopedSessionHeader preserve exact wire contract", () => {
  assert.equal(
    serializeSessionCookie("abc.def", { secure: false }),
    "hpm_sid=abc.def; Path=/; HttpOnly; SameSite=Strict",
  );
  assert.equal(
    serializeSessionCookie("abc.def", { secure: true }),
    "hpm_sid=abc.def; Path=/; HttpOnly; SameSite=Strict; Secure",
  );
  assert.equal(scopedSessionHeader("root-tok", "0123456789abcdef"), "root-tok:0123456789abcdef");
  assert.equal(scopedSessionHeader("", "0123456789abcdef"), null);
  assert.equal(scopedSessionHeader("root-tok", "short"), null);
});
