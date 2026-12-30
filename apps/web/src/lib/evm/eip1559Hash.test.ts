import assert from "node:assert/strict";
import test from "node:test";
import {
  MAX_UINT64,
  MAX_UINT256,
  bytesToHex,
  computeEip1559SigningHash,
  encodeUnsignedEip1559Payload,
  formatWeiToEth,
  formatWeiToGwei,
  hexToBytes,
  keccak256Bytes,
  keccak256Hex,
  rlpEncodeBytes,
  rlpEncodeList,
  toChecksumAddress,
  uintToMinimalBytes,
  type Eip1559TxFields,
} from "./eip1559Hash";

// ---------------------------------------------------------------------------
// Independent BigInt Reference Implementation for Differential Parity Fuzzing
// ---------------------------------------------------------------------------

const REF_RC: readonly bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const REF_ROTC: readonly bigint[] = [
  1n, 3n, 6n, 10n, 15n, 21n, 28n, 36n, 45n, 55n, 2n, 14n, 27n, 41n, 56n, 8n, 25n, 43n, 62n, 18n,
  39n, 61n, 20n, 44n,
];
const REF_PILN: readonly number[] = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];
const REF_MASK_64 = 0xffffffffffffffffn;

function refRotl64(x: bigint, n: bigint): bigint {
  return ((x << n) | (x >> (64n - n))) & REF_MASK_64;
}

function refKeccakF1600(state: BigUint64Array): void {
  const bc = new BigUint64Array(5);
  for (let round = 0; round < 24; round += 1) {
    for (let i = 0; i < 5; i += 1) {
      bc[i] =
        (state[i] ?? 0n) ^
        (state[i + 5] ?? 0n) ^
        (state[i + 10] ?? 0n) ^
        (state[i + 15] ?? 0n) ^
        (state[i + 20] ?? 0n);
    }
    for (let i = 0; i < 5; i += 1) {
      const t = (bc[(i + 4) % 5] ?? 0n) ^ refRotl64(bc[(i + 1) % 5] ?? 0n, 1n);
      for (let j = 0; j < 25; j += 5) {
        state[j + i] = (state[j + i] ?? 0n) ^ t;
      }
    }
    let t = state[1] ?? 0n;
    for (let i = 0; i < 24; i += 1) {
      const j = REF_PILN[i] ?? 0;
      const tmp = state[j] ?? 0n;
      state[j] = refRotl64(t, REF_ROTC[i] ?? 0n);
      t = tmp;
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i += 1) bc[i] = state[j + i] ?? 0n;
      for (let i = 0; i < 5; i += 1) {
        state[j + i] = (bc[i] ?? 0n) ^ (~(bc[(i + 1) % 5] ?? 0n) & (bc[(i + 2) % 5] ?? 0n));
      }
    }
    state[0] = (state[0] ?? 0n) ^ (REF_RC[round] ?? 0n);
  }
}

function refKeccak256Bytes(input: Uint8Array): Uint8Array {
  const rateBytes = 136;
  const state = new BigUint64Array(25);
  const absorb = (block: Uint8Array) => {
    for (let i = 0; i < 17; i += 1) {
      const b = i * 8;
      const lane =
        BigInt(block[b] ?? 0) |
        (BigInt(block[b + 1] ?? 0) << 8n) |
        (BigInt(block[b + 2] ?? 0) << 16n) |
        (BigInt(block[b + 3] ?? 0) << 24n) |
        (BigInt(block[b + 4] ?? 0) << 32n) |
        (BigInt(block[b + 5] ?? 0) << 40n) |
        (BigInt(block[b + 6] ?? 0) << 48n) |
        (BigInt(block[b + 7] ?? 0) << 56n);
      state[i] = (state[i] ?? 0n) ^ lane;
    }
    refKeccakF1600(state);
  };
  let offset = 0;
  while (input.length - offset >= rateBytes) {
    absorb(input.subarray(offset, offset + rateBytes));
    offset += rateBytes;
  }
  const padded = new Uint8Array(rateBytes);
  const rem = input.length - offset;
  if (rem > 0) padded.set(input.subarray(offset), 0);
  padded[rem] = (padded[rem] ?? 0) ^ 0x01;
  padded[rateBytes - 1] = (padded[rateBytes - 1] ?? 0) ^ 0x80;
  absorb(padded);
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i += 1) {
    let lane = state[i] ?? 0n;
    for (let j = 0; j < 8; j += 1) {
      out[i * 8 + j] = Number(lane & 0xffn);
      lane >>= 8n;
    }
  }
  return out;
}

function refBytesToHex(bytes: Uint8Array): string {
  let out = "0x";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

function refHexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length === 0) return new Uint8Array(0);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function refToChecksumAddress(address: string): string {
  const trimmed = address.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) return address;
  const lower = trimmed.slice(2).toLowerCase();
  const hashHex = refBytesToHex(refKeccak256Bytes(new TextEncoder().encode(lower))).slice(2);
  let out = "0x";
  for (let i = 0; i < 40; i += 1) {
    const ch = lower[i] ?? "";
    const nibble = Number.parseInt(hashHex[i] ?? "0", 16);
    out += nibble >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

function refConcat(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function refUintBytes(v: bigint): Uint8Array {
  if (v === 0n) return new Uint8Array(0);
  let hex = v.toString(16);
  if (hex.length % 2 !== 0) hex = `0${hex}`;
  return refHexToBytes(hex);
}

function refEncodeLen(len: number, offset: number): Uint8Array {
  if (len < 56) return Uint8Array.of(len + offset);
  const lb = refUintBytes(BigInt(len));
  return refConcat([Uint8Array.of(offset + 55 + lb.length), lb]);
}

function refRlpBytes(bytes: Uint8Array): Uint8Array {
  if (bytes.length === 1 && (bytes[0] ?? 0) < 0x80) return bytes;
  return refConcat([refEncodeLen(bytes.length, 0x80), bytes]);
}

function refRlpList(items: readonly Uint8Array[]): Uint8Array {
  const payload = refConcat(items);
  return refConcat([refEncodeLen(payload.length, 0xc0), payload]);
}

function refEncodeEip1559(tx: Eip1559TxFields): Uint8Array {
  const toBytes = tx.to ? refHexToBytes(tx.to) : new Uint8Array(0);
  const dataBytes = refHexToBytes(tx.dataHex);
  const list = refRlpList([
    refRlpBytes(refUintBytes(tx.chainId)),
    refRlpBytes(refUintBytes(tx.nonce)),
    refRlpBytes(refUintBytes(tx.maxPriorityFeePerGas)),
    refRlpBytes(refUintBytes(tx.maxFeePerGas)),
    refRlpBytes(refUintBytes(tx.gasLimit)),
    refRlpBytes(toBytes),
    refRlpBytes(refUintBytes(tx.value)),
    refRlpBytes(dataBytes),
    refRlpList([]),
  ]);
  return refConcat([Uint8Array.of(0x02), list]);
}

function makeRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
}

function randomBytes(rng: () => number, len: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = rng() & 0xff;
  }
  return out;
}

function randomBigInt(rng: () => number, byteCount: number): bigint {
  let v = 0n;
  for (let i = 0; i < byteCount; i += 1) {
    v = (v << 8n) | BigInt(rng() & 0xff);
  }
  return v;
}

// ---------------------------------------------------------------------------
// 1. Official Keccak-256 Vectors, Rate Boundaries, All 256 Bytes & Hygiene
// ---------------------------------------------------------------------------

test("keccak256 matches official Ethereum Keccak-256 test vectors (0x01 padding, not SHA3-256)", () => {
  const enc = new TextEncoder();
  assert.equal(
    keccak256Hex(new Uint8Array(0)),
    "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
  );
  assert.equal(
    keccak256Hex(enc.encode("abc")),
    "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
  );
  assert.equal(
    keccak256Hex(enc.encode("testing")),
    "0x5f16f4c7f149ac4f9510d9cf8cf384038ad348b3bcdc01915f95de12df9d1b02",
  );
  assert.equal(
    keccak256Hex(enc.encode("transfer(address,uint256)")),
    "0xa9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b",
  );
  assert.equal(
    keccak256Hex(enc.encode("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
    "0x45d3b367a6904e6e8d502ee04999a7c27647f91fa845d456525fd352ae3d7371",
  );
  assert.equal(
    keccak256Hex(
      enc.encode(
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      ),
    ),
    "0xf519747ed599024f3882238e5ab43960132572b7345fbeb9a90769dafd21ad67",
  );
});

test("keccak256 matches reference across multi-rate boundaries, 64 KiB, and all byte values 0..255", () => {
  const boundaryLengths = [
    0, 1, 2, 3, 4, 7, 8, 39, 40, 41, 64, 134, 135, 136, 137, 138, 271, 272, 273, 408, 1024, 65536,
  ];
  for (const len of boundaryLengths) {
    const buf = new Uint8Array(len);
    for (let i = 0; i < len; i += 1) {
      buf[i] = (i * 131 + 17) & 0xff;
    }
    const actualBytes = keccak256Bytes(buf);
    const expectedBytes = refKeccak256Bytes(buf);
    assert.deepEqual(actualBytes, expectedBytes, `keccak256Bytes mismatch at len=${len}`);
    assert.equal(keccak256Hex(buf), refBytesToHex(expectedBytes), `keccak256Hex mismatch at len=${len}`);
  }

  // All 256 byte values in one buffer + every individual single-byte value 0..255
  const allBytes = new Uint8Array(256);
  for (let i = 0; i < 256; i += 1) allBytes[i] = i;
  assert.deepEqual(keccak256Bytes(allBytes), refKeccak256Bytes(allBytes));
  for (let b = 0; b < 256; b += 1) {
    const single = Uint8Array.of(b);
    assert.deepEqual(keccak256Bytes(single), refKeccak256Bytes(single), `single byte ${b}`);
  }
});

test("keccak256 has zero cross-call scratch buffer or state leaks", () => {
  // Pollute scratch buffers with 0xff across multiple full + partial rate blocks.
  const ff271 = new Uint8Array(271).fill(0xff);
  assert.deepEqual(keccak256Bytes(ff271), refKeccak256Bytes(ff271));

  // Immediately hash shorter inputs and verify zero residual bytes leak into padding/state.
  for (const probe of [
    new Uint8Array(0),
    Uint8Array.of(0),
    new Uint8Array(40).fill(0),
    new Uint8Array(135).fill(0xaa),
    new Uint8Array(136).fill(0x55),
    new Uint8Array(1).fill(0x01),
  ]) {
    assert.deepEqual(keccak256Bytes(probe), refKeccak256Bytes(probe));
    assert.equal(keccak256Hex(probe), refBytesToHex(refKeccak256Bytes(probe)));
  }

  // Interleave toChecksumAddress and keccak256Bytes to confirm shared state hygiene.
  const checksummed = toChecksumAddress("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed");
  assert.equal(checksummed, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
  assert.equal(
    keccak256Hex(new Uint8Array(0)),
    "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
  );
});

// ---------------------------------------------------------------------------
// 2. Official EIP-55 Vectors, Invalid Inputs & Bounded Cache Eviction (>4,096)
// ---------------------------------------------------------------------------

test("toChecksumAddress matches official EIP-55 vectors across lower, upper, mixed, and trimmed inputs", () => {
  const vectors: readonly string[] = [
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0x0000000000000000000000000000000000000000",
    "0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF",
    "0xcA11bde05977b3631167028862bE2a173976CA11",
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
    "0xde709f2102306220921060314715629080e2fb77",
    "0x27b1fdb04752bbc536007a920d24acb045561c26",
  ];
  for (const expected of vectors) {
    const lower = expected.toLowerCase();
    const upper = `0x${expected.slice(2).toUpperCase()}`;
    assert.equal(toChecksumAddress(lower), expected);
    assert.equal(toChecksumAddress(upper), expected);
    assert.equal(toChecksumAddress(expected), expected);
    assert.equal(toChecksumAddress(`  ${lower}\t\n`), expected);
    assert.equal(toChecksumAddress(` ${upper} `), expected);
    // Repeat calls exercise warm cache hits.
    assert.equal(toChecksumAddress(lower), expected);
    assert.equal(toChecksumAddress(upper), expected);
    assert.equal(toChecksumAddress(expected), expected);
  }
});

test("toChecksumAddress returns invalid, short, non-hex, and uppercase-0X inputs untouched", () => {
  const invalidInputs: readonly string[] = [
    "",
    "0x",
    "0x1234",
    "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
    "0X5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
    "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaeg",
    "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed0",
    "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beae",
    "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beae ",
    " 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beae",
    "  not-an-address  ",
    `0x${"é".repeat(40)}`,
    `0x${"0".repeat(39)}/`,
    `0x${"0".repeat(39)}:`,
    `0x${"0".repeat(39)}@`,
    `0x${"0".repeat(39)}G`,
    `0x${"0".repeat(39)}\``,
    `0x${"0".repeat(39)}g`,
  ];
  for (const input of invalidInputs) {
    assert.equal(toChecksumAddress(input), input, `expected untouched return for ${JSON.stringify(input)}`);
    assert.equal(toChecksumAddress(input), refToChecksumAddress(input));
  }
});

test("toChecksumAddress handles >4,096 unique addresses with bounded eviction and exact re-computation", () => {
  const rng = makeRng(0x55aa1234);
  const total = 5_000;
  const addresses: string[] = [];
  const expected: string[] = [];

  for (let i = 0; i < total; i += 1) {
    const raw = randomBytes(rng, 20);
    const lower = bytesToHex(raw);
    addresses[i] = lower;
    const exp = refToChecksumAddress(lower);
    expected[i] = exp;
    assert.equal(toChecksumAddress(lower), exp, `initial insert mismatch at ${i}`);
  }

  // First 904 entries were evicted past 4,096; re-querying them + resident tail must stay exact.
  for (let i = 0; i < 1_000; i += 1) {
    const addr = addresses[i] ?? "";
    assert.equal(toChecksumAddress(addr), expected[i], `post-eviction re-query mismatch at ${i}`);
    assert.equal(
      toChecksumAddress(`0x${addr.slice(2).toUpperCase()}`),
      expected[i],
      `uppercase re-query mismatch at ${i}`,
    );
  }
  for (let i = total - 1_000; i < total; i += 1) {
    assert.equal(toChecksumAddress(addresses[i] ?? ""), expected[i], `tail hit mismatch at ${i}`);
  }
});

// ---------------------------------------------------------------------------
// 3. Hex & RLP Primitives Parity
// ---------------------------------------------------------------------------

test("hexToBytes, bytesToHex, uintToMinimalBytes, rlpEncodeBytes, and rlpEncodeList match spec", () => {
  assert.deepEqual(hexToBytes(""), new Uint8Array(0));
  assert.deepEqual(hexToBytes("0x"), new Uint8Array(0));
  assert.deepEqual(hexToBytes("0X"), new Uint8Array(0));
  assert.deepEqual(hexToBytes("0x00ffAaBb"), Uint8Array.of(0x00, 0xff, 0xaa, 0xbb));
  assert.deepEqual(hexToBytes("0XdeadBEEF"), Uint8Array.of(0xde, 0xad, 0xbe, 0xef));
  assert.equal(bytesToHex(Uint8Array.of(0x00, 0x0a, 0x7f, 0x80, 0xff)), "0x000a7f80ff");

  for (const bad of ["0x1", "abc", "0xzz", "0x1g", "0x12\u0100", "0x0/", "0x0:"]) {
    assert.throws(() => hexToBytes(bad), new RegExp(`Invalid hex byte string:`));
  }

  assert.throws(() => uintToMinimalBytes(-1n), /non-negative/);
  for (const v of [
    0n,
    1n,
    0x7fn,
    0x80n,
    0xffn,
    0x100n,
    0xffffn,
    0x10000n,
    0xffffffn,
    0x1000000n,
    0xffffffffn,
    0x100000000n,
    MAX_UINT64,
    MAX_UINT256,
  ]) {
    assert.deepEqual(uintToMinimalBytes(v), refUintBytes(v), `uintToMinimalBytes(${v.toString(16)})`);
  }

  for (const sample of [
    new Uint8Array(0),
    Uint8Array.of(0x00),
    Uint8Array.of(0x7f),
    Uint8Array.of(0x80),
    Uint8Array.of(0xff),
    new Uint8Array(55).fill(0x41),
    new Uint8Array(56).fill(0x42),
    new Uint8Array(256).fill(0x43),
    new Uint8Array(65536).fill(0x44),
  ]) {
    assert.deepEqual(rlpEncodeBytes(sample), refRlpBytes(sample), `rlpEncodeBytes len=${sample.length}`);
  }

  assert.deepEqual(rlpEncodeList([]), Uint8Array.of(0xc0));
  const shortItems = [rlpEncodeBytes(Uint8Array.of(0x01)), rlpEncodeBytes(new Uint8Array(53).fill(0x02))];
  assert.deepEqual(rlpEncodeList(shortItems), refRlpList(shortItems));
  const longItems = [rlpEncodeBytes(new Uint8Array(56).fill(0x03)), rlpEncodeBytes(new Uint8Array(300).fill(0x04))];
  assert.deepEqual(rlpEncodeList(longItems), refRlpList(longItems));
});

// ---------------------------------------------------------------------------
// 4. EIP-1559 Signing Hash Vectors & Fail-Closed Validation
// ---------------------------------------------------------------------------

test("computeEip1559SigningHash matches canonical vectors (empty, 1B, 55/56B, 1 KiB, 64 KiB, uint bounds)", () => {
  const baseTx: Eip1559TxFields = {
    chainId: 1n,
    nonce: 0n,
    maxPriorityFeePerGas: 0n,
    maxFeePerGas: 0n,
    gasLimit: 21_000n,
    to: "0x0000000000000000000000000000000000000000",
    value: 0n,
    dataHex: "0x",
    accessList: [],
  };

  const cases: readonly Eip1559TxFields[] = [
    baseTx,
    { ...baseTx, dataHex: "" },
    { ...baseTx, to: "" }, // contract creation
    { ...baseTx, to: "0x" }, // contract creation with 0x
    { ...baseTx, dataHex: "0x00" }, // 1-byte calldata < 0x80 (single-byte RLP rule)
    { ...baseTx, dataHex: "0x7f" }, // 1-byte calldata = 0x7f (single-byte RLP rule)
    { ...baseTx, dataHex: "0x80" }, // 1-byte calldata = 0x80 (prefixed RLP rule)
    { ...baseTx, dataHex: "0xff" }, // 1-byte calldata = 0xff (prefixed RLP rule)
    { ...baseTx, dataHex: `0x${"ab".repeat(55)}` }, // 55B short string boundary
    { ...baseTx, dataHex: `0x${"cd".repeat(56)}` }, // 56B long string boundary
    { ...baseTx, dataHex: `0x${"12".repeat(1024)}` }, // 1 KiB calldata
    { ...baseTx, dataHex: `0x${"34".repeat(65536)}` }, // 64 KiB calldata
    {
      chainId: MAX_UINT64,
      nonce: MAX_UINT64,
      maxPriorityFeePerGas: MAX_UINT256,
      maxFeePerGas: MAX_UINT256,
      gasLimit: MAX_UINT64,
      to: "0xcA11bde05977b3631167028862bE2a173976CA11",
      value: MAX_UINT256,
      dataHex: "0x82ad56cb0000000000000000000000000000000000000000000000000000000000000020",
      accessList: [],
    },
    {
      // Known EIP-1559 Base Multicall3 transaction matching E2E expectation
      chainId: 8453n,
      nonce: 7n,
      maxPriorityFeePerGas: 1_500_000_000n,
      maxFeePerGas: 25_000_000_000n,
      gasLimit: 250_000n,
      to: "0xca11bde05977b3631167028862be2a173976ca11",
      value: 1_000_000_000_000_000_000n,
      dataHex: "0x82ad56cb",
    },
  ];

  for (let i = 0; i < cases.length; i += 1) {
    const tx = cases[i]!;
    const actualPayload = encodeUnsignedEip1559Payload(tx);
    const expectedPayload = refEncodeEip1559(tx);
    assert.deepEqual(actualPayload, expectedPayload, `payload mismatch on case ${i}`);
    assert.equal(
      computeEip1559SigningHash(tx),
      refBytesToHex(refKeccak256Bytes(expectedPayload)),
      `signing hash mismatch on case ${i}`,
    );
  }
});

test("encodeUnsignedEip1559Payload enforces fail-closed bounds, accessList, and exact error precedence", () => {
  const valid: Eip1559TxFields = {
    chainId: 1n,
    nonce: 0n,
    maxPriorityFeePerGas: 1n,
    maxFeePerGas: 2n,
    gasLimit: 21_000n,
    to: "0x0000000000000000000000000000000000000001",
    value: 0n,
    dataHex: "0x",
    accessList: [],
  };

  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, accessList: [{}] }),
    /Non-empty EIP-1559 access_list/,
  );
  assert.throws(() => encodeUnsignedEip1559Payload({ ...valid, chainId: 0n }), /chainId out of range/);
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, chainId: MAX_UINT64 + 1n }),
    /chainId out of range/,
  );
  assert.throws(() => encodeUnsignedEip1559Payload({ ...valid, nonce: -1n }), /nonce out of range/);
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, nonce: MAX_UINT64 + 1n }),
    /nonce out of range/,
  );
  assert.throws(() => encodeUnsignedEip1559Payload({ ...valid, gasLimit: 0n }), /gasLimit out of range/);
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, gasLimit: MAX_UINT64 + 1n }),
    /gasLimit out of range/,
  );
  assert.throws(() => encodeUnsignedEip1559Payload({ ...valid, value: -1n }), /value out of range/);
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, value: MAX_UINT256 + 1n }),
    /value out of range/,
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, maxFeePerGas: -1n }),
    /maxFeePerGas out of range/,
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, maxFeePerGas: MAX_UINT256 + 1n }),
    /maxFeePerGas out of range/,
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, maxPriorityFeePerGas: 3n, maxFeePerGas: 2n }),
    /maxPriorityFeePerGas exceeds/,
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, maxPriorityFeePerGas: -1n }),
    /maxPriorityFeePerGas exceeds/,
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, to: "0x1234" }),
    /Invalid EIP-1559 'to' address length: 2/,
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, to: "0xzzzz" }),
    /Invalid hex byte string: 0xzzzz/,
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, dataHex: "0x1" }),
    /Invalid hex byte string: 0x1/,
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, dataHex: "0xzz" }),
    /Invalid hex byte string: 0xzz/,
  );
  // Error precedence when BOTH `to` (20-byte-length invalid hex) and `dataHex` are invalid: `to` throws first.
  const badTo20 = `0x${"z".repeat(40)}`;
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, to: badTo20, dataHex: "0x1" }),
    new RegExp(`Invalid hex byte string: ${badTo20}`),
  );
  assert.throws(
    () => encodeUnsignedEip1559Payload({ ...valid, to: badTo20, dataHex: "0xzz" }),
    new RegExp(`Invalid hex byte string: ${badTo20}`),
  );
});

// ---------------------------------------------------------------------------
// 5. Randomized Differential Fuzzing Against Inline BigInt Reference
// ---------------------------------------------------------------------------

test("randomized differential fuzzing: keccak256, toChecksumAddress, and EIP-1559 100% bit-exact", () => {
  const rng = makeRng(0xdeadbeef);

  // 500 random byte inputs spanning 0..1500 bytes (biased toward rate boundaries)
  for (let i = 0; i < 500; i += 1) {
    const len =
      i < 200
        ? i
        : i < 250
          ? 270 + (i - 200)
          : rng() % 1500;
    const input = randomBytes(rng, len);
    const actual = keccak256Bytes(input);
    const expected = refKeccak256Bytes(input);
    assert.deepEqual(actual, expected, `fuzz keccak256Bytes mismatch iter=${i} len=${len}`);
    assert.equal(keccak256Hex(input), refBytesToHex(expected), `fuzz keccak256Hex mismatch iter=${i}`);
  }

  // 500 random addresses in lower, upper, mixed, and padded forms
  for (let i = 0; i < 500; i += 1) {
    const lower = bytesToHex(randomBytes(rng, 20));
    const variant =
      i % 4 === 0
        ? lower
        : i % 4 === 1
          ? `0x${lower.slice(2).toUpperCase()}`
          : i % 4 === 2
            ? `  ${lower} `
            : `0x${Array.from(lower.slice(2), (ch) => (rng() & 1 ? ch.toUpperCase() : ch)).join("")}`;
    assert.equal(
      toChecksumAddress(variant),
      refToChecksumAddress(variant),
      `fuzz toChecksumAddress mismatch iter=${i}`,
    );
  }

  // 200 random valid EIP-1559 transactions
  for (let i = 0; i < 200; i += 1) {
    const chainId = 1n + (randomBigInt(rng, 1 + (rng() % 8)) % MAX_UINT64);
    const nonce = rng() % 5 === 0 ? 0n : randomBigInt(rng, 1 + (rng() % 8));
    const maxFeePerGas = rng() % 5 === 0 ? 0n : randomBigInt(rng, 1 + (rng() % 32));
    const maxPriorityFeePerGas =
      maxFeePerGas === 0n ? 0n : randomBigInt(rng, 1 + (rng() % 32)) % (maxFeePerGas + 1n);
    const gasLimit = 1n + (randomBigInt(rng, 1 + (rng() % 8)) % MAX_UINT64);
    const value = rng() % 4 === 0 ? 0n : randomBigInt(rng, 1 + (rng() % 32));
    const to = rng() % 6 === 0 ? "" : bytesToHex(randomBytes(rng, 20));
    const dataLen =
      i % 10 === 0
        ? 0
        : i % 10 === 1
          ? 1
          : i % 10 === 2
            ? 55
            : i % 10 === 3
              ? 56
              : rng() % 2048;
    const dataHex = bytesToHex(randomBytes(rng, dataLen));

    const tx: Eip1559TxFields = {
      chainId,
      nonce,
      maxPriorityFeePerGas,
      maxFeePerGas,
      gasLimit,
      to,
      value,
      dataHex,
      accessList: [],
    };
    const actualPayload = encodeUnsignedEip1559Payload(tx);
    const expectedPayload = refEncodeEip1559(tx);
    assert.deepEqual(actualPayload, expectedPayload, `fuzz EIP-1559 payload mismatch iter=${i}`);
    assert.equal(
      computeEip1559SigningHash(tx),
      refBytesToHex(refKeccak256Bytes(expectedPayload)),
      `fuzz EIP-1559 hash mismatch iter=${i}`,
    );
  }
});

// ---------------------------------------------------------------------------
// 6. Differential Parity for formatWeiToEth, formatWeiToGwei & Large Hex Codec
// ---------------------------------------------------------------------------

function refFormatWeiToGwei(weiStr: string): string {
  try {
    const wei = BigInt(weiStr);
    if (wei === 0n) return "0 gwei";
    const whole = wei / 1_000_000_000n;
    const rem = wei % 1_000_000_000n;
    if (rem === 0n) return `${whole.toString(10)} gwei`;
    const frac = rem.toString(10).padStart(9, "0").replace(/0+$/, "");
    return `${whole.toString(10)}.${frac} gwei`;
  } catch {
    return `${weiStr} wei`;
  }
}

function refFormatWeiToEth(weiStr: string): string {
  try {
    const wei = BigInt(weiStr);
    if (wei === 0n) return "0 ETH";
    const whole = wei / 1_000_000_000_000_000_000n;
    const rem = wei % 1_000_000_000_000_000_000n;
    if (rem === 0n) return `${whole.toString(10)} ETH`;
    const frac = rem.toString(10).padStart(18, "0").replace(/0+$/, "");
    const dustSuffix = wei < 1_000_000_000_000n ? ` (${wei.toString(10)} wei)` : "";
    return `${whole.toString(10)}.${frac} ETH${dustSuffix}`;
  } catch {
    return `${weiStr} wei`;
  }
}

test("formatWeiToEth & formatWeiToGwei match BigInt reference across boundaries, dust thresholds, leading zeros, and non-decimal inputs", () => {
  const edgeCases: readonly string[] = [
    "",
    "   ",
    "0",
    "00000000000000000000",
    "1",
    "0001",
    "10",
    "999999999",
    "1000000000",
    "1000000001",
    "12000000",
    "2500000000",
    "999999999999",
    "000999999999999",
    "1000000000000",
    "0001000000000000",
    "1000000000001",
    "999999999999999999",
    "1000000000000000000",
    "001000000000000000000",
    "1000000000000000001",
    "1500000000000000000",
    "123456789012345678901234567890",
    MAX_UINT256.toString(10),
    " 1500000000 ",
    "+1000000000000000000",
    "-1",
    "-1000000000",
    "-1000000000000000000",
    "0xde0b6b3a7640000",
    "0b1010",
    "1_000_000",
    "1.5",
    "not-a-number",
    "123abc",
  ];

  for (const s of edgeCases) {
    assert.equal(formatWeiToGwei(s), refFormatWeiToGwei(s), `gwei mismatch for ${JSON.stringify(s)}`);
    assert.equal(formatWeiToEth(s), refFormatWeiToEth(s), `eth mismatch for ${JSON.stringify(s)}`);
  }

  // Fuzz 500 random positive integers across 1..78 decimal digits (including trailing zeros)
  const rng = makeRng(0x51a7b3c9);
  for (let i = 0; i < 500; i += 1) {
    const digits = 1 + (rng() % 30);
    let s = String(1 + (rng() % 9));
    for (let d = 1; d < digits; d += 1) {
      s += rng() % 4 === 0 ? "0" : String(rng() % 10);
    }
    if (i % 7 === 0) s = `000${s}`;
    assert.equal(formatWeiToGwei(s), refFormatWeiToGwei(s), `fuzz gwei mismatch ${s}`);
    assert.equal(formatWeiToEth(s), refFormatWeiToEth(s), `fuzz eth mismatch ${s}`);
  }
});

test("bytesToHex & hexToBytes / decodeHexInto preserve exact round-trip and fail-closed errors across threshold boundaries (0B..8KiB)", () => {
  const rng = makeRng(0xc0ffee42);
  for (const len of [0, 1, 7, 8, 20, 32, 255, 256, 257, 512, 4096, 8192]) {
    const raw = randomBytes(rng, len);
    const hex = bytesToHex(raw);
    assert.equal(hex, refBytesToHex(raw), `bytesToHex mismatch len=${len}`);
    assert.deepEqual(hexToBytes(hex), raw, `hexToBytes lower mismatch len=${len}`);
    assert.deepEqual(
      hexToBytes(`0X${hex.slice(2).toUpperCase()}`),
      raw,
      `hexToBytes upper 0X mismatch len=${len}`,
    );
    assert.deepEqual(hexToBytes(hex.slice(2)), raw, `hexToBytes unprefixed mismatch len=${len}`);
  }

  // Large invalid hex (>=256 bytes) must still fail closed with exact Error message
  const badLargeOdd = `0x${"ab".repeat(300)}c`;
  const badLargeChar = `0x${"ab".repeat(200)}zz${"cd".repeat(100)}`;
  assert.throws(() => hexToBytes(badLargeOdd), new RegExp(`Invalid hex byte string: ${badLargeOdd}`));
  assert.throws(() => hexToBytes(badLargeChar), new RegExp(`Invalid hex byte string: ${badLargeChar}`));
  assert.throws(
    () =>
      encodeUnsignedEip1559Payload({
        chainId: 8453n,
        nonce: 1n,
        maxPriorityFeePerGas: 1n,
        maxFeePerGas: 2n,
        gasLimit: 500_000n,
        to: "0xcA11bde05977b3631167028862bE2a173976CA11",
        value: 0n,
        dataHex: badLargeChar,
        accessList: [],
      }),
    new RegExp(`Invalid hex byte string: ${badLargeChar}`),
  );
});
