/**
 * Zero-dependency pure-TypeScript Ethereum Keccak-256, EIP-55 checksum, canonical RLP,
 * and EIP-1559 (type 0x02) unsigned transaction signing-hash helper.
 *
 * - Implements original Ethereum Keccak-256 (0x01 padding byte, NOT NIST SHA3-256 0x06)
 *   using an unrolled 32-bit split-lane `(lo, hi)` `Int32Array` Keccak-f[1600] permutation
 *   with zero `BigInt` heap allocations.
 * - Computes `keccak256(0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
 *   gasLimit, to, value, data, accessList]))` per EIP-2718 + EIP-1559 in a single buffer.
 * - Used for hardware-wallet signing-hash verification and fail-closed backend hash parity.
 */

const KECCAK_ROUNDS = 24;
const KECCAK_RATE_BYTES = 136; // (1600 - 2*256) / 8

// Precomputed Keccak-f[1600] round constants split into 32-bit (lo, hi) lanes.
const RC_LO = new Int32Array([
  0x00000001, 0x00008082, 0x0000808a, 0x80008000 | 0, 0x0000808b, 0x80000001 | 0, 0x80008081 | 0,
  0x00008009, 0x0000008a, 0x00000088, 0x80008009 | 0, 0x8000000a | 0, 0x8000808b | 0, 0x0000008b,
  0x00008089, 0x00008003, 0x00008002, 0x00000080, 0x0000800a, 0x8000000a | 0, 0x80008081 | 0,
  0x00008080, 0x80000001 | 0, 0x80008008 | 0,
]);

const RC_HI = new Int32Array([
  0x00000000, 0x00000000, 0x80000000 | 0, 0x80000000 | 0, 0x00000000, 0x00000000, 0x80000000 | 0,
  0x80000000 | 0, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x80000000 | 0,
  0x80000000 | 0, 0x80000000 | 0, 0x80000000 | 0, 0x80000000 | 0, 0x00000000, 0x80000000 | 0,
  0x80000000 | 0, 0x80000000 | 0, 0x00000000, 0x80000000 | 0,
]);

// Reusable synchronous scratch buffers (always zeroed before absorption; no cross-call byte leaks).
const KECCAK_STATE = new Int32Array(50);
const KECCAK_PADDED = new Uint8Array(KECCAK_RATE_BYTES);
const ADDR_ASCII = new Uint8Array(40);
const ADDR_OUT_CODES = new Uint8Array(40);

// 256-entry byte -> 2-char lowercase hex LUT and 128-entry ASCII -> nibble LUT.
const HEX_DIGITS = "0123456789abcdef";
const HEX_LUT: readonly string[] = Array.from(
  { length: 256 },
  (_, i) => HEX_DIGITS.charAt(i >>> 4) + HEX_DIGITS.charAt(i & 0x0f),
);

const HEX_VAL = new Int8Array(128).fill(-1);
for (let i = 0; i < 10; i += 1) {
  HEX_VAL[0x30 + i] = i; // '0'..'9'
}
for (let i = 0; i < 6; i += 1) {
  HEX_VAL[0x41 + i] = 10 + i; // 'A'..'F'
  HEX_VAL[0x61 + i] = 10 + i; // 'a'..'f'
}

interface Uint8ArrayWithHex extends Uint8Array {
  toHex?: () => string;
  setFromHex?: (hex: string) => { readonly read: number; readonly written: number };
}

interface Uint8ArrayConstructorWithHex {
  fromHex?: (hex: string) => Uint8Array;
}

const HAS_NATIVE_TO_HEX =
  typeof (Uint8Array.prototype as Uint8ArrayWithHex).toHex === "function";
const HAS_NATIVE_SET_FROM_HEX =
  typeof (Uint8Array.prototype as Uint8ArrayWithHex).setFromHex === "function";
const NATIVE_FROM_HEX = (Uint8Array as unknown as Uint8ArrayConstructorWithHex).fromHex;
const HAS_NATIVE_FROM_HEX = typeof NATIVE_FROM_HEX === "function";

// Only use native ES2025 hex decode for >=256-byte payloads (512 hex chars) where C++ SIMD wins;
// shorter inputs (32B hashes, 20B addresses, small calldata) stay faster on the inline JS LUT.
const NATIVE_HEX_DECODE_MIN_BYTES = 256;
const ZERO_PAD_18 = "000000000000000000";

// Lowercase ASCII byte for valid hex chars ('A'..'F' folded to 'a'..'f'), 0 for invalid.
const HEX_LOWER_ASCII = new Uint8Array(128);
for (let i = 0; i < 10; i += 1) {
  HEX_LOWER_ASCII[0x30 + i] = 0x30 + i;
}
for (let i = 0; i < 6; i += 1) {
  HEX_LOWER_ASCII[0x41 + i] = 0x61 + i;
  HEX_LOWER_ASCII[0x61 + i] = 0x61 + i;
}

const CHECKSUM_CACHE_MAX = 4_096;
const CHECKSUM_CACHE_MASK = CHECKSUM_CACHE_MAX - 1;
const CHECKSUM_CACHE = new Map<string, string>();
const CHECKSUM_CACHE_KEYS: string[] = Array.from({ length: CHECKSUM_CACHE_MAX }, () => "");
let checksumCacheCursor = 0;

function keccakF1600(state: Int32Array): void {
  let s00l = state[0] ?? 0;
  let s00h = state[1] ?? 0;
  let s01l = state[2] ?? 0;
  let s01h = state[3] ?? 0;
  let s02l = state[4] ?? 0;
  let s02h = state[5] ?? 0;
  let s03l = state[6] ?? 0;
  let s03h = state[7] ?? 0;
  let s04l = state[8] ?? 0;
  let s04h = state[9] ?? 0;
  let s05l = state[10] ?? 0;
  let s05h = state[11] ?? 0;
  let s06l = state[12] ?? 0;
  let s06h = state[13] ?? 0;
  let s07l = state[14] ?? 0;
  let s07h = state[15] ?? 0;
  let s08l = state[16] ?? 0;
  let s08h = state[17] ?? 0;
  let s09l = state[18] ?? 0;
  let s09h = state[19] ?? 0;
  let s10l = state[20] ?? 0;
  let s10h = state[21] ?? 0;
  let s11l = state[22] ?? 0;
  let s11h = state[23] ?? 0;
  let s12l = state[24] ?? 0;
  let s12h = state[25] ?? 0;
  let s13l = state[26] ?? 0;
  let s13h = state[27] ?? 0;
  let s14l = state[28] ?? 0;
  let s14h = state[29] ?? 0;
  let s15l = state[30] ?? 0;
  let s15h = state[31] ?? 0;
  let s16l = state[32] ?? 0;
  let s16h = state[33] ?? 0;
  let s17l = state[34] ?? 0;
  let s17h = state[35] ?? 0;
  let s18l = state[36] ?? 0;
  let s18h = state[37] ?? 0;
  let s19l = state[38] ?? 0;
  let s19h = state[39] ?? 0;
  let s20l = state[40] ?? 0;
  let s20h = state[41] ?? 0;
  let s21l = state[42] ?? 0;
  let s21h = state[43] ?? 0;
  let s22l = state[44] ?? 0;
  let s22h = state[45] ?? 0;
  let s23l = state[46] ?? 0;
  let s23h = state[47] ?? 0;
  let s24l = state[48] ?? 0;
  let s24h = state[49] ?? 0;

  let b0l = 0;
  let b0h = 0;
  let b1l = 0;
  let b1h = 0;
  let b2l = 0;
  let b2h = 0;
  let b3l = 0;
  let b3h = 0;
  let b4l = 0;
  let b4h = 0;
  let dl = 0;
  let dh = 0;
  let tl = 0;
  let th = 0;
  let nl = 0;
  let nh = 0;

  for (let round = 0; round < KECCAK_ROUNDS; round += 1) {
    // Theta: column parities
    b0l = s00l ^ s05l ^ s10l ^ s15l ^ s20l;
    b0h = s00h ^ s05h ^ s10h ^ s15h ^ s20h;
    b1l = s01l ^ s06l ^ s11l ^ s16l ^ s21l;
    b1h = s01h ^ s06h ^ s11h ^ s16h ^ s21h;
    b2l = s02l ^ s07l ^ s12l ^ s17l ^ s22l;
    b2h = s02h ^ s07h ^ s12h ^ s17h ^ s22h;
    b3l = s03l ^ s08l ^ s13l ^ s18l ^ s23l;
    b3h = s03h ^ s08h ^ s13h ^ s18h ^ s23h;
    b4l = s04l ^ s09l ^ s14l ^ s19l ^ s24l;
    b4h = s04h ^ s09h ^ s14h ^ s19h ^ s24h;

    dl = b4l ^ ((b1l << 1) | (b1h >>> 31));
    dh = b4h ^ ((b1h << 1) | (b1l >>> 31));
    s00l ^= dl; s00h ^= dh;
    s05l ^= dl; s05h ^= dh;
    s10l ^= dl; s10h ^= dh;
    s15l ^= dl; s15h ^= dh;
    s20l ^= dl; s20h ^= dh;

    dl = b0l ^ ((b2l << 1) | (b2h >>> 31));
    dh = b0h ^ ((b2h << 1) | (b2l >>> 31));
    s01l ^= dl; s01h ^= dh;
    s06l ^= dl; s06h ^= dh;
    s11l ^= dl; s11h ^= dh;
    s16l ^= dl; s16h ^= dh;
    s21l ^= dl; s21h ^= dh;

    dl = b1l ^ ((b3l << 1) | (b3h >>> 31));
    dh = b1h ^ ((b3h << 1) | (b3l >>> 31));
    s02l ^= dl; s02h ^= dh;
    s07l ^= dl; s07h ^= dh;
    s12l ^= dl; s12h ^= dh;
    s17l ^= dl; s17h ^= dh;
    s22l ^= dl; s22h ^= dh;

    dl = b2l ^ ((b4l << 1) | (b4h >>> 31));
    dh = b2h ^ ((b4h << 1) | (b4l >>> 31));
    s03l ^= dl; s03h ^= dh;
    s08l ^= dl; s08h ^= dh;
    s13l ^= dl; s13h ^= dh;
    s18l ^= dl; s18h ^= dh;
    s23l ^= dl; s23h ^= dh;

    dl = b3l ^ ((b0l << 1) | (b0h >>> 31));
    dh = b3h ^ ((b0h << 1) | (b0l >>> 31));
    s04l ^= dl; s04h ^= dh;
    s09l ^= dl; s09h ^= dh;
    s14l ^= dl; s14h ^= dh;
    s19l ^= dl; s19h ^= dh;
    s24l ^= dl; s24h ^= dh;

    // Rho + Pi (unrolled 24-cycle with compile-time immediate shifts)
    tl = s01l; th = s01h;

    nl = s10l; nh = s10h;
    s10l = (tl << 1) | (th >>> 31); s10h = (th << 1) | (tl >>> 31);
    tl = nl; th = nh;

    nl = s07l; nh = s07h;
    s07l = (tl << 3) | (th >>> 29); s07h = (th << 3) | (tl >>> 29);
    tl = nl; th = nh;

    nl = s11l; nh = s11h;
    s11l = (tl << 6) | (th >>> 26); s11h = (th << 6) | (tl >>> 26);
    tl = nl; th = nh;

    nl = s17l; nh = s17h;
    s17l = (tl << 10) | (th >>> 22); s17h = (th << 10) | (tl >>> 22);
    tl = nl; th = nh;

    nl = s18l; nh = s18h;
    s18l = (tl << 15) | (th >>> 17); s18h = (th << 15) | (tl >>> 17);
    tl = nl; th = nh;

    nl = s03l; nh = s03h;
    s03l = (tl << 21) | (th >>> 11); s03h = (th << 21) | (tl >>> 11);
    tl = nl; th = nh;

    nl = s05l; nh = s05h;
    s05l = (tl << 28) | (th >>> 4); s05h = (th << 28) | (tl >>> 4);
    tl = nl; th = nh;

    nl = s16l; nh = s16h;
    s16l = (th << 4) | (tl >>> 28); s16h = (tl << 4) | (th >>> 28);
    tl = nl; th = nh;

    nl = s08l; nh = s08h;
    s08l = (th << 13) | (tl >>> 19); s08h = (tl << 13) | (th >>> 19);
    tl = nl; th = nh;

    nl = s21l; nh = s21h;
    s21l = (th << 23) | (tl >>> 9); s21h = (tl << 23) | (th >>> 9);
    tl = nl; th = nh;

    nl = s24l; nh = s24h;
    s24l = (tl << 2) | (th >>> 30); s24h = (th << 2) | (tl >>> 30);
    tl = nl; th = nh;

    nl = s04l; nh = s04h;
    s04l = (tl << 14) | (th >>> 18); s04h = (th << 14) | (tl >>> 18);
    tl = nl; th = nh;

    nl = s15l; nh = s15h;
    s15l = (tl << 27) | (th >>> 5); s15h = (th << 27) | (tl >>> 5);
    tl = nl; th = nh;

    nl = s23l; nh = s23h;
    s23l = (th << 9) | (tl >>> 23); s23h = (tl << 9) | (th >>> 23);
    tl = nl; th = nh;

    nl = s19l; nh = s19h;
    s19l = (th << 24) | (tl >>> 8); s19h = (tl << 24) | (th >>> 8);
    tl = nl; th = nh;

    nl = s13l; nh = s13h;
    s13l = (tl << 8) | (th >>> 24); s13h = (th << 8) | (tl >>> 24);
    tl = nl; th = nh;

    nl = s12l; nh = s12h;
    s12l = (tl << 25) | (th >>> 7); s12h = (th << 25) | (tl >>> 7);
    tl = nl; th = nh;

    nl = s02l; nh = s02h;
    s02l = (th << 11) | (tl >>> 21); s02h = (tl << 11) | (th >>> 21);
    tl = nl; th = nh;

    nl = s20l; nh = s20h;
    s20l = (th << 30) | (tl >>> 2); s20h = (tl << 30) | (th >>> 2);
    tl = nl; th = nh;

    nl = s14l; nh = s14h;
    s14l = (tl << 18) | (th >>> 14); s14h = (th << 18) | (tl >>> 14);
    tl = nl; th = nh;

    nl = s22l; nh = s22h;
    s22l = (th << 7) | (tl >>> 25); s22h = (tl << 7) | (th >>> 25);
    tl = nl; th = nh;

    nl = s09l; nh = s09h;
    s09l = (th << 29) | (tl >>> 3); s09h = (tl << 29) | (th >>> 3);
    tl = nl; th = nh;

    nl = s06l; nh = s06h;
    s06l = (tl << 20) | (th >>> 12); s06h = (th << 20) | (tl >>> 12);
    tl = nl; th = nh;

    s01l = (th << 12) | (tl >>> 20); s01h = (tl << 12) | (th >>> 20);

    // Chi (5 unrolled rows)
    b0l = s00l; b0h = s00h;
    b1l = s01l; b1h = s01h;
    b2l = s02l; b2h = s02h;
    b3l = s03l; b3h = s03h;
    b4l = s04l; b4h = s04h;
    s00l = b0l ^ (~b1l & b2l); s00h = b0h ^ (~b1h & b2h);
    s01l = b1l ^ (~b2l & b3l); s01h = b1h ^ (~b2h & b3h);
    s02l = b2l ^ (~b3l & b4l); s02h = b2h ^ (~b3h & b4h);
    s03l = b3l ^ (~b4l & b0l); s03h = b3h ^ (~b4h & b0h);
    s04l = b4l ^ (~b0l & b1l); s04h = b4h ^ (~b0h & b1h);

    b0l = s05l; b0h = s05h;
    b1l = s06l; b1h = s06h;
    b2l = s07l; b2h = s07h;
    b3l = s08l; b3h = s08h;
    b4l = s09l; b4h = s09h;
    s05l = b0l ^ (~b1l & b2l); s05h = b0h ^ (~b1h & b2h);
    s06l = b1l ^ (~b2l & b3l); s06h = b1h ^ (~b2h & b3h);
    s07l = b2l ^ (~b3l & b4l); s07h = b2h ^ (~b3h & b4h);
    s08l = b3l ^ (~b4l & b0l); s08h = b3h ^ (~b4h & b0h);
    s09l = b4l ^ (~b0l & b1l); s09h = b4h ^ (~b0h & b1h);

    b0l = s10l; b0h = s10h;
    b1l = s11l; b1h = s11h;
    b2l = s12l; b2h = s12h;
    b3l = s13l; b3h = s13h;
    b4l = s14l; b4h = s14h;
    s10l = b0l ^ (~b1l & b2l); s10h = b0h ^ (~b1h & b2h);
    s11l = b1l ^ (~b2l & b3l); s11h = b1h ^ (~b2h & b3h);
    s12l = b2l ^ (~b3l & b4l); s12h = b2h ^ (~b3h & b4h);
    s13l = b3l ^ (~b4l & b0l); s13h = b3h ^ (~b4h & b0h);
    s14l = b4l ^ (~b0l & b1l); s14h = b4h ^ (~b0h & b1h);

    b0l = s15l; b0h = s15h;
    b1l = s16l; b1h = s16h;
    b2l = s17l; b2h = s17h;
    b3l = s18l; b3h = s18h;
    b4l = s19l; b4h = s19h;
    s15l = b0l ^ (~b1l & b2l); s15h = b0h ^ (~b1h & b2h);
    s16l = b1l ^ (~b2l & b3l); s16h = b1h ^ (~b2h & b3h);
    s17l = b2l ^ (~b3l & b4l); s17h = b2h ^ (~b3h & b4h);
    s18l = b3l ^ (~b4l & b0l); s18h = b3h ^ (~b4h & b0h);
    s19l = b4l ^ (~b0l & b1l); s19h = b4h ^ (~b0h & b1h);

    b0l = s20l; b0h = s20h;
    b1l = s21l; b1h = s21h;
    b2l = s22l; b2h = s22h;
    b3l = s23l; b3h = s23h;
    b4l = s24l; b4h = s24h;
    s20l = b0l ^ (~b1l & b2l); s20h = b0h ^ (~b1h & b2h);
    s21l = b1l ^ (~b2l & b3l); s21h = b1h ^ (~b2h & b3h);
    s22l = b2l ^ (~b3l & b4l); s22h = b2h ^ (~b3h & b4h);
    s23l = b3l ^ (~b4l & b0l); s23h = b3h ^ (~b4h & b0h);
    s24l = b4l ^ (~b0l & b1l); s24h = b4h ^ (~b0h & b1h);

    // Iota
    s00l ^= RC_LO[round] ?? 0;
    s00h ^= RC_HI[round] ?? 0;
  }

  state[0] = s00l;  state[1] = s00h;
  state[2] = s01l;  state[3] = s01h;
  state[4] = s02l;  state[5] = s02h;
  state[6] = s03l;  state[7] = s03h;
  state[8] = s04l;  state[9] = s04h;
  state[10] = s05l; state[11] = s05h;
  state[12] = s06l; state[13] = s06h;
  state[14] = s07l; state[15] = s07h;
  state[16] = s08l; state[17] = s08h;
  state[18] = s09l; state[19] = s09h;
  state[20] = s10l; state[21] = s10h;
  state[22] = s11l; state[23] = s11h;
  state[24] = s12l; state[25] = s12h;
  state[26] = s13l; state[27] = s13h;
  state[28] = s14l; state[29] = s14h;
  state[30] = s15l; state[31] = s15h;
  state[32] = s16l; state[33] = s16h;
  state[34] = s17l; state[35] = s17h;
  state[36] = s18l; state[37] = s18h;
  state[38] = s19l; state[39] = s19h;
  state[40] = s20l; state[41] = s20h;
  state[42] = s21l; state[43] = s21h;
  state[44] = s22l; state[45] = s22h;
  state[46] = s23l; state[47] = s23h;
  state[48] = s24l; state[49] = s24h;
}

function absorbBlockAt(state: Int32Array, buf: Uint8Array, offset: number): void {
  for (let i = 0; i < 34; i += 1) {
    const b = offset + (i << 2);
    state[i] =
      (state[i] ?? 0) ^
      ((buf[b] ?? 0) |
        ((buf[b + 1] ?? 0) << 8) |
        ((buf[b + 2] ?? 0) << 16) |
        ((buf[b + 3] ?? 0) << 24));
  }
  keccakF1600(state);
}

/** Runs Ethereum Keccak-256 over `input`, leaving the 32-byte digest in `KECCAK_STATE[0..7]`. */
function keccak256IntoState(input: Uint8Array): void {
  KECCAK_STATE.fill(0);

  const len = input.length;
  let offset = 0;
  while (len - offset >= KECCAK_RATE_BYTES) {
    absorbBlockAt(KECCAK_STATE, input, offset);
    offset += KECCAK_RATE_BYTES;
  }

  // Final padded block with Keccak domain byte 0x01 and 0x80 terminator.
  const rem = len - offset;
  for (let i = 0; i < rem; i += 1) {
    KECCAK_PADDED[i] = input[offset + i] ?? 0;
  }
  KECCAK_PADDED.fill(0, rem);
  KECCAK_PADDED[rem] = 0x01;
  KECCAK_PADDED[KECCAK_RATE_BYTES - 1] = (KECCAK_PADDED[KECCAK_RATE_BYTES - 1] ?? 0) | 0x80;
  absorbBlockAt(KECCAK_STATE, KECCAK_PADDED, 0);
}

/** Computes Ethereum Keccak-256 (32 raw bytes) over an arbitrary byte array. */
export function keccak256Bytes(input: Uint8Array): Uint8Array {
  keccak256IntoState(input);
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i += 1) {
    const w = KECCAK_STATE[i] ?? 0;
    const b = i << 2;
    out[b] = w & 0xff;
    out[b + 1] = (w >>> 8) & 0xff;
    out[b + 2] = (w >>> 16) & 0xff;
    out[b + 3] = (w >>> 24) & 0xff;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  const len = bytes.length;
  if (len === 0) return "0x";
  if (HAS_NATIVE_TO_HEX) {
    return `0x${(bytes as Uint8ArrayWithHex).toHex!()}`;
  }
  let out = "0x";
  let i = 0;
  const limit = len - 7;
  for (; i < limit; i += 8) {
    out +=
      (HEX_LUT[bytes[i] ?? 0] ?? "00") +
      (HEX_LUT[bytes[i + 1] ?? 0] ?? "00") +
      (HEX_LUT[bytes[i + 2] ?? 0] ?? "00") +
      (HEX_LUT[bytes[i + 3] ?? 0] ?? "00") +
      (HEX_LUT[bytes[i + 4] ?? 0] ?? "00") +
      (HEX_LUT[bytes[i + 5] ?? 0] ?? "00") +
      (HEX_LUT[bytes[i + 6] ?? 0] ?? "00") +
      (HEX_LUT[bytes[i + 7] ?? 0] ?? "00");
  }
  for (; i < len; i += 1) {
    out += HEX_LUT[bytes[i] ?? 0] ?? "00";
  }
  return out;
}

function hexPayloadStart(hex: string): number {
  if (
    hex.length >= 2 &&
    hex.charCodeAt(0) === 0x30 &&
    (hex.charCodeAt(1) === 0x78 || hex.charCodeAt(1) === 0x58)
  ) {
    return 2;
  }
  return 0;
}

function decodeHexInto(
  hex: string,
  start: number,
  byteLen: number,
  dst: Uint8Array,
  dstOffset: number,
): void {
  if (HAS_NATIVE_SET_FROM_HEX && byteLen >= NATIVE_HEX_DECODE_MIN_BYTES) {
    const view =
      dstOffset === 0 && dst.length === byteLen
        ? dst
        : dst.subarray(dstOffset, dstOffset + byteLen);
    const payload = start === 0 ? hex : hex.slice(start);
    let res: { readonly read: number; readonly written: number };
    try {
      res = (view as Uint8ArrayWithHex).setFromHex!(payload);
    } catch {
      throw new Error(`Invalid hex byte string: ${hex}`);
    }
    if (res.read !== payload.length || res.written !== byteLen) {
      throw new Error(`Invalid hex byte string: ${hex}`);
    }
    return;
  }
  for (let i = 0, p = start; i < byteLen; i += 1, p += 2) {
    const c1 = hex.charCodeAt(p);
    const c2 = hex.charCodeAt(p + 1);
    const h1 = c1 < 128 ? (HEX_VAL[c1] ?? -1) : -1;
    const h2 = c2 < 128 ? (HEX_VAL[c2] ?? -1) : -1;
    if ((h1 | h2) < 0) {
      throw new Error(`Invalid hex byte string: ${hex}`);
    }
    dst[dstOffset + i] = (h1 << 4) | h2;
  }
}

export function hexToBytes(hex: string): Uint8Array {
  const start = hexPayloadStart(hex);
  const hexLen = hex.length - start;
  if (hexLen === 0) return new Uint8Array(0);
  if ((hexLen & 1) !== 0) {
    throw new Error(`Invalid hex byte string: ${hex}`);
  }
  const byteLen = hexLen >>> 1;
  if (HAS_NATIVE_FROM_HEX && byteLen >= NATIVE_HEX_DECODE_MIN_BYTES) {
    const payload = start === 0 ? hex : hex.slice(start);
    try {
      return NATIVE_FROM_HEX!(payload);
    } catch {
      throw new Error(`Invalid hex byte string: ${hex}`);
    }
  }
  const out = new Uint8Array(byteLen);
  decodeHexInto(hex, start, byteLen, out, 0);
  return out;
}

export function keccak256Hex(input: Uint8Array): string {
  keccak256IntoState(input);
  let out = "0x";
  for (let i = 0; i < 8; i += 1) {
    const w = KECCAK_STATE[i] ?? 0;
    out +=
      (HEX_LUT[w & 0xff] ?? "00") +
      (HEX_LUT[(w >>> 8) & 0xff] ?? "00") +
      (HEX_LUT[(w >>> 16) & 0xff] ?? "00") +
      (HEX_LUT[(w >>> 24) & 0xff] ?? "00");
  }
  return out;
}

/**
 * Canonical EIP-55 mixed-case checksum encoder for 20-byte EVM addresses.
 * Returns the original string untouched if it is not a 40-hex-character `0x` address.
 */
export function toChecksumAddress(address: string): string {
  const directHit = CHECKSUM_CACHE.get(address);
  if (directHit !== undefined) return directHit;

  if (address.length < 42) return address;
  const candidate = address.length === 42 ? address : address.trim();
  if (
    candidate.length !== 42 ||
    candidate.charCodeAt(0) !== 0x30 ||
    candidate.charCodeAt(1) !== 0x78
  ) {
    return address;
  }
  if (candidate !== address) {
    const trimmedHit = CHECKSUM_CACHE.get(candidate);
    if (trimmedHit !== undefined) return trimmedHit;
  }

  for (let i = 0; i < 40; i += 1) {
    const code = candidate.charCodeAt(i + 2);
    const lower = code < 128 ? (HEX_LOWER_ASCII[code] ?? 0) : 0;
    if (lower === 0) return address;
    ADDR_ASCII[i] = lower;
  }

  // Dedicated 40-byte Keccak-256 absorption (10 Int32 words + 0x01 at byte 40 + 0x80 at byte 135).
  KECCAK_STATE.fill(0);
  for (let i = 0; i < 10; i += 1) {
    const b = i << 2;
    KECCAK_STATE[i] =
      (ADDR_ASCII[b] ?? 0) |
      ((ADDR_ASCII[b + 1] ?? 0) << 8) |
      ((ADDR_ASCII[b + 2] ?? 0) << 16) |
      ((ADDR_ASCII[b + 3] ?? 0) << 24);
  }
  KECCAK_STATE[10] = 0x00000001;
  KECCAK_STATE[33] = 0x80000000 | 0;
  keccakF1600(KECCAK_STATE);

  // Extract 40 nibbles directly from KECCAK_STATE[0..4] (first 20 digest bytes).
  for (let i = 0; i < 5; i += 1) {
    const w = KECCAK_STATE[i] ?? 0;
    const base = i << 3;
    const c0 = ADDR_ASCII[base] ?? 0;
    const c1 = ADDR_ASCII[base + 1] ?? 0;
    const c2 = ADDR_ASCII[base + 2] ?? 0;
    const c3 = ADDR_ASCII[base + 3] ?? 0;
    const c4 = ADDR_ASCII[base + 4] ?? 0;
    const c5 = ADDR_ASCII[base + 5] ?? 0;
    const c6 = ADDR_ASCII[base + 6] ?? 0;
    const c7 = ADDR_ASCII[base + 7] ?? 0;
    ADDR_OUT_CODES[base] = c0 >= 0x61 && (w & 0x00000080) !== 0 ? c0 - 32 : c0;
    ADDR_OUT_CODES[base + 1] = c1 >= 0x61 && (w & 0x00000008) !== 0 ? c1 - 32 : c1;
    ADDR_OUT_CODES[base + 2] = c2 >= 0x61 && (w & 0x00008000) !== 0 ? c2 - 32 : c2;
    ADDR_OUT_CODES[base + 3] = c3 >= 0x61 && (w & 0x00000800) !== 0 ? c3 - 32 : c3;
    ADDR_OUT_CODES[base + 4] = c4 >= 0x61 && (w & 0x00800000) !== 0 ? c4 - 32 : c4;
    ADDR_OUT_CODES[base + 5] = c5 >= 0x61 && (w & 0x00080000) !== 0 ? c5 - 32 : c5;
    ADDR_OUT_CODES[base + 6] = c6 >= 0x61 && w < 0 ? c6 - 32 : c6;
    ADDR_OUT_CODES[base + 7] = c7 >= 0x61 && (w & 0x08000000) !== 0 ? c7 - 32 : c7;
  }

  const checksummed = String.fromCharCode(
    0x30,
    0x78,
    ADDR_OUT_CODES[0] ?? 0,
    ADDR_OUT_CODES[1] ?? 0,
    ADDR_OUT_CODES[2] ?? 0,
    ADDR_OUT_CODES[3] ?? 0,
    ADDR_OUT_CODES[4] ?? 0,
    ADDR_OUT_CODES[5] ?? 0,
    ADDR_OUT_CODES[6] ?? 0,
    ADDR_OUT_CODES[7] ?? 0,
    ADDR_OUT_CODES[8] ?? 0,
    ADDR_OUT_CODES[9] ?? 0,
    ADDR_OUT_CODES[10] ?? 0,
    ADDR_OUT_CODES[11] ?? 0,
    ADDR_OUT_CODES[12] ?? 0,
    ADDR_OUT_CODES[13] ?? 0,
    ADDR_OUT_CODES[14] ?? 0,
    ADDR_OUT_CODES[15] ?? 0,
    ADDR_OUT_CODES[16] ?? 0,
    ADDR_OUT_CODES[17] ?? 0,
    ADDR_OUT_CODES[18] ?? 0,
    ADDR_OUT_CODES[19] ?? 0,
    ADDR_OUT_CODES[20] ?? 0,
    ADDR_OUT_CODES[21] ?? 0,
    ADDR_OUT_CODES[22] ?? 0,
    ADDR_OUT_CODES[23] ?? 0,
    ADDR_OUT_CODES[24] ?? 0,
    ADDR_OUT_CODES[25] ?? 0,
    ADDR_OUT_CODES[26] ?? 0,
    ADDR_OUT_CODES[27] ?? 0,
    ADDR_OUT_CODES[28] ?? 0,
    ADDR_OUT_CODES[29] ?? 0,
    ADDR_OUT_CODES[30] ?? 0,
    ADDR_OUT_CODES[31] ?? 0,
    ADDR_OUT_CODES[32] ?? 0,
    ADDR_OUT_CODES[33] ?? 0,
    ADDR_OUT_CODES[34] ?? 0,
    ADDR_OUT_CODES[35] ?? 0,
    ADDR_OUT_CODES[36] ?? 0,
    ADDR_OUT_CODES[37] ?? 0,
    ADDR_OUT_CODES[38] ?? 0,
    ADDR_OUT_CODES[39] ?? 0,
  );
  if (CHECKSUM_CACHE.size >= CHECKSUM_CACHE_MAX) {
    const oldest = CHECKSUM_CACHE_KEYS[checksumCacheCursor];
    if (oldest) {
      CHECKSUM_CACHE.delete(oldest);
    }
  }
  CHECKSUM_CACHE_KEYS[checksumCacheCursor] = candidate;
  checksumCacheCursor = (checksumCacheCursor + 1) & CHECKSUM_CACHE_MASK;
  CHECKSUM_CACHE.set(candidate, checksummed);
  return checksummed;
}

function minimalNumberByteLen(len: number): number {
  if (len <= 0xff) return 1;
  if (len <= 0xffff) return 2;
  if (len <= 0xffffff) return 3;
  if (len <= 0xffffffff) return 4;
  let count = 0;
  let rem = len;
  while (rem > 0) {
    rem = Math.floor(rem / 256);
    count += 1;
  }
  return count;
}

function rlpPrefixLen(len: number): number {
  return len < 56 ? 1 : 1 + minimalNumberByteLen(len);
}

function writeRlpLength(dst: Uint8Array, offset: number, len: number, base: number): number {
  if (len < 56) {
    dst[offset] = base + len;
    return offset + 1;
  }
  const lenByteCount = minimalNumberByteLen(len);
  dst[offset] = base + 55 + lenByteCount;
  if (lenByteCount <= 4) {
    let v = len;
    for (let i = lenByteCount; i >= 1; i -= 1) {
      dst[offset + i] = v & 0xff;
      v >>>= 8;
    }
  } else {
    let v = len;
    for (let i = lenByteCount; i >= 1; i -= 1) {
      dst[offset + i] = v % 256;
      v = Math.floor(v / 256);
    }
  }
  return offset + 1 + lenByteCount;
}

function minimalBigIntByteLen(value: bigint): number {
  if (value === 0n) return 0;
  if (value <= 0xffffffffn) {
    const v = Number(value);
    if (v <= 0xff) return 1;
    if (v <= 0xffff) return 2;
    if (v <= 0xffffff) return 3;
    return 4;
  }
  let len = 4;
  let tmp = value >> 32n;
  while (tmp > 0n) {
    tmp >>= 8n;
    len += 1;
  }
  return len;
}

function writeMinimalBigInt(
  dst: Uint8Array,
  offset: number,
  value: bigint,
  byteLen: number,
): number {
  if (byteLen === 0) return offset;
  if (byteLen <= 4) {
    let v = Number(value);
    for (let i = byteLen - 1; i >= 0; i -= 1) {
      dst[offset + i] = v & 0xff;
      v >>>= 8;
    }
    return offset + byteLen;
  }
  let tmp = value;
  for (let i = byteLen - 1; i >= 0; i -= 1) {
    dst[offset + i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return offset + byteLen;
}

function rlpUintEncodedLen(value: bigint, byteLen: number): number {
  if (byteLen === 0) return 1;
  if (byteLen === 1 && value < 0x80n) return 1;
  return 1 + byteLen; // byteLen <= 32 < 56 for all uint256 values
}

function writeRlpUint(
  dst: Uint8Array,
  offset: number,
  value: bigint,
  byteLen: number,
): number {
  if (byteLen === 0) {
    dst[offset] = 0x80;
    return offset + 1;
  }
  if (byteLen === 1 && value < 0x80n) {
    dst[offset] = Number(value);
    return offset + 1;
  }
  dst[offset] = 0x80 + byteLen;
  return writeMinimalBigInt(dst, offset + 1, value, byteLen);
}

/** Minimal big-endian unsigned integer bytes for RLP (0n -> empty byte array). */
export function uintToMinimalBytes(value: bigint): Uint8Array {
  if (value < 0n) {
    throw new Error("RLP integer must be non-negative");
  }
  const byteLen = minimalBigIntByteLen(value);
  if (byteLen === 0) return new Uint8Array(0);
  const out = new Uint8Array(byteLen);
  writeMinimalBigInt(out, 0, value, byteLen);
  return out;
}

/** Canonical RLP encoding of a byte string. */
export function rlpEncodeBytes(bytes: Uint8Array): Uint8Array {
  const len = bytes.length;
  if (len === 1 && (bytes[0] ?? 0) < 0x80) {
    return bytes;
  }
  const prefixLen = rlpPrefixLen(len);
  const out = new Uint8Array(prefixLen + len);
  writeRlpLength(out, 0, len, 0x80);
  out.set(bytes, prefixLen);
  return out;
}

/** Canonical RLP encoding of a list of already-RLP-encoded items. */
export function rlpEncodeList(encodedItems: readonly Uint8Array[]): Uint8Array {
  let payloadLen = 0;
  for (let i = 0; i < encodedItems.length; i += 1) {
    payloadLen += encodedItems[i]?.length ?? 0;
  }
  const prefixLen = rlpPrefixLen(payloadLen);
  const out = new Uint8Array(prefixLen + payloadLen);
  let pos = writeRlpLength(out, 0, payloadLen, 0xc0);
  for (let i = 0; i < encodedItems.length; i += 1) {
    const item = encodedItems[i];
    if (item !== undefined) {
      out.set(item, pos);
      pos += item.length;
    }
  }
  return out;
}

export const MAX_UINT64 = 18_446_744_073_709_551_615n;
export const MAX_UINT256 = (1n << 256n) - 1n;

export interface Eip1559TxFields {
  readonly chainId: bigint;
  readonly nonce: bigint;
  readonly maxPriorityFeePerGas: bigint;
  readonly maxFeePerGas: bigint;
  readonly gasLimit: bigint;
  readonly to: string;
  readonly value: bigint;
  readonly dataHex: string;
  readonly accessList?: readonly unknown[];
}

function validateHexChars(hex: string, start: number): void {
  const hexLen = hex.length - start;
  if ((hexLen & 1) !== 0) {
    throw new Error(`Invalid hex byte string: ${hex}`);
  }
  for (let p = start; p < hex.length; p += 1) {
    const c = hex.charCodeAt(p);
    if (c >= 128 || (HEX_VAL[c] ?? -1) < 0) {
      throw new Error(`Invalid hex byte string: ${hex}`);
    }
  }
}

/**
 * Encodes an unsigned EIP-1559 (type 0x02) transaction payload:
 * `0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, []])`
 *
 * Strictly enforces EVM integer bounds and empty `accessList` (fail-closed).
 */
export function encodeUnsignedEip1559Payload(tx: Eip1559TxFields): Uint8Array {
  if (tx.accessList !== undefined && (!Array.isArray(tx.accessList) || tx.accessList.length !== 0)) {
    throw new Error("Non-empty EIP-1559 access_list is not supported (fail-closed)");
  }
  if (tx.chainId < 1n || tx.chainId > MAX_UINT64) {
    throw new Error(`EIP-1559 chainId out of range [1, uint64_max]: ${tx.chainId.toString(10)}`);
  }
  if (tx.nonce < 0n || tx.nonce > MAX_UINT64) {
    throw new Error(`EIP-1559 nonce out of range [0, uint64_max]: ${tx.nonce.toString(10)}`);
  }
  if (tx.gasLimit < 1n || tx.gasLimit > MAX_UINT64) {
    throw new Error(`EIP-1559 gasLimit out of range [1, uint64_max]: ${tx.gasLimit.toString(10)}`);
  }
  if (tx.value < 0n || tx.value > MAX_UINT256) {
    throw new Error(`EIP-1559 value out of range [0, uint256_max]`);
  }
  if (tx.maxFeePerGas < 0n || tx.maxFeePerGas > MAX_UINT256) {
    throw new Error(`EIP-1559 maxFeePerGas out of range [0, uint256_max]`);
  }
  if (
    tx.maxPriorityFeePerGas < 0n ||
    tx.maxPriorityFeePerGas > MAX_UINT256 ||
    tx.maxPriorityFeePerGas > tx.maxFeePerGas
  ) {
    throw new Error(`EIP-1559 maxPriorityFeePerGas exceeds maxFeePerGas or uint256_max`);
  }

  let toStart = 0;
  let toLen = 0;
  if (tx.to) {
    toStart = hexPayloadStart(tx.to);
    const toHexLen = tx.to.length - toStart;
    if ((toHexLen & 1) !== 0) {
      throw new Error(`Invalid hex byte string: ${tx.to}`);
    }
    toLen = toHexLen >>> 1;
    if (toLen !== 0 && toLen !== 20) {
      // Preserve hex-error precedence before length error.
      validateHexChars(tx.to, toStart);
      throw new Error(`Invalid EIP-1559 'to' address length: ${toLen}`);
    }
  }

  const dataStart = hexPayloadStart(tx.dataHex);
  const dataHexLen = tx.dataHex.length - dataStart;
  if ((dataHexLen & 1) !== 0) {
    if (toLen === 20) validateHexChars(tx.to, toStart);
    throw new Error(`Invalid hex byte string: ${tx.dataHex}`);
  }
  const dataLen = dataHexLen >>> 1;
  let dataSingleByte = -1;
  if (dataLen === 1) {
    const c1 = tx.dataHex.charCodeAt(dataStart);
    const c2 = tx.dataHex.charCodeAt(dataStart + 1);
    const h1 = c1 < 128 ? (HEX_VAL[c1] ?? -1) : -1;
    const h2 = c2 < 128 ? (HEX_VAL[c2] ?? -1) : -1;
    if ((h1 | h2) < 0) {
      // Validate `to` first to preserve original error order when both `to` and `dataHex` are invalid.
      if (toLen === 20) validateHexChars(tx.to, toStart);
      throw new Error(`Invalid hex byte string: ${tx.dataHex}`);
    }
    dataSingleByte = (h1 << 4) | h2;
  }

  const chainIdLen = minimalBigIntByteLen(tx.chainId);
  const nonceLen = minimalBigIntByteLen(tx.nonce);
  const prioLen = minimalBigIntByteLen(tx.maxPriorityFeePerGas);
  const maxFeeLen = minimalBigIntByteLen(tx.maxFeePerGas);
  const gasLen = minimalBigIntByteLen(tx.gasLimit);
  const valueLen = minimalBigIntByteLen(tx.value);

  const dataRlpLen =
    dataLen === 1 && dataSingleByte < 0x80 ? 1 : rlpPrefixLen(dataLen) + dataLen;

  const listPayloadLen =
    rlpUintEncodedLen(tx.chainId, chainIdLen) +
    rlpUintEncodedLen(tx.nonce, nonceLen) +
    rlpUintEncodedLen(tx.maxPriorityFeePerGas, prioLen) +
    rlpUintEncodedLen(tx.maxFeePerGas, maxFeeLen) +
    rlpUintEncodedLen(tx.gasLimit, gasLen) +
    (toLen === 0 ? 1 : 21) +
    rlpUintEncodedLen(tx.value, valueLen) +
    dataRlpLen +
    1; // empty accessList `[]` encodes to 0xc0

  const listPrefixLen = rlpPrefixLen(listPayloadLen);
  const out = new Uint8Array(1 + listPrefixLen + listPayloadLen);

  out[0] = 0x02;
  let pos = writeRlpLength(out, 1, listPayloadLen, 0xc0);
  pos = writeRlpUint(out, pos, tx.chainId, chainIdLen);
  pos = writeRlpUint(out, pos, tx.nonce, nonceLen);
  pos = writeRlpUint(out, pos, tx.maxPriorityFeePerGas, prioLen);
  pos = writeRlpUint(out, pos, tx.maxFeePerGas, maxFeeLen);
  pos = writeRlpUint(out, pos, tx.gasLimit, gasLen);
  if (toLen === 0) {
    out[pos] = 0x80;
    pos += 1;
  } else {
    out[pos] = 0x94; // 0x80 + 20
    pos += 1;
    decodeHexInto(tx.to, toStart, 20, out, pos);
    pos += 20;
  }
  pos = writeRlpUint(out, pos, tx.value, valueLen);
  if (dataLen === 1 && dataSingleByte < 0x80) {
    out[pos] = dataSingleByte;
    pos += 1;
  } else {
    pos = writeRlpLength(out, pos, dataLen, 0x80);
    if (dataLen > 0) {
      decodeHexInto(tx.dataHex, dataStart, dataLen, out, pos);
      pos += dataLen;
    }
  }
  out[pos] = 0xc0;

  return out;
}

/**
 * Computes the canonical EIP-1559 signing hash (`0x` + 64 lowercase hex chars)
 * displayed on hardware wallets (Ledger / Trezor / GridPlus) for EIP-1559 signing verification.
 */
export function computeEip1559SigningHash(tx: Eip1559TxFields): string {
  return keccak256Hex(encodeUnsignedEip1559Payload(tx));
}

/**
 * Scans an ASCII decimal string `weiStr` for digits `'0'..'9'` and returns the index of the
 * first non-zero digit, `len` when all digits are `'0'` (or empty), or `-1` if any non-digit
 * character requires the exact `BigInt` fallback (signed, whitespace, hex, or invalid strings).
 */
function scanUnsignedDecimalStart(weiStr: string): number {
  const len = weiStr.length;
  let firstNonZero = -1;
  for (let i = 0; i < len; i += 1) {
    const code = weiStr.charCodeAt(i);
    if (code < 48 || code > 57) return -1;
    if (firstNonZero === -1 && code !== 48) {
      firstNonZero = i;
    }
  }
  return firstNonZero === -1 ? len : firstNonZero;
}

/** Formats wei into an exact gwei string (e.g. `12000000` -> `"0.012 gwei"`, `2500000000` -> `"2.5 gwei"`). */
export function formatWeiToGwei(weiStr: string): string {
  const len = weiStr.length;
  const firstNonZero = scanUnsignedDecimalStart(weiStr);
  if (firstNonZero !== -1) {
    if (firstNonZero === len) return "0 gwei";
    const sigLen = len - firstNonZero;
    let lastNonZero = len - 1;
    const fracFloor = sigLen > 9 ? len - 9 : firstNonZero;
    while (lastNonZero >= fracFloor && weiStr.charCodeAt(lastNonZero) === 48) {
      lastNonZero -= 1;
    }
    if (sigLen > 9) {
      const split = len - 9;
      const whole = weiStr.slice(firstNonZero, split);
      if (lastNonZero < split) return `${whole} gwei`;
      return `${whole}.${weiStr.slice(split, lastNonZero + 1)} gwei`;
    }
    const pad = ZERO_PAD_18.slice(0, 9 - sigLen);
    return `0.${pad}${weiStr.slice(firstNonZero, lastNonZero + 1)} gwei`;
  }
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

/**
 * Formats wei into an exact ETH string with up to 18 decimal places (trailing zeros trimmed).
 * NEVER truncates non-zero wei to `0.000000 ETH` (`1n` -> `"0.000000000000000001 ETH (1 wei)"`).
 */
export function formatWeiToEth(weiStr: string): string {
  const len = weiStr.length;
  const firstNonZero = scanUnsignedDecimalStart(weiStr);
  if (firstNonZero !== -1) {
    if (firstNonZero === len) return "0 ETH";
    const sigLen = len - firstNonZero;
    let lastNonZero = len - 1;
    const fracFloor = sigLen > 18 ? len - 18 : firstNonZero;
    while (lastNonZero >= fracFloor && weiStr.charCodeAt(lastNonZero) === 48) {
      lastNonZero -= 1;
    }
    if (sigLen > 18) {
      const split = len - 18;
      const whole = weiStr.slice(firstNonZero, split);
      if (lastNonZero < split) return `${whole} ETH`;
      return `${whole}.${weiStr.slice(split, lastNonZero + 1)} ETH`;
    }
    const pad = ZERO_PAD_18.slice(0, 18 - sigLen);
    const frac = weiStr.slice(firstNonZero, lastNonZero + 1);
    if (sigLen <= 12) {
      const canonicalWei = firstNonZero === 0 ? weiStr : weiStr.slice(firstNonZero);
      return `0.${pad}${frac} ETH (${canonicalWei} wei)`;
    }
    return `0.${pad}${frac} ETH`;
  }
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

/** Derives canonical chain label strictly from the hashed EIP-1559 `chain_id`. */
export function formatChainLabelFromId(chainId: number | bigint): string {
  const id = typeof chainId === "bigint" ? chainId : BigInt(chainId);
  switch (id) {
    case 1n:
      return "Ethereum (1)";
    case 10n:
      return "Optimism (10)";
    case 137n:
      return "Polygon (137)";
    case 8453n:
      return "Base (8453)";
    case 42161n:
      return "Arbitrum (42161)";
    case 31337n:
      return "Anvil (31337)";
    default:
      return `Chain ${id.toString(10)}`;
  }
}

/** Formats calldata selector + exact byte length (e.g. `"0x82ad56cb · 36 bytes"`). */
export function formatCalldataSummary(dataHex: string): string {
  const clean = dataHex.startsWith("0x") || dataHex.startsWith("0X") ? dataHex.slice(2) : dataHex;
  if (clean.length === 0) return "0x · 0 bytes";
  const byteLen = Math.floor(clean.length / 2);
  const unit = byteLen === 1 ? "byte" : "bytes";
  if (byteLen >= 4) {
    return `0x${clean.slice(0, 8).toLowerCase()} · ${byteLen} ${unit}`;
  }
  return `0x${clean.toLowerCase()} · ${byteLen} ${unit}`;
}

/** Exact `gas_limit * max_fee_per_gas_wei` upper bound in wei. */
export function computeMaxTotalFeeWei(gasLimitStr: string, maxFeePerGasWeiStr: string): string {
  try {
    return (BigInt(gasLimitStr) * BigInt(maxFeePerGasWeiStr)).toString(10);
  } catch {
    return "0";
  }
}
