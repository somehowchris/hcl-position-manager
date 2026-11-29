/**
 * Zero-dependency pure-TypeScript Ethereum Keccak-256, EIP-55 checksum, canonical RLP,
 * and EIP-1559 (type 0x02) unsigned transaction signing-hash helper.
 *
 * - Implements original Ethereum Keccak-256 (0x01 padding byte, NOT NIST SHA3-256 0x06).
 * - Computes `keccak256(0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
 *   gasLimit, to, value, data, accessList]))` per EIP-2718 + EIP-1559.
 * - Used for hardware-wallet signing-hash verification and fail-closed backend hash parity.
 */

const KECCAK_ROUNDS = 24;

// Precomputed Keccak-f[1600] round constants (64-bit BigInt)
const RC: readonly bigint[] = [
  0x0000000000000001n,
  0x0000000000008082n,
  0x800000000000808an,
  0x8000000080008000n,
  0x000000000000808bn,
  0x0000000080000001n,
  0x8000000080008081n,
  0x8000000000008009n,
  0x000000000000008an,
  0x0000000000000088n,
  0x0000000080008009n,
  0x000000008000000an,
  0x000000008000808bn,
  0x800000000000008bn,
  0x8000000000008089n,
  0x8000000000008003n,
  0x8000000000008002n,
  0x8000000000000080n,
  0x000000000000800an,
  0x800000008000000an,
  0x8000000080008081n,
  0x8000000000008080n,
  0x0000000080000001n,
  0x8000000080008008n,
];

const ROTC: readonly bigint[] = [
  1n, 3n, 6n, 10n, 15n, 21n, 28n, 36n, 45n, 55n, 2n, 14n, 27n, 41n, 56n, 8n, 25n, 43n, 62n, 18n,
  39n, 61n, 20n, 44n,
];

const PILN: readonly number[] = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const MASK_64 = 0xffffffffffffffffn;

function rotl64(x: bigint, n: bigint): bigint {
  return ((x << n) | (x >> (64n - n))) & MASK_64;
}

function keccakF1600(state: BigUint64Array): void {
  const bc = new BigUint64Array(5);

  for (let round = 0; round < KECCAK_ROUNDS; round += 1) {
    // Theta
    for (let i = 0; i < 5; i += 1) {
      bc[i] =
        (state[i] ?? 0n) ^
        (state[i + 5] ?? 0n) ^
        (state[i + 10] ?? 0n) ^
        (state[i + 15] ?? 0n) ^
        (state[i + 20] ?? 0n);
    }
    for (let i = 0; i < 5; i += 1) {
      const t = (bc[(i + 4) % 5] ?? 0n) ^ rotl64(bc[(i + 1) % 5] ?? 0n, 1n);
      for (let j = 0; j < 25; j += 5) {
        state[j + i] = (state[j + i] ?? 0n) ^ t;
      }
    }

    // Rho + Pi
    let t = state[1] ?? 0n;
    for (let i = 0; i < 24; i += 1) {
      const j = PILN[i] ?? 0;
      const tmp = state[j] ?? 0n;
      state[j] = rotl64(t, ROTC[i] ?? 0n);
      t = tmp;
    }

    // Chi
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i += 1) {
        bc[i] = state[j + i] ?? 0n;
      }
      for (let i = 0; i < 5; i += 1) {
        state[j + i] =
          (bc[i] ?? 0n) ^ (~(bc[(i + 1) % 5] ?? 0n) & (bc[(i + 2) % 5] ?? 0n));
      }
    }

    // Iota
    state[0] = (state[0] ?? 0n) ^ (RC[round] ?? 0n);
  }
}

/** Computes Ethereum Keccak-256 (32 raw bytes) over an arbitrary byte array. */
export function keccak256Bytes(input: Uint8Array): Uint8Array {
  const rateBytes = 136; // (1600 - 2*256) / 8
  const state = new BigUint64Array(25);

  const blockCount = Math.floor(input.length / rateBytes);
  let offset = 0;

  const absorbBlock = (block: Uint8Array) => {
    for (let i = 0; i < rateBytes / 8; i += 1) {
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
    keccakF1600(state);
  };

  for (let blk = 0; blk < blockCount; blk += 1) {
    absorbBlock(input.subarray(offset, offset + rateBytes));
    offset += rateBytes;
  }

  // Final padded block with Keccak domain byte 0x01 and 0x80 terminator
  const padded = new Uint8Array(rateBytes);
  const rem = input.length - offset;
  if (rem > 0) {
    padded.set(input.subarray(offset), 0);
  }
  padded[rem] = (padded[rem] ?? 0) ^ 0x01;
  padded[rateBytes - 1] = (padded[rateBytes - 1] ?? 0) ^ 0x80;
  absorbBlock(padded);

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

export function bytesToHex(bytes: Uint8Array): string {
  let out = "0x";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Invalid hex byte string: ${hex}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function keccak256Hex(input: Uint8Array): string {
  return bytesToHex(keccak256Bytes(input));
}

/**
 * Canonical EIP-55 mixed-case checksum encoder for 20-byte EVM addresses.
 * Returns the original string untouched if it is not a 40-hex-character `0x` address.
 */
export function toChecksumAddress(address: string): string {
  const trimmed = address.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) return address;
  const lower = trimmed.slice(2).toLowerCase();
  const hashBytes = keccak256Bytes(new TextEncoder().encode(lower));
  const hashHex = bytesToHex(hashBytes).slice(2);
  let out = "0x";
  for (let i = 0; i < 40; i += 1) {
    const ch = lower[i] ?? "";
    const nibble = Number.parseInt(hashHex[i] ?? "0", 16);
    out += nibble >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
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

/** Minimal big-endian unsigned integer bytes for RLP (0n -> empty byte array). */
export function uintToMinimalBytes(value: bigint): Uint8Array {
  if (value < 0n) {
    throw new Error("RLP integer must be non-negative");
  }
  if (value === 0n) return new Uint8Array(0);
  let hex = value.toString(16);
  if (hex.length % 2 !== 0) hex = `0${hex}`;
  return hexToBytes(hex);
}

function encodeLength(len: number, offset: number): Uint8Array {
  if (len < 56) {
    return Uint8Array.of(len + offset);
  }
  const lenBytes = uintToMinimalBytes(BigInt(len));
  return concatBytes([Uint8Array.of(offset + 55 + lenBytes.length), lenBytes]);
}

/** Canonical RLP encoding of a byte string. */
export function rlpEncodeBytes(bytes: Uint8Array): Uint8Array {
  if (bytes.length === 1 && (bytes[0] ?? 0) < 0x80) {
    return bytes;
  }
  return concatBytes([encodeLength(bytes.length, 0x80), bytes]);
}

/** Canonical RLP encoding of a list of already-RLP-encoded items. */
export function rlpEncodeList(encodedItems: readonly Uint8Array[]): Uint8Array {
  const payload = concatBytes(encodedItems);
  return concatBytes([encodeLength(payload.length, 0xc0), payload]);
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
  const toBytes = tx.to ? hexToBytes(tx.to) : new Uint8Array(0);
  if (toBytes.length !== 0 && toBytes.length !== 20) {
    throw new Error(`Invalid EIP-1559 'to' address length: ${toBytes.length}`);
  }
  const dataBytes = hexToBytes(tx.dataHex);
  const encodedList = rlpEncodeList([
    rlpEncodeBytes(uintToMinimalBytes(tx.chainId)),
    rlpEncodeBytes(uintToMinimalBytes(tx.nonce)),
    rlpEncodeBytes(uintToMinimalBytes(tx.maxPriorityFeePerGas)),
    rlpEncodeBytes(uintToMinimalBytes(tx.maxFeePerGas)),
    rlpEncodeBytes(uintToMinimalBytes(tx.gasLimit)),
    rlpEncodeBytes(toBytes),
    rlpEncodeBytes(uintToMinimalBytes(tx.value)),
    rlpEncodeBytes(dataBytes),
    rlpEncodeList([]),
  ]);
  return concatBytes([Uint8Array.of(0x02), encodedList]);
}

/**
 * Computes the canonical EIP-1559 signing hash (`0x` + 64 lowercase hex chars)
 * displayed on hardware wallets (Ledger / Trezor / GridPlus) for EIP-1559 signing verification.
 */
export function computeEip1559SigningHash(tx: Eip1559TxFields): string {
  return keccak256Hex(encodeUnsignedEip1559Payload(tx));
}

/** Formats wei into an exact gwei string (e.g. `12000000` -> `"0.012 gwei"`, `2500000000` -> `"2.5 gwei"`). */
export function formatWeiToGwei(weiStr: string): string {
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
