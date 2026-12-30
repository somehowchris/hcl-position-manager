import assert from "node:assert/strict";
import test from "node:test";
import {
  UINT256_MAX_DECIMAL,
  humanizeIdentifier,
  humanizeUint256Max,
  isUint256Max,
} from "./evm";

const REF_UINT256_MAX_HEX = `0x${"f".repeat(64)}`;

const REF_ACRONYMS: Record<string, string | undefined> = Object.assign(Object.create(null), {
  amm: "AMM",
  apy: "APY",
  clmm: "CLMM",
  clm: "CLM",
  erc: "ERC",
  evm: "EVM",
  hf: "HF",
  ltv: "LTV",
  nav: "NAV",
  pt: "PT",
  yt: "YT",
  revm: "REVM",
  rpc: "RPC",
  tvl: "TVL",
  weth: "WETH",
  wsteth: "wstETH",
  usdc: "USDC",
  eth: "ETH",
  dai: "DAI",
  bps: "bps",
  l1: "L1",
  l2: "L2",
  da: "DA",
  v2: "v2",
  v3: "v3",
  v4: "v4",
});

function referenceIsUint256Max(raw: string): boolean {
  const v = raw.trim().replace(/[_,’' ]/g, "").toLowerCase();
  return (
    v === UINT256_MAX_DECIMAL ||
    v === REF_UINT256_MAX_HEX ||
    v === "type(uint256).max" ||
    v === "uint256.max" ||
    v === "2^256-1" ||
    v === "2**256-1" ||
    v === "max_uint256"
  );
}

function referenceHumanizeIdentifier(raw: string): string {
  const words = raw
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((w) => {
      const lower = w.toLowerCase();
      return REF_ACRONYMS[lower] ?? lower;
    });
  if (words.length === 0) return raw;
  const first = words[0] ?? "";
  const head =
    first === first.toLowerCase() ? first.charAt(0).toUpperCase() + first.slice(1) : first;
  return [head, ...words.slice(1)].join(" ");
}

test("isUint256Max matches reference bit-for-bit across normal, grouped, hex, named, and adversarial inputs", () => {
  const cases: readonly string[] = [
    "",
    "0",
    "1",
    "2",
    "2^256-1",
    " 2 ^ 256 - 1 ",
    "\t\v\f2**256-1\r\n",
    "\u00a02^256-1\u00a0",
    "25000000",
    "2000000000000000000",
    "2_000_000",
    "0x095ea7b3",
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    `0x${"f".repeat(63)}`,
    `0x${"f".repeat(64)}`,
    `0X${"F".repeat(64)}`,
    `  0x${"fF".repeat(32)}  `,
    `0x${"f".repeat(63)}e`,
    `0x${"f".repeat(65)}`,
    `0x${"ffff_".repeat(15)}ffff`,
    `0x${"ffff,".repeat(15)}ffff`,
    `_0x${"f".repeat(64)}`,
    `'0x${"f".repeat(64)}'`,
    `’0x${"f".repeat(64)}’`,
    `\u00a00x${"f".repeat(64)}`,
    UINT256_MAX_DECIMAL,
    `  ${UINT256_MAX_DECIMAL}\t`,
    `${UINT256_MAX_DECIMAL.slice(0, 77)}4`,
    UINT256_MAX_DECIMAL.slice(0, 77),
    `${UINT256_MAX_DECIMAL}0`,
    "115,792,089,237,316,195,423,570,985,008,687,907,853,269,984,665,640,564,039,457,584,007,913,129,639,935",
    "115_792_089_237_316_195_423_570_985_008_687_907_853_269_984_665_640_564_039_457_584_007_913_129_639_935",
    "115’792’089’237’316’195’423’570’985’008’687’907’853’269’984’665’640’564’039’457’584’007’913’129’639’935",
    "type(uint256).max",
    "TYPE(UINT256).MAX",
    "  type( uint256 ).max  ",
    "uint256.max",
    "UINT256.MAX",
    "max_uint256",
    "maxuint256",
    "1000000000000000000",
    "999999999999999999999999999999999999999999999999999999999999999999999999999999",
    "\x01type(uint256).max",
    "type(uint256).max\x07",
  ];

  for (const raw of cases) {
    assert.equal(
      isUint256Max(raw),
      referenceIsUint256Max(raw),
      `isUint256Max mismatch for ${JSON.stringify(raw)}`,
    );
  }

  // Verify humanizeUint256Max integration preserves exact behavior
  assert.equal(
    humanizeUint256Max(`approve(amount=${UINT256_MAX_DECIMAL})`),
    "approve(amount=Unlimited (2²⁵⁶ − 1))",
  );
});

test("humanizeIdentifier matches reference bit-for-bit across all 26 acronyms, camelCase, whitespace, prototype keys, and Unicode", () => {
  const acronymKeys = Object.keys(REF_ACRONYMS);
  const cases: string[] = [
    "",
    "   ",
    "\t\n\v\f\r",
    "___---",
    "uniswap",
    "Uniswap",
    "UNISWAP",
    "aave_v3_ltv_bps",
    "clmm_narrow_tick_band",
    "onchain_weth",
    "camelCaseNavApy",
    "aBCdEf1Gh2I",
    "erc4626VaultV4Bps",
    "123_abc_def",
    "  leading_and_trailing_spaces  ",
    "tab\tnewline\nvtab\vff\fcr\rwords",
    "multiple---dashes___and   spaces",
    "constructor",
    "toString",
    "__proto__",
    "hasOwnProperty",
    "valueOf",
    "zürich_weth_v3",
    "naïveCamelCase",
    "\u00a0nbsp_weth_v2\u00a0",
    "trailing_ctrl\x07_ok",
    "v\x12_l\x11_pool",
    "0x" + "\x46".repeat(64),
  ];

  // Test every acronym as standalone, head word, middle word, and trailing word in mixed case
  for (const key of acronymKeys) {
    cases.push(key);
    cases.push(key.toUpperCase());
    cases.push(`${key}_pool_rate`);
    cases.push(`pool_${key}_rate`);
    cases.push(`pool_rate_${key}`);
    cases.push(`pool${key.charAt(0).toUpperCase()}${key.slice(1)}Rate`);
  }

  // Deterministic fuzz across 600 unique identifiers (exceeds 512-entry FIFO cache)
  let seed = 0x12345678;
  const nextU32 = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  const vocab = [
    "aave",
    "morpho",
    "pendle",
    "aerodrome",
    "pool",
    "vault",
    "rate",
    "fee",
    "swap",
    "bridge",
    "tick",
    "band",
    "Max",
    "Min",
    "Cap",
    "Rate",
    "V2",
    "V3",
    "V4",
    "WstEth",
    "Usdc",
    "Bps",
    "Ltv",
    "100",
  ];
  const seps = ["_", "-", " ", "", "\t", "__"];
  for (let i = 0; i < 600; i += 1) {
    const parts = 1 + (nextU32() % 5);
    let s = "";
    for (let j = 0; j < parts; j += 1) {
      if (j > 0) s += seps[nextU32() % seps.length] ?? "_";
      s += vocab[nextU32() % vocab.length] ?? "pool";
    }
    cases.push(`${s}_${i}`);
  }

  for (const raw of cases) {
    assert.equal(
      humanizeIdentifier(raw),
      referenceHumanizeIdentifier(raw),
      `humanizeIdentifier mismatch for ${JSON.stringify(raw)}`,
    );
  }
});
