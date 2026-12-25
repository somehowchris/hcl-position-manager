import type { ProtocolModuleEntry } from "@/lib/api/types";

const KIND_ORDER: Record<ProtocolModuleEntry["kind"], number> = {
  archetype: 0,
  protocol: 1,
  catalog: 2,
  provider: 3,
};

export function sortModulesCanonically(
  list: readonly ProtocolModuleEntry[],
): readonly ProtocolModuleEntry[] {
  return [...list].sort((a, b) => {
    const kd = KIND_ORDER[a.kind] - KIND_ORDER[b.kind];
    if (kd !== 0) return kd;
    return a.id.localeCompare(b.id);
  });
}

export function buildStarterHcl(modules: readonly ProtocolModuleEntry[]): string {
  const wethMod = modules.find((m) => m.path === "protocols/weth/protocol.hcl");
  const clmMod = modules.find((m) => m.path === "protocols/beefy_clm/protocol.hcl");
  const wethSha = wethMod?.sha256 ?? "";
  const clmSha = clmMod?.sha256 ?? "";

  const lines = [
    `workspace "glacier_base_strategy" {`,
    `  schema_version  = "1.0.0"`,
    `  default_backend = "multicall3"`,
    `  async_strategy  = "parallel_pre_async"`,
    `  base_currency   = asset.usdc_base`,
    `  # owner         = "0x…"  # set your EIP-55 operator address before signing`,
    `}`,
    ``,
  ];

  if (wethMod) {
    lines.push(
      `module "weth" {`,
      `  source  = "${wethMod.path}"`,
      `  version = "${wethMod.version}"`,
      `  sha256  = "sha256:${wethSha}"`,
      `}`,
      ``,
    );
  }

  if (clmMod) {
    lines.push(
      `module "beefy_clm" {`,
      `  source  = "${clmMod.path}"`,
      `  version = "${clmMod.version}"`,
      `  sha256  = "sha256:${clmSha}"`,
      `}`,
      ``,
    );
  }

  lines.push(
    `asset "eth_base" {`,
    `  chain    = "base"`,
    `  native   = true`,
    `  decimals = 18`,
    `}`,
    ``,
    `asset "weth_base" {`,
    `  chain    = "base"`,
    `  address  = "0x4200000000000000000000000000000000000006"`,
    `  decimals = 18`,
    `}`,
    ``,
    `asset "usdc_base" {`,
    `  chain    = "base"`,
    `  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"`,
    `  decimals = 6`,
    `}`,
    ``,
    `position "eth_root" {`,
    `  chain            = "base"`,
    `  receipt_standard = "native"`,
    `  receipt_asset    = asset.eth_base`,
    `  base_currency    = asset.usdc_base`,
    `  layer_kind       = "funding_root"`,
    `}`,
  );

  if (wethMod) {
    lines.push(
      ``,
      `use "weth_pos" {`,
      `  template = "weth.position"`,
      `  params = {`,
      `    parent        = position.eth_root`,
      `    chain         = "base"`,
      `    wrapped_asset = asset.weth_base`,
      `    base_currency = asset.usdc_base`,
      `  }`,
      `}`,
      ``,
      `# Wrap 1.0 WETH on Base (1000000000000000000 wei)`,
      `use "wrap_eth" {`,
      `  template = "weth.wrap_base"`,
      `  params = {`,
      `    amount = 1000000000000000000`,
      `  }`,
      `}`,
    );
  }

  return lines.join("\n");
}
