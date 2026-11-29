# Declarative Top-50 Archetype Catalog (`SPEC-05 §5`).
# Remaining Top-50 protocols composed purely from reusable HCL archetypes — zero per-protocol Rust code.

module "erc4626" {
  source  = "protocols/archetypes/erc4626_vault.hcl"
  version = "1.0.0"
  sha256  = "sha256:e2371f4ef49281582b33ed7f479b7b697077b72d05882061a7c694813289155d"
}

module "lending" {
  source  = "protocols/archetypes/lending_aave.hcl"
  version = "1.0.0"
  sha256  = "sha256:6152c6763f21ed6d2824a4914e4017e649563850d22f066e4e89798e8ea32999"
}

module "lst" {
  source  = "protocols/archetypes/liquid_staking.hcl"
  version = "1.0.0"
  sha256  = "sha256:849a4e7b0dbe124d7c2a7c26ce4868722742dafd9f7ee1998caa1d89368142d3"
}

module "stableswap" {
  source  = "protocols/archetypes/stableswap_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:872a2ddd0ae375a229cafb682f2d42e5b322d6ba66370a44421e55f3ae6d610a"
}

module "weighted" {
  source  = "protocols/archetypes/weighted_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:44b5fff9c352f0d00ccb532a5471c4d7191f6fbae7a1715242cc02a53b85ad71"
}

module "clmm" {
  source  = "protocols/archetypes/clmm_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:e5f0a85c77be43f9f0f4f18481e4a22eeba9e8d1282d044958a6762bd0ed5822"
}

protocol "moonwell_metamorpho" {
  display_name            = "Moonwell MetaMorpho"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "metamorpho" {
  display_name            = "MetaMorpho Vaults"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "curve_cryptoswap" {
  display_name            = "Curve CryptoSwap-NG"
  version                 = "1.0.0"
  archetype               = "cryptoswap_amm"
  chains                  = ["mainnet", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "balancer_v2" {
  display_name            = "Balancer v2"
  version                 = "1.0.0"
  archetype               = "singleton_vault_amm"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "incentive_emissions", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "spark" {
  display_name            = "SparkLend / sUSDS"
  version                 = "1.0.0"
  archetype               = "lending_pool"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "rebasing"
  yield_kinds             = ["native_yield", "borrow_interest_paid"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "compound_v3" {
  display_name            = "Compound v3 Comet"
  version                 = "1.0.0"
  archetype               = "compound_v3_comet"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "borrow_interest_paid", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "fluid" {
  display_name            = "Fluid Lending & DEX"
  version                 = "1.0.0"
  archetype               = "vault_lending"
  chains                  = ["mainnet", "base", "arbitrum"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "swap_fees", "borrow_interest_paid"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "euler_v2" {
  display_name            = "Euler v2 EVK/EVC"
  version                 = "1.0.0"
  archetype               = "vault_lending"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "borrow_interest_paid"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "sky" {
  display_name            = "Sky USDS / sUSDS"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "ethena" {
  display_name            = "Ethena USDe / sUSDe"
  version                 = "1.0.0"
  archetype               = "liquid_staking"
  chains                  = ["mainnet"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "etherfi" {
  display_name            = "ether.fi eETH / weETH"
  version                 = "1.0.0"
  archetype               = "liquid_staking"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "rocket_pool" {
  display_name            = "Rocket Pool rETH"
  version                 = "1.0.0"
  archetype               = "liquid_staking"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "coinbase_wrapped" {
  display_name            = "Coinbase cbETH / cbBTC"
  version                 = "1.0.0"
  archetype               = "liquid_staking"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "usual" {
  display_name            = "Usual USD0 / USD0++"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["mainnet"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "lombard" {
  display_name            = "Lombard LBTC"
  version                 = "1.0.0"
  archetype               = "liquid_staking"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "convex" {
  display_name            = "Convex Finance"
  version                 = "1.0.0"
  archetype               = "ve33_gauge"
  chains                  = ["mainnet", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "aura" {
  display_name            = "Aura Finance"
  version                 = "1.0.0"
  archetype               = "ve33_gauge"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "yearn_v3" {
  display_name            = "Yearn v3 Vaults"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["mainnet", "base", "arbitrum"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "frax" {
  display_name            = "Frax sfrxETH / Fraxlend"
  version                 = "1.0.0"
  archetype               = "liquid_staking"
  chains                  = ["mainnet", "arbitrum"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "borrow_interest_paid"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "silo" {
  display_name            = "Silo Finance"
  version                 = "1.0.0"
  archetype               = "vault_lending"
  chains                  = ["mainnet", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "borrow_interest_paid"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "gearbox" {
  display_name            = "Gearbox v3"
  version                 = "1.0.0"
  archetype               = "vault_lending"
  chains                  = ["mainnet", "optimism", "arbitrum"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "borrow_interest_paid"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "maverick_v2" {
  display_name            = "Maverick v2"
  version                 = "1.0.0"
  archetype               = "clmm_v3"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "pancakeswap_v3" {
  display_name            = "PancakeSwap v3"
  version                 = "1.0.0"
  archetype               = "clmm_v3"
  chains                  = ["mainnet", "base", "arbitrum"]
  receipt_standard        = "erc721"
  yield_kinds             = ["swap_fees", "incentive_emissions", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "sushiswap" {
  display_name            = "SushiSwap v2/v3"
  version                 = "1.0.0"
  archetype               = "constant_product_amm"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "seamless" {
  display_name            = "Seamless Protocol"
  version                 = "1.0.0"
  archetype               = "lending_pool"
  chains                  = ["base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "borrow_interest_paid", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "extra_finance" {
  display_name            = "Extra Finance"
  version                 = "1.0.0"
  archetype               = "vault_lending"
  chains                  = ["base", "optimism"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "borrow_interest_paid", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "curve_llamalend" {
  display_name            = "Curve LlamaLend"
  version                 = "1.0.0"
  archetype               = "vault_lending"
  chains                  = ["mainnet", "arbitrum"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "borrow_interest_paid"]
  depends_on              = []
  requires_fungible_input = true
}

protocol "gyroscope" {
  display_name            = "Gyroscope E-CLP"
  version                 = "1.0.0"
  archetype               = "singleton_vault_amm"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "across_v3" {
  display_name            = "Across v3"
  version                 = "1.0.0"
  archetype               = "intent_bridge"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "cctp_v2" {
  display_name            = "Circle CCTP v2"
  version                 = "1.0.0"
  archetype               = "burn_mint_bridge"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "stargate_v2" {
  display_name            = "Stargate v2"
  version                 = "1.0.0"
  archetype               = "oft_liquidity_bridge"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "chainlink_ccip" {
  display_name            = "Chainlink CCIP"
  version                 = "1.0.0"
  archetype               = "messaging_bridge"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "everclear" {
  display_name            = "Everclear"
  version                 = "1.0.0"
  archetype               = "clearing_bridge"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "relay" {
  display_name            = "Relay"
  version                 = "1.0.0"
  archetype               = "solver_bridge"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "hyperlane" {
  display_name            = "Hyperlane"
  version                 = "1.0.0"
  archetype               = "messaging_bridge"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "superchain_erc20" {
  display_name            = "OP SuperchainERC20"
  version                 = "1.0.0"
  archetype               = "native_rollup_bridge"
  chains                  = ["base", "optimism"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}

protocol "op_stack_native_bridge" {
  display_name            = "OP Stack Native Bridge"
  version                 = "1.0.0"
  archetype               = "native_rollup_bridge"
  chains                  = ["mainnet", "base", "optimism"]
  receipt_standard        = "bridge_intent"
  yield_kinds             = ["protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = false
}
