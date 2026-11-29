# `hpm-hcl`

Stage-1 HCL2 compiler frontend, pure typed Stage-0 evaluator (19 builtins), 3-mode contract/ABI resolver (`JsonAbi`, `RawBytecode`, `VerifiedHash`), economic-unit & availability typechecker, and typed SSA IR emitter.

## Core Invariants
- Zero `rhai`, zero floating-point monetary amounts, zero `dyn`, and checked 256-bit math backed by `hpm-kernel`.
- Exports `BLOCK_SCHEMAS` and `BUILTIN_SPECS` directly from compiler tables to keep documentation and JSON schemas synchronized.

## Quick Example

```rust
use hpm_hcl::{CompileOptions, compile_str};

let src = r#"
workspace "demo" {
  schema_version = "1.0.0"
  base_currency  = asset.usdc_base
  owner          = "0x1111111111111111111111111111111111111111"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

locals {
  deposit_amt = units("250.50", asset.usdc_base)
}
"#;

let outcome = compile_str("demo.hcl", src, None, &CompileOptions::default());
assert!(!outcome.diagnostics.has_errors());
assert!(outcome.program.is_some());
```
