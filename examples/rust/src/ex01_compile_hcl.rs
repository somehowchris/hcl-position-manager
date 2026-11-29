//! SDK Example 01: Compile declarative HCL against verified workspace registries (zero Rust codegen).

use std::path::Path;

// #region compile_hcl
use hpm_hcl::{CompileOptions, compile_str};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;

/// Compiles an inline HCL strategy against the verified workspace contract and protocol registries,
/// returning the number of verified ADR-025 protocol modules loaded.
///
/// # Errors
///
/// Returns an error string if registries fail integrity checks or HCL compilation reports errors.
pub fn compile_with_workspace_registries(workspace_root: &Path) -> Result<usize, String> {
    let contracts = ContractRegistry::load_from_dir(&workspace_root.join("contracts"))
        .map_err(|e| format!("contract registry load failed: {e}"))?;
    let protocols = ProtocolModuleRegistry::load_from_workspace(workspace_root)
        .map_err(|e| format!("protocol registry load failed: {e}"))?;

    let strategy = r#"
workspace "sdk_demo" {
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
  deposit_amount = units("500.00", asset.usdc_base)
  max_loss       = apply_bps_up(local.deposit_amount, bps(50))
}
"#;

    let outcome = compile_str(
        "sdk_demo.hcl",
        strategy,
        Some(&contracts),
        &CompileOptions::default(),
    );
    if outcome.diagnostics.has_errors() || outcome.program.is_none() {
        return Err(String::from("HCL compilation failed with diagnostics"));
    }

    Ok(protocols.len())
}
// #endregion compile_hcl
