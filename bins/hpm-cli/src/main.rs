//! Interactive `hpm` CLI binary (`clap` v4 + `miette` v7).
//!
//! Full CLI command implementation lands in Phase 4.

use std::process::ExitCode;

use clap as _;
use miette as _;

fn main() -> ExitCode {
    if hpm_runtime::RUNTIME_SCHEMA_VERSION == hpm_domain::SCHEMA_VERSION {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
