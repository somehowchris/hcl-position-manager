//! `hpm-native-harness`: Cross-platform native UI test, perceptual visual diff, semantic
//! accessibility/bounds diff, motion pacing, and offline trace harness for HCL Position Manager.
//!
//! Engineering invariants enforced crate-wide:
//! - `#![forbid(unsafe_code)]`
//! - Zero `dyn` trait objects (static-enum driver dispatch)
//! - Zero non-test `unwrap`/`expect`/`panic!`/`as` casts
//! - Zero private-key/custody or RPC/anvil dependencies

#![forbid(unsafe_code)]

pub mod a11y;
pub mod cli;
pub mod doctor;
pub mod driver;
pub mod error;
pub mod html_report;
pub mod image_io;
pub mod motion;
pub mod pr_summary;
pub mod report;
pub mod runner;
pub mod scenario;
pub mod time;
pub mod visual_diff;

use crate::cli::{Cli, Command};
use crate::error::{HarnessExitCode, HarnessResult};

/// Dispatch a parsed [`Cli`] command and return its deterministic [`HarnessExitCode`].
pub fn run_cli(cli: &Cli) -> HarnessResult<HarnessExitCode> {
    match &cli.command {
        Command::Doctor(args) => runner::execute_doctor(args),
        Command::Run(args) => runner::execute_run(args),
        Command::Diff(args) => runner::execute_diff(args),
        Command::Approve(args) => runner::execute_approve(args),
        Command::PrSummary(args) => runner::execute_pr_summary(args),
    }
}
