//! Binary entrypoint for `hpm-native-harness`.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;

use clap::Parser as _;

use hpm_native_harness::cli::Cli;
use hpm_native_harness::error::HarnessExitCode;
use hpm_native_harness::run_cli;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(&cli) {
        Ok(code) => code.into_exit_code(),
        Err(err) => {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "error: {err}");
            HarnessExitCode::RuntimeError.into_exit_code()
        }
    }
}
