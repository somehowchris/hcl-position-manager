//! Interactive `hpm` CLI binary (`clap 4.5` + `miette 7.6`, `SPEC-09`).

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    hpm_cli::run_cli().await
}
