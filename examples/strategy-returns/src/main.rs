mod evaluate;
mod language;

use std::collections::BTreeMap;
use std::{env, fs, process::ExitCode};

use hpm_kernel::KernelMathError;
use thiserror::Error;

#[derive(Debug, Error)]
enum Error {
    #[error("{0}")]
    Definition(String),
    #[error("invalid observation: {0}")]
    Observation(String),
    #[error("amount arithmetic: {0}")]
    Math(KernelMathError),
    #[error("amount overflow")]
    Overflow,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl From<KernelMathError> for Error {
    fn from(error: KernelMathError) -> Self {
        Self::Math(error)
    }
}

type Result<T> = std::result::Result<T, Error>;

fn run() -> Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let [definition, observations] = args.as_slice() else {
        return Err(Error::Definition(
            "usage: hpm-strategy-returns-experiment STRATEGIES.hcl OBSERVATIONS.json".into(),
        ));
    };
    let source = fs::read_to_string(definition)?;
    let body = language::parse(&source)?;
    let strategies = language::compile(&body)?;
    let cases: Vec<evaluate::Case> = serde_json::from_slice(&fs::read(observations)?)?;
    let mut results = BTreeMap::new();
    for case in &cases {
        let strategy = strategies
            .get(case.strategy.as_str())
            .ok_or_else(|| Error::Observation(format!("unknown strategy {}", case.strategy)))?;
        if results
            .insert(
                case.name.as_str(),
                evaluate::evaluate(strategy, &case.snapshot)?,
            )
            .is_some()
        {
            return Err(Error::Observation(format!("duplicate case {}", case.name)));
        }
    }
    println!("{}", serde_json::to_string_pretty(&results)?);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
