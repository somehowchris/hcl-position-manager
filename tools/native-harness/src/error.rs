//! Error types and deterministic exit codes for `hpm-native-harness`.

use std::path::PathBuf;
use std::process::ExitCode;

use thiserror::Error;

/// Canonical exit codes for CLI automation and CI gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessExitCode {
    /// All checks, assertions, and visual/accessibility comparisons passed.
    Pass,
    /// Runtime, IO, configuration, or platform driver error.
    RuntimeError,
    /// Unapproved visual, semantic accessibility, or motion regression detected.
    Regression,
    /// Required golden baseline was missing and `--update-goldens` was not set.
    MissingGolden,
}

impl HarnessExitCode {
    /// Convert to process [`ExitCode`].
    pub fn into_exit_code(self) -> ExitCode {
        ExitCode::from(self.code())
    }

    /// Numeric exit code value.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::RuntimeError => 1,
            Self::Regression => 2,
            Self::MissingGolden => 3,
        }
    }
}

/// Unified error type across the harness (zero `dyn Error`, zero panics).
#[derive(Debug, Error)]
pub enum HarnessError {
    /// Filesystem IO error with path context.
    #[error("IO error at '{path}': {source}")]
    Io {
        /// File or directory path involved.
        path: PathBuf,
        /// Underlying IO error.
        source: std::io::Error,
    },

    /// Generic IO error without a specific path (e.g. stdout write).
    #[error("stream IO error: {0}")]
    StreamIo(#[from] std::io::Error),

    /// PNG decode error.
    #[error("PNG decode error at '{path}': {message}")]
    PngDecode {
        /// Path of the PNG being decoded.
        path: PathBuf,
        /// Human-readable reason.
        message: String,
    },

    /// PNG encode error.
    #[error("PNG encode error at '{path}': {message}")]
    PngEncode {
        /// Path of the PNG being written.
        path: PathBuf,
        /// Human-readable reason.
        message: String,
    },

    /// Image geometry or buffer validation error.
    #[error("invalid image buffer: {0}")]
    InvalidImage(String),

    /// JSON serialization or deserialization error.
    #[error("JSON error ({context}): {source}")]
    Json {
        /// Description of the JSON payload.
        context: String,
        /// Underlying serde error.
        source: serde_json::Error,
    },

    /// TOML deserialization error.
    #[error("TOML parse error in '{path}': {message}")]
    Toml {
        /// File path parsed.
        path: PathBuf,
        /// Parse diagnostic.
        message: String,
    },

    /// Invalid CLI flag, scenario schema, or threshold specification.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Platform driver operation failed or prerequisite tool was missing.
    #[error("driver error ({driver}): {message}")]
    Driver {
        /// Driver identifier (e.g. `linux`, `ios`, `android`, `synthetic`).
        driver: String,
        /// Failure details.
        message: String,
    },

    /// External subprocess execution returned a non-zero exit status or failed to spawn.
    #[error("command '{program}' failed: {message}")]
    Command {
        /// Executable name.
        program: String,
        /// Diagnostic output.
        message: String,
    },
}

/// Crate-local `Result` alias.
pub type HarnessResult<T> = Result<T, HarnessError>;

impl HarnessError {
    /// Construct an IO error attached to a path.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Construct a JSON error with context.
    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }

    /// Construct a driver error.
    pub fn driver(driver: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Driver {
            driver: driver.into(),
            message: message.into(),
        }
    }
}
