//! Secure non-echoing TTY passphrase reader (`rustix::termios` + `Zeroizing<String>`) and
//! interactive confirmation prompt (`INV-CLI-06`, `SPEC-09 §3.3`).
//!
//! Strictly enforces:
//! - Passphrases are NEVER accepted via CLI flags or environment variables.
//! - When reading interactively from a Unix TTY, `LocalModes::ECHO` is disabled via
//!   `rustix::termios::tcsetattr` and unconditionally restored on drop via an RAII guard.
//! - Captured secret bytes live strictly inside `zeroize::Zeroizing<String>` and are zeroized
//!   immediately upon drop or hand-off to `hpm_exec::SecretPassphrase`.

use std::io::{self, BufRead as _, IsTerminal as _, Write as _};

use zeroize::Zeroizing;

use crate::error::CliError;

/// Interactive terminal prompt mode (zero `bool` function params).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed interactive vs non-interactive prompt policy"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InteractivePolicy {
    /// TTY interactive prompts permitted.
    Interactive,
    /// Strictly non-interactive (`--non-interactive`); fail closed on missing input.
    NonInteractive,
}

/// RAII guard restoring original `termios` attributes on drop (prevents stuck no-echo terminals).
#[cfg(unix)]
struct TermiosEchoGuard<'a> {
    stdin: &'a io::Stdin,
    original: rustix::termios::Termios,
}

#[cfg(unix)]
impl Drop for TermiosEchoGuard<'_> {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            self.stdin,
            rustix::termios::OptionalActions::Now,
            &self.original,
        );
    }
}

/// Reads a keystore passphrase interactively from `stdin` without terminal echo using
/// `rustix::termios` (`INV-CLI-06`), returning a `Zeroizing<String>`.
///
/// Fails closed if `policy == InteractivePolicy::NonInteractive` or `stdin` is not a TTY
/// (callers in CI/automation must use `--passphrase-file <PATH>` on a `0400` mounted secret).
///
/// # Errors
///
/// Returns [`CliError::PolicyBlocked`] if non-interactive or not a TTY, or [`CliError::Io`] on
/// terminal or read failure.
pub fn read_keystore_passphrase_tty(
    prompt: &str,
    policy: InteractivePolicy,
) -> Result<Zeroizing<String>, CliError> {
    if policy == InteractivePolicy::NonInteractive {
        return Err(CliError::policy_blocked(
            "INV-CLI-06: interactive keystore passphrase prompt disabled under --non-interactive; pass --passphrase-file <0400-secret-path> or export --unsigned-out <PATH>",
        ));
    }

    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(CliError::policy_blocked(
            "INV-CLI-06: refusing to read keystore passphrase from non-TTY stdin; run in an interactive terminal or pass --passphrase-file <0400-secret-path>",
        ));
    }

    read_line_no_echo_unix(&stdin, prompt)
}

#[cfg(unix)]
fn read_line_no_echo_unix(stdin: &io::Stdin, prompt: &str) -> Result<Zeroizing<String>, CliError> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

    let original = tcgetattr(stdin).map_err(|err| {
        CliError::io(
            "tcgetattr stdin",
            io::Error::from_raw_os_error(err.raw_os_error()),
        )
    })?;
    let mut masked = original.clone();
    masked.local_modes.remove(LocalModes::ECHO);
    tcsetattr(stdin, OptionalActions::Now, &masked).map_err(|err| {
        CliError::io(
            "tcsetattr stdin no-echo",
            io::Error::from_raw_os_error(err.raw_os_error()),
        )
    })?;
    let _restore_guard = TermiosEchoGuard { stdin, original };

    {
        let mut stderr = io::stderr().lock();
        stderr
            .write_all(prompt.as_bytes())
            .map_err(|e| CliError::io("write passphrase prompt", e))?;
        stderr
            .flush()
            .map_err(|e| CliError::io("flush passphrase prompt", e))?;
    }

    let mut raw = Zeroizing::new(String::new());
    let mut locked = stdin.lock();
    let n = locked
        .read_line(&mut raw)
        .map_err(|e| CliError::io("read keystore passphrase", e))?;

    {
        let mut stderr = io::stderr().lock();
        let _ = stderr.write_all(b"\n");
        let _ = stderr.flush();
    }

    if n == 0 {
        return Err(CliError::UserAborted {
            detail: String::from("EOF while reading keystore passphrase"),
        });
    }
    trim_trailing_newlines_in_place(&mut raw);
    Ok(raw)
}

#[cfg(not(unix))]
fn read_line_no_echo_unix(
    _stdin: &io::Stdin,
    _prompt: &str,
) -> Result<Zeroizing<String>, CliError> {
    Err(CliError::policy_blocked(
        "non-echoing TTY passphrase input requires Unix termios; use --passphrase-file <PATH> or --unsigned-out <PATH>",
    ))
}

/// Reads a passphrase line from any `BufRead` into a `Zeroizing<String>` (used for unit-testing
/// newline trimming and zeroization without requiring a controlling PTY).
///
/// # Errors
///
/// Returns [`CliError::Io`] or [`CliError::UserAborted`] on read error or empty EOF.
pub fn read_zeroizing_line<R: io::BufRead>(reader: &mut R) -> Result<Zeroizing<String>, CliError> {
    let mut raw = Zeroizing::new(String::new());
    let n = reader
        .read_line(&mut raw)
        .map_err(|e| CliError::io("read zeroizing line", e))?;
    if n == 0 {
        return Err(CliError::UserAborted {
            detail: String::from("unexpected EOF"),
        });
    }
    trim_trailing_newlines_in_place(&mut raw);
    Ok(raw)
}

/// Prompts the interactive operator to confirm the last 6 lowercase hex characters of
/// `approval_digest` (`SPEC-09 §3.3` Tier-2 Confirmation Gate).
///
/// # Errors
///
/// Returns [`CliError::PolicyBlocked`] in non-interactive mode or [`CliError::UserAborted`] if
/// the operator declines or types a mismatched suffix.
pub fn prompt_approval_digest_confirmation(
    expected_suffix_6: &str,
    policy: InteractivePolicy,
) -> Result<(), CliError> {
    if policy == InteractivePolicy::NonInteractive {
        return Err(CliError::policy_blocked(
            "INV-CLI-07: missing --approve-digest <0x64-hex> under --non-interactive mode; blind execution is permanently forbidden",
        ));
    }
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(CliError::policy_blocked(
            "INV-CLI-07: non-TTY execution requires explicit --approve-digest <0x64-hex> matching fresh SimulationReport.approval_digest",
        ));
    }
    {
        let mut stderr = io::stderr().lock();
        write!(
            stderr,
            "Type `{expected_suffix_6}` to approve and proceed, or `q` to abort: "
        )
        .map_err(|e| CliError::io("write confirmation prompt", e))?;
        stderr
            .flush()
            .map_err(|e| CliError::io("flush confirmation prompt", e))?;
    }
    let mut input = String::new();
    let n = stdin
        .lock()
        .read_line(&mut input)
        .map_err(|e| CliError::io("read confirmation line", e))?;
    if n == 0 {
        return Err(CliError::UserAborted {
            detail: String::from("EOF at approval confirmation gate"),
        });
    }
    let trimmed = input.trim();
    if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
        return Err(CliError::UserAborted {
            detail: String::from("operator aborted at Pre-Execution Safety Screen"),
        });
    }
    if !trimmed.eq_ignore_ascii_case(expected_suffix_6) {
        return Err(CliError::UserAborted {
            detail: format!(
                "approval digest suffix mismatch (expected `{expected_suffix_6}`, received `{trimmed}`)"
            ),
        });
    }
    Ok(())
}

fn trim_trailing_newlines_in_place(buf: &mut Zeroizing<String>) {
    while buf.ends_with('\n') || buf.ends_with('\r') {
        let _ = buf.pop();
    }
}
