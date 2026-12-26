//! Optional local acceleration for repeated docs builds. Publication always
//! starts with an empty stage. Only Cargo's dependency artifacts survive.

use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Clean,
    Reuse,
}

// A concurrent clean fallback must not remove an active build's staging tree.
// Unsupported filesystems retain the pre-existing single-writer behavior.
#[cfg(target_os = "linux")]
pub(super) fn lock_output(public: &Path) -> Result<Option<std::fs::File>, String> {
    let file = std::fs::File::open(public).map_err(|e| format!("cannot open docs output: {e}"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err("another docs assembly is running".to_owned())
        }
        Err(std::fs::TryLockError::Error(_)) => Ok(None),
    }
}

pub(super) fn build(
    root: &Path,
    requested: Mode,
    stage: impl FnMut(Option<&Path>) -> Result<PathBuf, String>,
) -> Result<PathBuf, String> {
    // In particular, preserve the build directory selected by docs.yml.
    let mode = if [
        "CARGO_BUILD_BUILD_DIR",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTDOC",
    ]
    .iter()
    .any(|key| std::env::var_os(key).is_some())
    {
        Mode::Clean
    } else {
        requested
    };
    with_fallback(mode, || prepare(root), stage)
}

#[cfg(target_os = "linux")]
use local::prepare;

#[cfg(not(target_os = "linux"))]
fn prepare(_: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    Err(std::io::Error::other("the rustdoc cache requires Linux"))
}

#[expect(clippy::print_stderr, reason = "report a cache miss to the developer")]
fn with_fallback(
    mode: Mode,
    prepare_cache: impl FnOnce() -> std::io::Result<(PathBuf, std::fs::File)>,
    mut stage: impl FnMut(Option<&Path>) -> Result<PathBuf, String>,
) -> Result<PathBuf, String> {
    if mode == Mode::Reuse {
        match prepare_cache() {
            Ok((dir, _lock)) => match stage(Some(&dir)) {
                Ok(doc) => return Ok(doc),
                Err(error) => eprintln!("Cached rustdoc build failed ({error}). Retrying clean."),
            },
            Err(error) => eprintln!("Skipping rustdoc cache ({error}). Building clean."),
        }
    }
    stage(None)
}

#[cfg(target_os = "linux")]
mod local {
    use std::fs::{self, File};
    use std::io::{self, Error, ErrorKind};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use sha2::{Digest as _, Sha256};

    fn supported(tool: &str, stdout: &[u8]) -> bool {
        std::str::from_utf8(stdout)
            .ok()
            .and_then(|line| line.strip_prefix(&format!("{tool} 1.100.")))
            .and_then(|rest| rest.split_whitespace().next())
            .is_some_and(|patch| patch.parse::<u32>().is_ok())
    }

    fn version(root: &Path, tool: &str) -> io::Result<Vec<u8>> {
        let output = Command::new(tool).arg("-vV").current_dir(root).output()?;
        if !output.status.success() || !supported(tool, &output.stdout) {
            return Err(Error::other("requires Cargo and rustc 1.100.x"));
        }
        Ok(output.stdout)
    }

    fn cache_key(root: &Path) -> io::Result<String> {
        let mut hash = Sha256::new();
        hash.update(version(root, "cargo")?);
        hash.update(version(root, "rustc")?);
        for file in ["Cargo.lock", "Cargo.toml", ".cargo/config.toml"] {
            hash.update(Sha256::digest(fs::read(root.join(file))?));
        }
        for var in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_BUILD_TARGET",
            "RUSTC",
            "RUSTDOC",
        ] {
            if let Some(value) = std::env::var_os(var) {
                hash.update(var);
                hash.update(Sha256::digest(value.as_encoded_bytes()));
            }
        }
        Ok(hex::encode(hash.finalize()))
    }

    // One private cache, with no eviction or recursive deletion of unknown paths.
    fn acquire(target: &Path, key: &str, available: u64) -> io::Result<(PathBuf, File)> {
        if available < 4 * 1024 * 1024 * 1024 {
            return Err(Error::other("less than 4 GiB available"));
        }
        let cache = target.join("docs-rustdoc-build");
        let new = match fs::create_dir(&cache) {
            Ok(()) => true,
            Err(e)
                if e.kind() == ErrorKind::AlreadyExists && cache.symlink_metadata()?.is_dir() =>
            {
                false
            }
            Err(e) => return Err(e),
        };
        let lock = File::open(&cache)?;
        lock.try_lock().map_err(Error::other)?;
        let marker = cache.join("xtask-key");
        if new {
            fs::write(marker, key)?;
        } else if !marker.symlink_metadata()?.is_file() || fs::read_to_string(marker)? != key {
            return Err(Error::other("unrecognized cache or changed build inputs"));
        }
        let dir = cache.join("artifacts");
        if dir.is_symlink()
            || dir.join("debug").is_symlink()
            || dir.join("debug/build").is_symlink()
        {
            return Err(Error::other("linked artifact directory"));
        }
        Ok((dir, lock))
    }

    pub(super) fn prepare(root: &Path) -> io::Result<(PathBuf, File)> {
        let target = root.join("target");
        fs::create_dir_all(&target)?;
        if target.is_symlink() {
            return Err(Error::other("linked target directory"));
        }
        let space = rustix::fs::statvfs(&target)?;
        let available = space.f_bavail.saturating_mul(space.f_frsize);
        let (dir, lock) = acquire(&target, &cache_key(root)?, available)?;
        // Rustdoc resolves cross-crate links by checking for local documentation
        // directories. Rebuild workspace metadata so dependent jobs don't race
        // their dependencies. Both Cargo directories must be private to this cache.
        if dir.exists() {
            let status = Command::new("cargo")
                .args(["clean", "--workspace", "--locked", "--target-dir"])
                .arg(&dir)
                .env("CARGO_BUILD_BUILD_DIR", &dir)
                .current_dir(root)
                .status()?;
            if !status.success() {
                return Err(Error::other("cannot refresh local crate metadata"));
            }
        }
        Ok((dir, lock))
    }

    #[cfg(test)]
    mod tests {
        use super::{acquire, supported};
        use crate::scratch::Scratch;
        use std::os::unix::fs::symlink;

        #[test]
        fn only_known_toolchains_are_eligible() {
            assert!(supported("cargo", b"cargo 1.100.0 (test)"));
            assert!(!supported("cargo", b"cargo 1.99.0"));
            assert!(!supported("cargo", b"cargo 1.100.0-nightly"));
            assert!(!supported("cargo", b"cargo 1.100.unknown"));
            assert!(!supported("rustc", b"rustc 1.101.0"));
            assert!(!supported("rustc", b""));
        }

        #[test]
        fn low_space_or_unknown_owner_cannot_populate_the_cache() {
            let scratch = Scratch::new("rustdoc-guard");
            let target = scratch.root();
            assert!(acquire(target, "key", 1).is_err());
            assert!(!target.join("docs-rustdoc-build").exists());
            scratch.write("docs-rustdoc-build/unrelated", "keep");
            assert!(acquire(target, "key", u64::MAX).is_err());
            assert_eq!(scratch.read("docs-rustdoc-build/unrelated"), "keep");
        }

        #[test]
        fn active_and_mismatched_caches_are_left_alone() {
            let scratch = Scratch::new("rustdoc-key");
            let root = scratch.root();
            let (dir, lock) = acquire(root, "context", u64::MAX).expect("new cache");
            assert!(acquire(root, "context", u64::MAX).is_err());
            drop(lock);
            assert!(acquire(root, "other", u64::MAX).is_err());
            assert_eq!(
                acquire(root, "context", u64::MAX).expect("idle cache").0,
                dir
            );
        }

        #[test]
        fn cache_paths_cannot_redirect_cleanup() {
            let scratch = Scratch::new("rustdoc-link");
            let linked = Scratch::new("other-target");
            linked.write("keep", "untouched");
            let root = scratch.root();
            let (dir, lock) = acquire(root, "key", u64::MAX).expect("new cache");
            drop(lock);
            symlink(linked.root(), dir).expect("link");
            assert!(acquire(root, "key", u64::MAX).is_err());
            assert_eq!(linked.read("keep"), "untouched");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Mode, with_fallback};
    use crate::scratch::Scratch;
    use std::fs::File;
    use std::path::PathBuf;

    #[cfg(target_os = "linux")]
    #[test]
    fn another_assembly_cannot_start_a_clean_fallback_over_active_output() {
        let scratch = Scratch::new("docs-in-use");
        let guard = super::lock_output(scratch.root()).expect("take output lock");
        assert!(super::lock_output(scratch.root()).is_err());
        drop(guard);
        assert!(super::lock_output(scratch.root()).is_ok());
    }

    #[test]
    fn only_an_explicit_request_can_prepare_a_cache() {
        for mode in [Mode::Clean, Mode::Reuse] {
            let mut prepared = false;
            let result = with_fallback(
                mode,
                || {
                    prepared = true;
                    Err(std::io::Error::other("incompatible cache"))
                },
                |dir| {
                    assert!(dir.is_none());
                    Ok(PathBuf::from("clean"))
                },
            );
            assert_eq!(prepared, mode == Mode::Reuse);
            assert_eq!(result, Ok(PathBuf::from("clean")));
        }
    }

    #[test]
    fn failed_cached_build_retries_once_and_preserves_clean_errors() {
        let scratch = Scratch::new("rustdoc-retry");
        let mut attempts = Vec::new();
        let result = with_fallback(
            Mode::Reuse,
            || {
                Ok((
                    scratch.root().to_path_buf(),
                    File::create(scratch.root().join("lock"))?,
                ))
            },
            |dir| {
                attempts.push(dir.is_some());
                Err(if dir.is_some() { "stale" } else { "real error" }.to_owned())
            },
        );
        assert_eq!(attempts, [true, false]);
        assert_eq!(result, Err("real error".to_owned()));
    }
}
