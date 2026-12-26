//! A scratch directory for `xtask` tests, shared by every module that needs a fixture tree.
#![expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private test module; plain `pub` trips unreachable_pub"
)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// A fresh, empty directory under the system temp dir, removed on drop.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    /// Creates the directory. The name carries the process id, a per-process counter and the
    /// clock's nanoseconds, and `create_dir` fails if the path exists, so a directory or symlink
    /// someone else put there is never reused.
    pub(crate) fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        let root = env::temp_dir().join(format!(
            "xtask-{tag}-{}-{}-{nanos}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create a fresh scratch dir");
        Self(root)
    }

    pub(crate) fn root(&self) -> &Path {
        &self.0
    }

    /// Writes `content` to `rel`, creating parent directories.
    pub(crate) fn write(&self, rel: &str, content: &(impl AsRef<[u8]> + ?Sized)) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().expect("a file path has a parent"))
            .expect("create parent");
        fs::write(path, content).expect("write fixture");
    }

    #[cfg(feature = "full")]
    pub(crate) fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).expect("read fixture")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
