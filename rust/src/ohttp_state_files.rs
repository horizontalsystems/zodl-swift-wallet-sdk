//! The file system as the OHTTP state needs it: the directory of the anti-rollback and relay
//! weights state, the relay weights state file, and the removal of an anti-rollback state the
//! app repairs. A capability the entry points hand to the
//! configuration code ([`SystemStateFiles`] there), so that the code that decides makes no file
//! system call of its own.

use std::path::Path;

use zodl_ohttp_client::{FileRelayWeightsStorage, StorageError};

/// What the configuration code may do on the file system.
pub(crate) trait StateFiles: Sync {
    /// Makes sure the state directory `dir` exists, creating it (and its parents) if needed.
    fn prepare_directory(&self, dir: &Path) -> std::io::Result<()>;

    /// Opens the relay weights state file at `path` (created on its first write; the lock of its
    /// one writer is taken here).
    fn open_relay_weights(&self, path: &Path) -> Result<FileRelayWeightsStorage, StorageError>;

    /// Removes the anti-rollback state file at `path` (and a temporary file of an interrupted
    /// write) if `still_unreadable` says so once the lock its writers take (`<path>.lock`) is
    /// held, so that no write lands between the check and the removal. [`ResetOutcome::Removed`]
    /// once removed (a failure to make the removal durable is logged, not returned),
    /// [`ResetOutcome::Kept`] when the check said no, an error when the lock cannot be taken or
    /// the file cannot be removed.
    fn reset_rollback_state(
        &self,
        path: &Path,
        still_unreadable: &dyn Fn() -> bool,
    ) -> std::io::Result<ResetOutcome>;
}

/// What [`StateFiles::reset_rollback_state`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResetOutcome {
    /// The state file was removed.
    Removed,
    /// The check under the lock said the state is not to be removed; nothing changed.
    Kept,
}

/// `path` with `suffix` appended to its file name.
fn sibling(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// The real file system.
pub(crate) struct SystemStateFiles;

impl StateFiles for SystemStateFiles {
    fn prepare_directory(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)
    }

    fn open_relay_weights(&self, path: &Path) -> Result<FileRelayWeightsStorage, StorageError> {
        FileRelayWeightsStorage::open(path)
    }

    fn reset_rollback_state(
        &self,
        path: &Path,
        still_unreadable: &dyn Fn() -> bool,
    ) -> std::io::Result<ResetOutcome> {
        // The lock of `FileRollbackStorage`'s compare-and-swap, the same file and the same
        // advisory lock.
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(sibling(path, ".lock"))?;
        lock.lock()?;
        if !still_unreadable() {
            return Ok(ResetOutcome::Kept);
        }
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        // Removed: what follows only tidies up and makes the removal durable. A failure there is
        // logged, never reported as nothing removed (a state that comes back after a crash is
        // the stricter one, and a leftover temporary file is never read).
        let tmp = sibling(path, ".tmp");
        if let Err(e) = std::fs::remove_file(&tmp)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = ?e.kind(), "OHTTP anti-rollback reset: temporary file left");
        }
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
            && let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all())
        {
            tracing::warn!(error = ?e.kind(), "OHTTP anti-rollback reset: removal not synced");
        }
        Ok(ResetOutcome::Removed)
    }
}
