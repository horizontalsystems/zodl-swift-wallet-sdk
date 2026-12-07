//! The file system as the OHTTP state needs it: the directory of the anti-rollback and relay
//! weights state, and the relay weights state file. A capability the entry points hand to the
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
}
