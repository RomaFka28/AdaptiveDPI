//! Shared installer and updater exclusion.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Lock file in the protected installation root.
pub const UPDATE_LOCK_FILE: &str = ".update.lock";
/// Durable updater intent created before the first service lifecycle change.
pub const UPDATE_LIFECYCLE_FILE: &str = ".update-lifecycle.json";

/// Owns the exclusive installation lock until dropped.
pub struct UpdateLock {
    path: PathBuf,
    #[cfg(windows)]
    file: Option<fs::File>,
    #[cfg(not(windows))]
    note: String,
}

impl UpdateLock {
    /// Acquires the lock in an existing, protected installation root.
    ///
    /// The caller must establish the root's ACL before calling this method.
    /// An existing lock held by another process returns WouldBlock.
    pub fn acquire(root: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.is_dir() || is_reparse(&metadata) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid install root",
            ));
        }
        let path = root.join(UPDATE_LOCK_FILE);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.is_file() || is_reparse(&metadata) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid update lock",
                ));
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Delete on close avoids removing a successor's lock after the
            // exclusive handle has been released. Open the reparse point
            // itself so it cannot redirect the lock into another directory.
            const DELETE_ON_CLOSE: u32 = 0x0400_0000;
            const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            const READ_WRITE_DELETE: u32 = 0x8000_0000 | 0x4000_0000 | 0x0001_0000;
            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .access_mode(READ_WRITE_DELETE)
                .share_mode(0)
                .custom_flags(DELETE_ON_CLOSE | OPEN_REPARSE_POINT)
                .open(&path)
                .map_err(|error| {
                    if matches!(error.raw_os_error(), Some(32 | 33)) {
                        io::Error::new(io::ErrorKind::WouldBlock, error)
                    } else {
                        error
                    }
                })?;
            if is_reparse(&file.metadata()?) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid update lock",
                ));
            }
            file.set_len(0)?;
            writeln!(file, "pid={}", std::process::id())?;
            file.sync_all()?;
            Ok(Self {
                path,
                file: Some(file),
            })
        }
        #[cfg(not(windows))]
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::AlreadyExists {
                        io::Error::new(io::ErrorKind::WouldBlock, error)
                    } else {
                        error
                    }
                })?;
            let note = format!("pid={}\n", std::process::id());
            if let Err(error) = file
                .write_all(note.as_bytes())
                .and_then(|()| file.sync_all())
            {
                drop(file);
                let _ = fs::remove_file(&path);
                return Err(error);
            }
            Ok(Self { path, note })
        }
    }

    /// Returns the lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

impl Drop for UpdateLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            drop(self.file.take());
        }
        #[cfg(not(windows))]
        if fs::read(&self.path).is_ok_and(|bytes| bytes == self.note.as_bytes()) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
