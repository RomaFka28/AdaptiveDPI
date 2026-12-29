//! Explicit, read-only import. Never opens a default service profile.
use crate::{
    error::MacError,
    policy::Store,
    profile::{evaluate_strategy_support, BackendMode},
};
use adpi_config::schema::{parse_user_domains, RuleAction, MAX_CONFIG_FILE_BYTES};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path},
};

fn reject() -> MacError {
    MacError::Validation("unsafe or changed local document".into())
}

#[allow(unsafe_code)]
fn effective_uid() -> u32 {
    // SAFETY: Darwin geteuid has no arguments, preconditions or ownership transfers.
    unsafe { libc::geteuid() }
}

fn read_document(path: &Path) -> Result<String, MacError> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(reject());
    }
    // Check the opened descriptor, never re-open a previously validated pathname.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|e| MacError::io(path, e))?;
    let before = file.metadata().map_err(|e| MacError::io(path, e))?;
    if !before.is_file()
        || before.uid() != effective_uid()
        || before.mode() & 0o022 != 0
        || before.nlink() != 1
        || before.len() > MAX_CONFIG_FILE_BYTES
    {
        return Err(reject());
    }
    let mut text = String::new();
    (&mut file)
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| reject())?;
    let after = file.metadata().map_err(|e| MacError::io(path, e))?;
    if text.len() as u64 != before.len()
        || before.len() != after.len()
        || (
            before.ctime(),
            before.ctime_nsec(),
            before.mtime(),
            before.mtime_nsec(),
        ) != (
            after.ctime(),
            after.ctime_nsec(),
            after.mtime(),
            after.mtime_nsec(),
        )
    {
        return Err(reject());
    }
    Ok(text)
}

/// Import explicitly selected local files. A missing selected user file is an error.
/// Publication is atomic in memory. Callers must select files from a stable generation.
pub fn reload_files(
    store: &Store,
    profile: &Path,
    base: &Path,
    user: Option<&Path>,
) -> Result<(), MacError> {
    let profile = read_document(profile)?;
    let base = read_document(base)?;
    let user = user.map(read_document).transpose()?;
    store.reload_with_user(&profile, &base, user.as_deref())
}

/// Result of inspecting Windows domain configs for migration to macOS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    /// Rules parsed from base `domains.toml`.
    pub base_rules: usize,
    /// User override rules preserved from `domains.user.toml`.
    pub user_rules_preserved: usize,
    /// Distinct strategy IDs referenced that are unsupported on macOS.
    pub unsupported_strategies: Vec<String>,
    /// True because Windows `service.toml` is never imported automatically.
    pub service_toml_ignored: bool,
    /// Validation succeeded and rules compile under the macOS policy.
    pub valid: bool,
}

/// Safely inspect and validate Windows `domains.toml` (and optional
/// `domains.user.toml`) without modifying source files or importing
/// `service.toml`.
pub fn migrate_windows_domains(
    base_path: &Path,
    user_path: Option<&Path>,
    mode: BackendMode,
) -> Result<MigrationReport, MacError> {
    let base = read_document(base_path)?;
    let user = user_path.map(read_document).transpose()?;
    let base_parsed = parse_user_domains(&base).map_err(MacError::from_config)?;
    let user_parsed = user
        .as_deref()
        .map(parse_user_domains)
        .transpose()
        .map_err(MacError::from_config)?;

    // Validate combined compilation before reporting success.
    crate::policy::Policy::with_user(&base, user.as_deref())?;

    let mut unsupported = BTreeSet::new();
    for rule in base_parsed
        .rules
        .iter()
        .chain(user_parsed.iter().flat_map(|doc| doc.rules.iter()))
    {
        if rule.action == RuleAction::Exclude {
            continue;
        }
        for id in &rule.strategy_candidates {
            if !evaluate_strategy_support(mode, id.as_str()).supported {
                unsupported.insert(id.as_str().to_owned());
            }
        }
    }

    Ok(MigrationReport {
        base_rules: base_parsed.rules.len(),
        user_rules_preserved: user_parsed.map_or(0, |doc| doc.rules.len()),
        unsupported_strategies: unsupported.into_iter().collect(),
        service_toml_ignored: true,
        valid: true,
    })
}

/// Atomically write `bytes` to `dir/filename` using `O_NOFOLLOW_ANY`, temp file
/// in the same directory, `sync_all`, `rename`, and directory `fsync`.
pub fn write_atomic_file(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), MacError> {
    if !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir) {
        return Err(reject());
    }
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename == "."
        || filename == ".."
    {
        return Err(reject());
    }
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(MacError::Validation("document exceeds max size".into()));
    }
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NOCTTY | libc::O_DIRECTORY)
        .open(dir)
        .map_err(|e| MacError::io(dir, e))?;
    let dir_meta = dir_file.metadata().map_err(|e| MacError::io(dir, e))?;
    if !dir_meta.is_dir() || dir_meta.uid() != effective_uid() || dir_meta.mode() & 0o022 != 0 {
        return Err(reject());
    }

    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(".{filename}.tmp.{}.{seq}", std::process::id());
    let tmp_path = dir.join(&tmp_name);
    let target_path = dir.join(filename);

    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NOCTTY)
        .open(&tmp_path)
        .map_err(|e| MacError::io(&tmp_path, e))?;

    if let Err(err) = tmp
        .write_all(bytes)
        .and_then(|()| tmp.sync_all())
        .map_err(|e| MacError::io(&tmp_path, e))
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(tmp);

    if let Err(err) = fs::rename(&tmp_path, &target_path).map_err(|e| MacError::io(&target_path, e))
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Fsync directory so the rename is durable across sudden power loss.
    let dir_sync: File = dir_file;
    dir_sync.sync_all().map_err(|e| MacError::io(dir, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };

    #[test]
    fn rejects_unsafe_inputs() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("adpi-files-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("rules");
        fs::write(&file, b"version=1").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_document(&file).unwrap(), "version=1");
        assert!(read_document(&dir).is_err());
        symlink(&file, dir.join("alias")).unwrap();
        assert!(read_document(&dir.join("alias")).is_err());
        symlink(&dir, dir.join("parent")).unwrap();
        assert!(read_document(&dir.join("parent/rules")).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o622)).unwrap();
        assert!(read_document(&file).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&file, [255]).unwrap();
        assert!(read_document(&file).is_err());
        fs::File::create(&file)
            .unwrap()
            .set_len(MAX_CONFIG_FILE_BYTES + 1)
            .unwrap();
        assert!(read_document(&file).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
