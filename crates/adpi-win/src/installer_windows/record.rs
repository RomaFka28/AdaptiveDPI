//! WinDivert install record: schema, validation and atomic publication.

use std::fs::File as StdFile;
use std::os::windows::fs::MetadataExt;
#[cfg(debug_assertions)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use super::trust_anchor::{is_flat_name, is_sha256_hex, is_thumbprint_hex, valid_version};
use super::win32::{io_error, record_error};
use crate::installer::{WINDIVERT_INSTALL_ROOT_FILE_NAMES, WINDIVERT_RECORD_FILE};
use crate::service_manager::ServiceControlError;

/// Schema version understood by [read_windivert_record].
pub const WINDIVERT_RECORD_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted size of the WinDivert install record.
pub const WINDIVERT_RECORD_MAX_BYTES: u64 = 16 * 1024;

/// One file entry in the WinDivert install record.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WindivertFileRecord {
    /// Flat file name inside the install root.
    pub name: String,
    /// Lowercase SHA-256 of the installed bytes.
    pub sha256: String,
    /// Installed size in bytes.
    pub size: u64,
}

/// Persisted proof of the files this installer copied.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WindivertInstallRecord {
    /// Record schema version.
    pub schema_version: u32,
    /// Product name; always WinDivert.
    pub product: String,
    /// Pinned package version.
    pub version: String,
    /// zip or directory.
    pub package_kind: String,
    /// Verified archive SHA-256; None for a directory.
    pub package_sha256: Option<String>,
    /// Verified archive size; None for a directory.
    pub package_size: Option<u64>,
    /// SYS publisher thumbprint observed before installation.
    pub publisher_thumbprint: String,
    /// Exactly the files this installer owns.
    pub files: Vec<WindivertFileRecord>,
}

/// Reads and validates the WinDivert install record.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] when the file is missing,
/// malformed, larger than [WINDIVERT_RECORD_MAX_BYTES] or names files this
/// installer could not have created.
pub fn read_windivert_record(path: &Path) -> Result<WindivertInstallRecord, ServiceControlError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| record_error(format!("{} cannot be read: {error}", path.display())))?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(record_error(format!(
            "{} must be a regular file without reparse points",
            path.display()
        )));
    }
    if metadata.len() > WINDIVERT_RECORD_MAX_BYTES {
        return Err(record_error(format!(
            "{} is larger than {WINDIVERT_RECORD_MAX_BYTES} bytes",
            path.display()
        )));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| record_error(format!("{} cannot be read: {error}", path.display())))?;
    let record: WindivertInstallRecord = serde_json::from_slice(&bytes).map_err(|error| {
        record_error(format!(
            "{} is not a valid WinDivert install record: {error}",
            path.display()
        ))
    })?;
    validate_windivert_record(&record)?;
    Ok(record)
}

pub(super) fn validate_windivert_record(
    record: &WindivertInstallRecord,
) -> Result<(), ServiceControlError> {
    if record.schema_version != WINDIVERT_RECORD_SCHEMA_VERSION {
        return Err(record_error(format!(
            "unsupported WinDivert record schema {}",
            record.schema_version
        )));
    }
    if record.product != "WinDivert" {
        return Err(record_error(
            "the WinDivert record names a different product",
        ));
    }
    if !valid_version(&record.version, 3) {
        return Err(record_error("the WinDivert record version is invalid"));
    }
    if record.package_kind != "zip" {
        return Err(record_error(
            "the WinDivert record must describe a verified zip archive",
        ));
    }
    if record
        .package_sha256
        .as_deref()
        .is_none_or(|hash| !is_sha256_hex(hash))
        || record.package_size.is_none_or(|size| size == 0)
    {
        return Err(record_error(
            "the WinDivert record archive digest is invalid",
        ));
    }
    if !is_thumbprint_hex(&record.publisher_thumbprint) {
        return Err(record_error(
            "the WinDivert record publisher thumbprint is invalid",
        ));
    }
    if record.files.len() != WINDIVERT_INSTALL_ROOT_FILE_NAMES.len() {
        return Err(record_error(
            "the WinDivert record does not list exactly the owned files",
        ));
    }
    for name in WINDIVERT_INSTALL_ROOT_FILE_NAMES {
        let matches = record
            .files
            .iter()
            .filter(|file| file.name.eq_ignore_ascii_case(name))
            .count();
        if matches != 1 {
            return Err(record_error(format!(
                "the WinDivert record must contain exactly one {name}, found {matches}"
            )));
        }
    }
    for file in &record.files {
        if !is_flat_name(&file.name) || !is_sha256_hex(&file.sha256) || file.size == 0 {
            return Err(record_error(format!(
                "the WinDivert record entry {:?} is invalid",
                file.name
            )));
        }
    }
    Ok(())
}

/// Which paths a windivert.json publication attempt created.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertRecordOwnership {
    /// Destination record path.
    pub path: PathBuf,
    /// Temporary file used for publication.
    pub temporary: PathBuf,
    /// The destination was created by this attempt.
    pub published: bool,
    /// The temporary file was created by this attempt.
    pub temporary_created: bool,
}

impl WindivertRecordOwnership {
    /// Removes every path this attempt created and returns what remains.
    ///
    /// A foreign path is never claimed: only flags set by this attempt are
    /// touched. A path that cannot be removed is reported as residue so the
    /// caller can surface a retryable partial publication.
    #[must_use]
    pub fn cleanup_created(&self) -> Vec<PathBuf> {
        let mut residue = Vec::new();
        if self.published {
            remove_owned_record_path(&self.path, &mut residue);
        }
        if self.temporary_created {
            remove_owned_record_path(&self.temporary, &mut residue);
        }
        residue
    }
}

fn remove_owned_record_path(path: &Path, residue: &mut Vec<PathBuf>) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => residue.push(path.to_path_buf()),
    }
}

/// A publication failure together with this attempt's ownership state.
#[derive(Debug)]
pub struct WindivertRecordWriteFailure {
    /// The original publication error.
    pub error: ServiceControlError,
    /// Paths this attempt created and may clean up.
    pub ownership: WindivertRecordOwnership,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecordWritePoint {
    AfterPublish,
    BeforeReadback,
}

/// Injects a blocking handle at a publication point in debug tests.
#[cfg(debug_assertions)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum RecordWriteFault {
    /// Block removal of the temporary after the destination is published.
    AfterPublish,
    /// Block read-back of the published record.
    BeforeReadback,
}

fn record_write_failure(
    error: ServiceControlError,
    ownership: WindivertRecordOwnership,
) -> WindivertRecordWriteFailure {
    WindivertRecordWriteFailure { error, ownership }
}

pub(super) fn with_record_residue(
    error: ServiceControlError,
    residue: &[PathBuf],
) -> ServiceControlError {
    if residue.is_empty() {
        return error;
    }
    let list = residue
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    ServiceControlError::Io(format!("{error}; unremoved residue: {list}"))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_windivert_record_with_fault(
    path: &Path,
    record: &WindivertInstallRecord,
    fault: RecordWriteFault,
) -> Result<(), WindivertRecordWriteFailure> {
    write_windivert_record_owned(path, record, |point, target| {
        let inject = matches!(
            (fault, point),
            (
                RecordWriteFault::AfterPublish,
                RecordWritePoint::AfterPublish
            ) | (
                RecordWriteFault::BeforeReadback,
                RecordWritePoint::BeforeReadback
            )
        );
        if inject {
            std::fs::OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(target)
                .ok()
        } else {
            None
        }
    })
}

pub(super) fn write_windivert_record_owned<F>(
    path: &Path,
    record: &WindivertInstallRecord,
    mut fault: F,
) -> Result<(), WindivertRecordWriteFailure>
where
    F: FnMut(RecordWritePoint, &Path) -> Option<StdFile>,
{
    let temporary = path.with_file_name(format!("{WINDIVERT_RECORD_FILE}.tmp"));
    let mut ownership = WindivertRecordOwnership {
        path: path.to_path_buf(),
        temporary: temporary.clone(),
        published: false,
        temporary_created: false,
    };
    let bytes = serde_json::to_vec_pretty(record).map_err(|error| {
        record_write_failure(
            io_error(format!(
                "the WinDivert record cannot be serialized: {error}"
            )),
            ownership.clone(),
        )
    })?;
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
    {
        Ok(file) => {
            ownership.temporary_created = true;
            file
        }
        Err(error) => {
            return Err(record_write_failure(
                io_error(format!(
                    "{} cannot be created: {error}",
                    temporary.display()
                )),
                ownership,
            ))
        }
    };
    let written = std::io::Write::write_all(&mut file, &bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        return Err(record_write_failure(
            io_error(format!(
                "{} cannot be written: {error}",
                temporary.display()
            )),
            ownership,
        ));
    }
    if let Err(error) = std::fs::hard_link(&temporary, path) {
        return Err(record_write_failure(
            io_error(format!(
                "{} cannot be published without overwriting it: {error}",
                path.display()
            )),
            ownership,
        ));
    }
    ownership.published = true;
    let mut held = Vec::new();
    if let Some(handle) = fault(RecordWritePoint::AfterPublish, &temporary) {
        held.push(handle);
    }
    if let Err(error) = std::fs::remove_file(&temporary) {
        return Err(record_write_failure(
            io_error(format!(
                "{} cannot be removed after publication: {error}",
                temporary.display()
            )),
            ownership,
        ));
    }
    ownership.temporary_created = false;
    if let Some(handle) = fault(RecordWritePoint::BeforeReadback, path) {
        held.push(handle);
    }
    let readback = read_windivert_record(path);
    drop(held);
    match readback {
        Ok(actual) if actual == *record => Ok(()),
        Ok(_) => Err(record_write_failure(
            io_error("windivert.json read-back differs from the written record"),
            ownership,
        )),
        Err(error) => Err(record_write_failure(
            io_error(format!("windivert.json read-back failed: {error}")),
            ownership,
        )),
    }
}
