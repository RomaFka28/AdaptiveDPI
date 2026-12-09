//! WinDivert uninstall: planning, validation and removal of recorded files.

use std::os::windows::fs::MetadataExt;
use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};

use crate::installer::{
    CONFIG_FILES, INSTALL_RECORD_FILE, OWNER_SID_FILE, SERVICE_BINARY_FILE, WINDIVERT_RECORD_FILE,
};
use crate::service_manager::ServiceControlError;

use super::record::{
    validate_windivert_record, WindivertFileRecord, WindivertInstallRecord,
    WINDIVERT_RECORD_MAX_BYTES,
};
use super::security::PathSecurity;
use super::sha256::{sha256_bytes_hex, sha256_handle};
use super::staging::{delete_open_object, finish_delete, open_no_follow, DeleteOutcome};
use super::trust_anchor::{
    pinned_windivert_trust_anchor, validate_windivert_anchor, WindivertTrustAnchor,
};
use super::win32::{io_error, record_error};

/// Result of a WinDivert uninstall.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertUninstallReport {
    /// Recorded files removed by this call.
    pub removed: Vec<String>,
    /// Files left in place because they are foreign or modified.
    pub preserved: Vec<String>,
}

/// Removes only files named by the WinDivert record whose bytes still match.
///
/// A missing record is a no-op. A foreign or modified file is preserved and
/// reported; it is never overwritten or deleted. The record is removed only
/// after every recorded file has been processed, so a failure stays retryable.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for a malformed record and
/// [ServiceControlError::Io] when an owned file or the record cannot be
/// removed.
/// One file the plan expects to delete, with the identity and checks that
/// apply must revalidate through an open handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRemoval {
    /// Recorded file name below the install root.
    pub name: String,
    /// Volume serial number of the validated object.
    pub volume: u32,
    /// File index of the validated object.
    pub file_index: u64,
    /// Owner and DACL observed at plan time.
    pub security: PathSecurity,
    /// SHA-256 of the validated bytes.
    pub sha256: String,
    /// Byte length of the validated object.
    pub size: u64,
}

/// Identity of the windivert.json record captured at plan time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRecord {
    /// Volume serial number of the record object.
    pub volume: u32,
    /// File index of the record object.
    pub file_index: u64,
    /// Owner and DACL observed at plan time.
    pub security: PathSecurity,
    /// SHA-256 of the record bytes read at plan time.
    pub sha256: String,
    /// Byte length of the record.
    pub size: u64,
}

/// Plan of the files a WinDivert uninstall would remove or preserve.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertUninstallPlan {
    /// Recorded files whose bytes and pins match, with their identity.
    pub removable: Vec<PlannedRemoval>,
    /// Files left in place because they are foreign or modified. Unreadable recorded
    /// files abort the preflight instead.
    pub preserved: Vec<String>,
    /// Identity of windivert.json when it existed at plan time.
    pub record: Option<PlannedRecord>,
}

/// Returns the anchors this build will uninstall against.
///
/// History is explicit: an old install is only removable when its record's
/// package SHA-256 and version match an entry here. Unknown records are kept.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the current embedded anchor is
/// invalid.
pub fn supported_windivert_anchors() -> Result<Vec<WindivertTrustAnchor>, ServiceControlError> {
    Ok(vec![pinned_windivert_trust_anchor()?])
}

/// Selects the supported anchor for an existing record.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] when the record's package hash
/// or version is not in the supported history. The caller must preserve every
/// recorded file and keep windivert.json.
pub fn anchor_for_windivert_record(
    record: &WindivertInstallRecord,
) -> Result<WindivertTrustAnchor, ServiceControlError> {
    let anchors = supported_windivert_anchors()?;
    for anchor in anchors {
        if record.version == anchor.version
            && record
                .package_sha256
                .as_deref()
                .is_some_and(|hash| hash.eq_ignore_ascii_case(&anchor.package_sha256))
        {
            return Ok(anchor);
        }
    }
    Err(record_error(format!(
        "windivert.json package {} version {} is not in the supported anchor history. No files were deleted and windivert.json was preserved. Manual recovery: keep both roots and windivert.json, re-run the installer version that produced this record, or verify and remove only the recorded files listed in windivert.json, then delete windivert.json and the service/data records manually",
        record.package_sha256.as_deref().unwrap_or("<none>"),
        record.version
    )))
}

/// Plans a production uninstall using the anchor selected from the record.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable or unknown
/// record before anything is deleted.
pub fn plan_windivert_uninstall_for_production(
    install_root: &Path,
    data_root: &Path,
) -> Result<WindivertUninstallPlan, ServiceControlError> {
    plan_windivert_uninstall_for_production_with_hook(install_root, data_root, |_| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn plan_windivert_uninstall_for_production_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    plan_windivert_uninstall_for_production_with_hook(install_root, data_root, hook)
}

fn plan_windivert_uninstall_for_production_with_hook<F>(
    install_root: &Path,
    data_root: &Path,
    mut hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    let Some(record_bytes) = record_bytes else {
        let anchor = pinned_windivert_trust_anchor()?;
        return plan_windivert_uninstall_with_bytes(install_root, data_root, &anchor, None, |_| {
            Ok(())
        });
    };
    let record: WindivertInstallRecord =
        serde_json::from_slice(&record_bytes).map_err(|error| {
            record_error(format!(
                "{} is not a valid WinDivert install record: {error}",
                record_path.display()
            ))
        })?;
    validate_windivert_record(&record)?;
    let anchor = anchor_for_windivert_record(&record)?;
    hook(&record_path)?;
    plan_windivert_uninstall_with_bytes(
        install_root,
        data_root,
        &anchor,
        Some(record_bytes),
        |_| Ok(()),
    )
}

/// Builds the removal plan without deleting anything.
///
/// This is the preflight used before the service or Event Log is touched. It
/// validates the record, pins and every install-root entry. The record bytes
/// are read once and the same bytes are parsed, hashed and compared with the
/// open handle.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable record and
/// [ServiceControlError::Io] for an unreadable install root or file.
pub fn plan_windivert_uninstall(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<WindivertUninstallPlan, ServiceControlError> {
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    plan_windivert_uninstall_with_bytes(install_root, data_root, anchor, record_bytes, |_| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn plan_windivert_uninstall_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
    hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    plan_windivert_uninstall_with_bytes(install_root, data_root, anchor, record_bytes, hook)
}

fn read_record_bytes_if_exists(record_path: &Path) -> Result<Option<Vec<u8>>, ServiceControlError> {
    match std::fs::symlink_metadata(record_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(record_error(format!(
                "{} cannot be inspected: {error}",
                record_path.display()
            )))
        }
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(record_error(format!(
                    "{} must be a regular file without reparse points",
                    record_path.display()
                )));
            }
        }
    }
    let bytes = std::fs::read(record_path).map_err(|error| {
        record_error(format!("{} cannot be read: {error}", record_path.display()))
    })?;
    if bytes.len() as u64 > WINDIVERT_RECORD_MAX_BYTES {
        return Err(record_error(format!(
            "{} is larger than {WINDIVERT_RECORD_MAX_BYTES} bytes",
            record_path.display()
        )));
    }
    Ok(Some(bytes))
}

fn plan_windivert_uninstall_with_bytes<F>(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
    record_bytes: Option<Vec<u8>>,
    mut hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    validate_windivert_anchor(anchor)?;
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let mut plan = WindivertUninstallPlan::default();
    let Some(record_bytes) = record_bytes else {
        collect_unrecorded_entries(install_root, &[], &mut plan.preserved)?;
        plan.preserved.sort_unstable();
        plan.preserved.dedup();
        return Ok(plan);
    };
    hook(&record_path)?;
    let record: WindivertInstallRecord =
        serde_json::from_slice(&record_bytes).map_err(|error| {
            record_error(format!(
                "{} is not a valid WinDivert install record: {error}",
                record_path.display()
            ))
        })?;
    validate_windivert_record(&record)?;
    if record.version != anchor.version
        || record
            .package_sha256
            .as_deref()
            .is_none_or(|hash| !hash.eq_ignore_ascii_case(&anchor.package_sha256))
    {
        return Err(record_error(
            "windivert.json does not match the supplied trust anchor; recorded files and the record were preserved",
        ));
    }
    match std::fs::symlink_metadata(install_root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be inspected: {error}",
                install_root.display()
            )))
        }
        Ok(metadata) => {
            if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(io_error(format!(
                    "the install root {} must be a plain directory",
                    install_root.display()
                )));
            }
        }
    }
    let (record_sha256, record_size) = sha256_bytes_hex(&record_bytes)?;
    match open_no_follow(
        &record_path,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )? {
        Some(object) => {
            if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            {
                return Err(record_error(format!(
                    "{} is not a plain record file",
                    record_path.display()
                )));
            }
            let observed = sha256_handle(object.handle.0, &record_path.display().to_string())?;
            if !observed.eq_ignore_ascii_case(&record_sha256) || object.size != record_size {
                return Err(record_error(format!(
                    "{} changed while the uninstall plan was built",
                    record_path.display()
                )));
            }
            plan.record = Some(PlannedRecord {
                volume: object.volume,
                file_index: object.index,
                security: object.security,
                sha256: record_sha256,
                size: record_size,
            });
        }
        None => {
            return Err(record_error(format!(
                "{} disappeared while the uninstall plan was built",
                record_path.display()
            )));
        }
    }
    for file in &record.files {
        let path = install_root.join(&file.name);
        let Some(object) = open_no_follow(
            &path,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )?
        else {
            continue;
        };
        if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        {
            plan.preserved.push(file.name.clone());
            continue;
        }
        if let Some((expected_hash, expected_size)) = anchored_file_pin(&file.name, anchor)? {
            if !file.sha256.eq_ignore_ascii_case(&expected_hash) || file.size != expected_size {
                plan.preserved.push(file.name.clone());
                continue;
            }
        }
        let sha256 = sha256_handle(object.handle.0, &path.display().to_string())?;
        if !sha256.eq_ignore_ascii_case(&file.sha256) || object.size != file.size {
            plan.preserved.push(file.name.clone());
            continue;
        }
        plan.removable.push(PlannedRemoval {
            name: file.name.clone(),
            volume: object.volume,
            file_index: object.index,
            security: object.security,
            sha256,
            size: object.size,
        });
    }
    collect_unrecorded_entries(install_root, &record.files, &mut plan.preserved)?;
    plan.preserved.sort_unstable();
    plan.preserved.dedup();
    Ok(plan)
}

/// Removes recorded files after validating their pins against the embedded
/// anchor.
///
/// # Errors
///
/// Forwards [uninstall_windivert_with_anchor].
pub fn uninstall_windivert(
    install_root: &Path,
    data_root: &Path,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    let plan = plan_windivert_uninstall_for_production(install_root, data_root)?;
    apply_windivert_plan(install_root, data_root, plan)
}

/// Removes recorded files after validating their pins against an explicit
/// anchor.
///
/// Production callers use [uninstall_windivert] with the embedded anchor.
/// Tests use this entry point to exercise the same validation with synthetic
/// package bytes.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable record and
/// [ServiceControlError::Io] when a planned removal fails.
pub fn uninstall_windivert_with_anchor(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    let plan = plan_windivert_uninstall(install_root, data_root, anchor)?;
    apply_windivert_plan(install_root, data_root, plan)
}

fn apply_windivert_plan(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    apply_windivert_plan_with_hook(install_root, data_root, plan, |_, _| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn apply_windivert_plan_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
    hook: F,
) -> Result<WindivertUninstallReport, ServiceControlError>
where
    F: FnMut(&Path, &str) -> Result<(), ServiceControlError>,
{
    apply_windivert_plan_with_hook(install_root, data_root, plan, hook)
}

fn apply_windivert_plan_with_hook<F>(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
    mut hook: F,
) -> Result<WindivertUninstallReport, ServiceControlError>
where
    F: FnMut(&Path, &str) -> Result<(), ServiceControlError>,
{
    let WindivertUninstallPlan {
        removable,
        preserved,
        record,
    } = plan;
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let mut report = WindivertUninstallReport {
        removed: Vec::new(),
        preserved,
    };
    for planned in removable {
        let path = install_root.join(&planned.name);
        let Some(object) = open_no_follow(
            &path,
            DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ,
        )?
        else {
            continue;
        };
        if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            || object.volume != planned.volume
            || object.index != planned.file_index
            || object.size != planned.size
            || object.security != planned.security
        {
            report.preserved.push(planned.name);
            continue;
        }
        let sha256 = sha256_handle(object.handle.0, &path.display().to_string())?;
        if !sha256.eq_ignore_ascii_case(&planned.sha256) {
            report.preserved.push(planned.name);
            continue;
        }
        hook(&path, &planned.name)?;
        delete_open_object(&object, &planned.name)?;
        match finish_delete(object, &path) {
            DeleteOutcome::Absent => report.removed.push(planned.name),
            DeleteOutcome::StillPresent => report.preserved.push(planned.name),
        }
    }
    // A preserved foreign payload file keeps windivert.json: it is the
    // ownership evidence a later elevated retry needs, and deleting it would
    // orphan those files. The record is retried once every recorded file is
    // gone.
    if report.preserved.is_empty() {
        if let Some(planned) = record {
            match open_no_follow(
                &record_path,
                DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ,
            )? {
                None => {}
                Some(object) => {
                    if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                        || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
                        || object.volume != planned.volume
                        || object.index != planned.file_index
                        || object.size != planned.size
                        || object.security != planned.security
                    {
                        return Err(record_error(format!(
                            "{} changed after the uninstall plan; the record was preserved",
                            record_path.display()
                        )));
                    }
                    let sha256 =
                        sha256_handle(object.handle.0, &record_path.display().to_string())?;
                    if !sha256.eq_ignore_ascii_case(&planned.sha256) {
                        return Err(record_error(format!(
                            "{} changed after the uninstall plan; the record was preserved",
                            record_path.display()
                        )));
                    }
                    hook(&record_path, WINDIVERT_RECORD_FILE)?;
                    delete_open_object(&object, WINDIVERT_RECORD_FILE)?;
                    if finish_delete(object, &record_path) == DeleteOutcome::StillPresent {
                        return Err(record_error(format!(
                            "{} is still present after deletion (delete pending); retry the uninstall",
                            record_path.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(report)
}

fn anchored_file_pin(
    name: &str,
    anchor: &WindivertTrustAnchor,
) -> Result<Option<(String, u64)>, ServiceControlError> {
    if name.eq_ignore_ascii_case(&anchor.x64.dll_name) {
        return Ok(Some((
            anchor.x64.dll_sha256.to_ascii_lowercase(),
            anchor.x64.dll_size,
        )));
    }
    if name.eq_ignore_ascii_case(&anchor.x64.sys_name) {
        return Ok(Some((
            anchor.x64.sys_sha256.to_ascii_lowercase(),
            anchor.x64.sys_size,
        )));
    }
    if name.eq_ignore_ascii_case(&anchor.license_file) {
        return Ok(Some((
            anchor.license_sha256.to_ascii_lowercase(),
            anchor.license_size,
        )));
    }
    // The notice and source offer are authored installer documents, not
    // bytes from the archived package. Their authority for an existing record
    // is the hash/size recorded at install time; comparing them with the
    // current embedded text would make every record mismatch after a wording
    // revision and orphan otherwise valid files.
    Ok(None)
}

pub(super) fn is_product_owned_name(name: &str, recorded_files: &[WindivertFileRecord]) -> bool {
    name.eq_ignore_ascii_case(SERVICE_BINARY_FILE)
        || name.eq_ignore_ascii_case(INSTALL_RECORD_FILE)
        || name.eq_ignore_ascii_case(OWNER_SID_FILE)
        || name.eq_ignore_ascii_case(WINDIVERT_RECORD_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_STATE_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_LOCK_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_BACKUP_DIR)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_STAGING_DIR)
        || adpi_config::UPDATE_PAYLOAD_FILES
            .iter()
            .any(|payload| name.eq_ignore_ascii_case(payload))
        || CONFIG_FILES
            .iter()
            .any(|config| name.eq_ignore_ascii_case(config))
        || recorded_files
            .iter()
            .any(|file| file.name.eq_ignore_ascii_case(name))
        || is_product_temporary(name, recorded_files)
}

/// Recognises the atomic temporaries the updater and installers publish in
/// the install root, so an interrupted write is product garbage rather than a
/// preserved foreign file.
fn is_product_temporary(name: &str, recorded_files: &[WindivertFileRecord]) -> bool {
    let rest = name.strip_prefix('.').unwrap_or(name);
    let bases = std::iter::once(SERVICE_BINARY_FILE)
        .chain(std::iter::once(INSTALL_RECORD_FILE))
        .chain(std::iter::once(OWNER_SID_FILE))
        .chain(std::iter::once(WINDIVERT_RECORD_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_STATE_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_LOCK_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_BACKUP_DIR))
        .chain(std::iter::once(adpi_config::UPDATE_STAGING_DIR))
        .chain(adpi_config::UPDATE_PAYLOAD_FILES.iter().copied())
        .chain(CONFIG_FILES.iter().copied())
        .chain(recorded_files.iter().map(|file| file.name.as_str()));
    bases.into_iter().any(|base| {
        // The name is user-controlled and need not be ASCII; slicing at a byte
        // index inside a character would panic, so only accept a boundary that
        // falls after the whole prefix.
        let Some(tail) = rest
            .get(..base.len())
            .filter(|head| head.eq_ignore_ascii_case(base))
            .map(|_| &rest[base.len()..])
        else {
            return false;
        };
        let Some(body) = tail.strip_prefix('.') else {
            return false;
        };
        if body == "tmp" {
            return true;
        }
        if let Some(pid) = body.strip_prefix("tmp-") {
            return !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit());
        }
        // A crashed self-update leaves `.<name>.<pid>.<seq>.old`.
        if let Some(body) = body.strip_suffix(".old") {
            let parts: Vec<&str> = body.split('.').collect();
            return parts.len() == 2
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()));
        }
        let Some(body) = body.strip_suffix(".tmp") else {
            return false;
        };
        let parts: Vec<&str> = body.split('.').collect();
        matches!(parts.len(), 2 | 3)
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    })
}

fn collect_unrecorded_entries(
    install_root: &Path,
    recorded_files: &[WindivertFileRecord],
    preserved: &mut Vec<String>,
) -> Result<(), ServiceControlError> {
    let entries = match std::fs::read_dir(install_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be listed: {error}",
                install_root.display()
            )))
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "{} cannot be listed: {error}",
                install_root.display()
            ))
        })?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(io_error(
                "the install root contains a non-Unicode entry name",
            ));
        };
        if !is_product_owned_name(&name, recorded_files) {
            preserved.push(name);
        }
    }
    Ok(())
}
