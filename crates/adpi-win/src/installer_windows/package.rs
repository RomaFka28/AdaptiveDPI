//! WinDivert package verification: pinned archive checks, ZIP limits, script
//! results and protected staging.

use std::fs::File as StdFile;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Deserialize;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use crate::installer::{WINDIVERT_NOTICE_FILE, WINDIVERT_SOURCE_OFFER_FILE};
use crate::service_manager::ServiceControlError;

#[cfg(debug_assertions)]
use super::powershell::validate_verifier_script_for_test;
use super::powershell::{
    decode_console_output_strict, extract_zip, sanitize_powershell_environment,
    short_process_message, system_powershell, validate_verifier_script, SystemPowerShell,
};
use super::security::{require_staging_root_acl, set_dacl_sddl, INSTALL_ROOT_SDDL};
use super::sha256::{sha256_bytes_hex, sha256_file_hex};
#[cfg(debug_assertions)]
use super::staging::create_test_staging_directory;
use super::staging::{
    cleanup_staging, create_protected_staging_directory, stage_identity, ProtectedStaging,
    StageIdentity,
};
use super::trust_anchor::{
    validate_windivert_anchor, WindivertTrustAnchor, WINDIVERT_NOTICE_TEXT,
    WINDIVERT_SOURCE_OFFER_TEXT,
};
use super::win32::{io_error, is_plain_directory, require_regular_file_path};
/// Package form accepted by the installer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindivertPackageKind {
    /// A caller-supplied .zip archive whose SHA-256 and size are pinned.
    Zip,
    /// An already extracted directory; the archive digest is unavailable, so
    /// every pinned file hash and the SYS signature must still match.
    Directory,
}

impl WindivertPackageKind {
    /// Stable record name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Directory => "directory",
        }
    }
}

/// One package file whose bytes were verified before installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedWindivertFile {
    /// Flat file name inside the install root.
    pub name: String,
    /// Verified source path.
    pub path: PathBuf,
    /// Lowercase SHA-256 of the source bytes.
    pub sha256: String,
    /// Source size in bytes.
    pub size: u64,
}

impl VerifiedWindivertFile {
    /// Builds a verified file description.
    #[must_use]
    pub fn new(name: String, path: PathBuf, sha256: String, size: u64) -> Self {
        Self {
            name,
            path,
            sha256,
            size,
        }
    }
}

/// Package shape returned only after the verifier accepted it.
#[derive(Debug)]
pub struct VerifiedWindivertPackage {
    /// Archive or directory form.
    pub kind: WindivertPackageKind,
    /// Verified archive SHA-256; None for an extracted directory.
    pub package_sha256: Option<String>,
    /// Verified archive size; None for an extracted directory.
    pub package_size: Option<u64>,
    /// Root directory that contains [Self::files].
    pub root: PathBuf,
    /// Exactly the five package files later copied into the install root.
    pub files: Vec<VerifiedWindivertFile>,
    /// Publisher thumbprint observed by the signature verifier.
    pub publisher_thumbprint: String,
    /// Directory that holds the authored notice and source offer.
    pub documents_root: PathBuf,
    /// Warnings reported by the verifier, decoded from console output.
    warnings: Vec<String>,
    staging: Option<PathBuf>,
    /// Directory identity captured when verification took ownership.
    staging_identity: Option<StageIdentity>,
    /// Held until drop so a concurrent reaper never treats this stage as stale.
    staging_guard: Option<ProtectedStaging>,
}

impl VerifiedWindivertPackage {
    /// Builds a package description for an injected verifier.
    ///
    /// The installer still rechecks the shape, names, sizes and hashes, so a
    /// test double cannot bypass the local checks by lying here.
    #[must_use]
    pub fn new(
        kind: WindivertPackageKind,
        package_sha256: Option<String>,
        package_size: Option<u64>,
        root: PathBuf,
        files: Vec<VerifiedWindivertFile>,
        publisher_thumbprint: String,
    ) -> Self {
        Self {
            kind,
            package_sha256,
            package_size,
            documents_root: root.clone(),
            root,
            files,
            publisher_thumbprint,
            warnings: Vec::new(),
            staging: None,
            staging_identity: None,
            staging_guard: None,
        }
    }

    /// Points notice and source-offer files at a separate staging root.
    ///
    /// Production verification stages the authored documents outside the
    /// package root, exactly like the verifier install-root input.
    #[must_use]
    pub fn with_documents_root(mut self, documents_root: PathBuf) -> Self {
        self.documents_root = documents_root;
        self
    }

    /// Returns warnings reported by the verifier.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings = warnings;
        self
    }

    fn with_staging_opt(mut self, staging: Option<PathBuf>) -> Self {
        self.staging = staging;
        self
    }

    fn with_staging_guard(
        mut self,
        staging_guard: Option<ProtectedStaging>,
        staging_identity: Option<StageIdentity>,
    ) -> Self {
        self.staging_guard = staging_guard;
        self.staging_identity = staging_identity;
        self
    }
}

impl Drop for VerifiedWindivertPackage {
    fn drop(&mut self) {
        if let Some(staging) = self.staging.take() {
            let guard = self.staging_guard.take();
            let expected = guard
                .as_ref()
                .map(ProtectedStaging::identity)
                .or(self.staging_identity);
            let lock = guard.map(|guard| {
                let (_path, lock, _identity) = guard.into_parts();
                lock
            });
            // One cleanup path holds the root handle through deletion and
            // validates the object identity before removing anything.
            let _ = cleanup_staging(&staging, lock, expected);
        }
    }
}

/// Verifies a caller-supplied package against the pinned trust anchor.
///
/// Implementations must not write into the install root. A production
/// implementation may unpack into a private staging directory, which the
/// returned value removes on drop.
pub trait WindivertPackageVerifier {
    /// Returns the verified package or a fatal error.
    ///
    /// # Errors
    ///
    /// Any hash, size, signature, publisher, document or package-shape
    /// mismatch is fatal.
    fn verify(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError>;
}

/// Verifies only the archive SHA-256 and size against the anchor.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a missing file, a non-regular file or
/// a hash/size mismatch.
pub fn verify_archive_pin(
    package: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<(), ServiceControlError> {
    let (sha256, size) = sha256_file_hex(package)?;
    if !sha256.eq_ignore_ascii_case(&anchor.package_sha256) || size != anchor.package_size {
        return Err(io_error(format!(
            "{} does not match the pinned archive SHA-256 or size",
            package.display()
        )));
    }
    Ok(())
}

/// Runs the Task 8 PowerShell verifier and unpacks the accepted archive.
#[derive(Debug)]
pub struct ScriptWindivertVerifier {
    script: PathBuf,
    protected_root: PathBuf,
    system: SystemPowerShell,
    staging_root: PathBuf,
    #[cfg(debug_assertions)]
    test_existing_staging: bool,
    #[cfg(debug_assertions)]
    test_skip_ancestors: bool,
    #[cfg(debug_assertions)]
    test_plain_staging: bool,
}

impl ScriptWindivertVerifier {
    /// Creates a verifier around a protected Task 8 script.
    ///
    /// The script path and its ACL are validated before the first use and
    /// again before every verification. PowerShell is always the fixed
    /// system path under System32.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for an unprotected script or a
    /// missing fixed PowerShell.
    pub fn new(
        script: PathBuf,
        protected_root: PathBuf,
        staging_root: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let script = validate_verifier_script(&script, &protected_root)?;
        if !is_plain_directory(&staging_root)? {
            return Err(io_error(format!(
                "the WinDivert staging root {} must be a plain directory",
                staging_root.display()
            )));
        }
        require_staging_root_acl(&staging_root)?;
        Ok(Self {
            script,
            protected_root,
            system: system_powershell()?,
            staging_root,
            #[cfg(debug_assertions)]
            test_existing_staging: false,
            #[cfg(debug_assertions)]
            test_skip_ancestors: false,
            #[cfg(debug_assertions)]
            test_plain_staging: false,
        })
    }

    /// Creates a verifier for an already-created staging directory.
    ///
    /// The pre-install verification path creates the protected stage before
    /// any final root exists, then calls [Self::verify_in_staging]. No nested
    /// stage is created, so a successful or failed verification leaves no
    /// empty stage behind.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for an unprotected script or a
    /// missing fixed PowerShell.
    pub fn new_prepared_staging(
        script: PathBuf,
        protected_root: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let script = validate_verifier_script(&script, &protected_root)?;
        Ok(Self {
            script,
            protected_root,
            system: system_powershell()?,
            staging_root: PathBuf::new(),
            #[cfg(debug_assertions)]
            test_existing_staging: false,
            #[cfg(debug_assertions)]
            test_skip_ancestors: false,
            #[cfg(debug_assertions)]
            test_plain_staging: false,
        })
    }

    /// Verifies a package in an already-created protected staging directory.
    ///
    /// The guard is moved into the verified package, so the stage stays locked
    /// until the package is dropped and then is removed with it.
    ///
    /// # Errors
    ///
    /// Forwards every verification failure.
    pub fn verify_in_staging(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
        staging: ProtectedStaging,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        let path = staging.path().to_path_buf();
        let checked = (|| -> Result<(), ServiceControlError> {
            if !is_plain_directory(&staging)? {
                return Err(io_error(format!(
                    "the staging root {} must be a plain directory",
                    staging.display()
                )));
            }
            require_staging_root_acl(&staging)
        })();
        if let Err(error) = checked {
            let expected = Some(staging.identity());
            let (_path, lock, _identity) = staging.into_parts();
            let _ = cleanup_staging(&path, Some(lock), expected);
            return Err(error);
        }
        self.verify_with_mode(package, anchor, false, Some(staging))
    }

    /// Test seam: builds a production-shaped verifier for an externally
    /// created staging directory without the elevated ancestor policy.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn for_test_prepared_staging(
        script: PathBuf,
        protected_root: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let script = validate_verifier_script_for_test(&script, &protected_root)?;
        Ok(Self {
            script,
            protected_root,
            system: system_powershell()?,
            staging_root: PathBuf::new(),
            #[cfg(debug_assertions)]
            test_existing_staging: false,
            #[cfg(debug_assertions)]
            test_skip_ancestors: true,
            #[cfg(debug_assertions)]
            test_plain_staging: false,
        })
    }

    /// Test seam: builds a verifier around a synthetic protected script and an
    /// existing writable staging directory.
    ///
    /// Production uses [ScriptWindivertVerifier::new]. This entry point skips
    /// only the real ancestor/ACL policy for a non-elevated test tree; the
    /// script, archive pin, extraction, argument passing and JSON validation
    /// are the production path.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn for_test(
        script: PathBuf,
        protected_root: PathBuf,
        staging_root: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let script = validate_verifier_script_for_test(&script, &protected_root)?;
        if !is_plain_directory(&staging_root)? {
            return Err(io_error(format!(
                "the test staging root {} must be a plain directory",
                staging_root.display()
            )));
        }
        Ok(Self {
            script,
            protected_root,
            system: system_powershell()?,
            staging_root,
            test_existing_staging: true,
            #[cfg(debug_assertions)]
            test_skip_ancestors: true,
            #[cfg(debug_assertions)]
            test_plain_staging: false,
        })
    }

    /// Creates a debug-only verifier that exercises the production fresh
    /// staging path.
    ///
    /// The first staging directory is created under `staging_parent`; on
    /// failure it must not survive. The owner/ancestor checks are relaxed the
    /// same way as [Self::for_test].
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn for_test_fresh_staging(
        script: PathBuf,
        protected_root: PathBuf,
        staging_parent: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let mut verifier = Self::for_test(script, protected_root, staging_parent)?;
        verifier.test_existing_staging = false;
        verifier.test_plain_staging = true;
        Ok(verifier)
    }

    /// Returns the fixed PowerShell executable used by this verifier.
    #[must_use]
    pub fn powershell(&self) -> &Path {
        &self.system.powershell
    }

    /// Returns the validated verifier script.
    #[must_use]
    pub fn script(&self) -> &Path {
        &self.script
    }

    /// Diagnostic-only directory verification.
    ///
    /// Accepts an extracted directory with -AllowUnverifiedDirectory. The
    /// result must never be written as an install record and is not reachable
    /// from [WindivertPackageVerifier::verify] or the service install path.
    ///
    /// # Errors
    ///
    /// Forwards the private `ScriptWindivertVerifier::verify_with_mode`.
    pub fn verify_directory_diagnostic(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        self.verify_with_mode(package, anchor, true, None)
    }

    fn verify_with_mode(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
        allow_directory: bool,
        provided_staging: Option<ProtectedStaging>,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        let mut provided = provided_staging;
        let result = self.verify_with_mode_inner(package, anchor, allow_directory, &mut provided);
        if result.is_err() {
            if let Some(guard) = provided.take() {
                let expected = Some(guard.identity());
                let (path, lock, _identity) = guard.into_parts();
                let _ = cleanup_staging(&path, Some(lock), expected);
            }
        }
        result
    }

    fn verify_with_mode_inner(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
        allow_directory: bool,
        provided_staging: &mut Option<ProtectedStaging>,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        validate_windivert_anchor(anchor)?;
        #[cfg(debug_assertions)]
        let script = if self.test_skip_ancestors {
            validate_verifier_script_for_test(&self.script, &self.protected_root)?
        } else {
            validate_verifier_script(&self.script, &self.protected_root)?
        };
        #[cfg(not(debug_assertions))]
        let script = validate_verifier_script(&self.script, &self.protected_root)?;
        require_regular_file_path(&self.system.powershell, "the system PowerShell")?;

        let kind = package_kind(package)?;
        if kind == WindivertPackageKind::Directory && !allow_directory {
            return Err(io_error(format!(
                "{} is an extracted directory; installation accepts only a .zip archive with a verified SHA-256",
                package.display()
            )));
        }

        #[cfg(debug_assertions)]
        let mut staging_guard = match provided_staging.take() {
            Some(staging) => Some(staging),
            None if self.test_existing_staging => None,
            None if self.test_plain_staging => {
                Some(create_test_staging_directory(&self.staging_root)?)
            }
            None => Some(create_protected_staging_directory(&self.staging_root)?),
        };
        #[cfg(not(debug_assertions))]
        let mut staging_guard = match provided_staging.take() {
            Some(staging) => Some(staging),
            None => Some(create_protected_staging_directory(&self.staging_root)?),
        };
        let staging = staging_guard.as_ref().map_or_else(
            || self.staging_root.clone(),
            |guard| guard.path().to_path_buf(),
        );
        let result =
            self.verify_staged(package, anchor, kind, &staging, &script, &mut staging_guard);
        if result.is_err() {
            if let Some(guard) = staging_guard.take() {
                let expected = Some(guard.identity());
                let (path, lock, _identity) = guard.into_parts();
                let _ = cleanup_staging(&path, Some(lock), expected);
            }
        }
        result
    }

    /// Verifies only the archive SHA-256 and size against the anchor.
    ///
    /// The verifier calls this after copying the source into protected staging
    /// and before extraction or running the verifier script.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for a missing file, a non-regular file or
    /// a hash/size mismatch.
    pub fn verify_archive_pin(
        package: &Path,
        anchor: &WindivertTrustAnchor,
    ) -> Result<(), ServiceControlError> {
        let (sha256, size) = sha256_file_hex(package)?;
        if !sha256.eq_ignore_ascii_case(&anchor.package_sha256) || size != anchor.package_size {
            return Err(io_error(format!(
                "{} does not match the pinned archive SHA-256 or size",
                package.display()
            )));
        }
        Ok(())
    }

    fn verify_staged(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
        kind: WindivertPackageKind,
        staging: &Path,
        script: &Path,
        staging_guard: &mut Option<ProtectedStaging>,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        let documents = staging.join("install-root");
        std::fs::create_dir(&documents).map_err(|error| {
            io_error(format!(
                "the temporary WinDivert install root {} cannot be created: {error}",
                documents.display()
            ))
        })?;
        write_new_file(
            &documents.join(WINDIVERT_NOTICE_FILE),
            WINDIVERT_NOTICE_TEXT.as_bytes(),
        )?;
        write_new_file(
            &documents.join(WINDIVERT_SOURCE_OFFER_FILE),
            WINDIVERT_SOURCE_OFFER_TEXT.as_bytes(),
        )?;
        // Protect the staged documents before the elevated verifier reads
        // them. Writing first keeps the staging usable by a non-elevated test
        // process; the DACL is already restrictive when PowerShell starts.
        set_dacl_sddl(&documents, INSTALL_ROOT_SDDL)?;

        let script_package = match kind {
            WindivertPackageKind::Zip => {
                let archive = staging.join("package.zip");
                copy_archive_capped(package, &archive, MAX_ARCHIVE_BYTES)?;
                verify_archive_pin(&archive, anchor)?;
                inspect_zip_limits(&archive, MAX_ZIP_ENTRIES, MAX_EXTRACTED_BYTES)?;
                let root = staging.join("package");
                extract_zip(&self.system, &archive, &root, staging)?;
                archive
            }
            WindivertPackageKind::Directory => std::fs::canonicalize(package).map_err(|error| {
                io_error(format!(
                    "WinDivert package {} cannot be resolved: {error}",
                    package.display()
                ))
            })?,
        };
        let package_root = match kind {
            WindivertPackageKind::Zip => staging.join("package"),
            WindivertPackageKind::Directory => script_package.clone(),
        };
        let package_root = std::fs::canonicalize(&package_root).map_err(|error| {
            io_error(format!(
                "WinDivert package root {} cannot be resolved: {error}",
                package_root.display()
            ))
        })?;
        if !is_plain_directory(&package_root)? {
            return Err(io_error(format!(
                "WinDivert package root {} must be a plain directory",
                package_root.display()
            )));
        }

        let anchor_file = TempAnchor::write(anchor, staging)?;
        let mut command = Command::new(&self.system.powershell);
        sanitize_powershell_environment(&mut command, &self.system, staging);
        command.current_dir(&self.system.system_directory);
        command
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(script)
            .arg("-PackagePath")
            .arg(&script_package)
            .arg("-TrustAnchorPath")
            .arg(anchor_file.path())
            .arg("-InstallRoot")
            .arg(&documents);
        if kind == WindivertPackageKind::Directory {
            command.arg("-AllowUnverifiedDirectory");
        }
        let output = command.output().map_err(|error| {
            io_error(format!(
                "the WinDivert verifier cannot be started with {}: {error}",
                self.system.powershell.display()
            ))
        })?;
        if !output.status.success() {
            return Err(io_error(format!(
                "WinDivert package verification failed: {}",
                short_process_message(&output.stderr, &output.stdout)
            )));
        }

        let stdout = decode_console_output_strict(&output.stdout)?;
        let json = stdout.trim().trim_start_matches('\u{feff}').trim();
        let result: ScriptOutput = serde_json::from_str(json).map_err(|error| {
            io_error(format!(
                "the WinDivert verifier returned unreadable JSON: {error}"
            ))
        })?;
        validate_script_result(&result, kind, anchor)?;

        let dll = verified_binary(&package_root, &result, &anchor.x64.dll_name, anchor)?;
        let sys = verified_binary(&package_root, &result, &anchor.x64.sys_name, anchor)?;
        let license = verified_document(&package_root, &result.documents.license)?;
        let notice = verified_document(&documents, &anchor.notice_file)?;
        let source_offer = verified_document(&documents, &anchor.source_offer_file)?;
        let notice_pin = sha256_bytes_hex(WINDIVERT_NOTICE_TEXT.as_bytes())?;
        let offer_pin = sha256_bytes_hex(WINDIVERT_SOURCE_OFFER_TEXT.as_bytes())?;
        if !notice.sha256.eq_ignore_ascii_case(&notice_pin.0)
            || !source_offer.sha256.eq_ignore_ascii_case(&offer_pin.0)
        {
            return Err(io_error(
                "the staged WinDivert notice or source offer changed during verification",
            ));
        }
        let files = vec![dll, sys, license, notice, source_offer];
        reject_unexpected_binaries(&package_root, anchor)?;

        let observed_thumbprint = result
            .files
            .iter()
            .find(|file| file.name.eq_ignore_ascii_case(&anchor.x64.sys_name))
            .and_then(|file| file.publisher_thumbprint.clone())
            .ok_or_else(|| io_error("the WinDivert verifier reported no SYS thumbprint"))?;
        Ok(VerifiedWindivertPackage::new(
            kind,
            if kind == WindivertPackageKind::Zip {
                Some(anchor.package_sha256.to_ascii_lowercase())
            } else {
                None
            },
            if kind == WindivertPackageKind::Zip {
                Some(anchor.package_size)
            } else {
                None
            },
            package_root,
            files,
            observed_thumbprint,
        )
        .with_documents_root(documents)
        .with_warnings(result.warnings.clone())
        .with_staging_opt(Some(staging.to_path_buf()))
        .with_staging_guard(staging_guard.take(), stage_identity(staging)))
    }
}

const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 4096;

/// Copies a source archive into protected staging with a hard byte cap.
///
/// Hashing and extraction later use the copy, so replacing the caller's source
/// after this call cannot change what is verified or extracted.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the source is missing, larger than
/// the cap, or the copy fails.
pub fn copy_archive_capped(
    source: &Path,
    destination: &Path,
    max_bytes: u64,
) -> Result<(), ServiceControlError> {
    let metadata = std::fs::symlink_metadata(source).map_err(|error| {
        io_error(format!(
            "WinDivert package {} cannot be inspected: {error}",
            source.display()
        ))
    })?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(format!(
            "WinDivert package {} must be a regular file",
            source.display()
        )));
    }
    if metadata.len() > max_bytes {
        return Err(io_error(format!(
            "WinDivert package {} is larger than the {max_bytes}-byte cap",
            source.display()
        )));
    }
    let mut input = StdFile::open(source)
        .map_err(|error| io_error(format!("{} cannot be opened: {error}", source.display())))?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| {
            io_error(format!(
                "{} cannot be created: {error}",
                destination.display()
            ))
        })?;
    let result = (|| -> Result<(), ServiceControlError> {
        let mut total = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = input.read(&mut buffer).map_err(|error| {
                io_error(format!("{} cannot be read: {error}", source.display()))
            })?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > max_bytes {
                return Err(io_error(format!(
                    "WinDivert package {} grew beyond the {max_bytes}-byte cap",
                    source.display()
                )));
            }
            std::io::Write::write_all(&mut output, &buffer[..read]).map_err(|error| {
                io_error(format!(
                    "{} cannot be written: {error}",
                    destination.display()
                ))
            })?;
        }
        output.sync_all().map_err(|error| {
            io_error(format!(
                "{} cannot be flushed: {error}",
                destination.display()
            ))
        })
    })();
    if result.is_err() {
        drop(output);
        let _ = std::fs::remove_file(destination);
    }
    result
}

/// Reads the ZIP central directory and enforces entry-count and uncompressed
/// size limits before extraction.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a malformed archive, unsupported
/// Zip64, too many entries or too much uncompressed data.
pub fn inspect_zip_limits(
    archive: &Path,
    max_entries: usize,
    max_total: u64,
) -> Result<(), ServiceControlError> {
    let bytes = std::fs::read(archive)
        .map_err(|error| io_error(format!("{} cannot be read: {error}", archive.display())))?;
    if bytes.len() < 22 {
        return Err(io_error("the WinDivert ZIP has no end record"));
    }
    let search_start = bytes.len().saturating_sub(65_557);
    let eocd = (search_start..=bytes.len() - 22)
        .rev()
        .find(|offset| bytes[*offset..*offset + 4] == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| io_error("the WinDivert ZIP has no end record"))?;
    let entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let central_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]);
    let central_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    if entries == 0xffff || central_size == u32::MAX || central_offset == u32::MAX as usize {
        return Err(io_error("Zip64 WinDivert archives are not supported"));
    }
    if entries > max_entries {
        return Err(io_error(format!(
            "the WinDivert ZIP has {entries} entries, over the {max_entries} cap"
        )));
    }
    let central_end = central_offset
        .checked_add(central_size as usize)
        .ok_or_else(|| io_error("the WinDivert ZIP central directory overflows"))?;
    if central_end > bytes.len() {
        return Err(io_error("the WinDivert ZIP central directory is truncated"));
    }
    let mut offset = central_offset;
    let mut total = 0u64;
    for _ in 0..entries {
        if offset + 46 > central_end || bytes[offset..offset + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(io_error("the WinDivert ZIP central directory is malformed"));
        }
        let uncompressed = u32::from_le_bytes([
            bytes[offset + 24],
            bytes[offset + 25],
            bytes[offset + 26],
            bytes[offset + 27],
        ]);
        if uncompressed == u32::MAX {
            return Err(io_error("Zip64 WinDivert archives are not supported"));
        }
        total = total.saturating_add(u64::from(uncompressed));
        if total > max_total {
            return Err(io_error(format!(
                "the WinDivert ZIP expands beyond the {max_total}-byte cap"
            )));
        }
        let name_len = u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[offset + 30], bytes[offset + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[offset + 32], bytes[offset + 33]]) as usize;
        offset = offset
            .checked_add(46 + name_len + extra_len + comment_len)
            .ok_or_else(|| io_error("the WinDivert ZIP central directory overflows"))?;
    }
    Ok(())
}

impl WindivertPackageVerifier for ScriptWindivertVerifier {
    fn verify(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        self.verify_with_mode(package, anchor, false, None)
    }
}

pub(super) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ServiceControlError> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| io_error(format!("{} cannot be created: {error}", path.display())))?;
    let written = std::io::Write::write_all(&mut file, bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = std::fs::remove_file(path);
        return Err(io_error(format!(
            "{} cannot be written: {error}",
            path.display()
        )));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ScriptOutput {
    ok: bool,
    package_type: String,
    package_sha256: Option<String>,
    package_size: Option<u64>,
    package_sha256_verified: bool,
    #[serde(default)]
    warnings: Vec<String>,
    files: Vec<ScriptFile>,
    documents: ScriptDocuments,
}

#[derive(Debug, Deserialize)]
struct ScriptFile {
    name: String,
    relative_path: String,
    sha256: String,
    size: u64,
    #[serde(default)]
    authenticode: Option<String>,
    #[serde(default)]
    publisher_thumbprint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ScriptDocuments {
    license: String,
    source_offer: String,
    notice: String,
}

fn package_kind(package: &Path) -> Result<WindivertPackageKind, ServiceControlError> {
    let metadata = std::fs::symlink_metadata(package).map_err(|error| {
        io_error(format!(
            "WinDivert package {} is unavailable: {error}",
            package.display()
        ))
    })?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(
            "the WinDivert package must not be a reparse point",
        ));
    }
    if metadata.is_dir() {
        return Ok(WindivertPackageKind::Directory);
    }
    if !metadata.is_file() {
        return Err(io_error(
            "the WinDivert package must be a .zip file or a directory",
        ));
    }
    if !package
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"))
    {
        return Err(io_error("a WinDivert package file must be a .zip archive"));
    }
    Ok(WindivertPackageKind::Zip)
}

fn validate_script_result(
    result: &ScriptOutput,
    kind: WindivertPackageKind,
    anchor: &WindivertTrustAnchor,
) -> Result<(), ServiceControlError> {
    if !result.ok {
        return Err(io_error("the WinDivert verifier did not report success"));
    }
    match kind {
        WindivertPackageKind::Zip => {
            if result.package_type != "zip" || !result.package_sha256_verified {
                return Err(io_error(
                    "the WinDivert verifier did not verify the archive digest",
                ));
            }
            if result
                .package_sha256
                .as_deref()
                .is_none_or(|hash| !hash.eq_ignore_ascii_case(&anchor.package_sha256))
            {
                return Err(io_error(
                    "the WinDivert verifier reported a different archive SHA-256",
                ));
            }
            if result.package_size != Some(anchor.package_size) {
                return Err(io_error(
                    "the WinDivert verifier reported a different archive size",
                ));
            }
        }
        WindivertPackageKind::Directory => {
            if result.package_type != "unverified-directory" || result.package_sha256_verified {
                return Err(io_error(
                    "the WinDivert verifier did not report an extracted directory",
                ));
            }
        }
    }

    for name in [&anchor.x64.dll_name, &anchor.x64.sys_name] {
        let matches = result
            .files
            .iter()
            .filter(|file| file.name.eq_ignore_ascii_case(name))
            .count();
        if matches != 1 {
            return Err(io_error(format!(
                "the WinDivert verifier reported {matches} copies of {name:?}"
            )));
        }
    }
    let dll = result
        .files
        .iter()
        .find(|file| file.name.eq_ignore_ascii_case(&anchor.x64.dll_name))
        .ok_or_else(|| io_error("the WinDivert verifier reported no DLL"))?;
    let sys = result
        .files
        .iter()
        .find(|file| file.name.eq_ignore_ascii_case(&anchor.x64.sys_name))
        .ok_or_else(|| io_error("the WinDivert verifier reported no SYS"))?;
    // The protected Task 8 script is the signature authority. Rust checks its
    // reported Authenticode state and publisher thumbprint against the pinned
    // anchor instead of pretending to perform a second signature check.
    if dll.authenticode.as_deref() != Some(anchor.x64.dll_authenticode.as_str()) {
        return Err(io_error(
            "the WinDivert verifier reported an unexpected DLL Authenticode state",
        ));
    }
    if sys.authenticode.as_deref() != Some("Valid") {
        return Err(io_error(
            "the WinDivert verifier did not report a Valid SYS signature",
        ));
    }
    if sys
        .publisher_thumbprint
        .as_deref()
        .is_none_or(|observed| !observed.eq_ignore_ascii_case(&anchor.x64.publisher_thumbprint))
    {
        return Err(io_error(
            "the WinDivert verifier reported a different publisher thumbprint",
        ));
    }
    if !result
        .documents
        .license
        .eq_ignore_ascii_case(&anchor.license_file)
        || !result
            .documents
            .notice
            .eq_ignore_ascii_case(&anchor.notice_file)
        || !result
            .documents
            .source_offer
            .eq_ignore_ascii_case(&anchor.source_offer_file)
    {
        return Err(io_error(
            "the WinDivert verifier reported different document names",
        ));
    }
    Ok(())
}

fn verified_binary(
    root: &Path,
    result: &ScriptOutput,
    name: &str,
    anchor: &WindivertTrustAnchor,
) -> Result<VerifiedWindivertFile, ServiceControlError> {
    let entry = result
        .files
        .iter()
        .find(|file| file.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| io_error(format!("the WinDivert package is missing {name:?}")))?;
    let path = resolve_relative_entry(root, &entry.relative_path, name)?;
    let (sha256, size) = sha256_file_hex(&path)?;
    let (pinned_hash, pinned_size) = if name.eq_ignore_ascii_case(&anchor.x64.dll_name) {
        (&anchor.x64.dll_sha256, anchor.x64.dll_size)
    } else {
        (&anchor.x64.sys_sha256, anchor.x64.sys_size)
    };
    if !sha256.eq_ignore_ascii_case(pinned_hash) || size != pinned_size {
        return Err(io_error(format!(
            "{name} does not match the pinned SHA-256 or size"
        )));
    }
    if !entry.sha256.eq_ignore_ascii_case(&sha256) || entry.size != size {
        return Err(io_error(format!(
            "the WinDivert verifier reported different bytes for {name}"
        )));
    }
    Ok(VerifiedWindivertFile::new(
        name.to_owned(),
        path,
        sha256,
        size,
    ))
}

fn verified_document(
    root: &Path,
    name: &str,
) -> Result<VerifiedWindivertFile, ServiceControlError> {
    let path = find_unique_regular_file(root, name)?;
    let (sha256, size) = sha256_file_hex(&path)?;
    if size == 0 {
        return Err(io_error(format!(
            "the WinDivert document {name:?} is empty"
        )));
    }
    Ok(VerifiedWindivertFile::new(
        name.to_owned(),
        path,
        sha256,
        size,
    ))
}

fn resolve_relative_entry(
    root: &Path,
    relative: &str,
    label: &str,
) -> Result<PathBuf, ServiceControlError> {
    let relative = Path::new(relative);
    if relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
        || relative.as_os_str().is_empty()
    {
        return Err(io_error(format!(
            "the WinDivert verifier reported an unsafe path for {label}"
        )));
    }
    let candidate = root.join(relative);
    let canonical_root = std::fs::canonicalize(root).map_err(|error| {
        io_error(format!(
            "WinDivert package root {} cannot be resolved: {error}",
            root.display()
        ))
    })?;
    let canonical = std::fs::canonicalize(&candidate).map_err(|error| {
        io_error(format!(
            "{label} {} is unavailable: {error}",
            candidate.display()
        ))
    })?;
    if !canonical.starts_with(&canonical_root) {
        return Err(io_error(format!(
            "{label} resolves outside the WinDivert package"
        )));
    }
    require_regular_file_path(&canonical, label)?;
    Ok(canonical)
}

fn find_unique_regular_file(root: &Path, name: &str) -> Result<PathBuf, ServiceControlError> {
    let mut found = Vec::new();
    collect_named_files(root, name, 0, &mut found)?;
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(io_error(format!(
            "the WinDivert package is missing the required file {name:?}"
        ))),
        count => Err(io_error(format!(
            "the WinDivert package contains {count} copies of {name:?}"
        ))),
    }
}

fn collect_named_files(
    directory: &Path,
    name: &str,
    depth: usize,
    found: &mut Vec<PathBuf>,
) -> Result<(), ServiceControlError> {
    if depth > 8 {
        return Err(io_error("the WinDivert package directory tree is too deep"));
    }
    let entries = std::fs::read_dir(directory).map_err(|error| {
        io_error(format!(
            "WinDivert package directory {} cannot be listed: {error}",
            directory.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "WinDivert package directory {} cannot be listed: {error}",
                directory.display()
            ))
        })?;
        let metadata = std::fs::symlink_metadata(entry.path()).map_err(|error| {
            io_error(format!(
                "{} cannot be inspected: {error}",
                entry.path().display()
            ))
        })?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io_error(format!(
                "{} is a reparse point; the WinDivert package must be plain",
                entry.path().display()
            )));
        }
        if metadata.is_dir() {
            collect_named_files(&entry.path(), name, depth + 1, found)?;
        } else if metadata.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|file_name| file_name.eq_ignore_ascii_case(name))
        {
            found.push(entry.path());
        }
    }
    Ok(())
}

pub(super) fn reject_unexpected_binaries(
    root: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<(), ServiceControlError> {
    let mut allowed = vec![
        anchor.x64.dll_name.to_ascii_lowercase(),
        anchor.x64.sys_name.to_ascii_lowercase(),
    ];
    allowed.extend(
        anchor
            .x64
            .allowed_extra_binary_names
            .iter()
            .map(|name| name.to_ascii_lowercase()),
    );
    reject_unexpected_binaries_in(root, &allowed, 0)
}

fn reject_unexpected_binaries_in(
    directory: &Path,
    allowed: &[String],
    depth: usize,
) -> Result<(), ServiceControlError> {
    if depth > 8 {
        return Err(io_error("the WinDivert package directory tree is too deep"));
    }
    let entries = std::fs::read_dir(directory).map_err(|error| {
        io_error(format!(
            "WinDivert package directory {} cannot be listed: {error}",
            directory.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "WinDivert package directory {} cannot be listed: {error}",
                directory.display()
            ))
        })?;
        let metadata = std::fs::symlink_metadata(entry.path()).map_err(|error| {
            io_error(format!(
                "{} cannot be inspected: {error}",
                entry.path().display()
            ))
        })?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io_error(format!(
                "{} is a reparse point; the WinDivert package must be plain",
                entry.path().display()
            )));
        }
        if metadata.is_dir() {
            reject_unexpected_binaries_in(&entry.path(), allowed, depth + 1)?;
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_ascii_lowercase) else {
            return Err(io_error(
                "the WinDivert package contains a non-Unicode file name",
            ));
        };
        let binary = name.ends_with(".dll") || name.ends_with(".sys");
        if binary && !allowed.contains(&name) {
            return Err(io_error(format!(
                "the WinDivert package contains an unexpected binary {name:?}"
            )));
        }
    }
    Ok(())
}

struct TempAnchor {
    path: PathBuf,
}

impl TempAnchor {
    fn write(anchor: &WindivertTrustAnchor, directory: &Path) -> Result<Self, ServiceControlError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let bytes = serde_json::to_vec_pretty(anchor)
            .map_err(|error| io_error(format!("trust anchor cannot be serialized: {error}")))?;
        for _ in 0..16 {
            let path = directory.join(format!(
                ".adpi-windivert-anchor-{}-{}.json",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    let written =
                        std::io::Write::write_all(&mut file, &bytes).and_then(|()| file.sync_all());
                    if let Err(error) = written {
                        let _ = std::fs::remove_file(&path);
                        return Err(io_error(format!(
                            "the temporary trust anchor cannot be written: {error}"
                        )));
                    }
                    return Ok(Self { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(io_error(format!(
                        "the temporary trust anchor cannot be created: {error}"
                    )))
                }
            }
        }
        Err(io_error(
            "a unique temporary trust anchor path cannot be created",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempAnchor {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
