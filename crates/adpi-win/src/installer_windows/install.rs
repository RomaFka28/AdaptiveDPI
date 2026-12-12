//! WinDivert package installation: verified copies, loader self-test and
//! record publication.

use std::fs::File as StdFile;
use std::path::{Path, PathBuf};

use crate::installer::{
    WINDIVERT_INSTALL_ROOT_FILE_NAMES, WINDIVERT_NOTICE_FILE, WINDIVERT_RECORD_FILE,
    WINDIVERT_SOURCE_OFFER_FILE,
};
use crate::service_manager::ServiceControlError;

use super::package::{
    reject_unexpected_binaries, VerifiedWindivertFile, VerifiedWindivertPackage,
    WindivertPackageKind, WindivertPackageVerifier,
};
use super::path::validate_local_filesystem_path;
use super::record::{
    with_record_residue, write_windivert_record_owned, WindivertFileRecord, WindivertInstallRecord,
    WINDIVERT_RECORD_SCHEMA_VERSION,
};
use super::sha256::sha256_file_hex;
use super::trust_anchor::{
    pinned_windivert_trust_anchor, validate_windivert_anchor, WindivertTrustAnchor,
    WINDIVERT_NOTICE_TEXT, WINDIVERT_SOURCE_OFFER_TEXT,
};
use super::win32::{io_error, is_plain_directory, require_regular_file_path};

// ---------------------------------------------------------------------------
// WinDivert package installation
// ---------------------------------------------------------------------------

/// Runs the loader self-test against the installed files.
pub trait WindivertSelfTest {
    /// Fails closed when the installed package cannot be used.
    ///
    /// # Errors
    ///
    /// Any loader, ABI or driver-version error is fatal to the install.
    fn check(&self, install_root: &Path) -> Result<(), ServiceControlError>;
}

/// Production self-test: loads the installed DLL and checks the driver
/// version resource, without starting the driver.
///
/// The loopback packet self-test is owned by Task 6/9 and is intentionally not
/// part of this check. When it lands, it must run here after
/// [crate::windivert_loader::load_from_install_root] and before the install
/// record is published, so a failed loopback still rolls the files back.
#[derive(Clone, Copy, Debug, Default)]
pub struct LoaderWindivertSelfTest;

impl WindivertSelfTest for LoaderWindivertSelfTest {
    fn check(&self, install_root: &Path) -> Result<(), ServiceControlError> {
        crate::windivert_loader::load_from_install_root(install_root)
            .map(|_| ())
            .map_err(|error| {
                io_error(format!(
                    "the installed WinDivert loader self-test failed: {error}"
                ))
            })
    }
}

/// Inputs of one WinDivert package install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindivertInstallOptions {
    /// Caller-supplied .zip archive or extracted package directory.
    pub package: PathBuf,
    /// Existing install root that receives the five package files.
    pub install_root: PathBuf,
    /// Existing data root that receives the WinDivert record.
    pub data_root: PathBuf,
}

/// Result of a successful WinDivert package install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindivertInstallReport {
    /// Recorded files in install order.
    pub files: Vec<WindivertFileRecord>,
    /// Package form that was accepted.
    pub package_kind: WindivertPackageKind,
    /// Verified archive SHA-256; None for a directory.
    pub package_sha256: Option<String>,
    /// Verified archive size; None for a directory.
    pub package_size: Option<u64>,
}

/// Installs a verified package into an existing install root.
pub struct WindivertInstaller<'a> {
    verifier: &'a dyn WindivertPackageVerifier,
    self_test: &'a dyn WindivertSelfTest,
    anchor: WindivertTrustAnchor,
}

impl<'a> WindivertInstaller<'a> {
    /// Creates an installer from an injected verifier, self-test and anchor.
    #[must_use]
    pub fn new(
        verifier: &'a dyn WindivertPackageVerifier,
        self_test: &'a dyn WindivertSelfTest,
        anchor: WindivertTrustAnchor,
    ) -> Self {
        Self {
            verifier,
            self_test,
            anchor,
        }
    }

    /// Creates an installer with the pinned repository anchor.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] when the embedded anchor cannot be
    /// parsed or validated.
    pub fn with_pinned_anchor(
        verifier: &'a dyn WindivertPackageVerifier,
        self_test: &'a dyn WindivertSelfTest,
    ) -> Result<Self, ServiceControlError> {
        Ok(Self::new(
            verifier,
            self_test,
            pinned_windivert_trust_anchor()?,
        ))
    }

    /// Verifies the package, copies exactly the owned files, self-tests the
    /// result and publishes the WinDivert record.
    ///
    /// Verification and all destination preflight checks happen before the
    /// first write. Any later failure removes only files created by this call.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for a rejected package, a missing or
    /// foreign destination, a failed copy or self-test, or a record failure.
    pub fn install(
        &self,
        options: &WindivertInstallOptions,
    ) -> Result<WindivertInstallReport, ServiceControlError> {
        self.install_with_hook(options, |_| Ok(()))
    }

    /// Installs an already verified immutable package.
    ///
    /// Production uses this after [crate::installer::InstallerHost::prepare_windivert] verified
    /// the package before any final root or service write.
    ///
    /// # Errors
    ///
    /// Forwards the artifact-install errors.
    pub fn install_verified(
        &self,
        options: &WindivertInstallOptions,
        verified: VerifiedWindivertPackage,
    ) -> Result<WindivertInstallReport, ServiceControlError> {
        self.install_verified_with_hook(options, verified, |_| Ok(()))
    }

    pub(super) fn install_with_hook<F>(
        &self,
        options: &WindivertInstallOptions,
        after_copy: F,
    ) -> Result<WindivertInstallReport, ServiceControlError>
    where
        F: FnOnce(&Path) -> Result<(), ServiceControlError>,
    {
        validate_windivert_anchor(&self.anchor)?;
        validate_local_filesystem_path(&options.package, "the WinDivert package")?;
        let verified = self.verifier.verify(&options.package, &self.anchor)?;
        self.install_verified_with_hook(options, verified, after_copy)
    }

    fn install_verified_with_hook<F>(
        &self,
        options: &WindivertInstallOptions,
        verified: VerifiedWindivertPackage,
        after_copy: F,
    ) -> Result<WindivertInstallReport, ServiceControlError>
    where
        F: FnOnce(&Path) -> Result<(), ServiceControlError>,
    {
        if verified.kind != WindivertPackageKind::Zip {
            return Err(io_error(format!(
                "{} must be a .zip archive with a verified SHA-256; extracted directories are diagnostic-only",
                options.package.display()
            )));
        }
        self.validate_verified(&verified)?;

        if !is_plain_directory(&options.install_root)? {
            return Err(io_error(format!(
                "the install root {} must be an existing plain directory",
                options.install_root.display()
            )));
        }
        if !is_plain_directory(&options.data_root)? {
            return Err(io_error(format!(
                "the data root {} must be an existing plain directory",
                options.data_root.display()
            )));
        }

        let record_path = options.data_root.join(WINDIVERT_RECORD_FILE);
        for name in WINDIVERT_INSTALL_ROOT_FILE_NAMES {
            let destination = options.install_root.join(name);
            match std::fs::symlink_metadata(&destination) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(io_error(format!(
                        "{} cannot be inspected: {error}",
                        destination.display()
                    )))
                }
                Ok(_) => {
                    return Err(io_error(format!(
                        "{} already exists; refusing to overwrite it",
                        destination.display()
                    )))
                }
            }
        }
        match std::fs::symlink_metadata(&record_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(io_error(format!(
                    "{} cannot be inspected: {error}",
                    record_path.display()
                )))
            }
            Ok(_) => {
                return Err(io_error(format!(
                    "{} already exists; refusing to overwrite it",
                    record_path.display()
                )))
            }
        }

        let files = ordered_verified_files(&verified, &self.anchor)?;
        let record = WindivertInstallRecord {
            schema_version: WINDIVERT_RECORD_SCHEMA_VERSION,
            product: self.anchor.product.clone(),
            version: self.anchor.version.clone(),
            package_kind: verified.kind.as_str().to_owned(),
            package_sha256: verified.package_sha256.clone(),
            package_size: verified.package_size,
            publisher_thumbprint: verified.publisher_thumbprint.clone(),
            files: files
                .iter()
                .map(|file| WindivertFileRecord {
                    name: file.name.clone(),
                    sha256: file.sha256.clone(),
                    size: file.size,
                })
                .collect(),
        };

        let mut created: Vec<PathBuf> = Vec::new();
        let result = (|| -> Result<(), ServiceControlError> {
            for file in &files {
                let destination = options.install_root.join(&file.name);
                copy_file_new(&file.path, &destination)?;
                created.push(destination);
            }
            after_copy(&options.install_root)?;
            // The bytes that landed in the install root must match the pinned
            // package before the loader self-test maps the DLL. A mismatch
            // rolls back without ever loading the image.
            verify_installed_files(&options.install_root, &files)?;
            self.self_test.check(&options.install_root)?;
            match write_windivert_record_owned(&record_path, &record, |_, _| None) {
                Ok(()) => Ok(()),
                Err(failure) => {
                    let residue = failure.ownership.cleanup_created();
                    Err(with_record_residue(failure.error, &residue))
                }
            }
        })();

        if let Err(error) = result {
            for path in created.iter().rev() {
                let _ = std::fs::remove_file(path);
            }
            return Err(error);
        }

        Ok(WindivertInstallReport {
            files: record.files,
            package_kind: verified.kind,
            package_sha256: verified.package_sha256.clone(),
            package_size: verified.package_size,
        })
    }

    fn validate_verified(
        &self,
        verified: &VerifiedWindivertPackage,
    ) -> Result<(), ServiceControlError> {
        if verified.kind != WindivertPackageKind::Zip {
            return Err(io_error(
                "the WinDivert installer accepts only a .zip archive with a verified SHA-256",
            ));
        }
        if verified
            .package_sha256
            .as_deref()
            .is_none_or(|hash| !hash.eq_ignore_ascii_case(&self.anchor.package_sha256))
            || verified.package_size != Some(self.anchor.package_size)
        {
            return Err(io_error(
                "the verified archive does not match the pinned SHA-256 or size",
            ));
        }
        if !verified
            .publisher_thumbprint
            .eq_ignore_ascii_case(&self.anchor.x64.publisher_thumbprint)
        {
            return Err(io_error(
                "the verified package publisher does not match the pinned thumbprint",
            ));
        }
        for name in WINDIVERT_INSTALL_ROOT_FILE_NAMES {
            let matches = verified
                .files
                .iter()
                .filter(|file| file.name.eq_ignore_ascii_case(name))
                .count();
            if matches != 1 {
                return Err(io_error(format!(
                    "the verified package must contain exactly one {name}, found {matches}"
                )));
            }
        }
        if verified.files.len() != WINDIVERT_INSTALL_ROOT_FILE_NAMES.len() {
            return Err(io_error(
                "the verified package contains files this installer does not own",
            ));
        }
        if !is_plain_directory(&verified.root)? {
            return Err(io_error(
                "the verified package root must be a plain directory",
            ));
        }
        if !is_plain_directory(&verified.documents_root)? {
            return Err(io_error(
                "the verified document root must be a plain directory",
            ));
        }
        let canonical_root = std::fs::canonicalize(&verified.root).map_err(|error| {
            io_error(format!(
                "the verified package root {} cannot be resolved: {error}",
                verified.root.display()
            ))
        })?;
        let canonical_documents =
            std::fs::canonicalize(&verified.documents_root).map_err(|error| {
                io_error(format!(
                    "the verified document root {} cannot be resolved: {error}",
                    verified.documents_root.display()
                ))
            })?;
        for file in &verified.files {
            require_regular_file_path(&file.path, "verified package file")?;
            let canonical = std::fs::canonicalize(&file.path).map_err(|error| {
                io_error(format!(
                    "{} cannot be resolved: {error}",
                    file.path.display()
                ))
            })?;
            let binary = file.name.eq_ignore_ascii_case(&self.anchor.x64.dll_name)
                || file.name.eq_ignore_ascii_case(&self.anchor.x64.sys_name);
            let document = file.name.eq_ignore_ascii_case(&self.anchor.notice_file)
                || file
                    .name
                    .eq_ignore_ascii_case(&self.anchor.source_offer_file);
            let allowed_root = if document {
                &canonical_documents
            } else {
                &canonical_root
            };
            if !canonical.starts_with(allowed_root) {
                return Err(io_error(format!(
                    "{} resolves outside its verified staging root",
                    file.path.display()
                )));
            }
            if binary && !canonical.starts_with(&canonical_root) {
                return Err(io_error(format!(
                    "{} must come from the verified package root",
                    file.path.display()
                )));
            }
            let (sha256, size) = sha256_file_hex(&file.path)?;
            if !sha256.eq_ignore_ascii_case(&file.sha256) || size != file.size {
                return Err(io_error(format!(
                    "{} does not match the verified SHA-256 or size",
                    file.path.display()
                )));
            }
            if file.name.eq_ignore_ascii_case(&self.anchor.x64.dll_name) {
                if !sha256.eq_ignore_ascii_case(&self.anchor.x64.dll_sha256)
                    || size != self.anchor.x64.dll_size
                {
                    return Err(io_error(
                        "the DLL does not match the pinned SHA-256 or size",
                    ));
                }
            } else if file.name.eq_ignore_ascii_case(&self.anchor.x64.sys_name)
                && (!sha256.eq_ignore_ascii_case(&self.anchor.x64.sys_sha256)
                    || size != self.anchor.x64.sys_size)
            {
                return Err(io_error(
                    "the SYS does not match the pinned SHA-256 or size",
                ));
            } else if file.name.eq_ignore_ascii_case(&self.anchor.license_file)
                && (!sha256.eq_ignore_ascii_case(&self.anchor.license_sha256)
                    || size != self.anchor.license_size)
            {
                return Err(io_error(
                    "the LICENSE does not match the pinned SHA-256 or size",
                ));
            }
        }
        self.validate_document_contents(verified)?;
        reject_unexpected_binaries(&verified.root, &self.anchor)?;
        Ok(())
    }

    fn validate_document_contents(
        &self,
        verified: &VerifiedWindivertPackage,
    ) -> Result<(), ServiceControlError> {
        let license = verified
            .files
            .iter()
            .find(|file| file.name.eq_ignore_ascii_case(&self.anchor.license_file))
            .ok_or_else(|| io_error("the verified package is missing the LGPL license"))?;
        let text = std::fs::read_to_string(&license.path).map_err(|error| {
            io_error(format!(
                "the LGPL license {} cannot be read: {error}",
                license.path.display()
            ))
        })?;
        let lower = text.to_ascii_lowercase();
        if !lower.contains("lesser general public license") && !lower.contains("lgpl") {
            return Err(io_error(format!(
                "{} does not contain an LGPL marker",
                license.path.display()
            )));
        }

        for (name, expected) in [
            (WINDIVERT_NOTICE_FILE, WINDIVERT_NOTICE_TEXT),
            (WINDIVERT_SOURCE_OFFER_FILE, WINDIVERT_SOURCE_OFFER_TEXT),
        ] {
            let file = verified
                .files
                .iter()
                .find(|file| file.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| io_error(format!("the verified package is missing {name}")))?;
            let actual = std::fs::read(&file.path).map_err(|error| {
                io_error(format!("{} cannot be read: {error}", file.path.display()))
            })?;
            if actual != expected.as_bytes() {
                return Err(io_error(format!(
                    "{} does not match the authored LGPL document",
                    file.path.display()
                )));
            }
        }
        Ok(())
    }
}

fn ordered_verified_files<'a>(
    verified: &'a VerifiedWindivertPackage,
    anchor: &WindivertTrustAnchor,
) -> Result<Vec<&'a VerifiedWindivertFile>, ServiceControlError> {
    let mut ordered = Vec::with_capacity(WINDIVERT_INSTALL_ROOT_FILE_NAMES.len());
    for expected in [
        &anchor.x64.dll_name,
        &anchor.x64.sys_name,
        &anchor.license_file,
        &anchor.notice_file,
        &anchor.source_offer_file,
    ] {
        let file = verified
            .files
            .iter()
            .find(|file| file.name.eq_ignore_ascii_case(expected))
            .ok_or_else(|| io_error(format!("the verified package is missing {expected:?}")))?;
        ordered.push(file);
    }
    Ok(ordered)
}

fn verify_installed_files(
    install_root: &Path,
    files: &[&VerifiedWindivertFile],
) -> Result<(), ServiceControlError> {
    for file in files {
        let destination = install_root.join(&file.name);
        let (sha256, size) = sha256_file_hex(&destination)?;
        if !sha256.eq_ignore_ascii_case(&file.sha256) || size != file.size {
            return Err(io_error(format!(
                "{} does not match the verified package after copying",
                destination.display()
            )));
        }
    }
    Ok(())
}

fn copy_file_new(source: &Path, destination: &Path) -> Result<(), ServiceControlError> {
    require_regular_file_path(source, "package file")?;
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
    let copied = std::io::copy(&mut input, &mut output).and_then(|_| output.sync_all());
    if let Err(error) = copied {
        drop(output);
        let _ = std::fs::remove_file(destination);
        return Err(io_error(format!(
            "{} cannot be copied to {}: {error}",
            source.display(),
            destination.display()
        )));
    }
    Ok(())
}
