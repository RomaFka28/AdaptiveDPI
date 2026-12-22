#![cfg(windows)]
// The whole file drives debug-only verification seams; the release test binary
// would not link them, so the contract runs in debug builds.
#![cfg(debug_assertions)]
#![allow(unsafe_code)]
//! WinDivert package installation contract.
//!
//! Every test works in a fresh temporary directory with synthetic, never
//! executed files. A fake verifier supplies the "verified" package shape, so
//! no test downloads, unpacks or loads a real WinDivert binary, signs a file,
//! installs a driver, registers a service or needs administrator rights.
//!
//! The trust anchor itself is the pinned Task 8 document; one test parses the
//! embedded copy and checks its shape without touching any binary.

use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use adpi_win::installer::SERVICE_BINARY_FILE;
use adpi_win::installer_windows::{
    apply_windivert_plan_with_hook_for_test, cleanup_empty_directory_for_test,
    cleanup_staging_with_hook_for_test, copy_archive_capped,
    create_protected_staging_directory_for_test,
    create_protected_staging_directory_with_identity_failure_for_test, create_secured_directory,
    decode_code_page_strict, inspect_zip_limits, reap_stale_staging_directories,
    remove_stage_if_identity_for_test, set_dacl_sddl, stage_creator_is_alive_for_test,
    stage_identity_for_test, stage_ownership_for_test,
    validate_local_path_with_drive_type_for_test, ScriptWindivertVerifier, INSTALL_ROOT_SDDL,
    STAGING_ROOT_SDDL,
};
use adpi_win::installer_windows::{
    create_protected_staging_directory, pinned_windivert_trust_anchor, plan_windivert_uninstall,
    plan_windivert_uninstall_for_production_with_hook_for_test,
    plan_windivert_uninstall_with_hook_for_test, read_path_security, read_windivert_record,
    reap_stale_staging_roots, resolve_system_powershell, sha256_bytes_hex, sha256_file_hex,
    system_powershell, system_powershell_path, uninstall_windivert,
    uninstall_windivert_with_anchor, validate_ancestor_path, validate_verifier_script_object,
    verifier_acl_policy, verify_archive_pin, write_windivert_record_with_fault, PathAce,
    RecordWriteFault, VerifiedWindivertFile, VerifiedWindivertPackage, WindivertFileRecord,
    WindivertInstallOptions, WindivertInstallRecord, WindivertInstaller, WindivertPackageKind,
    WindivertPackageVerifier, WindivertSelfTest, WindivertTrustAnchor, WINDIVERT_DLL_FILE,
    WINDIVERT_LICENSE_FILE, WINDIVERT_NOTICE_FILE, WINDIVERT_NOTICE_TEXT, WINDIVERT_RECORD_FILE,
    WINDIVERT_RECORD_SCHEMA_VERSION, WINDIVERT_SOURCE_OFFER_FILE, WINDIVERT_SOURCE_OFFER_TEXT,
    WINDIVERT_SYS_FILE,
};
use windows_sys::Win32::Globalization::{
    MultiByteToWideChar, WideCharToMultiByte, CP_OEMCP, CP_UTF8,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use adpi_win::ServiceControlError;

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "adpi-windivert-installer-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn is_trusted_installer_owner(owner_sid: &str) -> bool {
    [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ]
    .iter()
    .any(|allowed| allowed.eq_ignore_ascii_case(owner_sid))
}

const PACKAGE_FILES: [(&str, &[u8]); 3] = [
    (WINDIVERT_DLL_FILE, b"synthetic user-mode DLL bytes"),
    (WINDIVERT_SYS_FILE, b"synthetic driver image bytes"),
    (
        WINDIVERT_LICENSE_FILE,
        b"GNU Lesser General Public License, version 3",
    ),
];

const DOCUMENT_FILES: [(&str, &[u8]); 2] = [
    (WINDIVERT_NOTICE_FILE, WINDIVERT_NOTICE_TEXT.as_bytes()),
    (
        WINDIVERT_SOURCE_OFFER_FILE,
        WINDIVERT_SOURCE_OFFER_TEXT.as_bytes(),
    ),
];

const INSTALL_FILES: [&str; 5] = [
    WINDIVERT_DLL_FILE,
    WINDIVERT_SYS_FILE,
    WINDIVERT_LICENSE_FILE,
    WINDIVERT_NOTICE_FILE,
    WINDIVERT_SOURCE_OFFER_FILE,
];

const TEST_PACKAGE_SIZE: u64 = 4242;

fn test_package_sha256() -> String {
    "0".repeat(64)
}

struct Fixture {
    root: PathBuf,
    package: PathBuf,
    documents: PathBuf,
    install_root: PathBuf,
    data_root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = temp_dir(tag);
        let package = root.join("package");
        let documents = root.join("documents");
        let install_root = root.join("ProgramFiles").join("AdaptiveDPI");
        let data_root = root.join("ProgramData").join("AdaptiveDPI");
        std::fs::create_dir_all(&package).expect("package directory");
        std::fs::create_dir_all(&documents).expect("document staging directory");
        std::fs::create_dir_all(&install_root).expect("install root");
        std::fs::create_dir_all(&data_root).expect("data root");
        for (name, bytes) in PACKAGE_FILES {
            std::fs::write(package.join(name), bytes).expect("package fixture file");
        }
        for (name, bytes) in DOCUMENT_FILES {
            std::fs::write(documents.join(name), bytes).expect("staged document");
        }
        Self {
            root,
            package,
            documents,
            install_root,
            data_root,
        }
    }

    fn options(&self) -> WindivertInstallOptions {
        WindivertInstallOptions {
            package: self.package.clone(),
            install_root: self.install_root.clone(),
            data_root: self.data_root.clone(),
        }
    }

    fn install_dir(&self) -> PathBuf {
        self.install_root.clone()
    }

    fn record_path(&self) -> PathBuf {
        self.data_root.join(WINDIVERT_RECORD_FILE)
    }

    /// Builds a trust anchor whose binary pins match the synthetic package.
    ///
    /// Everything else (version, publisher, document names, Authenticode
    /// policy) comes from the real Task 8 anchor, so the production validation
    /// path is exercised without any real WinDivert bytes.
    fn anchor(&self) -> WindivertTrustAnchor {
        let mut anchor = pinned_windivert_trust_anchor().expect("pinned anchor parses");
        for name in [WINDIVERT_DLL_FILE, WINDIVERT_SYS_FILE] {
            let (sha256, size) = sha256_file_hex(&self.package.join(name)).expect("digest");
            if name == WINDIVERT_DLL_FILE {
                anchor.x64.dll_sha256 = sha256;
                anchor.x64.dll_size = size;
            } else {
                anchor.x64.sys_sha256 = sha256;
                anchor.x64.sys_size = size;
            }
        }
        if let Ok((license_sha256, license_size)) =
            sha256_file_hex(&self.package.join(WINDIVERT_LICENSE_FILE))
        {
            anchor.license_sha256 = license_sha256;
            anchor.license_size = license_size;
        }
        anchor.package_sha256 = test_package_sha256();
        anchor.package_size = TEST_PACKAGE_SIZE;
        anchor
    }

    fn verified(&self) -> VerifiedWindivertPackage {
        let files = INSTALL_FILES
            .iter()
            .map(|name| self.verified_file(name))
            .collect();
        VerifiedWindivertPackage::new(
            WindivertPackageKind::Zip,
            Some(test_package_sha256()),
            Some(TEST_PACKAGE_SIZE),
            self.package.clone(),
            files,
            "043589F75FCE2795E7F2CC3E526D46784D5DDAB3".to_owned(),
        )
        .with_documents_root(self.documents.clone())
    }

    fn verified_file(&self, name: &str) -> VerifiedWindivertFile {
        let path = if name == WINDIVERT_NOTICE_FILE || name == WINDIVERT_SOURCE_OFFER_FILE {
            self.documents.join(name)
        } else {
            self.package.join(name)
        };
        let (sha256, size) = sha256_file_hex(&path).expect("synthetic file digest");
        VerifiedWindivertFile::new(name.to_owned(), path, sha256, size)
    }

    fn source_file(&self, name: &str) -> PathBuf {
        if name == WINDIVERT_NOTICE_FILE || name == WINDIVERT_SOURCE_OFFER_FILE {
            self.documents.join(name)
        } else {
            self.package.join(name)
        }
    }

    fn install_file(&self, name: &str) -> PathBuf {
        self.install_root.join(name)
    }

    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.install_root)
            .expect("install root listing")
            .map(|entry| {
                entry
                    .expect("install root entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn assert_no_install_files(&self) {
        assert!(
            self.entries().is_empty(),
            "a refused install must not write into the install root: {:?}",
            self.entries()
        );
        assert!(
            !self.record_path().exists(),
            "a refused install must not write an install record"
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct FakeVerifier {
    result: Mutex<Option<Result<VerifiedWindivertPackage, ServiceControlError>>>,
    calls: AtomicUsize,
}

impl FakeVerifier {
    fn accepting(package: VerifiedWindivertPackage) -> Self {
        Self {
            result: Mutex::new(Some(Ok(package))),
            calls: AtomicUsize::new(0),
        }
    }

    fn refusing(message: &str) -> Self {
        Self {
            result: Mutex::new(Some(Err(ServiceControlError::Io(message.to_owned())))),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl WindivertPackageVerifier for FakeVerifier {
    fn verify(
        &self,
        _package: &Path,
        _anchor: &WindivertTrustAnchor,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result
            .lock()
            .expect("verifier result lock")
            .take()
            .expect("the verifier is called exactly once per install")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelfTestMode {
    Accept,
    Refuse,
    CheckDriverVersion,
}

struct FakeSelfTest {
    mode: SelfTestMode,
    seen: Mutex<Option<PathBuf>>,
}

impl FakeSelfTest {
    fn new(mode: SelfTestMode) -> Self {
        Self {
            mode,
            seen: Mutex::new(None),
        }
    }

    fn seen_root(&self) -> Option<PathBuf> {
        self.seen.lock().expect("self-test root lock").clone()
    }
}

impl WindivertSelfTest for FakeSelfTest {
    fn check(&self, install_root: &Path) -> Result<(), ServiceControlError> {
        *self.seen.lock().expect("self-test root lock") = Some(install_root.to_path_buf());
        for name in [
            WINDIVERT_DLL_FILE,
            WINDIVERT_SYS_FILE,
            WINDIVERT_LICENSE_FILE,
            WINDIVERT_NOTICE_FILE,
            WINDIVERT_SOURCE_OFFER_FILE,
        ] {
            assert!(
                install_root.join(name).is_file(),
                "the self-test runs after every package file is installed: {name}"
            );
        }
        match self.mode {
            SelfTestMode::Accept => Ok(()),
            SelfTestMode::Refuse => Err(ServiceControlError::Io(
                "synthetic loader self-test failure".to_owned(),
            )),
            SelfTestMode::CheckDriverVersion => {
                // The synthetic SYS is not a PE with a version resource, so the
                // real fail-closed version guard rejects it.
                adpi_win::verify_file_version(&install_root.join(WINDIVERT_SYS_FILE))
                    .map_err(|error| ServiceControlError::Io(format!("driver version: {error}")))
            }
        }
    }
}

fn installer<'a>(
    verifier: &'a FakeVerifier,
    self_test: &'a FakeSelfTest,
    anchor: &WindivertTrustAnchor,
) -> WindivertInstaller<'a> {
    WindivertInstaller::new(verifier, self_test, anchor.clone())
}

#[test]
fn a_rejected_package_writes_nothing() {
    for reason in [
        "package SHA-256 mismatch",
        "publisher thumbprint mismatch",
        "SYS Authenticode status is NotSigned",
    ] {
        let fixture = Fixture::new("rejected");
        let verifier = FakeVerifier::refusing(reason);
        let self_test = FakeSelfTest::new(SelfTestMode::Accept);
        let anchor = fixture.anchor();

        let error = installer(&verifier, &self_test, &anchor)
            .install(&fixture.options())
            .expect_err("a rejected package must fail");

        assert!(matches!(error, ServiceControlError::Io(_)), "{error}");
        assert!(error.to_string().contains(reason), "{error}");
        assert_eq!(verifier.calls(), 1);
        assert!(
            self_test.seen_root().is_none(),
            "no self-test after refusal"
        );
        fixture.assert_no_install_files();
    }
}

#[test]
fn an_unexpected_binary_is_refused_before_any_write() {
    let fixture = Fixture::new("unexpected-binary");
    std::fs::write(fixture.package.join("Evil.dll"), b"foreign").expect("extra DLL");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    let anchor = fixture.anchor();

    let error = installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect_err("an unexpected DLL must be refused");

    assert!(
        error.to_string().to_ascii_lowercase().contains("evil.dll"),
        "{error}"
    );
    fixture.assert_no_install_files();
}

#[test]
fn a_mismatched_archive_publisher_or_binary_is_refused_before_any_write() {
    for variant in ["archive", "publisher", "binary"] {
        let fixture = Fixture::new("mismatch");
        let anchor = fixture.anchor();
        let mut verified = fixture.verified();
        match variant {
            "archive" => {
                verified.kind = WindivertPackageKind::Zip;
                verified.package_sha256 = Some("1".repeat(64));
                verified.package_size = Some(anchor.package_size);
            }
            "publisher" => {
                verified.publisher_thumbprint = "0".repeat(40);
            }
            "binary" => {
                let sys = verified
                    .files
                    .iter_mut()
                    .find(|file| file.name == WINDIVERT_SYS_FILE)
                    .expect("SYS entry");
                sys.sha256 = "0".repeat(64);
            }
            other => panic!("unknown variant {other}"),
        }
        let verifier = FakeVerifier::accepting(verified);
        let self_test = FakeSelfTest::new(SelfTestMode::Accept);

        let error = installer(&verifier, &self_test, &anchor)
            .install(&fixture.options())
            .expect_err("a mismatched verified package must be refused");

        assert!(matches!(error, ServiceControlError::Io(_)), "{error}");
        assert!(self_test.seen_root().is_none());
        fixture.assert_no_install_files();
    }
}

#[test]
fn a_missing_licence_notice_or_source_offer_is_refused() {
    for missing in [
        WINDIVERT_LICENSE_FILE,
        WINDIVERT_NOTICE_FILE,
        WINDIVERT_SOURCE_OFFER_FILE,
    ] {
        let fixture = Fixture::new("missing-document");
        let verified = fixture.verified();
        std::fs::remove_file(fixture.source_file(missing)).expect("document is removed");
        let verifier = FakeVerifier::accepting(verified);
        let self_test = FakeSelfTest::new(SelfTestMode::Accept);
        let anchor = fixture.anchor();

        let error = installer(&verifier, &self_test, &anchor)
            .install(&fixture.options())
            .expect_err("a missing package document must be refused");

        assert!(error.to_string().contains(missing), "{error}");
        fixture.assert_no_install_files();
    }
}

#[test]
fn a_failed_self_test_rolls_back_only_this_attempts_files() {
    let fixture = Fixture::new("rollback");
    std::fs::write(fixture.install_dir().join("Foreign.dll"), b"foreign DLL")
        .expect("pre-existing foreign DLL");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Refuse);
    let anchor = fixture.anchor();

    let error = installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect_err("a failed self-test must roll the install back");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error}");
    assert_eq!(
        std::fs::read(fixture.install_dir().join("Foreign.dll")).expect("foreign DLL survives"),
        b"foreign DLL"
    );
    assert_eq!(
        fixture.entries(),
        vec!["Foreign.dll".to_owned()],
        "only the pre-existing foreign DLL may remain"
    );
    assert!(!fixture.record_path().exists(), "no partial record remains");
}

#[test]
fn a_bad_driver_version_fails_closed_and_rolls_back() {
    let fixture = Fixture::new("bad-version");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::CheckDriverVersion);
    let anchor = fixture.anchor();

    let error = installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect_err("a driver without a supported version must fail the install");

    assert!(error.to_string().contains("driver version"), "{error}");
    fixture.assert_no_install_files();
}

#[test]
fn the_self_test_receives_the_installed_package() {
    let fixture = Fixture::new("self-test");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    let anchor = fixture.anchor();

    let report = installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");

    assert_eq!(
        self_test.seen_root().as_deref(),
        Some(fixture.install_root.as_path())
    );
    assert_eq!(report.files.len(), 5);
    assert!(fixture.record_path().is_file());
}

#[test]
fn install_records_names_and_hashes() {
    let fixture = Fixture::new("record");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    let anchor = fixture.anchor();

    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");

    let record = read_windivert_record(&fixture.record_path()).expect("record parses");
    assert_eq!(record.product, "WinDivert");
    assert_eq!(record.version, anchor.version);
    assert_eq!(record.package_kind, "zip");
    assert_eq!(
        record.package_sha256.as_deref(),
        Some(test_package_sha256().as_str())
    );
    assert_eq!(record.package_size, Some(TEST_PACKAGE_SIZE));
    assert_eq!(record.files.len(), 5);
    for name in INSTALL_FILES {
        let entry = record
            .files
            .iter()
            .find(|file| file.name == name)
            .unwrap_or_else(|| panic!("{name} is recorded"));
        let (expected, size) = sha256_file_hex(&fixture.install_file(name)).expect("digest");
        assert_eq!(entry.size, size);
        assert_eq!(entry.sha256, expected);
    }
}

#[test]
fn uninstall_removes_only_recorded_files_and_preserves_a_foreign_dll() {
    let fixture = Fixture::new("uninstall");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    let anchor = fixture.anchor();
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    std::fs::write(fixture.install_dir().join("Foreign.dll"), b"foreign DLL")
        .expect("foreign DLL is added after install");

    let report =
        uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
            .expect("uninstall succeeds");

    assert_eq!(report.removed.len(), 5);
    assert_eq!(report.preserved, vec!["Foreign.dll".to_owned()]);
    assert_eq!(
        std::fs::read(fixture.install_dir().join("Foreign.dll")).expect("foreign DLL survives"),
        b"foreign DLL"
    );
    assert!(
        fixture.record_path().is_file(),
        "a preserved foreign payload keeps the record for a retry"
    );
    for name in INSTALL_FILES {
        assert!(
            !fixture.install_file(name).exists(),
            "{name} is removed by uninstall"
        );
    }
}

#[test]
fn uninstall_preserves_a_recorded_name_with_foreign_content() {
    let fixture = Fixture::new("uninstall-foreign-content");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    let anchor = fixture.anchor();
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    std::fs::write(
        fixture.install_file(WINDIVERT_DLL_FILE),
        b"foreign replacement",
    )
    .expect("foreign DLL replaces the recorded one");

    let report =
        uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
            .expect("uninstall succeeds");

    assert_eq!(report.preserved, vec![WINDIVERT_DLL_FILE.to_owned()]);
    assert_eq!(
        std::fs::read(fixture.install_file(WINDIVERT_DLL_FILE)).expect("foreign DLL survives"),
        b"foreign replacement"
    );
    assert!(
        !fixture.install_file(WINDIVERT_SYS_FILE).exists(),
        "recorded files with matching content are removed"
    );
}

#[test]
fn an_existing_package_name_is_never_overwritten() {
    let fixture = Fixture::new("existing-destination");
    std::fs::write(
        fixture.install_file(WINDIVERT_DLL_FILE),
        b"pre-existing file",
    )
    .expect("pre-existing destination");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    let anchor = fixture.anchor();

    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect_err("an existing destination must be refused");

    assert_eq!(
        std::fs::read(fixture.install_file(WINDIVERT_DLL_FILE))
            .expect("pre-existing file survives"),
        b"pre-existing file"
    );
    assert_eq!(fixture.entries(), vec![WINDIVERT_DLL_FILE.to_owned()]);
    assert!(!fixture.record_path().exists());
}

#[test]
fn the_pinned_anchor_matches_the_task_8_contract() {
    let anchor = pinned_windivert_trust_anchor().expect("embedded anchor parses");
    assert_eq!(anchor.schema_version, 1);
    assert_eq!(anchor.product, "WinDivert");
    assert_eq!(anchor.version, "2.2.2");
    assert_eq!(anchor.package_size, 405_137);
    assert_eq!(anchor.license_size, 61_349);
    assert_eq!(
        anchor.license_sha256.to_ascii_uppercase(),
        "14A0CB5214D536E4FDAE6AA3F5696F981EEDA106CD026E9794BBA489EE79D628"
    );
    assert_eq!(anchor.x64.dll_name, WINDIVERT_DLL_FILE);
    assert_eq!(anchor.x64.sys_name, WINDIVERT_SYS_FILE);
    assert_eq!(anchor.x64.sys_file_version, "2.2");
    assert_eq!(anchor.x64.sys_authenticode, "Valid");
    assert_eq!(anchor.license_file, WINDIVERT_LICENSE_FILE);
    assert_eq!(anchor.notice_file, WINDIVERT_NOTICE_FILE);
    assert_eq!(anchor.source_offer_file, WINDIVERT_SOURCE_OFFER_FILE);
    assert_eq!(anchor.package_sha256.len(), 64);
    assert_eq!(anchor.x64.dll_sha256.len(), 64);
    assert_eq!(anchor.x64.sys_sha256.len(), 64);
    assert_eq!(anchor.x64.publisher_thumbprint.len(), 40);
    assert!(
        !fixture_bytes_look_like_a_real_binary(),
        "the test fixtures are synthetic and never a shipped WinDivert binary"
    );
}

fn fixture_bytes_look_like_a_real_binary() -> bool {
    PACKAGE_FILES
        .iter()
        .any(|(_, bytes)| bytes.starts_with(b"MZ"))
}

#[test]
fn a_directory_package_is_refused_by_install() {
    let fixture = Fixture::new("directory-refused");
    let anchor = fixture.anchor();
    let mut verified = fixture.verified();
    verified.kind = WindivertPackageKind::Directory;
    verified.package_sha256 = None;
    verified.package_size = None;
    let verifier = FakeVerifier::accepting(verified);
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);

    let error = installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect_err("an extracted directory must never be installed");

    assert!(
        error.to_string().contains("zip") || error.to_string().contains("directory"),
        "{error}"
    );
    fixture.assert_no_install_files();
}

#[test]
fn an_unverified_zip_package_is_refused() {
    let fixture = Fixture::new("unverified-zip");
    let anchor = fixture.anchor();
    let mut verified = fixture.verified();
    verified.package_sha256 = None;
    verified.package_size = None;
    let verifier = FakeVerifier::accepting(verified);
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);

    let error = installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect_err("a zip without a verified archive digest must be refused");

    assert!(error.to_string().contains("SHA-256"), "{error}");
    fixture.assert_no_install_files();
}

#[test]
fn authored_notice_and_source_offer_are_copied_from_staging() {
    let fixture = Fixture::new("authored-documents");
    assert!(
        !fixture.package.join(WINDIVERT_NOTICE_FILE).exists(),
        "the synthetic archive deliberately has no notice"
    );
    assert!(
        !fixture.package.join(WINDIVERT_SOURCE_OFFER_FILE).exists(),
        "the synthetic archive deliberately has no source offer"
    );
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);

    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("staged authored documents install");

    assert_eq!(
        std::fs::read_to_string(fixture.install_file(WINDIVERT_NOTICE_FILE)).expect("notice"),
        WINDIVERT_NOTICE_TEXT
    );
    assert_eq!(
        std::fs::read_to_string(fixture.install_file(WINDIVERT_SOURCE_OFFER_FILE))
            .expect("source offer"),
        WINDIVERT_SOURCE_OFFER_TEXT
    );
    let record = read_windivert_record(&fixture.record_path()).expect("record");
    for name in [WINDIVERT_NOTICE_FILE, WINDIVERT_SOURCE_OFFER_FILE] {
        let entry = record
            .files
            .iter()
            .find(|file| file.name == name)
            .unwrap_or_else(|| panic!("{name} is recorded"));
        let (sha256, size) = sha256_file_hex(&fixture.install_file(name)).expect("digest");
        assert_eq!(entry.sha256, sha256);
        assert_eq!(entry.size, size);
    }
}

#[test]
fn a_license_without_the_lgpl_marker_is_refused() {
    let fixture = Fixture::new("license-marker");
    std::fs::write(fixture.package.join(WINDIVERT_LICENSE_FILE), b"proprietary")
        .expect("replace the license");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);

    let error = installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect_err("a non-LGPL license must be refused");

    assert!(error.to_string().contains("LGPL"), "{error}");
    fixture.assert_no_install_files();
}

#[test]
fn uninstall_preserves_a_tampered_record_for_a_pinned_file() {
    let fixture = Fixture::new("tampered-record");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    std::fs::write(
        fixture.install_file(WINDIVERT_DLL_FILE),
        b"foreign replacement",
    )
    .expect("foreign DLL replaces the recorded one");
    let (foreign_hash, foreign_size) =
        sha256_file_hex(&fixture.install_file(WINDIVERT_DLL_FILE)).expect("foreign digest");

    let mut record: WindivertInstallRecord =
        read_windivert_record(&fixture.record_path()).expect("record");
    let entry = record
        .files
        .iter_mut()
        .find(|file| file.name == WINDIVERT_DLL_FILE)
        .expect("DLL entry");
    entry.sha256 = foreign_hash;
    entry.size = foreign_size;
    std::fs::write(
        fixture.record_path(),
        serde_json::to_vec_pretty(&record).expect("tampered record"),
    )
    .expect("tampered record is written");

    let report =
        uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
            .expect("uninstall");
    assert!(
        report.preserved.contains(&WINDIVERT_DLL_FILE.to_owned()),
        "the tampered record must not authorize deleting a pinned file: {report:?}"
    );
    assert_eq!(
        std::fs::read(fixture.install_file(WINDIVERT_DLL_FILE)).expect("foreign DLL survives"),
        b"foreign replacement"
    );
}

#[test]
fn the_system_powershell_path_is_fixed() {
    let path = system_powershell_path().expect("the fixed PowerShell path exists");
    assert!(path.is_absolute(), "{}", path.display());
    assert!(path.is_file(), "{}", path.display());
    let text = path.to_string_lossy().replace('/', "\\");
    assert!(
        text.to_ascii_lowercase()
            .contains("\\system32\\windowspowershell\\v1.0\\powershell.exe"),
        "{}",
        path.display()
    );
}

#[test]
fn the_authored_license_documents_name_the_upstream_project() {
    let notice = WINDIVERT_NOTICE_TEXT.to_ascii_lowercase();
    assert!(
        notice.contains("windivert 2.2.2"),
        "{WINDIVERT_NOTICE_TEXT}"
    );
    assert!(notice.contains("lgpl"), "{WINDIVERT_NOTICE_TEXT}");
    assert!(
        notice.contains("github.com/basil00/windivert"),
        "{WINDIVERT_NOTICE_TEXT}"
    );
    assert!(notice.contains("unmodified"), "{WINDIVERT_NOTICE_TEXT}");
    let offer = WINDIVERT_SOURCE_OFFER_TEXT.to_ascii_lowercase();
    assert!(offer.contains("source"), "{WINDIVERT_SOURCE_OFFER_TEXT}");
    assert!(
        offer.contains("https://github.com/basil00/windivert"),
        "{WINDIVERT_SOURCE_OFFER_TEXT}"
    );
    assert!(
        offer.contains("written offer"),
        "{WINDIVERT_SOURCE_OFFER_TEXT}"
    );
}

#[test]
fn the_fixed_system32_powershell_wins() {
    let system = system_powershell().expect("the fixed system PowerShell");
    let expected = std::fs::canonicalize(
        system
            .system_directory
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe"),
    )
    .expect("canonical PowerShell");
    assert_eq!(system.powershell, expected);
    assert!(system
        .system_directory
        .to_string_lossy()
        .to_ascii_lowercase()
        .ends_with("system32"));
}

#[test]
fn a_wrong_archive_hash_is_refused_by_the_pin() {
    let root = temp_dir("archive-hash");
    std::fs::create_dir_all(&root).expect("temp root");
    let package = root.join("fake.zip");
    std::fs::write(&package, b"not the pinned archive").expect("fake zip");
    let mut anchor = pinned_windivert_trust_anchor().expect("pinned anchor");
    anchor.package_sha256 = "f".repeat(64);
    anchor.package_size = 1;

    let error = verify_archive_pin(&package, &anchor)
        .expect_err("a wrong archive hash must fail before extraction");

    assert!(error.to_string().contains("pinned archive"), "{error}");
    assert_eq!(
        std::fs::read(&package).expect("package remains"),
        b"not the pinned archive"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_staging_directory_is_created_with_a_protected_dacl() {
    let root = temp_dir("protected-staging");
    std::fs::create_dir_all(&root).expect("temp root");
    let staging = create_protected_staging_directory(&root).expect("protected staging");
    let security = read_path_security(&staging).expect("staging security");
    assert!(
        security.protected,
        "the staging DACL must be protected: {security:?}"
    );
    const WRITE_ACCESS_MASK: u32 = 0x0000_0002
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0040
        | 0x0000_0100
        | 0x0001_0000
        | 0x0004_0000
        | 0x0008_0000;
    for ace in &security.aces {
        if ace.mask & WRITE_ACCESS_MASK != 0 {
            assert!(
                ace.sid == "S-1-5-18" || ace.sid == "S-1-5-32-544",
                "only SYSTEM and Administrators may write the staging root: {security:?}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn acl_policy_rejects_an_unprivileged_owner() {
    let error = verifier_acl_policy(
        "S-1-5-21-1111-2222-3333-1001",
        &[PathAce {
            sid: "S-1-5-18".to_owned(),
            mask: 0x001F_01FF,
            flags: 0,
        }],
        &["S-1-5-18", "S-1-5-32-544"],
    )
    .expect_err("a standard user owner must be rejected");
    assert!(error.to_string().contains("owner"), "{error}");
}

#[test]
fn acl_policy_accepts_an_inherited_program_files_style_dacl() {
    verifier_acl_policy(
        "S-1-5-32-544",
        &[
            PathAce {
                sid: "S-1-5-18".to_owned(),
                mask: 0x001F_01FF,
                flags: 0,
            },
            PathAce {
                sid: "S-1-5-32-544".to_owned(),
                mask: 0x001F_01FF,
                flags: 0,
            },
            PathAce {
                sid: "S-1-5-32-545".to_owned(),
                mask: 0x0012_00A9,
                flags: 0,
            },
        ],
        &["S-1-5-18", "S-1-5-32-544"],
    )
    .expect("an inherited admin-only DACL is accepted");
}

#[test]
fn acl_policy_rejects_an_unprivileged_write_ace() {
    let error = verifier_acl_policy(
        "S-1-5-32-544",
        &[PathAce {
            sid: "S-1-5-32-545".to_owned(),
            mask: 0x0000_0002,
            flags: 0,
        }],
        &["S-1-5-18", "S-1-5-32-544"],
    )
    .expect_err("a BUILTIN\\Users write ACE must be rejected");
    assert!(error.to_string().contains("write"), "{error}");
}

#[test]
fn relative_and_unc_system_roots_are_rejected() {
    for (system, windows) in [
        (Path::new("."), Path::new("C:\\Windows")),
        (Path::new(r"\\evil\System32"), Path::new(r"\\evil")),
    ] {
        let error = resolve_system_powershell(system, windows)
            .expect_err("a relative or UNC system root must be rejected");
        assert!(
            error.to_string().contains("absolute") || error.to_string().contains("UNC"),
            "{error}"
        );
    }
}

#[test]
fn uninstall_without_a_record_or_install_root_is_a_noop() {
    let root = temp_dir("missing-root");
    let anchor = pinned_windivert_trust_anchor().expect("pinned anchor");
    let report = uninstall_windivert_with_anchor(
        &root.join("missing-install"),
        &root.join("missing-data"),
        &anchor,
    )
    .expect("a missing installation is a no-op");
    assert!(report.removed.is_empty());
    assert!(report.preserved.is_empty());
}

#[test]
fn acl_policy_ignores_inherit_only_write_aces() {
    verifier_acl_policy(
        "S-1-5-32-544",
        &[PathAce {
            sid: "S-1-5-32-545".to_owned(),
            mask: 0x0000_0002,
            flags: 0x08,
        }],
        &["S-1-5-18", "S-1-5-32-544"],
    )
    .expect("INHERIT_ONLY_ACE does not grant rights on the object itself");
}

#[test]
fn the_real_program_files_security_descriptor_is_accepted() {
    let path = Path::new(r"C:\Program Files");
    if !path.is_dir() {
        eprintln!("SKIP: C:\\Program Files is unavailable");
        return;
    }
    match validate_ancestor_path(path) {
        Ok(()) => {}
        Err(error) if error.to_string().contains("Win32 error 5") => {
            eprintln!("SKIP: C:\\Program Files security descriptor is not readable: {error}");
        }
        Err(error) if error.to_string().contains("not modelled") => {
            eprintln!("SKIP: C:\\Program Files contains an ACE type not modelled: {error}");
        }
        Err(error) => panic!("C:\\Program Files must be a trusted ancestor: {error}"),
    }
}

#[test]
fn uninstall_preserves_a_tampered_record_for_the_license() {
    let fixture = Fixture::new("tampered-license-record");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    std::fs::write(
        fixture.install_file(WINDIVERT_LICENSE_FILE),
        b"foreign license replacement",
    )
    .expect("foreign license replaces the recorded one");
    let (foreign_hash, foreign_size) =
        sha256_file_hex(&fixture.install_file(WINDIVERT_LICENSE_FILE)).expect("foreign digest");

    let mut record: WindivertInstallRecord =
        read_windivert_record(&fixture.record_path()).expect("record");
    let entry = record
        .files
        .iter_mut()
        .find(|file| file.name == WINDIVERT_LICENSE_FILE)
        .expect("LICENSE entry");
    entry.sha256 = foreign_hash;
    entry.size = foreign_size;
    std::fs::write(
        fixture.record_path(),
        serde_json::to_vec_pretty(&record).expect("tampered record"),
    )
    .expect("tampered record is written");

    let report =
        uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
            .expect("uninstall");
    assert!(
        report
            .preserved
            .contains(&WINDIVERT_LICENSE_FILE.to_owned()),
        "the tampered record must not authorize deleting a pinned license: {report:?}"
    );
    assert_eq!(
        std::fs::read(fixture.install_file(WINDIVERT_LICENSE_FILE)).expect("foreign license"),
        b"foreign license replacement"
    );
}

#[test]
fn foreign_detection_excludes_product_owned_service_binary() {
    let root = temp_dir("service-binary-preserved");
    let install_root = root.join("install");
    let data_root = root.join("data");
    std::fs::create_dir_all(&install_root).expect("install root");
    std::fs::write(
        install_root.join(SERVICE_BINARY_FILE),
        b"own service binary",
    )
    .expect("service binary");
    std::fs::write(install_root.join("Foreign-NOTICE.txt"), b"foreign document")
        .expect("foreign document");
    let anchor = pinned_windivert_trust_anchor().expect("pinned anchor");

    let report = uninstall_windivert_with_anchor(&install_root, &data_root, &anchor)
        .expect("no record is a no-op apart from reporting foreign entries");

    assert_eq!(
        report.preserved,
        vec!["Foreign-NOTICE.txt".to_owned()],
        "the product service binary must not be reported as foreign"
    );
    assert!(install_root.join(SERVICE_BINARY_FILE).is_file());

    std::fs::remove_file(install_root.join("Foreign-NOTICE.txt")).expect("foreign file");
    let report = uninstall_windivert_with_anchor(&install_root, &data_root, &anchor)
        .expect("service-only root");
    assert!(
        report.preserved.is_empty(),
        "a service-only install root has no foreign entries: {report:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

fn cleanup_protected(root: &Path) {
    fn relax(path: &Path) {
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.is_dir() {
                if let Ok(entries) = std::fs::read_dir(path) {
                    for entry in entries.flatten() {
                        relax(&entry.path());
                    }
                }
            }
            if let Ok(user) = adpi_win::ipc_server::current_user_sid() {
                let sddl = format!("D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})");
                let _ = set_dacl_sddl(path, &sddl);
            }
        }
    }
    relax(root);
    if root.exists() {
        if let Err(error) = std::fs::remove_dir_all(root) {
            eprintln!("test cleanup failed for {}: {error}", root.display());
        }
    }
}

struct ScriptFixture {
    root: PathBuf,
    zip: PathBuf,
    protected: PathBuf,
    script: PathBuf,
    staging: PathBuf,
    anchor: WindivertTrustAnchor,
}

impl ScriptFixture {
    fn new(tag: &str) -> Self {
        let root = temp_dir(tag);
        let package = root.join("package");
        let protected = root.join("protected");
        let staging = root.join("staging");
        std::fs::create_dir_all(&package).expect("package");
        std::fs::create_dir_all(&protected).expect("protected root");
        std::fs::create_dir_all(&staging).expect("staging");
        for (name, bytes) in PACKAGE_FILES {
            std::fs::write(package.join(name), bytes).expect("package file");
        }
        let zip = root.join("synthetic.zip");
        let archive = std::fs::File::create(&zip).expect("synthetic zip file");
        let mut writer = zip::ZipWriter::new(archive);
        for (name, bytes) in PACKAGE_FILES {
            writer
                .start_file(name, zip::write::SimpleFileOptions::default())
                .expect("synthetic zip entry");
            std::io::Write::write_all(&mut writer, bytes).expect("synthetic zip contents");
        }
        writer.finish().expect("finish synthetic zip");
        let mut anchor = pinned_windivert_trust_anchor().expect("pinned anchor");
        let (package_sha256, package_size) = sha256_file_hex(&zip).expect("zip digest");
        anchor.package_sha256 = package_sha256;
        anchor.package_size = package_size;
        for name in [
            WINDIVERT_DLL_FILE,
            WINDIVERT_SYS_FILE,
            WINDIVERT_LICENSE_FILE,
        ] {
            let (sha256, size) = sha256_file_hex(&package.join(name)).expect("file digest");
            if name == WINDIVERT_DLL_FILE {
                anchor.x64.dll_sha256 = sha256;
                anchor.x64.dll_size = size;
            } else if name == WINDIVERT_SYS_FILE {
                anchor.x64.sys_sha256 = sha256;
                anchor.x64.sys_size = size;
            } else {
                anchor.license_sha256 = sha256;
                anchor.license_size = size;
            }
        }
        for mode in [
            "ok",
            "exit",
            "bad-json",
            "unverified-directory",
            "empty",
            "unverified-false",
            "wrong-thumbprint",
            "wrong-dll-authenticode",
            "sys-not-valid",
            "raw-invalid",
            "thumbprint-opposite",
        ] {
            let script = protected.join(format!("verify-{mode}.ps1"));
            std::fs::write(&script, SCRIPT_BODY.replace("__MODE__", mode))
                .expect("synthetic script");
            set_dacl_sddl(&script, INSTALL_ROOT_SDDL).expect("script ACL");
        }
        let script = protected.join("verify-ok.ps1");
        set_dacl_sddl(&protected, INSTALL_ROOT_SDDL).expect("root ACL");
        Self {
            root,
            zip,
            protected,
            script,
            staging,
            anchor,
        }
    }

    fn set_mode(&mut self, mode: &str) {
        self.script = self.protected.join(format!("verify-{mode}.ps1"));
    }

    fn verifier(&self) -> ScriptWindivertVerifier {
        ScriptWindivertVerifier::for_test(
            self.script.clone(),
            self.protected.clone(),
            self.staging.clone(),
        )
        .expect("test verifier")
    }
}

impl Drop for ScriptFixture {
    fn drop(&mut self) {
        cleanup_protected(&self.root);
    }
}

const SCRIPT_BODY: &str = r#"param($PackagePath, $TrustAnchorPath, $InstallRoot, [switch]$AllowUnverifiedDirectory)
$mode = '__MODE__'
Set-Content -LiteralPath (Join-Path $PSScriptRoot 'script-ran.marker') -Value 'ran' -NoNewline
if ($mode -eq 'exit') { throw 'synthetic verifier failure' }
if ($mode -eq 'raw-invalid') { [Console]::OpenStandardOutput().WriteByte(0xFF); return }
if ($mode -eq 'bad-json') { Write-Output 'not json'; return }
$anchor = Get-Content -Raw -LiteralPath $TrustAnchorPath | ConvertFrom-Json
if (-not (Test-Path -LiteralPath (Join-Path $InstallRoot 'WinDivert-NOTICE.txt'))) { throw 'notice missing' }
if (-not (Test-Path -LiteralPath (Join-Path $InstallRoot 'WinDivert-SOURCE-OFFER.txt'))) { throw 'offer missing' }
$payload = [ordered]@{
    ok = $true
    package_type = 'zip'
    package_sha256 = $anchor.package_sha256
    package_size = [uint64]$anchor.package_size
    package_sha256_verified = $true
    warnings = @(
        (Get-Location).Path
        $PackagePath
        $InstallRoot
        $env:SystemRoot
        $env:windir
        $env:TEMP
        $env:TMP
        $env:PSModulePath
        $env:PATH
    )
    files = @(
        [ordered]@{ name = $anchor.x64.dll_name; relative_path = $anchor.x64.dll_name; sha256 = $anchor.x64.dll_sha256; size = [uint64]$anchor.x64.dll_size; authenticode = $anchor.x64.dll_authenticode },
        [ordered]@{ name = $anchor.x64.sys_name; relative_path = $anchor.x64.sys_name; sha256 = $anchor.x64.sys_sha256; size = [uint64]$anchor.x64.sys_size; authenticode = $anchor.x64.sys_authenticode; publisher_thumbprint = $anchor.x64.publisher_thumbprint }
    )
    documents = [ordered]@{ license = $anchor.license_file; source_offer = $anchor.source_offer_file; notice = $anchor.notice_file }
}
if ($mode -eq 'unverified-directory') { $payload.package_type = 'unverified-directory'; $payload.package_sha256_verified = $false }
if ($mode -eq 'empty') { $payload.files = @() }
if ($mode -eq 'unverified-false') { $payload.package_sha256_verified = $false }
if ($mode -eq 'wrong-thumbprint') { $payload.files[1].publisher_thumbprint = '0' * 40 }
if ($mode -eq 'thumbprint-opposite') { $payload.files[1].publisher_thumbprint = $anchor.x64.publisher_thumbprint.ToUpperInvariant() }
if ($mode -eq 'wrong-dll-authenticode') { $payload.files[0].authenticode = 'Valid' }
if ($mode -eq 'sys-not-valid') { $payload.files[1].authenticode = 'NotSigned' }
$payload | ConvertTo-Json -Depth 6
"#;

#[test]
fn the_production_script_verifier_accepts_a_synthetic_zip() {
    let fixture = ScriptFixture::new("script-positive");
    let install_root = fixture.root.join("install");
    let data_root = fixture.root.join("data");
    std::fs::create_dir_all(&install_root).expect("install root");
    std::fs::create_dir_all(&data_root).expect("data root");
    let verifier = fixture.verifier();
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);

    WindivertInstaller::new(&verifier, &self_test, fixture.anchor.clone())
        .install(&WindivertInstallOptions {
            package: fixture.zip.clone(),
            install_root: install_root.clone(),
            data_root,
        })
        .expect("the production verifier path installs the synthetic package");

    assert!(install_root.join(WINDIVERT_NOTICE_FILE).is_file());
    assert_eq!(
        std::fs::read_to_string(install_root.join(WINDIVERT_SOURCE_OFFER_FILE))
            .expect("source offer"),
        WINDIVERT_SOURCE_OFFER_TEXT
    );
    let _ = std::fs::remove_dir_all(&fixture.root);
}

#[test]
fn the_production_script_verifier_fails_closed_on_bad_script_results() {
    for mode in [
        "exit",
        "bad-json",
        "unverified-directory",
        "empty",
        "unverified-false",
        "wrong-thumbprint",
        "wrong-dll-authenticode",
        "sys-not-valid",
        "raw-invalid",
    ] {
        let mut fixture = ScriptFixture::new("script-negative");
        fixture.set_mode(mode);
        let verifier = fixture.verifier();
        let error = verifier
            .verify(&fixture.zip, &fixture.anchor)
            .expect_err("the synthetic verifier result must be rejected");
        assert!(!error.to_string().is_empty(), "{mode}: {error}");
        let _ = std::fs::remove_dir_all(&fixture.root);
    }
}

#[test]
fn a_wrong_archive_pin_leaves_no_fresh_stage_extraction_or_script_run() {
    let fixture = ScriptFixture::new("script-pin-first");
    let parent = fixture.root.join("staging-parent");
    std::fs::create_dir(&parent).expect("fresh staging parent");
    let garbage = fixture.root.join("garbage.zip");
    std::fs::write(&garbage, b"not a zip at all").expect("garbage archive");
    let mut anchor = fixture.anchor.clone();
    anchor.package_sha256 = "f".repeat(64);
    let verifier = ScriptWindivertVerifier::for_test_fresh_staging(
        fixture.script.clone(),
        fixture.protected.clone(),
        parent.clone(),
    )
    .expect("fresh staging verifier");

    let error = verifier
        .verify(&garbage, &anchor)
        .expect_err("the archive pin must fail before extraction");

    assert!(error.to_string().contains("pinned archive"), "{error}");
    assert_eq!(
        std::fs::read_dir(&parent).expect("staging parent").count(),
        0,
        "no new stage survives a bad pin"
    );
    assert!(
        !fixture.protected.join("script-ran.marker").exists(),
        "the verifier script must not run after a bad pin"
    );
}

fn oem_round_trip(text: &str) -> Option<Vec<u8>> {
    let wide: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: the input is valid UTF-16 and a zero-length output asks for the
    // required byte count only.
    let needed = unsafe {
        WideCharToMultiByte(
            CP_OEMCP,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    if needed <= 0 {
        return None;
    }
    let mut bytes = vec![0u8; needed as usize];
    // SAFETY: the output buffer has exactly the requested size.
    let written = unsafe {
        WideCharToMultiByte(
            CP_OEMCP,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            bytes.as_mut_ptr(),
            needed,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    if written != needed {
        return None;
    }
    // SAFETY: the input is the encoded buffer and a zero-length output asks
    // for the decoded length.
    let decoded_len = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        )
    };
    if decoded_len <= 0 {
        return None;
    }
    let mut decoded = vec![0u16; decoded_len as usize];
    // SAFETY: the output buffer has exactly the requested size.
    let decoded_written = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            decoded.as_mut_ptr(),
            decoded_len,
        )
    };
    if decoded_written != decoded_len {
        return None;
    }
    if String::from_utf16(&decoded[..decoded_written as usize]).ok()? == text {
        Some(bytes)
    } else {
        None
    }
}

#[test]
fn oem_console_output_is_decoded_before_json_parsing() {
    // Explicit CP866 bytes for "Привет", independent of the host OEM code page.
    let bytes = [0x8F, 0xE0, 0xA8, 0xA2, 0xA5, 0xE2];
    assert_eq!(
        decode_code_page_strict(&bytes, 866).expect("CP866 decodes"),
        "Привет"
    );
}

#[test]
fn oem_bytes_that_are_valid_utf8_are_decoded_as_oem_first() {
    // 0xC3 0xA9 is valid UTF-8 for "é" but is a two-byte CP866 sequence.
    let bytes = [0xC3u8, 0xA9u8];
    assert!(std::str::from_utf8(&bytes).is_ok());
    let expected = decode_code_page_strict(&bytes, 866).expect("CP866 decodes");
    assert_ne!(expected, "é");
    assert_eq!(expected, "├й");
}

#[test]
fn the_production_verifier_object_applies_the_owner_policy() {
    let root = temp_dir("production-owner");
    let protected = root.join("protected");
    std::fs::create_dir_all(&protected).expect("protected root");
    let script = protected.join("verify-windivert-package.ps1");
    std::fs::write(&script, b"# synthetic verifier").expect("synthetic verifier");
    set_dacl_sddl(&script, INSTALL_ROOT_SDDL).expect("script ACL");
    set_dacl_sddl(&protected, INSTALL_ROOT_SDDL).expect("root ACL");

    let root_owner = read_path_security(&protected)
        .expect("protected root security")
        .owner_sid;
    let script_owner = read_path_security(&script)
        .expect("script security")
        .owner_sid;
    let expected_acceptance =
        is_trusted_installer_owner(&root_owner) && is_trusted_installer_owner(&script_owner);
    let result = validate_verifier_script_object(&script, &protected);

    assert_eq!(
        result.is_ok(),
        expected_acceptance,
        "verifier validation must follow the actual owners: root={root_owner}, script={script_owner}, result={result:?}"
    );
    if let Err(error) = result {
        assert!(error.to_string().contains("owner"), "{error}");
    }
    cleanup_protected(&root);
}

#[test]
fn strict_console_decode_rejects_invalid_byte_sequences() {
    let error = decode_code_page_strict(&[0xFF], CP_UTF8).expect_err("0xFF is not valid UTF-8");
    assert!(error.to_string().contains("not valid"), "{error}");
}

#[test]
fn acl_policy_rejects_a_user_profile_style_owner_write_ace() {
    let user = adpi_win::ipc_server::current_user_sid().expect("current user SID");
    let error = verifier_acl_policy(
        &user,
        &[
            PathAce {
                sid: "S-1-5-18".to_owned(),
                mask: 0x001F_01FF,
                flags: 0,
            },
            PathAce {
                sid: "S-1-5-32-544".to_owned(),
                mask: 0x001F_01FF,
                flags: 0,
            },
            PathAce {
                sid: user.clone(),
                mask: 0x001F_01FF,
                flags: 0,
            },
        ],
        &["S-1-5-18", "S-1-5-32-544", user.as_str()],
    )
    .expect_err("an owner write ACE must not make a user profile directory protected");
    assert!(error.to_string().contains("write"), "{error}");
}

#[test]
fn the_script_verifier_uses_system32_cwd_and_sanitized_environment() {
    let fixture = ScriptFixture::new("script-env");
    let verifier = fixture.verifier();
    let verified = verifier
        .verify(&fixture.zip, &fixture.anchor)
        .expect("the synthetic verifier succeeds");
    let system = system_powershell().expect("fixed PowerShell");
    let warnings = verified.warnings();
    assert!(warnings.len() >= 9, "{warnings:?}");
    assert!(
        warnings[0].eq_ignore_ascii_case(&system.system_directory.to_string_lossy()),
        "cwd must be System32: {warnings:?}"
    );
    assert_eq!(
        Path::new(&warnings[1]),
        fixture.staging.join("package.zip"),
        "the verifier receives the immutable staged archive: {warnings:?}"
    );
    assert_eq!(
        Path::new(&warnings[2]),
        fixture.staging.join("install-root"),
        "InstallRoot must be the staged document root: {warnings:?}"
    );
    assert!(
        warnings[3].eq_ignore_ascii_case(&system.windows_directory.to_string_lossy()),
        "SystemRoot must be the resolved Windows directory: {warnings:?}"
    );
    assert!(
        warnings[4].eq_ignore_ascii_case(&system.windows_directory.to_string_lossy()),
        "windir must be the resolved Windows directory: {warnings:?}"
    );
    assert_eq!(Path::new(&warnings[5]), fixture.staging);
    assert_eq!(Path::new(&warnings[6]), fixture.staging);
    let module_path = warnings[7].to_ascii_lowercase();
    assert!(
        !module_path.contains("\\users\\"),
        "PSModulePath must not expose the user profile: {warnings:?}"
    );
    assert!(
        module_path.is_empty()
            || module_path.contains("\\windows\\system32\\windowspowershell\\v1.0\\modules"),
        "PSModulePath must stay on the system module path: {warnings:?}"
    );
    assert_eq!(
        Path::new(&warnings[8]),
        system.system_directory,
        "PATH must be sanitized to System32"
    );
}

#[test]
fn an_unreadable_recorded_file_blocks_uninstall_preflight() {
    let fixture = Fixture::new("unreadable-recorded-file");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let handle = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(fixture.install_file(WINDIVERT_DLL_FILE))
        .expect("the test holds the DLL without sharing");

    let error = uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
        .expect_err("an unreadable recorded file must block the preflight");

    assert!(error.to_string().contains("cannot be opened"), "{error}");
    assert!(
        fixture.record_path().is_file(),
        "the record stays retryable"
    );
    assert!(fixture.install_file(WINDIVERT_DLL_FILE).is_file());
    drop(handle);
}

fn protected_cli_layout(tag: &str) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let program_files = std::env::var_os("ProgramFiles")?;
    let base = PathBuf::from(program_files)
        .join(format!("AdaptiveDPI-cli-test-{tag}-{}", std::process::id()));
    if create_secured_directory(&base, INSTALL_ROOT_SDDL).is_err() {
        eprintln!("SKIP: cannot create a protected Program Files test directory");
        return None;
    }
    let script = base.join("verify-windivert-package.ps1");
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/verify-windivert-package.ps1");
    if std::fs::copy(&source, &script).is_err() {
        eprintln!("SKIP: cannot copy the real verifier into the protected test directory");
        return None;
    }
    let staging = create_protected_staging_directory(&base).ok()?;
    Some((base, script, staging.path().to_path_buf()))
}

#[test]
#[ignore = "requires an elevated token, Program Files write access and the real WinDivert-2.2.2-A.zip"]
fn the_real_task8_verifier_runs_through_production_new() {
    let Some((base, script, staging)) = protected_cli_layout("real-script") else {
        return;
    };
    let verifier = ScriptWindivertVerifier::new(script, base.clone(), staging)
        .expect("the real verifier constructs through the production constructor");
    let package = std::env::var_os("ADPI_WINDIVERT_PACKAGE")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .or_else(|| {
            let path =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../installer/WinDivert-2.2.2-A.zip");
            path.is_file().then_some(path)
        });
    let Some(package) = package else {
        eprintln!("SKIP: set ADPI_WINDIVERT_PACKAGE or place installer/WinDivert-2.2.2-A.zip");
        let _ = std::fs::remove_dir_all(base);
        return;
    };
    let anchor = pinned_windivert_trust_anchor().expect("pinned anchor");
    verifier
        .verify(&package, &anchor)
        .expect("the official pinned package verifies");
    let _ = std::fs::remove_dir_all(base);
}

#[test]
#[ignore = "requires an elevated token and a protected Program Files layout"]
fn production_new_constructs_with_a_protected_temp_root_and_staging() {
    let Some((base, script, staging)) = protected_cli_layout("new-layout") else {
        return;
    };
    let verifier = ScriptWindivertVerifier::new(script, base.clone(), staging)
        .expect("production new accepts the protected layout");
    assert_eq!(
        verifier.powershell(),
        system_powershell_path().expect("fixed PowerShell")
    );
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn the_script_verifier_decodes_oem_stdout_for_a_non_ascii_package_path() {
    if oem_round_trip("пакет").is_none() {
        eprintln!("SKIP: the current OEM code page cannot represent the Cyrillic sample");
        return;
    }
    let fixture = ScriptFixture::new("script-non-ascii");
    let staging = fixture.root.join("временный");
    std::fs::create_dir_all(&staging).expect("non-ASCII staging");
    let verifier = ScriptWindivertVerifier::for_test(
        fixture.script.clone(),
        fixture.protected.clone(),
        staging.clone(),
    )
    .expect("test verifier");

    let verified = verifier
        .verify(&fixture.zip, &fixture.anchor)
        .expect("OEM-decoded stdout must parse a non-ASCII staging path");

    assert_eq!(verified.kind, WindivertPackageKind::Zip);
    assert!(
        verified
            .warnings()
            .iter()
            .any(|warning| warning.contains("временный")),
        "non-ASCII stdout fields must survive OEM decoding: {:?}",
        verified.warnings()
    );
    let _ = std::fs::remove_dir_all(&fixture.root);
}

#[test]
fn an_unknown_anchor_preserves_files_and_the_record() {
    let fixture = Fixture::new("unknown-anchor");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let mut record: WindivertInstallRecord =
        read_windivert_record(&fixture.record_path()).expect("record");
    record.package_sha256 = Some("f".repeat(64));
    std::fs::write(
        fixture.record_path(),
        serde_json::to_vec_pretty(&record).expect("tampered record"),
    )
    .expect("tampered record");

    let error = uninstall_windivert(&fixture.install_root, &fixture.data_root)
        .expect_err("an unknown anchor must not authorize deletion");
    let text = error.to_string();
    assert!(text.contains("anchor history"), "{text}");
    assert!(text.contains("Manual recovery"), "{text}");
    assert!(text.contains("windivert.json"), "{text}");
    assert!(fixture.record_path().is_file());
    for name in INSTALL_FILES {
        assert!(fixture.install_file(name).is_file(), "{name} is preserved");
    }
}

#[test]
fn a_lowercase_anchor_thumbprint_is_accepted() {
    let fixture = ScriptFixture::new("lowercase-thumbprint");
    let mut anchor = fixture.anchor.clone();
    anchor.x64.publisher_thumbprint = anchor.x64.publisher_thumbprint.to_ascii_lowercase();
    let mut fixture = fixture;
    fixture.set_mode("thumbprint-opposite");
    let verifier = fixture.verifier();
    let verified = verifier
        .verify(&fixture.zip, &anchor)
        .expect("thumbprint comparison is case-insensitive");
    assert_eq!(
        verified.publisher_thumbprint,
        verified.publisher_thumbprint.to_ascii_uppercase(),
        "the script returns the opposite case from the lowercase anchor"
    );
    assert_ne!(
        verified.publisher_thumbprint,
        anchor.x64.publisher_thumbprint
    );
    assert!(verified
        .publisher_thumbprint
        .eq_ignore_ascii_case(&anchor.x64.publisher_thumbprint));
}

const TEST_STAGE_MARKER: &str = ".adpi-windivert-stage.json";
const TEST_STAGE_LOCK: &str = ".adpi-windivert-stage.lock";
const TEST_STAGE_MARKER_PREFIX: &str = "AdaptiveDPI WinDivert staging v2";

fn write_test_marker(stage: &Path) {
    std::fs::write(
        stage.join(TEST_STAGE_MARKER),
        format!(
            "{TEST_STAGE_MARKER_PREFIX}\npid={}\nnonce=1\n",
            std::process::id()
        ),
    )
    .expect("ownership marker");
}

fn owned_test_stage(root: &Path, tag: &str) -> PathBuf {
    let stage = root.join(format!("adpi-windivert-stage-{tag}"));
    std::fs::create_dir_all(stage.join("package")).expect("stale package");
    std::fs::write(stage.join("package").join("WinDivert.dll"), b"dll")
        .expect("stale package file");
    std::fs::write(stage.join("package.zip"), b"zip").expect("stale archive");
    std::fs::create_dir(stage.join("install-root")).expect("stale install root");
    std::fs::write(
        stage.join("install-root").join(WINDIVERT_NOTICE_FILE),
        WINDIVERT_NOTICE_TEXT,
    )
    .expect("stale notice");
    std::fs::write(
        stage.join("install-root").join(WINDIVERT_SOURCE_OFFER_FILE),
        WINDIVERT_SOURCE_OFFER_TEXT,
    )
    .expect("stale source offer");
    std::fs::write(stage.join(".adpi-windivert-anchor-1-1.json"), b"{}").expect("stale anchor");
    let verify = stage.join("adpi-windivert-verify-0123456789abcdef0123456789abcdef");
    std::fs::create_dir(&verify).expect("stale verifier temp");
    std::fs::write(verify.join("WinDivert.dll"), b"temp").expect("verifier temp file");
    write_test_marker(&stage);
    std::fs::write(stage.join(TEST_STAGE_LOCK), b"").expect("stage lock file");
    stage
}

#[test]
fn an_owned_stage_with_the_known_recursive_layout_is_reaped() {
    let root = temp_dir("stale-owned");
    std::fs::create_dir_all(&root).expect("data root");
    let stage = owned_test_stage(&root, "owned");

    reap_stale_staging_directories(&root).expect("a known owned stale stage is reaped");

    assert!(!stage.exists());
    assert!(root.is_dir(), "the data root itself is not removed here");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_empty_stage_without_the_ownership_marker_is_preserved() {
    let root = temp_dir("stale-foreign-empty");
    std::fs::create_dir_all(&root).expect("data root");
    let empty = root.join("adpi-windivert-stage-empty");
    std::fs::create_dir(&empty).expect("empty stale stage");

    reap_stale_staging_directories(&root).expect("a foreign stage is skipped, not fatal");

    assert!(empty.is_dir(), "prefix alone never authorizes deletion");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_owned_stage_with_an_unknown_nested_file_is_preserved_without_aborting() {
    let root = temp_dir("stale-unknown-nested");
    std::fs::create_dir_all(&root).expect("data root");
    let stage = owned_test_stage(&root, "unknown");
    std::fs::write(stage.join("install-root").join("Foreign.dll"), b"not ours")
        .expect("unknown nested file");
    let healthy = owned_test_stage(&root, "healthy");

    reap_stale_staging_directories(&root).expect("an unknown candidate is skipped, not fatal");

    assert!(
        stage.join("install-root").join("Foreign.dll").is_file(),
        "unknown nested content is never deleted"
    );
    assert!(!healthy.exists(), "other owned stages are still reaped");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_owned_stage_with_an_empty_or_notice_only_install_root_is_reaped() {
    let root = temp_dir("stale-partial-install-root");
    std::fs::create_dir_all(&root).expect("data root");
    let empty = owned_test_stage(&root, "empty-root");
    std::fs::remove_dir_all(empty.join("install-root")).expect("remove install root");
    std::fs::create_dir(empty.join("install-root")).expect("empty install root");
    let notice = owned_test_stage(&root, "notice-root");
    std::fs::remove_file(
        notice
            .join("install-root")
            .join(WINDIVERT_SOURCE_OFFER_FILE),
    )
    .expect("remove source offer");

    reap_stale_staging_directories(&root).expect("known partial stages are reaped");

    assert!(!empty.exists());
    assert!(!notice.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_foreign_stage_prefixed_file_is_preserved_and_reaping_continues() {
    let root = temp_dir("stale-prefix-file");
    std::fs::create_dir_all(&root).expect("data root");
    let foreign = root.join("adpi-windivert-stage-file");
    std::fs::write(&foreign, b"not a stage").expect("foreign prefix file");
    let healthy = owned_test_stage(&root, "healthy");

    reap_stale_staging_directories(&root).expect("a foreign prefix file is skipped");

    assert_eq!(
        std::fs::read(&foreign).expect("foreign file survives"),
        b"not a stage"
    );
    assert!(!healthy.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_junction_stage_entry_is_preserved_and_reaping_continues() {
    let root = temp_dir("stale-junction-entry");
    std::fs::create_dir_all(&root).expect("data root");
    let target = root.join("target");
    std::fs::create_dir(&target).expect("junction target");
    std::fs::write(target.join("Foreign.txt"), b"not ours").expect("foreign file");
    let link = root.join("adpi-windivert-stage-link");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .status()
        .expect("junction command");
    if !status.success() {
        eprintln!("SKIP: junction creation is unavailable");
        let _ = std::fs::remove_dir_all(&root);
        return;
    }
    let healthy = owned_test_stage(&root, "healthy");

    reap_stale_staging_directories(&root).expect("a junction stage entry is skipped");

    assert_eq!(
        std::fs::read(target.join("Foreign.txt")).expect("foreign file survives"),
        b"not ours"
    );
    assert!(!healthy.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_live_protected_stage_is_not_reaped_until_its_guard_drops() {
    let parent = temp_dir("live-protected-stage");
    std::fs::create_dir_all(&parent).expect("staging parent");
    let stage = create_protected_staging_directory(&parent).expect("protected stage");
    let path = stage.path().to_path_buf();
    assert!(path.join(".adpi-windivert-stage.json").is_file());
    assert!(path.join(".adpi-windivert-stage.lock").is_file());

    reap_stale_staging_directories(&parent).expect("a live guard keeps the stage");
    assert!(path.is_dir());

    drop(stage);
    reap_stale_staging_directories(&parent).expect("a released stage is stale and reaped");
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn a_foreign_user_owned_stage_is_preserved() {
    let root = temp_dir("stale-foreign-owned");
    std::fs::create_dir_all(&root).expect("data root");
    let stage = root.join("adpi-windivert-stage-foreign");
    std::fs::create_dir_all(stage.join("package")).expect("foreign stage");
    std::fs::write(stage.join("package").join("Foreign.dll"), b"foreign").expect("foreign package");
    std::fs::write(stage.join("Foreign.txt"), b"not ours").expect("foreign file");

    reap_stale_staging_directories(&root).expect("a foreign user-owned stage is skipped");

    assert!(stage.join("Foreign.txt").is_file());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_active_parallel_stage_is_preserved() {
    let root = temp_dir("stale-active");
    std::fs::create_dir_all(&root).expect("data root");
    let stage = owned_test_stage(&root, "active");
    let held = std::fs::OpenOptions::new()
        .write(true)
        .share_mode(0)
        .open(stage.join(TEST_STAGE_LOCK))
        .expect("hold the stage lock");

    reap_stale_staging_directories(&root).expect("an active stage is skipped");

    assert!(stage.is_dir(), "a live parallel installer keeps its stage");
    drop(held);
    reap_stale_staging_directories(&root).expect("after release the stage is stale and reaped");
    assert!(!stage.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_junction_staging_root_is_rejected_before_enumeration() {
    let base = temp_dir("stale-junction");
    let target = base.join("target");
    std::fs::create_dir_all(target.join("adpi-windivert-stage-victim")).expect("target stage");
    std::fs::write(
        target
            .join("adpi-windivert-stage-victim")
            .join("Foreign.txt"),
        b"not ours",
    )
    .expect("foreign file");
    let link = base.join("data-root");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .status()
        .expect("junction command");
    if !status.success() {
        eprintln!("SKIP: junction creation is unavailable");
        let _ = std::fs::remove_dir_all(&base);
        return;
    }

    let error =
        reap_stale_staging_directories(&link).expect_err("a reparse data root must be rejected");

    assert!(
        error.to_string().contains("reparse") || error.to_string().contains("plain directory"),
        "{error}"
    );
    assert_eq!(
        std::fs::read(
            target
                .join("adpi-windivert-stage-victim")
                .join("Foreign.txt")
        )
        .expect("foreign file through the junction survives"),
        b"not ours"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_source_swap_after_archive_copy_cannot_change_the_staged_bytes() {
    let fixture = ScriptFixture::new("archive-copy-immutable");
    let copy = fixture.root.join("immutable.zip");
    copy_archive_capped(&fixture.zip, &copy, 256 * 1024 * 1024).expect("archive copy");
    let original = std::fs::read(&copy).expect("copied archive");
    std::fs::write(&fixture.zip, b"swapped source after copy").expect("source swap");
    assert_eq!(
        std::fs::read(&copy).expect("staged archive survives"),
        original,
        "the staged archive must not follow the swapped source"
    );
}

#[test]
fn zip_entry_and_expansion_limits_are_enforced_before_extraction() {
    let fixture = ScriptFixture::new("zip-limits");
    let error = inspect_zip_limits(&fixture.zip, 0, 256 * 1024 * 1024)
        .expect_err("zero entry cap rejects the archive");
    assert!(error.to_string().contains("entries"), "{error}");
    let error = inspect_zip_limits(&fixture.zip, 4096, 1)
        .expect_err("one-byte expansion cap rejects the archive");
    assert!(error.to_string().contains("expands"), "{error}");
}

#[test]
fn a_foreign_record_temporary_file_blocks_publication_without_overwrite() {
    let fixture = Fixture::new("record-temp-conflict");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    let temporary = fixture
        .data_root
        .join(format!("{WINDIVERT_RECORD_FILE}.tmp"));
    std::fs::write(&temporary, b"foreign temporary").expect("foreign temp");

    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect_err("a foreign temporary record blocks publication");

    assert_eq!(
        std::fs::read(&temporary).expect("foreign temporary survives"),
        b"foreign temporary"
    );
    assert!(!fixture.record_path().exists());
    fixture.assert_no_install_files();
}

#[test]
fn a_preserved_payload_keeps_the_record_for_a_repeated_uninstall() {
    let fixture = Fixture::new("repeated-uninstall");
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    let anchor = fixture.anchor();
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    std::fs::write(
        fixture.install_file(WINDIVERT_DLL_FILE),
        b"foreign replacement",
    )
    .expect("foreign DLL replaces the recorded one");

    let first = uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
        .expect("the first uninstall reports the preserved file");
    assert_eq!(first.preserved, vec![WINDIVERT_DLL_FILE.to_owned()]);
    assert!(
        fixture.record_path().is_file(),
        "windivert.json is the ownership evidence a retry needs"
    );
    assert_eq!(
        std::fs::read(fixture.install_file(WINDIVERT_DLL_FILE)).expect("foreign DLL survives"),
        b"foreign replacement"
    );

    let second =
        uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
            .expect("a repeated uninstall stays retryable");
    assert_eq!(second.preserved, vec![WINDIVERT_DLL_FILE.to_owned()]);
    assert!(fixture.record_path().is_file());
    assert_eq!(
        std::fs::read(fixture.install_file(WINDIVERT_DLL_FILE)).expect("foreign DLL survives"),
        b"foreign replacement"
    );
}

#[test]
fn a_post_publication_temp_delete_failure_reports_owned_residue() {
    let fixture = Fixture::new("record-temp-failure");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let record: WindivertInstallRecord =
        read_windivert_record(&fixture.record_path()).expect("record");
    std::fs::remove_file(fixture.record_path()).expect("remove the record for republication");

    let failure = write_windivert_record_with_fault(
        &fixture.record_path(),
        &record,
        RecordWriteFault::AfterPublish,
    )
    .expect_err("the blocked temporary cannot be removed");

    assert!(failure.ownership.published);
    assert!(failure.ownership.temporary_created);
    assert!(failure.ownership.temporary.is_file());
    assert!(
        failure.error.to_string().contains("cannot be removed"),
        "{}",
        failure.error
    );
    let residue = failure.ownership.cleanup_created();
    assert!(residue.is_empty(), "{residue:?}");
    assert!(!fixture.record_path().exists());
    assert!(!failure.ownership.temporary.exists());
}

#[test]
fn a_readback_failure_reports_the_published_record_for_rollback() {
    let fixture = Fixture::new("record-readback-failure");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let record: WindivertInstallRecord =
        read_windivert_record(&fixture.record_path()).expect("record");
    std::fs::remove_file(fixture.record_path()).expect("remove the record for republication");

    let failure = write_windivert_record_with_fault(
        &fixture.record_path(),
        &record,
        RecordWriteFault::BeforeReadback,
    )
    .expect_err("the blocked record cannot be read back");

    assert!(failure.ownership.published);
    assert!(!failure.ownership.temporary_created);
    assert!(fixture.record_path().is_file());
    assert!(
        failure.error.to_string().contains("read-back"),
        "{}",
        failure.error
    );
    let residue = failure.ownership.cleanup_created();
    assert!(residue.is_empty(), "{residue:?}");
    assert!(!fixture.record_path().exists());
}

#[test]
fn a_junction_ancestor_is_rejected_before_canonicalization() {
    let base = temp_dir("stale-junction-ancestor");
    let target = base.join("target");
    let child = target.join("child");
    std::fs::create_dir_all(&child).expect("junction target child");
    let victim = owned_test_stage(&child, "victim");
    let link = base.join("link");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .status()
        .expect("junction command");
    if !status.success() {
        eprintln!("SKIP: junction creation is unavailable");
        let _ = std::fs::remove_dir_all(&base);
        return;
    }

    let error = reap_stale_staging_directories(&link.join("child"))
        .expect_err("a reparse ancestor must be rejected before enumeration");

    assert!(error.to_string().contains("reparse"), "{error}");
    assert!(
        victim.is_dir(),
        "the target tree is never entered or deleted"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn stage_ownership_uses_the_actual_owner_in_production() {
    let root = temp_dir("stage-owner-policy");
    std::fs::create_dir_all(&root).expect("data root");
    let stage = owned_test_stage(&root, "forged");
    set_dacl_sddl(&stage, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").expect("restricted DACL");
    let owner = read_path_security(&stage)
        .expect("stage security")
        .owner_sid;

    assert_eq!(
        stage_ownership_for_test(&stage, true),
        is_trusted_installer_owner(&owner),
        "production ownership must follow the actual owner {owner}"
    );
    assert!(stage_ownership_for_test(&stage, false));

    set_dacl_sddl(&stage, "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)")
        .expect("relax for cleanup");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_missing_package_removes_the_provided_staging_directory() {
    let fixture = ScriptFixture::new("missing-package-stage");
    let parent = fixture.root.join("stage-parent");
    std::fs::create_dir(&parent).expect("staging parent");
    let stage = create_protected_staging_directory(&parent).expect("protected stage");
    let path = stage.path().to_path_buf();
    let verifier = ScriptWindivertVerifier::for_test_prepared_staging(
        fixture.script.clone(),
        fixture.protected.clone(),
    )
    .expect("prepared verifier");

    let error = verifier
        .verify_in_staging(&fixture.root.join("missing.zip"), &fixture.anchor, stage)
        .expect_err("a missing package fails before verification");

    assert!(!error.to_string().is_empty());
    assert!(
        !path.exists(),
        "the provided stage is removed when verification never takes ownership"
    );
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn an_extracted_directory_package_removes_the_provided_staging_directory() {
    let fixture = ScriptFixture::new("directory-package-stage");
    let parent = fixture.root.join("stage-parent");
    std::fs::create_dir(&parent).expect("staging parent");
    let stage = create_protected_staging_directory(&parent).expect("protected stage");
    let path = stage.path().to_path_buf();
    let package = fixture.root.join("extracted.zip");
    std::fs::create_dir(&package).expect("extracted directory package");
    let verifier = ScriptWindivertVerifier::for_test_prepared_staging(
        fixture.script.clone(),
        fixture.protected.clone(),
    )
    .expect("prepared verifier");

    verifier
        .verify_in_staging(&package, &fixture.anchor, stage)
        .expect_err("an extracted directory is diagnostic-only");

    assert!(
        !path.exists(),
        "the provided stage is removed when the package is rejected"
    );
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn the_production_staging_sddl_is_valid_and_applies_a_protected_dacl() {
    let root = temp_dir("staging-sddl");
    // Never apply the staging DACL to a directory that already exists.
    std::fs::create_dir(&root).expect("new temp root");
    set_dacl_sddl(&root, STAGING_ROOT_SDDL).expect("production staging SDDL parses");
    let security = read_path_security(&root).expect("staging security");
    assert!(security.protected, "the staging DACL must be protected");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_network_mapped_drive_is_rejected_before_access() {
    let sample = std::env::temp_dir().join("WinDivert.zip");
    let error = validate_local_path_with_drive_type_for_test(&sample, 4)
        .expect_err("a remote drive must be rejected");
    assert!(
        error.to_string().contains("network mapped drive"),
        "{error}"
    );
    validate_local_path_with_drive_type_for_test(&sample, 3)
        .expect("a fixed local drive is accepted");
}

#[test]
fn a_junction_ancestor_verifier_path_is_rejected_before_file_access() {
    let base = temp_dir("verifier-junction-ancestor");
    let target = base.join("target");
    std::fs::create_dir_all(&target).expect("junction target");
    let script = target.join("verify.ps1");
    std::fs::write(&script, b"# synthetic").expect("synthetic script");
    let link = base.join("link");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .status()
        .expect("junction command");
    if !status.success() {
        eprintln!("SKIP: junction creation is unavailable");
        let _ = std::fs::remove_dir_all(&base);
        return;
    }

    let error = validate_verifier_script_object(&link.join("verify.ps1"), &link)
        .expect_err("a reparse ancestor must be rejected before opening the script");

    assert!(error.to_string().contains("reparse"), "{error}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_markerless_stage_in_the_create_lock_window_is_preserved() {
    let parent = temp_dir("create-lock-window");
    std::fs::create_dir_all(&parent).expect("staging parent");
    let parent_for_hook = parent.clone();
    let mut observed = false;
    let stage = create_protected_staging_directory_for_test(&parent, |path| {
        assert!(
            !path.join(".adpi-windivert-stage.lock").exists(),
            "the hook runs before the lock file exists"
        );
        reap_stale_staging_directories(&parent_for_hook)
            .expect("the reaper must skip the in-creation stage");
        assert!(path.is_dir(), "a live creator keeps the markerless stage");
        observed = true;
        Ok(())
    })
    .expect("protected stage");
    assert!(observed);

    let path = stage.path().to_path_buf();
    drop(stage);
    reap_stale_staging_directories(&parent).expect("the completed stage is reaped");
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn markerless_stage_liveness_uses_the_creator_pid() {
    let live = format!("adpi-windivert-stage-{}-0", std::process::id());
    assert!(stage_creator_is_alive_for_test(&live));
    assert!(
        !stage_creator_is_alive_for_test("adpi-windivert-stage-4294967295-0"),
        "a pid that cannot exist is not alive"
    );
    assert!(
        stage_creator_is_alive_for_test("adpi-windivert-stage-empty"),
        "an unparseable name is uncertain and preserved"
    );
}

#[test]
fn a_replacement_at_the_same_stage_path_is_not_deleted() {
    let root = temp_dir("stage-replacement");
    std::fs::create_dir_all(&root).expect("data root");
    let original = owned_test_stage(&root, "replacement");
    let identity = stage_identity_for_test(&original).expect("stage identity");
    let moved = root.join("adpi-windivert-stage-moved");
    std::fs::rename(&original, &moved).expect("move the validated stage");
    let replacement = owned_test_stage(&root, "replacement");
    assert!(replacement.is_dir());

    let removed = remove_stage_if_identity_for_test(
        &replacement,
        identity,
        "adpi-windivert-stage-replacement",
    );

    assert!(
        !removed,
        "a replacement object must survive identity mismatch"
    );
    assert!(replacement.is_dir());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_loader_normalizes_parent_components_before_rejecting_a_junction() {
    let base = temp_dir("loader-dotdot-junction");
    let target = base.join("target");
    std::fs::create_dir_all(&target).expect("junction target");
    let link = base.join("junction");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .status()
        .expect("junction command");
    if !status.success() {
        eprintln!("SKIP: junction creation is unavailable");
        let _ = std::fs::remove_dir_all(&base);
        return;
    }

    let disguised = base.join("missing").join("..").join("junction");
    let error = adpi_win::windivert_loader::load_from_install_root(&disguised)
        .expect_err("the loader must reject the normalized junction");

    assert_eq!(error, adpi_win::windivert_loader::LoaderError::ReparsePoint);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_replacement_after_the_uninstall_plan_is_preserved() {
    let fixture = Fixture::new("plan-replacement");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let plan = plan_windivert_uninstall(&fixture.install_root, &fixture.data_root, &anchor)
        .expect("the uninstall plan is built");
    std::fs::write(
        fixture.install_file(WINDIVERT_DLL_FILE),
        b"foreign replacement after plan",
    )
    .expect("replace the planned file");

    let report = apply_windivert_plan_with_hook_for_test(
        &fixture.install_root,
        &fixture.data_root,
        plan,
        |_, _| Ok(()),
    )
    .expect("apply revalidates instead of deleting by path");

    assert!(report.preserved.contains(&WINDIVERT_DLL_FILE.to_owned()));
    assert!(!report.removed.contains(&WINDIVERT_DLL_FILE.to_owned()));
    assert_eq!(
        std::fs::read(fixture.install_file(WINDIVERT_DLL_FILE)).expect("foreign file survives"),
        b"foreign replacement after plan"
    );
    assert!(
        fixture.record_path().is_file(),
        "a preserved payload keeps windivert.json for a retry"
    );
}

#[test]
fn a_replaced_record_after_the_uninstall_plan_is_preserved() {
    let fixture = Fixture::new("plan-record-replacement");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let plan = plan_windivert_uninstall(&fixture.install_root, &fixture.data_root, &anchor)
        .expect("the uninstall plan is built");
    std::fs::write(fixture.record_path(), b"{\"tampered\":true}").expect("replace the record");

    let error = apply_windivert_plan_with_hook_for_test(
        &fixture.install_root,
        &fixture.data_root,
        plan,
        |_, _| Ok(()),
    )
    .expect_err("a replaced record must not be deleted");

    assert!(
        error
            .to_string()
            .contains("changed after the uninstall plan"),
        "{error}"
    );
    assert_eq!(
        std::fs::read(fixture.record_path()).expect("record survives"),
        b"{\"tampered\":true}"
    );
}

#[test]
fn the_delete_handle_excludes_writers_and_replacers() {
    let fixture = Fixture::new("delete-handle-sharing");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let plan = plan_windivert_uninstall(&fixture.install_root, &fixture.data_root, &anchor)
        .expect("the uninstall plan is built");
    let mut attempted = false;

    let report = apply_windivert_plan_with_hook_for_test(
        &fixture.install_root,
        &fixture.data_root,
        plan,
        |path, _| {
            attempted = true;
            let write = std::fs::OpenOptions::new().write(true).open(path);
            assert!(write.is_err(), "a writer must not share the delete handle");
            Ok(())
        },
    )
    .expect("apply deletes the validated file through its handle");

    assert!(attempted);
    assert!(report.removed.contains(&WINDIVERT_DLL_FILE.to_owned()));
    assert!(!fixture.install_file(WINDIVERT_DLL_FILE).exists());
}

#[test]
fn a_replacement_at_the_stage_path_survives_staging_cleanup() {
    let parent = temp_dir("stage-cleanup-replacement");
    std::fs::create_dir_all(&parent).expect("staging parent");
    let stage = create_protected_staging_directory(&parent).expect("protected stage");
    let identity = stage.identity();
    let path = stage.path().to_path_buf();
    drop(stage);
    let moved = parent.join("moved");
    std::fs::rename(&path, &moved).expect("move the validated stage");
    std::fs::create_dir(&path).expect("replacement at the same path");
    std::fs::write(path.join("foreign.txt"), b"not ours").expect("foreign replacement content");

    let removed = cleanup_staging_with_hook_for_test(&path, None, Some(identity), |_| {});

    assert!(!removed, "a replacement identity must not be deleted");
    assert_eq!(
        std::fs::read(path.join("foreign.txt")).expect("replacement survives"),
        b"not ours"
    );
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn staging_cleanup_holds_the_handle_through_lock_release() {
    let parent = temp_dir("stage-cleanup-handle");
    std::fs::create_dir_all(&parent).expect("staging parent");
    let stage = create_protected_staging_directory(&parent).expect("protected stage");
    let (path, lock, identity) = stage.into_parts();
    let move_target = parent.join("renamed");
    let path_for_hook = path.clone();
    let move_target_for_hook = move_target.clone();
    let mut points = Vec::new();

    let removed =
        cleanup_staging_with_hook_for_test(&path, Some(lock), Some(identity), |point: u8| {
            points.push(point);
            assert!(
                std::fs::rename(&path_for_hook, &move_target_for_hook).is_err(),
                "the open root handle blocks rename at point {point}"
            );
        });

    assert!(removed);
    assert_eq!(points, vec![1, 2], "both fault points are exercised");
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn a_foreign_empty_data_root_is_not_pruned() {
    let parent = temp_dir("foreign-empty-data-root");
    let data_root = parent.join("AdaptiveDPI");
    std::fs::create_dir_all(&data_root).expect("foreign data root");

    reap_stale_staging_roots(&data_root, &parent).expect("foreign empty root is preserved");

    assert!(data_root.is_dir(), "a user-owned empty root is not ours");
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn an_authored_document_matching_the_record_is_removed_after_text_revision() {
    let fixture = Fixture::new("authored-doc-revision");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let revised = b"revised authored notice bytes";
    let (hash, size) = sha256_bytes_hex(revised).expect("revised digest");
    let mut record: WindivertInstallRecord =
        read_windivert_record(&fixture.record_path()).expect("record");
    let entry = record
        .files
        .iter_mut()
        .find(|file| file.name == WINDIVERT_NOTICE_FILE)
        .expect("notice entry");
    entry.sha256 = hash;
    entry.size = size;
    std::fs::write(
        fixture.record_path(),
        serde_json::to_vec_pretty(&record).expect("record bytes"),
    )
    .expect("rewrite record");
    std::fs::write(fixture.install_file(WINDIVERT_NOTICE_FILE), revised)
        .expect("rewrite installed notice");

    let report =
        uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
            .expect("the record is authoritative for authored documents");

    assert!(
        report.removed.contains(&WINDIVERT_NOTICE_FILE.to_owned()),
        "notice matching the record is removed: {report:?}"
    );
    assert!(
        !report.preserved.contains(&WINDIVERT_NOTICE_FILE.to_owned()),
        "a revised embedded text must not preserve the file"
    );
    assert!(!fixture.install_file(WINDIVERT_NOTICE_FILE).exists());
}

#[test]
fn a_tampered_authored_document_is_preserved() {
    let fixture = Fixture::new("authored-doc-tampered");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    std::fs::write(
        fixture.install_file(WINDIVERT_NOTICE_FILE),
        b"tampered notice",
    )
    .expect("tamper notice");

    let report =
        uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
            .expect("uninstall preserves the tampered file");

    assert!(report.preserved.contains(&WINDIVERT_NOTICE_FILE.to_owned()));
    assert_eq!(
        std::fs::read(fixture.install_file(WINDIVERT_NOTICE_FILE)).expect("tampered survives"),
        b"tampered notice"
    );
}

#[test]
fn a_record_replaced_between_read_and_handle_compare_is_rejected() {
    let fixture = Fixture::new("record-middle-replacement");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");

    let error = plan_windivert_uninstall_with_hook_for_test(
        &fixture.install_root,
        &fixture.data_root,
        &anchor,
        |record_path| {
            std::fs::write(record_path, b"{\"tampered\":true}")
                .expect("replace record after the single read");
            Ok(())
        },
    )
    .expect_err("the handle must hash the same bytes that were read");

    assert!(
        error
            .to_string()
            .contains("changed while the uninstall plan was built"),
        "{error}"
    );
}

#[test]
fn an_empty_owned_root_is_removed_through_the_cleanup_seam() {
    let parent = temp_dir("empty-root-seam");
    let empty = parent.join("empty");
    std::fs::create_dir_all(&empty).expect("empty root");

    assert!(cleanup_empty_directory_for_test(&empty, None, || {}));
    assert!(!empty.exists());
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn a_late_entry_aborts_empty_root_cleanup() {
    let parent = temp_dir("late-entry-root");
    let root = parent.join("root");
    std::fs::create_dir_all(&root).expect("root");
    let late = root.join("late.txt");

    let removed = cleanup_empty_directory_for_test(&root, None, || {
        let _ = std::fs::write(&late, b"late entry");
    });

    if late.exists() {
        assert!(!removed, "a late entry must abort deletion");
        assert_eq!(
            std::fs::read(&late).expect("late entry survives"),
            b"late entry"
        );
    } else {
        assert!(removed);
    }
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn an_external_share_delete_handle_keeps_the_entry_and_records() {
    let fixture = Fixture::new("delete-pending-share");
    let anchor = fixture.anchor();
    let verifier = FakeVerifier::accepting(fixture.verified());
    let self_test = FakeSelfTest::new(SelfTestMode::Accept);
    installer(&verifier, &self_test, &anchor)
        .install(&fixture.options())
        .expect("the synthetic package installs");
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(fixture.install_file(WINDIVERT_DLL_FILE))
        .expect("external share-delete handle");

    let report =
        uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
            .expect("a delete-pending file is reported as preserved");

    assert!(
        report.preserved.contains(&WINDIVERT_DLL_FILE.to_owned()),
        "a pending delete must not be reported as removed: {report:?}"
    );
    assert!(fixture.record_path().is_file(), "the record is retained");

    drop(holder);
    uninstall_windivert_with_anchor(&fixture.install_root, &fixture.data_root, &anchor)
        .expect("after the external handle closes the retry completes");
    assert!(!fixture.record_path().exists());
}

#[test]
fn a_record_replaced_between_anchor_selection_and_planning_is_rejected() {
    let fixture = Fixture::new("production-plan-replacement");
    let pinned = pinned_windivert_trust_anchor().expect("pinned anchor");
    std::fs::create_dir_all(&fixture.data_root).expect("data root");
    std::fs::create_dir_all(&fixture.install_root).expect("install root");
    let record = WindivertInstallRecord {
        schema_version: WINDIVERT_RECORD_SCHEMA_VERSION,
        product: "WinDivert".to_owned(),
        version: pinned.version.clone(),
        package_kind: "zip".to_owned(),
        package_sha256: Some(pinned.package_sha256.clone()),
        package_size: Some(pinned.package_size),
        publisher_thumbprint: pinned.x64.publisher_thumbprint.clone(),
        files: [
            WINDIVERT_DLL_FILE,
            WINDIVERT_SYS_FILE,
            WINDIVERT_LICENSE_FILE,
            WINDIVERT_NOTICE_FILE,
            WINDIVERT_SOURCE_OFFER_FILE,
        ]
        .into_iter()
        .map(|name| WindivertFileRecord {
            name: name.to_owned(),
            sha256: "a".repeat(64),
            size: 1,
        })
        .collect(),
    };
    std::fs::write(
        fixture.record_path(),
        serde_json::to_vec_pretty(&record).expect("record bytes"),
    )
    .expect("write record");

    let error = plan_windivert_uninstall_for_production_with_hook_for_test(
        &fixture.install_root,
        &fixture.data_root,
        |record_path| {
            std::fs::write(record_path, b"{\"tampered\":true}")
                .expect("replace record after anchor selection");
            Ok(())
        },
    )
    .expect_err("the plan must use the bytes read before anchor selection");

    assert!(
        error
            .to_string()
            .contains("changed while the uninstall plan was built"),
        "{error}"
    );
}

#[test]
fn an_unreadable_stage_identity_cleans_the_directory_and_fails() {
    let parent = temp_dir("stage-identity-failure");
    std::fs::create_dir_all(&parent).expect("staging parent");

    let error = create_protected_staging_directory_with_identity_failure_for_test(&parent)
        .expect_err("an unreadable identity must be fatal");

    assert!(error.to_string().contains("identity"), "{error}");
    assert_eq!(
        std::fs::read_dir(&parent).expect("parent listing").count(),
        0,
        "the failed stage is cleaned"
    );
    let _ = std::fs::remove_dir_all(&parent);
}
