#![cfg(windows)]
//! WinDivert package installation contract.
//!
//! Every test works in a fresh temporary directory with synthetic, never
//! executed files. A fake verifier supplies the "verified" package shape, so
//! no test downloads, unpacks or loads a real WinDivert binary, signs a file,
//! installs a driver, registers a service or needs administrator rights.
//!
//! The trust anchor itself is the pinned Task 8 document; one test parses the
//! embedded copy and checks its shape without touching any binary.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use adpi_win::installer_windows::{
    pinned_windivert_trust_anchor, read_windivert_record, sha256_file_hex, uninstall_windivert,
    VerifiedWindivertFile, VerifiedWindivertPackage, WindivertInstallOptions, WindivertInstaller,
    WindivertPackageKind, WindivertPackageVerifier, WindivertSelfTest, WindivertTrustAnchor,
    WINDIVERT_DLL_FILE, WINDIVERT_LICENSE_FILE, WINDIVERT_NOTICE_FILE, WINDIVERT_RECORD_FILE,
    WINDIVERT_SOURCE_OFFER_FILE, WINDIVERT_SYS_FILE,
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

const PACKAGE_FILES: [(&str, &[u8]); 5] = [
    (WINDIVERT_DLL_FILE, b"synthetic user-mode DLL bytes"),
    (WINDIVERT_SYS_FILE, b"synthetic driver image bytes"),
    (
        WINDIVERT_LICENSE_FILE,
        b"GNU Lesser General Public License, version 3",
    ),
    (
        WINDIVERT_NOTICE_FILE,
        b"WinDivert notice, synthetic fixture",
    ),
    (
        WINDIVERT_SOURCE_OFFER_FILE,
        b"written offer for source, synthetic fixture",
    ),
];

struct Fixture {
    root: PathBuf,
    package: PathBuf,
    install_root: PathBuf,
    data_root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = temp_dir(tag);
        let package = root.join("package");
        let install_root = root.join("ProgramFiles").join("AdaptiveDPI");
        let data_root = root.join("ProgramData").join("AdaptiveDPI");
        std::fs::create_dir_all(&package).expect("package directory");
        std::fs::create_dir_all(&install_root).expect("install root");
        std::fs::create_dir_all(&data_root).expect("data root");
        for (name, bytes) in PACKAGE_FILES {
            std::fs::write(package.join(name), bytes).expect("package fixture file");
        }
        Self {
            root,
            package,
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
        anchor
    }

    fn verified(&self) -> VerifiedWindivertPackage {
        let files = PACKAGE_FILES
            .iter()
            .map(|(name, _)| self.verified_file(name))
            .collect();
        VerifiedWindivertPackage::new(
            WindivertPackageKind::Directory,
            None,
            None,
            self.package.clone(),
            files,
            "043589F75FCE2795E7F2CC3E526D46784D5DDAB3".to_owned(),
        )
    }

    fn verified_file(&self, name: &str) -> VerifiedWindivertFile {
        let path = self.package.join(name);
        let (sha256, size) = sha256_file_hex(&path).expect("synthetic file digest");
        VerifiedWindivertFile::new(name.to_owned(), path, sha256, size)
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
                verified.package_sha256 = Some("0".repeat(64));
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
        std::fs::remove_file(fixture.package.join(missing)).expect("document is removed");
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
    assert_eq!(record.package_kind, "directory");
    assert!(record.package_sha256.is_none());
    assert_eq!(record.files.len(), 5);
    for (name, bytes) in PACKAGE_FILES {
        let entry = record
            .files
            .iter()
            .find(|file| file.name == name)
            .unwrap_or_else(|| panic!("{name} is recorded"));
        assert_eq!(entry.size, bytes.len() as u64);
        let (expected, _) = sha256_file_hex(&fixture.install_file(name)).expect("digest");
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
        uninstall_windivert(&fixture.install_root, &fixture.data_root).expect("uninstall succeeds");

    assert_eq!(report.removed.len(), 5);
    assert_eq!(report.preserved, vec!["Foreign.dll".to_owned()]);
    assert_eq!(
        std::fs::read(fixture.install_dir().join("Foreign.dll")).expect("foreign DLL survives"),
        b"foreign DLL"
    );
    assert!(!fixture.record_path().exists(), "the record is removed");
    for (name, _) in PACKAGE_FILES {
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
        uninstall_windivert(&fixture.install_root, &fixture.data_root).expect("uninstall succeeds");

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
