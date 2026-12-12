//! Task 16 dry run: test-only signing, a local mock transport and the
//! verifier accept/reject matrix.
//!
//! Everything here exists only in unit-test builds. The signer itself is behind
//! the dev-only "test-signer" feature of adpi-win, which is requested only by
//! this crate dev-dependencies, so a release build cannot reach it. The mock
//! transport is an in-process route table: no socket, no DNS and no TLS is
//! created, and the production WinHTTP transport is never constructed.
//!
//! The matrix proves the prepared pipeline end to end without enabling
//! updates: a valid signature installs, while a wrong key, a pinned key that
//! did not sign the manifest, a tampered manifest, a tampered asset, a
//! replayed older version and an oversized response are all refused.
//! Production stays fail-closed: PINNED_RELEASE_PUBLIC_KEY is None, update
//! dispatch is unwired and the CLI reports update_unavailable before any I/O.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_service::update::{
    sha256, FailClosedTrust, HttpRequest, HttpResponse, ReleaseMetadata, ReleaseTransport,
    ReleaseVersion, SelfTestProbe, UpdateError, UpdateStatus, LATEST_STABLE_RELEASE_URL,
};
use adpi_service::FakeControl;
use adpi_win::update_support::test_signer::{TestP256Key, TEST_ONLY_MARKER};
use serde_json::{json, Value};

use super::{
    run_update, P256AttestationTrust, UpdateOptions, DEFAULT_STAGING_DIR_NAME,
    PINNED_RELEASE_PUBLIC_KEY,
};

const DRYRUN_VERSION: &str = "0.2.0";
const INSTALLED_VERSION: &str = "0.1.0";
const PREDICATE_TYPE: &str = "https://github.com/RomaFka28/AdaptiveDPI/release-attestation/v1";
const MANIFEST_LIMIT: usize = 256 * 1024;
const ASSET_LIMIT: usize = 32 * 1024 * 1024;

const SERVICE_TOML: &str = "version = 1\n";
const DOMAINS_TOML: &str = "version = 1\n\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
const STRATEGIES_TOML: &str = "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\nsplit_offset = 1\n";

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Temporary install root that removes itself.
struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "adpi-task16-dryrun-{tag}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn asset_url(version: &str, name: &str) -> String {
    format!("https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{version}/{name}")
}

fn manifest_url(version: &str) -> String {
    asset_url(version, "release.json")
}

fn release_files() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("adpi-cli.exe", &b"dryrun-cli-exe"[..]),
        ("adpi-service.exe", &b"dryrun-service-exe"[..]),
        ("service.toml", SERVICE_TOML.as_bytes()),
        ("domains.toml", DOMAINS_TOML.as_bytes()),
        ("strategies.toml", STRATEGIES_TOML.as_bytes()),
    ]
}

/// A release manifest whose attestation was signed by a test CNG key.
struct SignedRelease {
    version: String,
    manifest: Value,
    files: Vec<(&'static str, &'static [u8])>,
}

impl SignedRelease {
    fn signed(version: &str, key: &TestP256Key) -> Self {
        let files = release_files();
        let mut checksums = serde_json::Map::new();
        let mut assets = Vec::new();
        let mut subjects = Vec::new();
        for (name, body) in &files {
            let digest = sha256(body).to_string();
            checksums.insert((*name).to_owned(), json!(digest));
            assets.push(json!({
                "name": name,
                "url": asset_url(version, name),
                "size": body.len(),
            }));
            subjects.push(json!({ "name": name, "sha256": digest }));
        }
        let unsigned = json!({
            "version": version,
            "channel": "stable",
            "assets": assets,
            "checksums": Value::Object(checksums),
            "attestation": {
                "predicate_type": PREDICATE_TYPE,
                "subjects": subjects,
                "signature": "",
            },
        });
        let metadata = ReleaseMetadata::from_json(unsigned.to_string().as_bytes())
            .expect("an unsigned manifest must parse so its statement can be signed");
        let statement = metadata.attestation_statement();
        let signature = key
            .sign_hex(&statement.canonical_bytes())
            .expect("the test CNG key must sign the canonical statement");
        let mut manifest = unsigned;
        manifest["attestation"]["signature"] = json!(signature);
        Self {
            version: version.to_owned(),
            manifest,
            files,
        }
    }

    fn manifest_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&self.manifest).expect("manifest serializes")
    }

    /// Binds a replacement asset to the manifest without the release key.
    ///
    /// Checksums, subject digests and sizes are updated consistently, so only
    /// the detached signature can reveal the substitution.
    fn swap_asset_without_signing(&mut self, name: &str, replacement: &'static [u8]) {
        let digest = sha256(replacement).to_string();
        self.manifest["checksums"][name] = json!(digest);
        for subject in self.manifest["attestation"]["subjects"]
            .as_array_mut()
            .expect("subjects array")
        {
            if subject["name"] == name {
                subject["sha256"] = json!(digest);
            }
        }
        for asset in self.manifest["assets"]
            .as_array_mut()
            .expect("assets array")
        {
            if asset["name"] == name {
                asset["size"] = json!(replacement.len());
            }
        }
        for (file, body) in &mut self.files {
            if *file == name {
                *body = replacement;
            }
        }
    }

    /// Rewrites the version in the manifest, which the signature covers.
    fn rewrite_version_without_signing(&mut self, version: &str) {
        self.manifest["version"] = json!(version);
        self.version = version.to_owned();
    }

    fn routes(&self) -> BTreeMap<String, Vec<u8>> {
        let manifest = self.manifest_bytes();
        let mut index_assets = vec![json!({
            "name": "release.json",
            "browser_download_url": manifest_url(&self.version),
            "size": manifest.len(),
        })];
        let mut routes = BTreeMap::new();
        for asset in self.manifest["assets"].as_array().expect("assets array") {
            index_assets.push(json!({
                "name": asset["name"],
                "browser_download_url": asset["url"],
                "size": asset["size"],
            }));
            let name = asset["name"].as_str().expect("asset name");
            routes.insert(
                asset["url"].as_str().expect("asset url").to_owned(),
                self.files
                    .iter()
                    .find(|(file, _)| *file == name)
                    .expect("file body")
                    .1
                    .to_vec(),
            );
        }
        let index = json!({
            "tag_name": format!("v{}", self.version),
            "draft": false,
            "prerelease": false,
            "assets": index_assets,
        })
        .to_string();
        routes.insert(LATEST_STABLE_RELEASE_URL.to_owned(), index.into_bytes());
        routes.insert(manifest_url(&self.version), manifest);
        routes
    }
}

/// In-process release transport. It records requests and owns no socket.
struct MockTransport {
    routes: BTreeMap<String, Vec<u8>>,
    requests: Rc<RefCell<Vec<String>>>,
}

impl MockTransport {
    fn new(routes: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            routes,
            requests: Rc::new(RefCell::new(Vec::new())),
        }
    }
}

impl ReleaseTransport for MockTransport {
    fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
        self.requests.borrow_mut().push(request.url.clone());
        self.routes
            .get(&request.url)
            .cloned()
            .map(HttpResponse::ok)
            .ok_or_else(|| {
                UpdateError::Transport(format!("mock transport has no route for {}", request.url))
            })
    }
}

struct ReadyProbe;

impl SelfTestProbe for ReadyProbe {
    fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        Ok(())
    }
}

fn options(root: &Path, check: bool) -> UpdateOptions {
    UpdateOptions {
        check,
        install_root: root.to_path_buf(),
        staging_dir: root.join(DEFAULT_STAGING_DIR_NAME),
        data_root: None,
    }
}

fn seed_installed(root: &Path, version: &str, service_exe: &[u8]) {
    fs::write(root.join("adpi-service.exe"), service_exe).unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": version, "channel": "stable" }).to_string(),
    )
    .unwrap();
}

fn trust_for(key: &TestP256Key) -> P256AttestationTrust {
    P256AttestationTrust::with_public_key(key.public_key_hex())
}

/// Runs one update and returns the error, failing the test on success.
fn run_err(
    root: &Path,
    check: bool,
    routes: BTreeMap<String, Vec<u8>>,
    trust: &dyn adpi_service::update::AttestationTrust,
) -> UpdateError {
    run_update(
        &options(root, check),
        MockTransport::new(routes),
        trust,
        FakeControl::new(),
        ReadyProbe,
    )
    .expect_err("the release must be refused")
}

#[test]
fn a_test_key_signature_is_accepted_by_the_cng_verifier() {
    let key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &key);
    let metadata = ReleaseMetadata::from_json(&release.manifest_bytes()).unwrap();

    assert_eq!(
        metadata.attestation.signature.len(),
        128,
        "a raw R || S signature is 128 hex characters"
    );
    metadata
        .verify_attestation(&trust_for(&key))
        .expect("the CNG verifier must accept its own key");
}

#[test]
fn a_validly_signed_release_installs_end_to_end_through_the_mock_transport() {
    let root = TempRoot::new("install");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &key);
    let transport = MockTransport::new(release.routes());
    let requests = Rc::clone(&transport.requests);

    let outcome = run_update(
        &options(root.path(), false),
        transport,
        &trust_for(&key),
        FakeControl::new(),
        ReadyProbe,
    )
    .unwrap();

    let report = outcome.report.expect("installed update report");
    assert_eq!(report.status, UpdateStatus::Installed);
    assert_eq!(report.installed_version, ReleaseVersion::new(0, 2, 0));
    assert_eq!(
        fs::read(root.path().join("adpi-service.exe")).unwrap(),
        b"dryrun-service-exe"
    );
    assert_eq!(
        fs::read_to_string(root.path().join("strategies.toml")).unwrap(),
        STRATEGIES_TOML
    );

    let requests = requests.borrow();
    assert!(!requests.is_empty(), "the mock transport must be exercised");
    for url in requests.iter() {
        assert!(
            url.starts_with("https://github.com/RomaFka28/AdaptiveDPI/releases/download/")
                || url == LATEST_STABLE_RELEASE_URL,
            "unexpected release URL {url}"
        );
    }
}

#[test]
fn check_only_accepts_a_validly_signed_manifest() {
    let root = TempRoot::new("check");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &key);

    let outcome = run_update(
        &options(root.path(), true),
        MockTransport::new(release.routes()),
        &trust_for(&key),
        FakeControl::new(),
        ReadyProbe,
    )
    .unwrap();

    assert!(outcome.check_only);
    assert_eq!(outcome.available, ReleaseVersion::new(0, 2, 0));
    assert!(outcome.report.is_none());
    // A check must not rewrite the installed state or the payload.
    let state = fs::read_to_string(root.path().join("install.json")).unwrap();
    assert!(state.contains(INSTALLED_VERSION), "{state}");
    assert_eq!(
        fs::read(root.path().join("adpi-service.exe")).unwrap(),
        b"old-service"
    );
}

#[test]
fn a_manifest_signed_by_a_key_that_is_not_pinned_is_rejected() {
    let root = TempRoot::new("wrong-signer");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let release_key = TestP256Key::generate().unwrap();
    let attacker_key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &attacker_key);

    let error = run_err(
        root.path(),
        true,
        release.routes(),
        &trust_for(&release_key),
    );

    assert!(
        matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
        "unexpected error: {error}"
    );
}

#[test]
fn a_pinned_key_that_did_not_sign_the_manifest_is_rejected() {
    let root = TempRoot::new("pinned-other-key");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    // The contract has no thumbprint field: the trust anchor is a single
    // pinned P-256 point, so this case pins a key other than the signer's.
    let release_key = TestP256Key::generate().unwrap();
    let unrelated_key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &release_key);

    assert_ne!(
        release_key.public_key_hex(),
        unrelated_key.public_key_hex(),
        "two generated keys must not share a point"
    );
    let error = run_err(
        root.path(),
        true,
        release.routes(),
        &trust_for(&unrelated_key),
    );

    assert!(
        matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
        "unexpected error: {error}"
    );
}

#[test]
fn a_manifest_tampered_after_signing_is_rejected() {
    let root = TempRoot::new("tampered-manifest");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let key = TestP256Key::generate().unwrap();
    let mut release = SignedRelease::signed(DRYRUN_VERSION, &key);
    release.swap_asset_without_signing("adpi-service.exe", &b"attacker-service"[..]);

    let error = run_err(root.path(), true, release.routes(), &trust_for(&key));

    assert!(
        matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
        "a manifest no longer covered by its signature must be refused: {error}"
    );
}

#[test]
fn a_manifest_with_a_rewritten_version_is_rejected() {
    let root = TempRoot::new("rewritten-version");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let key = TestP256Key::generate().unwrap();
    let mut release = SignedRelease::signed(DRYRUN_VERSION, &key);
    release.rewrite_version_without_signing("0.3.0");

    let error = run_err(root.path(), true, release.routes(), &trust_for(&key));

    // The index tag and the manifest version agree, so the version mismatch
    // guard passes and only the signature can refuse the rewritten release.
    assert!(
        matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
        "unexpected error: {error}"
    );
}

#[test]
fn a_tampered_asset_is_rejected_by_its_checksum() {
    let root = TempRoot::new("tampered-asset");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &key);
    let mut routes = release.routes();
    routes.insert(
        asset_url(DRYRUN_VERSION, "adpi-service.exe"),
        b"dryrun-service-EVL".to_vec(),
    );

    let error = run_err(root.path(), false, routes, &trust_for(&key));

    assert!(
        matches!(&error, UpdateError::ChecksumMismatch { name, .. } if name == "adpi-service.exe"),
        "unexpected error: {error}"
    );
    let state = fs::read_to_string(root.path().join("install.json")).unwrap();
    assert!(
        state.contains(INSTALLED_VERSION),
        "a refused release must not be installed: {state}"
    );
}

#[test]
fn a_replayed_older_release_is_refused_as_a_downgrade() {
    let root = TempRoot::new("replay-older");
    seed_installed(root.path(), DRYRUN_VERSION, b"current-service");
    let key = TestP256Key::generate().unwrap();
    // A genuinely signed, older release: the signature is valid, so only the
    // monotonic version rule can stop the replay.
    let replayed = SignedRelease::signed("0.1.0", &key);

    let error = run_err(root.path(), false, replayed.routes(), &trust_for(&key));

    assert!(
        matches!(
            &error,
            UpdateError::Downgrade { current, target }
                if *current == ReleaseVersion::new(0, 2, 0)
                    && *target == ReleaseVersion::new(0, 1, 0)
        ),
        "unexpected error: {error}"
    );
    assert_eq!(
        fs::read(root.path().join("adpi-service.exe")).unwrap(),
        b"current-service"
    );
}

#[test]
fn replaying_the_installed_version_is_an_idempotent_no_op() {
    let root = TempRoot::new("replay-same");
    seed_installed(root.path(), DRYRUN_VERSION, b"current-service");
    let key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &key);

    let outcome = run_update(
        &options(root.path(), false),
        MockTransport::new(release.routes()),
        &trust_for(&key),
        FakeControl::new(),
        ReadyProbe,
    )
    .unwrap();

    let report = outcome.report.expect("up-to-date report");
    assert_eq!(report.status, UpdateStatus::UpToDate);
    assert_eq!(
        fs::read(root.path().join("adpi-service.exe")).unwrap(),
        b"current-service",
        "a replayed identical release must not rewrite installed files"
    );
}

#[test]
fn an_oversized_manifest_response_is_rejected() {
    let root = TempRoot::new("oversized-manifest");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let key = TestP256Key::generate().unwrap();
    let mut routes = BTreeMap::new();
    routes.insert(
        LATEST_STABLE_RELEASE_URL.to_owned(),
        vec![b'x'; MANIFEST_LIMIT + 1],
    );

    let error = run_err(root.path(), true, routes, &trust_for(&key));

    assert!(
        matches!(
            &error,
            UpdateError::ResponseTooLarge { limit, .. } if *limit == MANIFEST_LIMIT
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn an_oversized_asset_response_is_rejected() {
    let root = TempRoot::new("oversized-asset");
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &key);
    let mut routes = release.routes();
    routes.insert(
        asset_url(DRYRUN_VERSION, "adpi-service.exe"),
        vec![b'x'; ASSET_LIMIT + 1],
    );

    let error = run_err(root.path(), false, routes, &trust_for(&key));

    assert!(
        matches!(
            &error,
            UpdateError::ResponseTooLarge { limit, .. } if *limit == ASSET_LIMIT
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn production_refuses_a_release_signed_with_a_test_key() {
    let root = TempRoot::new("fail-closed");
    let key = TestP256Key::generate().unwrap();
    let release = SignedRelease::signed(DRYRUN_VERSION, &key);

    assert!(
        PINNED_RELEASE_PUBLIC_KEY.is_some(),
        "the owner key must be pinned in this build"
    );
    let metadata = ReleaseMetadata::from_json(&release.manifest_bytes()).unwrap();
    let error = metadata
        .verify_attestation(&P256AttestationTrust::production().expect("production trust"))
        .expect_err("a test key must not satisfy the pinned release key");
    assert!(
        matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
        "unexpected error: {error}"
    );

    // Even a perfectly signed release is refused by the production default.
    seed_installed(root.path(), INSTALLED_VERSION, b"old-service");
    let error = run_err(root.path(), true, release.routes(), &FailClosedTrust);
    assert!(
        matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
        "unexpected error: {error}"
    );
}

#[test]
fn the_test_signer_is_reachable_only_through_dev_dependencies() {
    let cli_manifest =
        fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let win_manifest = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../adpi-win/Cargo.toml"
    ))
    .unwrap();

    assert!(
        win_manifest.contains("test-signer = []"),
        "adpi-win must declare the dev-only test-signer feature"
    );
    assert!(
        win_manifest
            .split("[features]")
            .nth(1)
            .is_some_and(|section| section.contains("test-signer = []")),
        "test-signer must stay opt-in, never a default feature"
    );

    let (production, rest) = cli_manifest
        .split_once("[dev-dependencies]")
        .expect("adpi-cli must have a dev-dependency section");
    let production_deps = production
        .split_once("[dependencies]")
        .expect("adpi-cli must have a dependency section")
        .1;
    assert!(
        production_deps.contains("adpi-win"),
        "adpi-win stays a production dependency"
    );
    assert!(
        !production_deps.contains("test-signer"),
        "a production dependency must never enable the test signer"
    );
    assert!(
        rest.split_once("[lints]")
            .map(|(dev, _)| dev)
            .unwrap_or(rest)
            .contains("features = [\"test-signer\"]"),
        "only dev-dependencies may enable the test signer"
    );
}

#[test]
fn the_dev_signer_marker_is_present_in_this_test_binary() {
    // The release scan looks for this exact marker; finding it here proves the
    // scan is meaningful and that absence in a release binary is not an
    // artefact of the search method.
    let exe = std::env::current_exe().expect("current test executable");
    let bytes = fs::read(exe).expect("the test executable is readable");
    assert!(
        bytes
            .windows(TEST_ONLY_MARKER.len())
            .any(|window| window == TEST_ONLY_MARKER.as_bytes()),
        "the dev-only signer marker must be embedded in a test build"
    );
}
