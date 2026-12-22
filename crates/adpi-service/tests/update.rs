//! Тесты release client, staged verify и идемпотентности автообновления.
//!
//! Тесты работают только с fake transport и временными каталогами: сеть и
//! реальная установка не затрагиваются.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_config::{
    ConfigStore, DomainsFile, FileConfigStore, SystemClock, ACTIVE_FILE_NAME, DOMAINS_FILE,
    SERVICE_FILE, STRATEGIES_FILE,
};
use adpi_service::update::{
    apply_update, classify_asset, sha256, validate_release_transport_url, AssetKind,
    AttestationStatement, AttestationTrust, FailClosedTrust, HttpRequest, HttpResponse,
    InstallFault, InstallRoot, ReleaseClient, ReleaseTransport, ReleaseVersion, UpdateError,
    UpdateHost, UpdatePlan, UpdateStatus,
};
use serde_json::{json, Value};

const INDEX_URL: &str = "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/latest";
const STRATEGIES_V1: &[u8] =
    b"version = 1\n\n[[strategies]]\nid = \"fake_tls\"\nenabled = true\nrisk = \"low\"\ncost = 2\n";

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("adpi-update-{tag}-{}-{id}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

fn is_empty_dir(path: &std::path::Path) -> bool {
    match fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_none(),
        Err(_) => true,
    }
}

fn asset_url(version: &str, name: &str) -> String {
    format!("https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{version}/{name}")
}

fn manifest_url(version: &str) -> String {
    asset_url(version, "release.json")
}

/// Fake transport: только заранее заданные ответы, сеть не используется.
struct FakeTransport {
    routes: BTreeMap<String, HttpResponse>,
    requests: Vec<String>,
}

impl FakeTransport {
    fn new() -> Self {
        Self {
            routes: BTreeMap::new(),
            requests: Vec::new(),
        }
    }

    fn route(mut self, url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        self.routes
            .insert(url.into(), HttpResponse::ok(body.into()));
        self
    }

    /// Routes a response with an explicit status instead of 200 OK.
    fn route_status(
        mut self,
        url: impl Into<String>,
        status: u16,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        self.routes.insert(
            url.into(),
            HttpResponse {
                status,
                body: body.into(),
            },
        );
        self
    }

    fn downloaded(&self) -> Vec<&str> {
        self.requests
            .iter()
            .map(String::as_str)
            .filter(|url| *url != INDEX_URL && !url.ends_with("release.json"))
            .collect()
    }
}

impl ReleaseTransport for FakeTransport {
    fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
        self.requests.push(request.url.clone());
        self.routes
            .get(&request.url)
            .cloned()
            .ok_or_else(|| UpdateError::Transport(format!("no fake route for {}", request.url)))
    }
}

struct Fixture {
    index: String,
    manifest: String,
    files: Vec<(String, Vec<u8>)>,
}

fn fixture(version: &str, channel: &str, files: &[(&str, &[u8])]) -> Fixture {
    let files: Vec<(String, Vec<u8>)> = files
        .iter()
        .map(|(name, body)| ((*name).to_owned(), body.to_vec()))
        .collect();
    let checksums: BTreeMap<&str, String> = files
        .iter()
        .map(|(name, body)| (name.as_str(), sha256(body).to_string()))
        .collect();
    let subjects: Vec<Value> = files
        .iter()
        .map(|(name, body)| json!({ "name": name, "sha256": sha256(body).to_string() }))
        .collect();
    let assets: Vec<Value> = files
        .iter()
        .map(|(name, body)| {
            json!({ "name": name, "url": asset_url(version, name), "size": body.len() })
        })
        .collect();

    let manifest = json!({
        "version": version,
        "channel": channel,
        "assets": assets,
        "checksums": checksums,
        "attestation": {
            "predicate_type": "https://slsa.dev/provenance/v1",
            "subjects": subjects,
            "signature": "test-signature"
        }
    })
    .to_string();

    let mut index_assets = vec![json!({
        "name": "release.json",
        "browser_download_url": manifest_url(version),
        "size": manifest.len()
    })];
    for (name, body) in &files {
        index_assets.push(json!({
            "name": name,
            "browser_download_url": asset_url(version, name),
            "size": body.len()
        }));
    }
    let index = json!({
        "tag_name": format!("v{version}"),
        "draft": false,
        "prerelease": false,
        "assets": index_assets
    })
    .to_string();

    Fixture {
        index,
        manifest,
        files,
    }
}

/// Возвращает первую ошибку: metadata уже отвергнута или stage отверг её.
fn metadata_or_stage_error(
    client: &mut ReleaseClient<FakeTransport>,
    staging: &std::path::Path,
) -> UpdateError {
    match client.latest_stable() {
        Ok(metadata) => client
            .stage(&metadata, staging, &TestTrust::default())
            .unwrap_err(),
        Err(error) => error,
    }
}

fn transport_for(fixture: &Fixture, version: &str) -> FakeTransport {
    let mut transport = FakeTransport::new()
        .route(INDEX_URL, fixture.index.clone())
        .route(manifest_url(version), fixture.manifest.clone());
    for (name, body) in &fixture.files {
        transport = transport.route(asset_url(version, name), body.clone());
    }
    transport
}

#[derive(Default)]
struct TestTrust {
    reject: bool,
    seen: RefCell<Vec<AttestationStatement>>,
}

impl AttestationTrust for TestTrust {
    fn verify(&self, statement: &AttestationStatement, signature: &str) -> Result<(), UpdateError> {
        self.seen.borrow_mut().push(statement.clone());
        if signature.is_empty() {
            return Err(UpdateError::AttestationSignatureRejected {
                reason: "empty detached signature".to_owned(),
            });
        }
        if self.reject {
            return Err(UpdateError::AttestationSignatureRejected {
                reason: "test rejection".to_owned(),
            });
        }
        if statement.subjects.is_empty() {
            return Err(UpdateError::AttestationSignatureRejected {
                reason: "attestation has no subjects".to_owned(),
            });
        }
        Ok(())
    }
}

#[derive(Default)]
struct RecordingHost {
    calls: Vec<&'static str>,
    fail_at: Option<&'static str>,
    fail_once: Option<&'static str>,
}

impl RecordingHost {
    fn record(&mut self, step: &'static str) -> Result<(), UpdateError> {
        self.calls.push(step);
        if self.fail_once == Some(step) {
            self.fail_once = None;
            return Err(UpdateError::Host(format!("injected {step} failure")));
        }
        if self.fail_at == Some(step) {
            return Err(UpdateError::Host(format!("injected {step} failure")));
        }
        Ok(())
    }
}

impl UpdateHost for RecordingHost {
    fn enter_maintenance(&mut self) -> Result<(), UpdateError> {
        self.record("enter_maintenance")
    }

    fn stop_service(&mut self) -> Result<(), UpdateError> {
        self.record("stop")
    }

    fn install_release(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.record("install")
    }

    fn start_service(&mut self) -> Result<(), UpdateError> {
        self.record("start")
    }

    fn self_test(&mut self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        self.record("self_test")
    }

    fn restore_previous(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.record("restore")
    }

    fn leave_maintenance(&mut self) -> Result<(), UpdateError> {
        self.record("leave_maintenance")
    }
}

#[test]
fn valid_release_is_staged_verified_and_planned() {
    let version = "0.2.0";
    let fixture = fixture(
        version,
        "stable",
        &[
            ("adpi-service.exe", b"exe-v2"),
            ("strategies.toml", STRATEGIES_V1),
        ],
    );
    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let metadata = client.latest_stable().unwrap();
    assert_eq!(metadata.version, ReleaseVersion::new(0, 2, 0));

    let staging = temp_dir("valid");
    let trust = TestTrust::default();
    let staged = client.stage(&metadata, &staging, &trust).unwrap();

    assert_eq!(staged.version, ReleaseVersion::new(0, 2, 0));
    assert_eq!(staged.assets.len(), 2);
    let exe = staged.asset("adpi-service.exe").unwrap();
    assert_eq!(fs::read(&exe.path).unwrap(), b"exe-v2");
    assert_eq!(exe.sha256, sha256(b"exe-v2"));
    assert!(staged.directory.join("staged.json").is_file());

    let seen = trust.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].subjects.len(), 2);

    let plan = staged.plan(ReleaseVersion::new(0, 1, 0)).unwrap();
    assert_eq!(plan.current, ReleaseVersion::new(0, 1, 0));
    assert_eq!(plan.target, ReleaseVersion::new(0, 2, 0));
    assert_eq!(plan.staged_path, staged.directory);

    let _ = fs::remove_dir_all(staging);
}

#[test]
fn wrong_checksum_is_rejected_before_any_file_is_written() {
    let version = "0.2.0";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut manifest: Value = serde_json::from_str(&fixture.manifest).unwrap();
    let wrong = "0".repeat(64);
    manifest["checksums"]["adpi-service.exe"] = json!(wrong.clone());
    manifest["attestation"]["subjects"][0]["sha256"] = json!(wrong);
    fixture.manifest = manifest.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let metadata = client.latest_stable().unwrap();
    let staging = temp_dir("checksum");
    let error = client
        .stage(&metadata, &staging, &TestTrust::default())
        .unwrap_err();

    assert!(
        matches!(&error, UpdateError::ChecksumMismatch { name, .. } if name == "adpi-service.exe"),
        "unexpected error: {error}"
    );
    assert!(is_empty_dir(&staging));
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn corrupted_asset_with_wrong_size_is_rejected() {
    let version = "0.2.0";
    let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut transport = transport_for(&fixture, version);
    transport = transport.route(asset_url(version, "adpi-service.exe"), b"exe");

    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable().unwrap();
    let staging = temp_dir("corrupt");
    let error = client
        .stage(&metadata, &staging, &TestTrust::default())
        .unwrap_err();

    assert!(
        matches!(&error, UpdateError::AssetSizeMismatch { name, .. } if name == "adpi-service.exe"),
        "unexpected error: {error}"
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn unsupported_channel_is_rejected() {
    let version = "0.2.0";
    let fixture = fixture(version, "beta", &[("adpi-service.exe", b"exe-v2")]);
    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let error = client.latest_stable().unwrap_err();

    assert!(
        matches!(&error, UpdateError::UnsupportedChannel(found) if found == "beta"),
        "unexpected error: {error}"
    );
}

#[test]
fn prerelease_is_not_offered_as_stable() {
    let version = "0.2.0";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut index: Value = serde_json::from_str(&fixture.index).unwrap();
    index["prerelease"] = json!(true);
    fixture.index = index.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let error = client.latest_stable().unwrap_err();
    assert!(
        matches!(&error, UpdateError::NotStable { .. }),
        "unexpected error: {error}"
    );
}

#[test]
fn release_version_must_match_the_git_tag() {
    let version = "0.2.0";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut index: Value = serde_json::from_str(&fixture.index).unwrap();
    index["tag_name"] = json!("v0.3.0");
    fixture.index = index.to_string();
    let mut manifest: Value = serde_json::from_str(&fixture.manifest).unwrap();
    manifest["assets"][0]["url"] = json!(asset_url("0.2.0", "adpi-service.exe"));
    fixture.manifest = manifest.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let error = client.latest_stable().unwrap_err();
    assert!(
        matches!(&error, UpdateError::VersionMismatch { .. }),
        "unexpected error: {error}"
    );
}

#[test]
fn driver_and_foreign_asset_names_are_rejected() {
    for name in [
        "WinDivert64.sys",
        "WinDivert.dll",
        "windivert.sys",
        "evil.exe",
        "../adpi-service.exe",
        "nested/adpi-service.exe",
        "adpi-service.dll",
        "strategies.dll",
    ] {
        let error = classify_asset(name).unwrap_err();
        assert!(
            matches!(&error, UpdateError::ForbiddenAsset { .. }),
            "{name} was not rejected: {error}"
        );
    }

    // The exact verifier script name is a support asset; other WinDivert
    // names remain installer-only.
    assert_eq!(
        classify_asset("verify-windivert-package.ps1").unwrap(),
        AssetKind::VerifierScript
    );
    assert_eq!(
        classify_asset("adpi-service.exe").unwrap(),
        AssetKind::ServiceExecutable
    );
    assert_eq!(
        classify_asset("adpi-cli.exe").unwrap(),
        AssetKind::CliExecutable
    );
    assert_eq!(
        classify_asset("strategies.toml").unwrap(),
        AssetKind::Strategies
    );
    assert_eq!(
        classify_asset("service.toml").unwrap(),
        AssetKind::ServiceConfig
    );
    assert_eq!(classify_asset("domains.toml").unwrap(), AssetKind::Domains);
}

#[test]
fn release_with_driver_asset_is_rejected_before_download() {
    let version = "0.2.0";
    let fixture = fixture(
        version,
        "stable",
        &[
            ("adpi-service.exe", b"exe-v2"),
            ("WinDivert64.sys", b"driver"),
        ],
    );
    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let staging = temp_dir("driver");
    let error = metadata_or_stage_error(&mut client, &staging);

    assert!(
        matches!(&error, UpdateError::ForbiddenAsset { name, .. } if name == "WinDivert64.sys"),
        "unexpected error: {error}"
    );
    assert!(client.transport().downloaded().is_empty());
    assert!(is_empty_dir(&staging));
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn attestation_not_bound_to_checksum_is_rejected() {
    let version = "0.2.0";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut manifest: Value = serde_json::from_str(&fixture.manifest).unwrap();
    manifest["attestation"]["subjects"][0]["sha256"] = json!("a".repeat(64));
    fixture.manifest = manifest.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let staging = temp_dir("attestation");
    let error = metadata_or_stage_error(&mut client, &staging);

    assert!(
        matches!(&error, UpdateError::AttestationMismatch { .. }),
        "unexpected error: {error}"
    );
    assert!(client.transport().downloaded().is_empty());
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn unverifiable_signature_fails_closed_before_download() {
    let version = "0.2.0";
    let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let metadata = client.latest_stable().unwrap();
    let staging = temp_dir("fail-closed");
    let error = client
        .stage(&metadata, &staging, &FailClosedTrust)
        .unwrap_err();

    assert!(
        matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
        "unexpected error: {error}"
    );
    assert!(client.transport().downloaded().is_empty());
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn invalid_strategies_schema_is_rejected() {
    let version = "0.2.0";
    let fixture = fixture(
        version,
        "stable",
        &[("strategies.toml", &b"version = 2\n"[..])],
    );
    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let metadata = client.latest_stable().unwrap();
    let staging = temp_dir("schema");
    let error = client
        .stage(&metadata, &staging, &TestTrust::default())
        .unwrap_err();

    assert!(
        matches!(&error, UpdateError::InvalidConfig(_)),
        "unexpected error: {error}"
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn asset_url_outside_github_is_rejected() {
    let version = "0.2.0";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut manifest: Value = serde_json::from_str(&fixture.manifest).unwrap();
    manifest["assets"][0]["url"] = json!("https://evil.example/adpi-service.exe");
    fixture.manifest = manifest.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let error = client.latest_stable().unwrap_err();
    assert!(
        matches!(&error, UpdateError::AssetUrlRejected { .. }),
        "unexpected error: {error}"
    );
}

#[test]
fn non_success_manifest_statuses_fail_closed_without_staging() {
    for status in [301u16, 302, 404, 500] {
        let version = "0.2.0";
        let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
        let transport = FakeTransport::new()
            .route(INDEX_URL, fixture.index.clone())
            .route_status(
                manifest_url(version),
                status,
                b"<html>not a manifest</html>",
            );
        let staging = temp_dir(&format!("manifest-status-{status}"));
        let mut client = ReleaseClient::new(transport);

        let error = client.latest_stable().unwrap_err();

        assert!(
            matches!(&error, UpdateError::HttpStatus { status: seen, .. } if *seen == status),
            "unexpected error for {status}: {error}"
        );
        assert!(
            client.transport().downloaded().is_empty(),
            "no asset may be requested after HTTP {status}"
        );
        assert!(is_empty_dir(&staging), "nothing may be staged");
        let _ = fs::remove_dir_all(staging);
    }
}

#[test]
fn redirect_for_an_asset_is_not_followed_by_the_release_client() {
    for status in [301u16, 302, 307] {
        let version = "0.2.0";
        let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
        let asset = asset_url(version, "adpi-service.exe");
        let transport = transport_for(&fixture, version).route_status(
            &asset,
            status,
            b"https://objects.githubusercontent.com/x",
        );
        let staging = temp_dir(&format!("asset-status-{status}"));
        let mut client = ReleaseClient::new(transport);

        let error = metadata_or_stage_error(&mut client, &staging);

        assert!(
            matches!(&error, UpdateError::HttpStatus { status: seen, .. } if *seen == status),
            "unexpected error for {status}: {error}"
        );
        assert_eq!(
            client.transport().downloaded(),
            vec![asset.as_str()],
            "the release client must not follow a transport redirect"
        );
        assert!(is_empty_dir(&staging), "nothing may be staged");
        let _ = fs::remove_dir_all(staging);
    }
}

#[test]
fn oversized_manifest_is_rejected_without_staging() {
    let version = "0.2.0";
    let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let oversized = vec![b' '; 256 * 1024 + 1];
    let transport = FakeTransport::new()
        .route(INDEX_URL, fixture.index.clone())
        .route(manifest_url(version), oversized);
    let staging = temp_dir("manifest-oversized");
    let mut client = ReleaseClient::new(transport);

    let error = client.latest_stable().unwrap_err();

    assert!(
        matches!(&error, UpdateError::ResponseTooLarge { limit, .. } if *limit == 256 * 1024),
        "unexpected error: {error}"
    );
    assert!(client.transport().downloaded().is_empty());
    assert!(is_empty_dir(&staging));
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn oversized_asset_body_is_rejected_without_staging() {
    let version = "0.2.0";
    let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let asset = asset_url(version, "adpi-service.exe");
    let transport =
        transport_for(&fixture, version).route(&asset, vec![b'x'; 32 * 1024 * 1024 + 1]);
    let staging = temp_dir("asset-oversized");
    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable().unwrap();

    let error = client
        .stage(&metadata, &staging, &TestTrust::default())
        .unwrap_err();

    assert!(
        matches!(&error, UpdateError::ResponseTooLarge { limit, .. } if *limit == 32 * 1024 * 1024),
        "unexpected error: {error}"
    );
    assert!(is_empty_dir(&staging), "nothing may be staged");
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn repeated_run_is_idempotent() {
    let mut host = RecordingHost::default();
    let staging = temp_dir("idempotent");
    let plan = UpdatePlan::new(
        ReleaseVersion::new(0, 2, 0),
        ReleaseVersion::new(0, 2, 0),
        staging.clone(),
    )
    .unwrap();

    let report = apply_update(&mut host, &plan).unwrap();
    assert_eq!(report.status, UpdateStatus::UpToDate);
    assert_eq!(report.previous_version, ReleaseVersion::new(0, 2, 0));
    assert_eq!(report.installed_version, ReleaseVersion::new(0, 2, 0));
    assert!(
        host.calls.is_empty(),
        "unexpected host calls: {:?}",
        host.calls
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn successful_update_commits_after_self_test() {
    let mut host = RecordingHost::default();
    let staging = temp_dir("commit");
    let plan = UpdatePlan::new(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        staging.clone(),
    )
    .unwrap();

    let report = apply_update(&mut host, &plan).unwrap();
    assert_eq!(report.status, UpdateStatus::Installed);
    assert_eq!(report.installed_version, ReleaseVersion::new(0, 2, 0));
    assert_eq!(
        host.calls,
        vec![
            "enter_maintenance",
            "stop",
            "install",
            "start",
            "self_test",
            "leave_maintenance"
        ]
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn downgrade_plan_is_rejected() {
    let staging = temp_dir("downgrade");
    let error = UpdatePlan::new(
        ReleaseVersion::new(0, 2, 0),
        ReleaseVersion::new(0, 1, 0),
        staging.clone(),
    )
    .unwrap_err();
    assert!(
        matches!(&error, UpdateError::Downgrade { .. }),
        "unexpected error: {error}"
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn staged_manifest_cannot_replace_verified_digests() {
    let version = "0.2.0";
    let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let metadata = client.latest_stable().unwrap();
    let staging = temp_dir("staged-tamper");
    let staged = client
        .stage(&metadata, &staging, &TestTrust::default())
        .unwrap();
    let plan = staged.plan(ReleaseVersion::new(0, 1, 0)).unwrap();

    // Локальный атакующий переписывает payload и untrusted staged.json.
    let evil = b"evil-exe";
    fs::write(staged.directory.join("adpi-service.exe"), evil).unwrap();
    fs::write(
        staged.directory.join("staged.json"),
        json!({
            "version": "0.2.0",
            "channel": "stable",
            "assets": [{ "name": "adpi-service.exe", "sha256": sha256(evil).to_string() }]
        })
        .to_string(),
    )
    .unwrap();

    let root = temp_dir("staged-tamper-root");
    fs::write(root.join("adpi-service.exe"), b"old-exe").unwrap();
    let mut installer = InstallRoot::new(&root);
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::ChecksumMismatch { name, .. } if name == "adpi-service.exe"),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn plan_without_verified_digests_fails_closed() {
    let staging = temp_dir("no-digests");
    fs::write(staging.join("adpi-service.exe"), b"exe").unwrap();
    let root = temp_dir("no-digests-root");
    let plan = UpdatePlan::new(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        staging.clone(),
    )
    .unwrap();

    let mut installer = InstallRoot::new(&root);
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::VerifiedDigestsMissing),
        "unexpected error: {error}"
    );
    assert!(!root.join("adpi-service.exe").exists());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn release_asset_api_route_is_accepted_for_the_pinned_repository_only() {
    assert!(validate_release_transport_url(
        "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/841140850"
    )
    .is_ok());
    for url in [
        "https://api.github.com/repos/evil/AdaptiveDPI/releases/assets/841140850",
        "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/abc",
        "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/",
        "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases",
    ] {
        assert!(
            validate_release_transport_url(url).is_err(),
            "expected {url} to be refused"
        );
    }
}

#[test]
fn index_api_route_replaces_the_browser_download_url() {
    let version = "0.2.0";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let manifest_api =
        "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/841140849";
    let asset_api = "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/841140850";
    let mut index: Value = serde_json::from_str(&fixture.index).unwrap();
    index["assets"][0]["url"] = json!(manifest_api);
    index["assets"][1]["url"] = json!(asset_api);
    fixture.index = index.to_string();

    let transport = transport_for(&fixture, version)
        .route(manifest_api, fixture.manifest.clone())
        .route(asset_api, b"exe-v2".to_vec());
    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable().unwrap();

    assert_eq!(
        metadata.asset("adpi-service.exe").unwrap().url,
        asset_api,
        "the API route replaces the browser download URL"
    );
    assert!(
        client
            .transport()
            .requests
            .contains(&manifest_api.to_owned()),
        "the manifest is fetched from the API route: {:?}",
        client.transport().requests
    );
}

#[test]
fn a_foreign_index_asset_route_is_rejected() {
    let version = "0.2.0";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let evil = "https://api.github.com/repos/evil/AdaptiveDPI/releases/assets/1";
    let mut index: Value = serde_json::from_str(&fixture.index).unwrap();
    index["assets"][1]["url"] = json!(evil);
    fixture.index = index.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let error = client.latest_stable().unwrap_err();

    assert!(
        matches!(&error, UpdateError::AssetUrlRejected { .. }),
        "an index route outside the pinned repository must be refused: {error}"
    );
}

#[test]
fn foreign_asset_url_is_rejected_before_download() {
    let version = "0.2.0";
    let evil = "https://evil.example/adpi-service.exe";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut manifest: Value = serde_json::from_str(&fixture.manifest).unwrap();
    manifest["assets"][0]["url"] = json!(evil);
    fixture.manifest = manifest.to_string();
    let mut index: Value = serde_json::from_str(&fixture.index).unwrap();
    index["assets"][1]["browser_download_url"] = json!(evil);
    fixture.index = index.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let error = client.latest_stable().unwrap_err();

    assert!(
        matches!(&error, UpdateError::AssetUrlRejected { .. }),
        "unexpected error: {error}"
    );
    assert!(
        client.transport().downloaded().is_empty(),
        "asset bytes must not be requested: {:?}",
        client.transport().requests
    );
}

#[test]
fn asset_url_outside_the_pinned_repository_is_rejected() {
    let version = "0.2.0";
    let foreign = format!(
        "https://github.com/evil/AdaptiveDPI/releases/download/v{version}/adpi-service.exe"
    );
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut manifest: Value = serde_json::from_str(&fixture.manifest).unwrap();
    manifest["assets"][0]["url"] = json!(foreign);
    fixture.manifest = manifest.to_string();
    let mut index: Value = serde_json::from_str(&fixture.index).unwrap();
    index["assets"][1]["browser_download_url"] = json!(foreign);
    fixture.index = index.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let error = client.latest_stable().unwrap_err();

    assert!(
        matches!(&error, UpdateError::AssetUrlRejected { .. }),
        "unexpected error: {error}"
    );
    assert!(client.transport().downloaded().is_empty());
}

#[test]
fn objects_githubusercontent_asset_url_is_accepted() {
    let version = "0.2.0";
    let objects =
        "https://objects.githubusercontent.com/github-production-release-asset/adpi-service.exe";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut manifest: Value = serde_json::from_str(&fixture.manifest).unwrap();
    manifest["assets"][0]["url"] = json!(objects);
    fixture.manifest = manifest.to_string();
    let mut index: Value = serde_json::from_str(&fixture.index).unwrap();
    index["assets"][1]["browser_download_url"] = json!(objects);
    fixture.index = index.to_string();

    let transport = transport_for(&fixture, version).route(objects, b"exe-v2".to_vec());
    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable().unwrap();
    let staging = temp_dir("objects-host");
    let staged = client
        .stage(&metadata, &staging, &TestTrust::default())
        .unwrap();

    assert_eq!(
        staged.asset("adpi-service.exe").unwrap().sha256,
        sha256(b"exe-v2")
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn concurrent_staging_uses_isolated_directories() {
    let version = "0.2.0";
    let staging = temp_dir("staging-race");
    let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);

    let mut first = ReleaseClient::new(transport_for(&fixture, version));
    let first_meta = first.latest_stable().unwrap();
    let first_staged = first
        .stage(&first_meta, &staging, &TestTrust::default())
        .unwrap();

    let mut second = ReleaseClient::new(transport_for(&fixture, version));
    let second_meta = second.latest_stable().unwrap();
    let second_staged = second
        .stage(&second_meta, &staging, &TestTrust::default())
        .unwrap();

    assert_ne!(first_staged.directory, second_staged.directory);
    assert!(first_staged
        .asset("adpi-service.exe")
        .unwrap()
        .path
        .is_file());
    assert!(second_staged
        .asset("adpi-service.exe")
        .unwrap()
        .path
        .is_file());

    // Installing the first attempt must not disturb the second attempt.
    let root = temp_dir("staging-race-root");
    fs::write(root.join("adpi-service.exe"), b"old-exe").unwrap();
    let plan = first_staged.plan(ReleaseVersion::new(0, 1, 0)).unwrap();
    let mut installer = InstallRoot::new(&root);
    installer.install(&plan).unwrap();
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"exe-v2");
    assert!(second_staged
        .asset("adpi-service.exe")
        .unwrap()
        .path
        .is_file());

    drop(installer);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn persisted_plan_does_not_carry_verified_digests() {
    // UpdatePlan is serialize-only (no Deserialize) and its digest map is
    // skipped, so a stored plan cannot be turned back into an installable one.
    let staging = temp_dir("plan-serialize");
    let plan = UpdatePlan::new(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        staging.clone(),
    )
    .unwrap();
    let encoded = serde_json::to_value(&plan).unwrap();
    assert!(encoded.get("verified").is_none());
    assert_eq!(encoded["target"], "0.2.0");

    let _ = fs::remove_dir_all(staging);
}

const SERVICE_V1: &[u8] = b"version = 1\n";
const DOMAINS_V1: &[u8] = b"version = 1\n\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
const STRATEGIES_V1_FULL: &[u8] = b"version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\nsplit_offset = 1\n";

/// План с digest-ами, проверенными в этом процессе.
fn verified_plan(
    current: ReleaseVersion,
    target: ReleaseVersion,
    staging: &std::path::Path,
    assets: &[(&str, &[u8])],
) -> UpdatePlan {
    let verified: BTreeMap<String, adpi_service::update::Sha256Digest> = assets
        .iter()
        .map(|(name, body)| ((*name).to_owned(), sha256(body)))
        .collect();
    UpdatePlan::with_verified(current, target, staging.to_path_buf(), verified).unwrap()
}

#[test]
fn zero_sized_asset_is_rejected() {
    let version = "0.2.0";
    let fixture = fixture(version, "stable", &[("adpi-service.exe", b"")]);
    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let staging = temp_dir("zero-size");
    let error = metadata_or_stage_error(&mut client, &staging);

    assert!(
        matches!(&error, UpdateError::EmptyAsset(name) if name == "adpi-service.exe"),
        "unexpected error: {error}"
    );
    assert!(client.transport().downloaded().is_empty());
    assert!(is_empty_dir(&staging));
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn release_index_without_stability_markers_is_rejected() {
    for field in ["draft", "prerelease"] {
        let version = "0.2.0";
        let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
        let mut index: Value = serde_json::from_str(&fixture.index).unwrap();
        assert!(index.as_object_mut().unwrap().remove(field).is_some());
        let mut mutated = fixture;
        mutated.index = index.to_string();

        let mut client = ReleaseClient::new(transport_for(&mutated, version));
        let error = client.latest_stable().unwrap_err();
        assert!(
            matches!(&error, UpdateError::Parse(_)),
            "missing {field} was not rejected: {error}"
        );
        assert!(client.transport().downloaded().is_empty());
    }
}

#[test]
fn legacy_service_toml_without_version_is_migrated_like_the_config_store() {
    let version = "0.2.0";
    // The store accepts a service document without a version field and
    // defaults it to the current schema, so the release validator must too.
    let legacy_service: &[u8] = b"# legacy service document without a version field\n";
    let fixture = fixture(
        version,
        "stable",
        &[
            ("service.toml", legacy_service),
            ("domains.toml", DOMAINS_V1),
            ("strategies.toml", STRATEGIES_V1_FULL),
        ],
    );
    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let metadata = client.latest_stable().unwrap();
    let staging = temp_dir("legacy-service");
    let staged = client
        .stage(&metadata, &staging, &TestTrust::default())
        .unwrap();

    assert_eq!(staged.assets.len(), 3);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn install_rejects_a_downgrade_against_the_recorded_state() {
    let root = temp_dir("recorded-downgrade");
    fs::write(root.join("adpi-service.exe"), b"installed-0.3").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.3.0", "channel": "stable" }).to_string(),
    )
    .unwrap();
    let staging = temp_dir("recorded-downgrade-staging");
    fs::write(staging.join("adpi-service.exe"), b"new-0.2").unwrap();

    let plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        &staging,
        &[("adpi-service.exe", b"new-0.2")],
    );
    let mut installer = InstallRoot::new(&root);
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::Downgrade { current, target }
            if *current == ReleaseVersion::new(0, 3, 0)
                && *target == ReleaseVersion::new(0, 2, 0)),
        "unexpected error: {error}"
    );
    assert_eq!(
        fs::read(root.join("adpi-service.exe")).unwrap(),
        b"installed-0.3"
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn staging_directories_are_bounded() {
    let version = "0.2.0";
    let staging = temp_dir("staging-bound");
    for _ in 0..6 {
        let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
        let mut client = ReleaseClient::new(transport_for(&fixture, version));
        let metadata = client.latest_stable().unwrap();
        client
            .stage(&metadata, &staging, &TestTrust::default())
            .unwrap();
    }

    let count = fs::read_dir(&staging).unwrap().count();
    assert!(count <= 4, "staging kept {count} attempt directories");

    let _ = fs::remove_dir_all(staging);
}

#[test]
fn rollback_backups_are_bounded() {
    let root = temp_dir("backup-bound");
    fs::write(root.join("adpi-service.exe"), b"exe-v1").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
    )
    .unwrap();

    let mut current = ReleaseVersion::new(0, 1, 0);
    for patch in 2..=4 {
        let target = ReleaseVersion::new(0, patch, 0);
        let staging = temp_dir(&format!("backup-bound-{patch}"));
        let body = format!("exe-v{patch}");
        fs::write(staging.join("adpi-service.exe"), &body).unwrap();
        let plan = verified_plan(
            current,
            target,
            &staging,
            &[("adpi-service.exe", body.as_bytes())],
        );
        let mut installer = InstallRoot::new(&root);
        installer.install(&plan).unwrap();
        installer.commit().unwrap();
        current = target;
        let _ = fs::remove_dir_all(staging);
    }

    // The last install keeps its own backup plus at most MAX_BACKUP_VERSIONS
    // orphan versions; a commit drops the active one again.
    let last = ReleaseVersion::new(0, 5, 0);
    let staging = temp_dir("backup-bound-5");
    fs::write(staging.join("adpi-service.exe"), b"exe-v5").unwrap();
    let plan = verified_plan(current, last, &staging, &[("adpi-service.exe", b"exe-v5")]);
    let mut installer = InstallRoot::new(&root);
    installer.install(&plan).unwrap();

    let backups = root.join(".update-backup");
    let count = fs::read_dir(&backups).unwrap().count();
    assert!(
        count <= 3,
        "rollback backups kept {count} versions while an update is active"
    );

    installer.commit().unwrap();
    let count = match fs::read_dir(&backups) {
        Ok(entries) => entries.count(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("cannot read backup directory: {error}"),
    };
    assert!(
        count <= 2,
        "rollback backups kept {count} versions after commit"
    );

    drop(installer);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn install_rejects_a_plan_built_from_a_stale_version() {
    let root = temp_dir("stale-plan");
    fs::write(root.join("adpi-service.exe"), b"installed-0.2").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.2.0", "channel": "stable" }).to_string(),
    )
    .unwrap();
    let staging = temp_dir("stale-plan-staging");
    fs::write(staging.join("adpi-service.exe"), b"new-0.3").unwrap();

    let plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 3, 0),
        &staging,
        &[("adpi-service.exe", b"new-0.3")],
    );
    let mut installer = InstallRoot::new(&root);
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::StaleInstallState { planned, recorded }
            if *planned == ReleaseVersion::new(0, 1, 0)
                && *recorded == ReleaseVersion::new(0, 2, 0)),
        "unexpected error: {error}"
    );
    assert_eq!(
        fs::read(root.join("adpi-service.exe")).unwrap(),
        b"installed-0.2"
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn cli_self_update_moves_the_running_image_aside_before_replacing_it() {
    let root = temp_dir("cli-self-image");
    let cli = root.join("adpi-cli.exe");
    fs::write(&cli, b"cli-running").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
    )
    .unwrap();
    let staging = temp_dir("cli-self-image-staging");
    fs::write(staging.join("adpi-cli.exe"), b"cli-v2").unwrap();

    let plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        &staging,
        &[("adpi-cli.exe", b"cli-v2")],
    );
    let mut installer = InstallRoot::new(&root).with_running_image(&cli);
    installer.install(&plan).unwrap();

    assert_eq!(fs::read(&cli).unwrap(), b"cli-v2");
    // The previous image must survive under the rollback backup before the
    // running file is replaced, and the renamed image must not linger next to
    // the new binary.
    let backup = root
        .join(".update-backup")
        .join("0.2.0")
        .join("adpi-cli.exe");
    assert_eq!(fs::read(&backup).unwrap(), b"cli-running");
    let leftovers: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".old"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "stale images left behind: {leftovers:?}"
    );
    assert_eq!(
        InstallRoot::new(&root)
            .installed_state()
            .unwrap()
            .unwrap()
            .version,
        ReleaseVersion::new(0, 2, 0)
    );

    drop(installer);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn running_image_that_cannot_be_moved_requires_a_restart() {
    let root = temp_dir("cli-self-image-locked");
    let cli = root.join("adpi-cli.exe");
    fs::write(&cli, b"cli-running").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
    )
    .unwrap();
    let staging = temp_dir("cli-self-image-locked-staging");
    fs::write(staging.join("adpi-cli.exe"), b"cli-v2").unwrap();

    let plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        &staging,
        &[("adpi-cli.exe", b"cli-v2")],
    );
    let mut installer = InstallRoot::new(&root).with_running_image(&cli);
    installer.inject_fault(InstallFault::RunningImageRename("adpi-cli.exe".to_owned()));
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::SelfUpdateRequiresRestart { .. }),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(&cli).unwrap(), b"cli-running");
    assert_eq!(
        InstallRoot::new(&root)
            .installed_state()
            .unwrap()
            .unwrap()
            .version,
        ReleaseVersion::new(0, 1, 0)
    );
    assert!(
        !root.join(".update-backup").exists(),
        "a refused self-image rename left a backup directory behind"
    );

    drop(installer);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn refused_self_image_rename_preserves_a_preexisting_backup() {
    let root = temp_dir("cli-self-image-preexisting");
    let cli = root.join("adpi-cli.exe");
    fs::write(&cli, b"cli-running").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
    )
    .unwrap();
    let evidence = root.join(".update-backup").join("0.2.0");
    fs::create_dir_all(&evidence).unwrap();
    fs::write(evidence.join("keep.txt"), b"earlier evidence").unwrap();
    fs::write(evidence.join("adpi-cli.exe"), b"previous backup").unwrap();
    let staging = temp_dir("cli-self-image-preexisting-staging");
    fs::write(staging.join("adpi-cli.exe"), b"cli-v2").unwrap();

    let plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        &staging,
        &[("adpi-cli.exe", b"cli-v2")],
    );
    let mut installer = InstallRoot::new(&root).with_running_image(&cli);
    installer.inject_fault(InstallFault::RunningImageRename("adpi-cli.exe".to_owned()));
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::Host(_)),
        "unexpected error: {error}"
    );
    assert_eq!(
        fs::read(evidence.join("adpi-cli.exe")).unwrap(),
        b"previous backup"
    );
    assert_eq!(
        fs::read(evidence.join("keep.txt")).unwrap(),
        b"earlier evidence",
        "a refused rename deleted a backup this attempt did not create"
    );

    drop(installer);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn task16_release_manifest_is_consumable_by_the_updater() {
    // Shape emitted by the final Task 16 scripts/release.ps1: both binaries are
    // copied from cargo compiler-artifact messages, the configs stay flat and
    // every size is the packaged file length.
    let version = "0.2.0";
    let files: [(&str, &[u8]); 5] = [
        ("adpi-cli.exe", b"cli-artifact"),
        ("adpi-service.exe", b"service-artifact"),
        ("service.toml", SERVICE_V1),
        ("domains.toml", DOMAINS_V1),
        ("strategies.toml", STRATEGIES_V1_FULL),
    ];
    let mut checksums = serde_json::Map::new();
    let mut assets = Vec::new();
    let mut subjects = Vec::new();
    for (name, body) in &files {
        let digest = sha256(body).to_string();
        checksums.insert((*name).to_owned(), json!(digest));
        assets.push(json!({ "name": name, "url": asset_url(version, name), "size": body.len() }));
        subjects.push(json!({ "name": name, "sha256": digest }));
    }
    let manifest = json!({
        "version": version,
        "channel": "stable",
        "assets": assets,
        "checksums": Value::Object(checksums),
        "attestation": {
            "predicate_type": "https://github.com/RomaFka28/AdaptiveDPI/release-attestation/v1",
            "subjects": subjects,
            "signature": "UNSIGNED-DO-NOT-PUBLISH"
        }
    })
    .to_string();

    let mut index_assets = vec![json!({
        "name": "release.json",
        "browser_download_url": manifest_url(version),
        "size": manifest.len()
    })];
    for (name, body) in &files {
        index_assets.push(json!({
            "name": name,
            "browser_download_url": asset_url(version, name),
            "size": body.len()
        }));
    }
    let index = json!({
        "tag_name": format!("v{version}"),
        "draft": false,
        "prerelease": false,
        "assets": index_assets
    })
    .to_string();

    let mut transport = FakeTransport::new()
        .route(INDEX_URL, index)
        .route(manifest_url(version), manifest);
    for (name, body) in &files {
        transport = transport.route(asset_url(version, name), body.to_vec());
    }

    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable().unwrap();
    metadata.validate().unwrap();
    let staging = temp_dir("task16-contract");
    let staged = client
        .stage(&metadata, &staging, &TestTrust::default())
        .unwrap();

    assert_eq!(staged.assets.len(), 5);
    assert!(staged.asset("adpi-cli.exe").is_some());
    assert!(
        staged.asset("adpi-service.exe").is_some(),
        "a final Task 16 release packages both binaries"
    );
    for config in ["service.toml", "domains.toml", "strategies.toml"] {
        assert!(
            staged.asset(config).is_some(),
            "flat config {config} is missing from the staged release"
        );
    }
    // The updater still refuses the unsigned placeholder with the production
    // trust anchor, so a Task 16 candidate can only be staged with a verifier.
    let mut fail_closed = ReleaseClient::new(FakeTransport::new());
    assert!(matches!(
        fail_closed.latest_stable(),
        Err(UpdateError::Transport(_))
    ));
    assert!(matches!(
        client.stage(&metadata, &staging, &FailClosedTrust),
        Err(UpdateError::AttestationSignatureRejected { .. })
    ));

    let _ = fs::remove_dir_all(staging);
}

#[test]
fn install_write_failure_rolls_back_and_is_reported() {
    let mut host = RecordingHost {
        fail_once: Some("install"),
        ..RecordingHost::default()
    };
    let staging = temp_dir("install-failure");
    let plan = UpdatePlan::with_verified(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        staging.clone(),
        [("adpi-service.exe".to_owned(), sha256(b"exe"))].into(),
    )
    .unwrap();

    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::RolledBack);
    assert_eq!(report.installed_version, ReleaseVersion::new(0, 1, 0));
    assert!(matches!(
        report.rollback,
        adpi_service::update::RollbackOutcome::Restored { version, .. }
            if version == ReleaseVersion::new(0, 1, 0)
    ));
    assert_eq!(
        host.calls,
        vec![
            "enter_maintenance",
            "stop",
            "install",
            "stop",
            "restore",
            "start",
            "self_test",
            "leave_maintenance"
        ]
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn start_service_failure_rolls_back_the_new_version() {
    let mut host = RecordingHost {
        fail_once: Some("start"),
        ..RecordingHost::default()
    };
    let staging = temp_dir("start-failure");
    let plan = UpdatePlan::with_verified(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        staging.clone(),
        [("adpi-service.exe".to_owned(), sha256(b"exe"))].into(),
    )
    .unwrap();

    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::RolledBack);
    assert_eq!(report.installed_version, ReleaseVersion::new(0, 1, 0));
    assert_eq!(
        host.calls,
        vec![
            "enter_maintenance",
            "stop",
            "install",
            "start",
            "stop",
            "restore",
            "start",
            "self_test",
            "leave_maintenance"
        ]
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn leave_maintenance_failure_keeps_the_installed_report() {
    let mut host = RecordingHost {
        fail_once: Some("leave_maintenance"),
        ..RecordingHost::default()
    };
    let staging = temp_dir("leave-maintenance");
    let plan = UpdatePlan::with_verified(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        staging.clone(),
        [("adpi-service.exe".to_owned(), sha256(b"exe"))].into(),
    )
    .unwrap();

    let error = apply_update(&mut host, &plan).unwrap_err();

    match error {
        UpdateError::MaintenanceNotRestored { report, error } => {
            assert_eq!(report.status, UpdateStatus::Installed);
            assert_eq!(report.previous_version, ReleaseVersion::new(0, 1, 0));
            assert_eq!(report.installed_version, ReleaseVersion::new(0, 2, 0));
            assert!(
                error.contains("leave_maintenance"),
                "unexpected detail: {error}"
            );
        }
        other => panic!("the installed report was discarded: {other}"),
    }
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn staging_prune_preserves_unknown_entries() {
    let version = "0.2.0";
    let staging = temp_dir("staging-unknown");
    fs::create_dir_all(staging.join("operator-notes")).unwrap();
    fs::write(staging.join("operator-notes").join("keep.txt"), b"keep").unwrap();
    fs::create_dir_all(staging.join("0.2.0-not-an-attempt")).unwrap();

    for _ in 0..6 {
        let fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
        let mut client = ReleaseClient::new(transport_for(&fixture, version));
        let metadata = client.latest_stable().unwrap();
        client
            .stage(&metadata, &staging, &TestTrust::default())
            .unwrap();
    }

    assert!(
        staging.join("operator-notes").join("keep.txt").is_file(),
        "pruning deleted a directory that is not an update attempt"
    );
    assert!(staging.join("0.2.0-not-an-attempt").is_dir());
    let attempts = fs::read_dir(&staging)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "operator-notes" && name != "0.2.0-not-an-attempt")
        .count();
    assert!(attempts <= 4, "staging kept {attempts} attempt directories");

    let _ = fs::remove_dir_all(staging);
}

#[test]
fn orphan_backups_cannot_delete_the_active_backup() {
    let root = temp_dir("backup-active");
    fs::write(root.join("adpi-service.exe"), b"exe-v1").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
    )
    .unwrap();
    let backups = root.join(".update-backup");
    for orphan in ["0.7.0", "0.8.0", "0.9.0"] {
        fs::create_dir_all(backups.join(orphan)).unwrap();
        fs::write(backups.join(orphan).join("marker.txt"), orphan).unwrap();
    }

    let staging = temp_dir("backup-active-staging");
    fs::write(staging.join("adpi-service.exe"), b"exe-v2").unwrap();
    let plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        &staging,
        &[("adpi-service.exe", b"exe-v2")],
    );
    InstallRoot::new(&root).install(&plan).unwrap();

    assert_eq!(
        fs::read(backups.join("0.2.0").join("adpi-service.exe")).unwrap(),
        b"exe-v1",
        "orphan pruning deleted the active rollback backup"
    );
    assert!(backups.join("0.9.0").is_dir());
    assert!(backups.join("0.8.0").is_dir());
    assert!(!backups.join("0.7.0").exists());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn manifest_asset_without_size_is_rejected() {
    let version = "0.2.0";
    let mut fixture = fixture(version, "stable", &[("adpi-service.exe", b"exe-v2")]);
    let mut manifest: Value = serde_json::from_str(&fixture.manifest).unwrap();
    manifest["assets"][0]
        .as_object_mut()
        .unwrap()
        .remove("size");
    fixture.manifest = manifest.to_string();

    let mut client = ReleaseClient::new(transport_for(&fixture, version));
    let error = client.latest_stable().unwrap_err();

    assert!(
        matches!(&error, UpdateError::Parse(message) if message.contains("size")),
        "unexpected error: {error}"
    );
    assert!(client.transport().downloaded().is_empty());
}

#[test]
fn data_root_update_preserves_user_domain_priorities_and_rolls_back() {
    let root = temp_dir("domain-priority-install");
    let data = temp_dir("domain-priority-data");
    let staged = temp_dir("domain-priority-staged");

    let user_service = "version = 1\n";
    let user_domains = "\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_fake_badsum\", \"tls_multidisorder\"]

[[rules]]
pattern = \"discord.com\"
action = \"allow\"
strategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]

[[rules]]
pattern = \"x.com\"
action = \"allow\"
strategy_candidates = [\"removed_strategy\", \"tls_fake_sni\"]

[[rules]]
pattern = \"roblox.com\"
action = \"allow\"
strategy_candidates = [\"disabled_strategy\", \"tls_fake_sni\"]
";
    let old_strategies = "\
version = 1

[[strategies]]
id = \"tls_multidisorder\"
enabled = true
risk = \"low\"
cost = 10

[strategies.parameters]
split_positions = [\"sni\"]
disorder = true

[[strategies]]
id = \"tls_fake_sni\"
enabled = true
risk = \"medium\"
cost = 20

[strategies.parameters]
fake_host = \"www.google.com\"
ttl = 8
split_offset = 1

[[strategies]]
id = \"tls_fake_badsum\"
enabled = true
risk = \"medium\"
cost = 25

[[strategies.steps]]
kind = \"fake\"
fake_host = \"www.google.com\"
ttl = 8
badsum = true

[[strategies.steps]]
kind = \"split\"
split_positions = [\"sni\"]

[[strategies]]
id = \"removed_strategy\"
enabled = true
risk = \"low\"
cost = 12

[[strategies.steps]]
kind = \"split\"
split_positions = [\"sni\"]
disorder = false

[[strategies]]
id = \"disabled_strategy\"
enabled = true
risk = \"low\"
cost = 12

[[strategies.steps]]
kind = \"split\"
split_positions = [\"sni\"]
disorder = false
";
    fs::write(data.join(SERVICE_FILE), user_service).unwrap();
    fs::write(data.join(DOMAINS_FILE), user_domains).unwrap();
    fs::write(data.join(STRATEGIES_FILE), old_strategies).unwrap();

    let release_domains = b"\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]

[[rules]]
pattern = \"discord.com\"
action = \"allow\"
strategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]

[[rules]]
pattern = \"x.com\"
action = \"allow\"
strategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]

[[rules]]
pattern = \"roblox.com\"
action = \"allow\"
strategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]
";
    let release_strategies = b"\
version = 1

[[strategies]]
id = \"tls_multidisorder\"
enabled = true
risk = \"low\"
cost = 10

[strategies.parameters]
split_positions = [\"sni\"]
disorder = true

[[strategies]]
id = \"tls_fake_sni\"
enabled = true
risk = \"medium\"
cost = 20

[strategies.parameters]
fake_host = \"www.google.com\"
ttl = 8
split_offset = 1

[[strategies]]
id = \"tls_fake_badsum\"
enabled = true
risk = \"medium\"
cost = 25

[[strategies.steps]]
kind = \"fake\"
fake_host = \"www.google.com\"
ttl = 8
badsum = true

[[strategies.steps]]
kind = \"split\"
split_positions = [\"sni\"]

[[strategies]]
id = \"disabled_strategy\"
enabled = false
risk = \"low\"
cost = 12

[[strategies.steps]]
kind = \"split\"
split_positions = [\"sni\"]
disorder = false
";
    let assets: [(&str, &[u8]); 5] = [
        ("adpi-cli.exe", b"new-cli"),
        ("adpi-service.exe", b"new-svc"),
        (SERVICE_FILE, b"version = 1\n"),
        (DOMAINS_FILE, release_domains),
        (STRATEGIES_FILE, release_strategies),
    ];
    for (name, bytes) in assets {
        fs::write(staged.join(name), bytes).unwrap();
    }
    let plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        &staged,
        &assets,
    );

    let mut installer = InstallRoot::new(&root).with_data_root(&data);
    installer.install(&plan).expect("data_root update succeeds");

    let updated_raw = fs::read_to_string(data.join(DOMAINS_FILE)).unwrap();
    let updated: DomainsFile = toml::from_str(&updated_raw).unwrap();
    let candidates_of = |pattern: &str| -> Vec<String> {
        updated
            .rules
            .iter()
            .find(|rule| rule.pattern == pattern)
            .unwrap()
            .strategy_candidates
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect()
    };
    assert_eq!(
        candidates_of("youtube.com"),
        vec!["tls_fake_badsum", "tls_multidisorder", "tls_fake_sni"]
    );
    assert_eq!(
        candidates_of("discord.com"),
        vec!["tls_multidisorder", "tls_fake_sni"]
    );
    assert_eq!(
        candidates_of("x.com"),
        vec!["tls_fake_sni", "tls_multidisorder"]
    );
    assert_eq!(
        candidates_of("roblox.com"),
        vec!["tls_fake_sni", "tls_multidisorder"]
    );

    installer.restore().expect("rollback succeeds");
    assert_eq!(
        fs::read_to_string(data.join(DOMAINS_FILE)).unwrap(),
        user_domains
    );
    assert_eq!(
        fs::read_to_string(data.join(STRATEGIES_FILE)).unwrap(),
        old_strategies
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(data);
    let _ = fs::remove_dir_all(staged);
}

#[test]
fn data_root_update_preserves_domain_priority_from_active_toml_and_rolls_back_on_error() {
    let root = temp_dir("domain-active-install");
    let data = temp_dir("domain-active-data");
    let staged = temp_dir("domain-active-staged");
    let bad_staged = temp_dir("domain-active-bad-staged");

    let user_service = "version = 1\n";
    let old_domains = "\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]
";
    let old_strategies = "\
version = 1

[[strategies]]
id = \"tls_multidisorder\"
enabled = true
risk = \"low\"
cost = 10

[strategies.parameters]
split_positions = [\"sni\"]
disorder = true

[[strategies]]
id = \"tls_fake_sni\"
enabled = true
risk = \"medium\"
cost = 20

[strategies.parameters]
fake_host = \"www.google.com\"
ttl = 8
split_offset = 1
";
    fs::write(data.join(SERVICE_FILE), user_service).unwrap();
    fs::write(data.join(DOMAINS_FILE), old_domains).unwrap();
    fs::write(data.join(STRATEGIES_FILE), old_strategies).unwrap();

    // Persist a user priority override into active.toml while domains.toml keeps the old default.
    let store = FileConfigStore::open(&data, std::sync::Arc::new(SystemClock::new())).unwrap();
    let mut active_bundle = store.current().as_ref().clone();
    active_bundle.domains[0].strategy_candidates.reverse();
    store.apply(active_bundle).unwrap();
    assert!(data.join(ACTIVE_FILE_NAME).is_file());
    let pre_active = fs::read_to_string(data.join(ACTIVE_FILE_NAME)).unwrap();

    // An invalid bundle must fail pre-validation before modifying data_root.
    let invalid_domains = b"\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_multidisorder\", \"missing_strategy\"]
";
    let bad_assets: [(&str, &[u8]); 5] = [
        ("adpi-cli.exe", b"new-cli"),
        ("adpi-service.exe", b"new-svc"),
        (SERVICE_FILE, b"version = 1\n"),
        (DOMAINS_FILE, invalid_domains),
        (STRATEGIES_FILE, old_strategies.as_bytes()),
    ];
    for (name, bytes) in bad_assets {
        fs::write(bad_staged.join(name), bytes).unwrap();
    }
    let bad_plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        &bad_staged,
        &bad_assets,
    );
    let mut bad_installer = InstallRoot::new(&root).with_data_root(&data);
    assert!(bad_installer.install(&bad_plan).is_err());
    drop(bad_installer);
    assert_eq!(
        fs::read_to_string(data.join(DOMAINS_FILE)).unwrap(),
        old_domains
    );
    assert_eq!(
        fs::read_to_string(data.join(ACTIVE_FILE_NAME)).unwrap(),
        pre_active
    );

    // A valid release keeps the active.toml #0 priority and supports full rollback.
    let release_domains = b"\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]
";
    let good_assets: [(&str, &[u8]); 5] = [
        ("adpi-cli.exe", b"new-cli"),
        ("adpi-service.exe", b"new-svc"),
        (SERVICE_FILE, b"version = 1\n"),
        (DOMAINS_FILE, release_domains),
        (STRATEGIES_FILE, old_strategies.as_bytes()),
    ];
    for (name, bytes) in good_assets {
        fs::write(staged.join(name), bytes).unwrap();
    }
    let good_plan = verified_plan(
        ReleaseVersion::new(0, 1, 0),
        ReleaseVersion::new(0, 2, 0),
        &staged,
        &good_assets,
    );
    let mut installer = InstallRoot::new(&root).with_data_root(&data);
    installer
        .install(&good_plan)
        .expect("data_root update succeeds");

    let reloaded = FileConfigStore::open(&data, std::sync::Arc::new(SystemClock::new())).unwrap();
    let current = reloaded.current();
    let active_candidates: Vec<&str> = current.domains[0]
        .strategy_candidates
        .iter()
        .map(|id| id.as_str())
        .collect();
    assert_eq!(active_candidates, vec!["tls_fake_sni", "tls_multidisorder"]);

    installer.restore().expect("rollback succeeds");
    assert_eq!(
        fs::read_to_string(data.join(DOMAINS_FILE)).unwrap(),
        old_domains
    );
    assert_eq!(
        fs::read_to_string(data.join(ACTIVE_FILE_NAME)).unwrap(),
        pre_active
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(data);
    let _ = fs::remove_dir_all(staged);
    let _ = fs::remove_dir_all(bad_staged);
}
