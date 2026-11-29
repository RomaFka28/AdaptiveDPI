//! Тесты release client, staged verify и идемпотентности автообновления.
//!
//! Тесты работают только с fake transport и временными каталогами: сеть и
//! реальная установка не затрагиваются.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_service::update::{
    apply_update, classify_asset, sha256, AssetKind, AttestationStatement, AttestationTrust,
    FailClosedTrust, HttpRequest, HttpResponse, InstallRoot, ReleaseClient, ReleaseTransport,
    ReleaseVersion, UpdateError, UpdateHost, UpdatePlan, UpdateStatus,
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
}

impl RecordingHost {
    fn record(&mut self, step: &'static str) -> Result<(), UpdateError> {
        self.calls.push(step);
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
