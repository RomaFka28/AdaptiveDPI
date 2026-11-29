//! Local adpi update workflow: check, verify and apply a GitHub release.
//!
//! The CLI drives the updater because the running service cannot replace its
//! own executable. Network access and signature verification are injected:
//! this crate ships no HTTPS client and no pinned release key, so the binary
//! reports the missing release transport instead of guessing.
//!
//! The install root comes from ADPI_INSTALL_ROOT and drives both the installer
//! and the staging directory. Staging defaults to a subdirectory of that
//! protected root instead of a fixed user-writable temporary directory, and an
//! explicit ADPI_STAGING_DIR must stay inside the same root.
//!
//! The consumed release is the final Task 16 contract: flat assets
//! `adpi-cli.exe`, `adpi-service.exe`, `service.toml`, `domains.toml` and
//! `strategies.toml`, with both binaries packaged from cargo
//! `compiler-artifact` output by `scripts/release.ps1`. This module only
//! downloads, verifies and installs those assets; it never repackages them.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use adpi_service::update::{
    apply_update, AttestationTrust, InstallRoot, ReleaseClient, ReleaseTransport, ReleaseVersion,
    SelfTestProbe, ServiceUpdateHost, UpdateError, UpdatePlan, UpdateReport, UpdateStatus,
};
use adpi_service::ServiceControl;

use crate::{CliCommand, CliError, ExitCode};

/// Environment variable with the installation directory.
pub const INSTALL_ROOT_ENV: &str = "ADPI_INSTALL_ROOT";
/// Environment variable with the staging directory.
pub const STAGING_DIR_ENV: &str = "ADPI_STAGING_DIR";
/// Default staging directory inside the install root.
pub const DEFAULT_STAGING_DIR_NAME: &str = ".update-staging";

/// Parameters of one local update run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOptions {
    /// Only check the release; do not stage or install it.
    pub check: bool,
    /// Directory with the installed AdaptiveDPI files.
    pub install_root: PathBuf,
    /// Staging directory inside the install root.
    pub staging_dir: PathBuf,
}

impl UpdateOptions {
    /// Builds options from the parsed command and an environment lookup.
    ///
    /// The install root has no implicit default: an update must never guess at
    /// a real installation. Staging defaults to a subdirectory of that root.
    pub fn from_command<Env>(command: &CliCommand, env: Env) -> Result<Self, CliError>
    where
        Env: Fn(&str) -> Option<OsString>,
    {
        let CliCommand::Update { check } = command else {
            return Err(CliError::Usage(
                "update options require the update command".to_owned(),
            ));
        };
        let install_root = env(INSTALL_ROOT_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                CliError::Usage(format!(
                    "{INSTALL_ROOT_ENV} must point at the AdaptiveDPI install directory"
                ))
            })?;
        let staging_dir = env(STAGING_DIR_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| install_root.join(DEFAULT_STAGING_DIR_NAME));
        Ok(Self {
            check: *check,
            install_root,
            staging_dir,
        })
    }
}

/// Result of a local update run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOutcome {
    /// Only the release was checked.
    pub check_only: bool,
    /// Release version offered by GitHub.
    pub available: ReleaseVersion,
    /// Update report; absent when only checking.
    pub report: Option<UpdateReport>,
}

impl UpdateOutcome {
    /// Exit code for the CLI.
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        match self.report {
            None => ExitCode::Ok,
            Some(UpdateReport {
                status: UpdateStatus::Installed | UpdateStatus::UpToDate,
                ..
            }) => ExitCode::Ok,
            Some(_) => ExitCode::Runtime,
        }
    }

    /// JSON document printed for the json output mode.
    #[must_use]
    pub fn to_json(&self) -> String {
        let report = self
            .report
            .as_ref()
            .and_then(|report| serde_json::to_value(report).ok())
            .unwrap_or(serde_json::Value::Null);
        serde_json::json!({
            "check_only": self.check_only,
            "available": self.available.to_string(),
            "update": report,
        })
        .to_string()
    }

    /// Human-readable one-line summary.
    #[must_use]
    pub fn summary(&self) -> String {
        let Some(report) = &self.report else {
            return format!(
                "release {} is available; --check did not install anything",
                self.available
            );
        };
        match report.status {
            UpdateStatus::UpToDate => format!("{} is already up to date", report.installed_version),
            UpdateStatus::Installed => format!(
                "installed {} (previous {})",
                report.installed_version, report.previous_version
            ),
            UpdateStatus::RolledBack => format!(
                "update failed and was rolled back to {}",
                report.installed_version
            ),
            UpdateStatus::RollbackFailed => format!(
                "update failed and the rollback did not complete; check {}",
                report.installed_version
            ),
        }
    }
}

/// Runs one check or update against an injected transport, trust and service.
///
/// The installer and the installed version both come from
/// options.install_root, so idempotence and the staging prefix guard apply to
/// the real installation rather than to a caller-supplied version. Verified
/// digests travel from the in-process StagedRelease into the plan; the staged
/// directory on disk is never the trust root.
pub fn run_update<Transport, Control, Probe>(
    options: &UpdateOptions,
    transport: Transport,
    trust: &dyn AttestationTrust,
    control: Control,
    probe: Probe,
) -> Result<UpdateOutcome, UpdateError>
where
    Transport: ReleaseTransport,
    Control: ServiceControl,
    Probe: SelfTestProbe,
{
    if !staging_is_inside(&options.install_root, &options.staging_dir) {
        return Err(UpdateError::Host(
            "staging directory must be an absolute subdirectory of the install root".to_owned(),
        ));
    }

    let installer = InstallRoot::new(&options.install_root);
    let installed = installer
        .installed_state()?
        .map_or_else(|| ReleaseVersion::new(0, 0, 0), |state| state.version);
    let mut host = ServiceUpdateHost::new(control, installer, probe);

    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable()?;

    if metadata.version == installed {
        let plan = UpdatePlan::new(installed, metadata.version, options.staging_dir.clone())?;
        let report = apply_update(&mut host, &plan)?;
        return Ok(UpdateOutcome {
            check_only: options.check,
            available: metadata.version,
            report: Some(report),
        });
    }

    if options.check {
        return Ok(UpdateOutcome {
            check_only: true,
            available: metadata.version,
            report: None,
        });
    }

    let staged = client.stage(&metadata, &options.staging_dir, trust)?;
    let plan = staged.plan(installed)?;
    let report = apply_update(&mut host, &plan)?;
    Ok(UpdateOutcome {
        check_only: false,
        available: metadata.version,
        report: Some(report),
    })
}

/// Returns true when the staging directory is a safe subdirectory of the root.
///
/// The check is lexical on purpose: it rejects relative roots and any path that
/// still contains "." or ".." components, so a staging override cannot escape
/// the protected install root through traversal.
fn staging_is_inside(root: &Path, staging: &Path) -> bool {
    if !root.is_absolute() || !staging.is_absolute() || staging == root {
        return false;
    }
    if has_dot_components(root) || has_dot_components(staging) {
        return false;
    }
    staging.starts_with(root)
}

fn has_dot_components(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use adpi_service::update::{
        sha256, AttestationStatement, AttestationTrust, HttpRequest, HttpResponse, SelfTestProbe,
        UpdateError, LATEST_STABLE_RELEASE_URL, UPDATE_LOCK_FILE,
    };
    use adpi_service::FakeControl;
    use serde_json::json;

    use super::*;

    const VERSION: &str = "0.2.0";
    const EXE: &[u8] = b"exe";

    #[test]
    fn check_only_summary_does_not_claim_an_install() {
        let outcome = UpdateOutcome {
            check_only: true,
            available: ReleaseVersion::new(0, 2, 0),
            report: None,
        };

        let summary = outcome.summary();

        assert!(summary.contains("release 0.2.0 is available"), "{summary}");
        assert!(summary.contains("--check"), "{summary}");
        assert!(summary.contains("did not install"), "{summary}");
        assert_eq!(outcome.exit_code(), ExitCode::Ok);
    }

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("adpi-cli-update-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn manifest_url() -> String {
        format!(
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{VERSION}/release.json"
        )
    }

    fn exe_url() -> String {
        format!(
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{VERSION}/adpi-service.exe"
        )
    }

    fn routes(include_asset: bool) -> BTreeMap<String, Vec<u8>> {
        let digest = sha256(EXE).to_string();
        let manifest = json!({
            "version": VERSION,
            "channel": "stable",
            "assets": [{ "name": "adpi-service.exe", "url": exe_url(), "size": EXE.len() }],
            "checksums": { "adpi-service.exe": digest },
            "attestation": {
                "predicate_type": "https://slsa.dev/provenance/v1",
                "subjects": [{ "name": "adpi-service.exe", "sha256": digest }],
                "signature": "test-signature"
            }
        })
        .to_string();
        let index = json!({
            "tag_name": format!("v{VERSION}"),
            "draft": false,
            "prerelease": false,
            "assets": [
                { "name": "release.json", "browser_download_url": manifest_url(), "size": manifest.len() },
                { "name": "adpi-service.exe", "browser_download_url": exe_url(), "size": EXE.len() }
            ]
        })
        .to_string();
        let mut routes = BTreeMap::new();
        routes.insert(LATEST_STABLE_RELEASE_URL.to_owned(), index.into_bytes());
        routes.insert(manifest_url(), manifest.into_bytes());
        if include_asset {
            routes.insert(exe_url(), EXE.to_vec());
        }
        routes
    }

    struct FakeTransport {
        routes: BTreeMap<String, Vec<u8>>,
        requests: Vec<String>,
    }

    impl ReleaseTransport for FakeTransport {
        fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
            self.requests.push(request.url.clone());
            self.routes
                .get(&request.url)
                .cloned()
                .map(HttpResponse::ok)
                .ok_or_else(|| UpdateError::Transport(format!("no fake route for {}", request.url)))
        }
    }

    struct AcceptingTrust;

    impl AttestationTrust for AcceptingTrust {
        fn verify(
            &self,
            _statement: &AttestationStatement,
            signature: &str,
        ) -> Result<(), UpdateError> {
            if signature.is_empty() {
                return Err(UpdateError::AttestationSignatureRejected {
                    reason: "empty detached signature".to_owned(),
                });
            }
            Ok(())
        }
    }

    struct Healthy;

    impl SelfTestProbe for Healthy {
        fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
            Ok(())
        }
    }

    const CLI_EXE: &[u8] = b"cli-exe-v2";
    const CLI_SERVICE_EXE: &[u8] = b"service-exe-v2";
    const CLI_SERVICE: &str = "version = 1\n";
    const CLI_DOMAINS: &str = "version = 1\n\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    const CLI_STRATEGIES: &str = "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\nsplit_offset = 1\n";

    /// Release shaped like the final packaging script: flat configs and both
    /// binaries copied from the build output.
    fn cli_release_routes() -> BTreeMap<String, Vec<u8>> {
        let files: [(&str, &[u8]); 5] = [
            ("adpi-cli.exe", CLI_EXE),
            ("adpi-service.exe", CLI_SERVICE_EXE),
            ("service.toml", CLI_SERVICE.as_bytes()),
            ("domains.toml", CLI_DOMAINS.as_bytes()),
            ("strategies.toml", CLI_STRATEGIES.as_bytes()),
        ];
        let mut checksums = serde_json::Map::new();
        let mut assets = Vec::new();
        let mut subjects = Vec::new();
        let mut routes = BTreeMap::new();
        for (name, body) in files {
            let digest = sha256(body).to_string();
            let url = format!(
                "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{VERSION}/{name}"
            );
            checksums.insert(name.to_owned(), json!(digest));
            assets.push(json!({ "name": name, "url": url, "size": body.len() }));
            subjects.push(json!({ "name": name, "sha256": digest }));
            routes.insert(url, body.to_vec());
        }
        let manifest = json!({
            "version": VERSION,
            "channel": "stable",
            "assets": assets,
            "checksums": serde_json::Value::Object(checksums),
            "attestation": {
                "predicate_type": "https://github.com/RomaFka28/AdaptiveDPI/release-attestation/v1",
                "subjects": subjects,
                "signature": "UNSIGNED-DO-NOT-PUBLISH"
            }
        })
        .to_string();

        let mut index_assets = vec![json!({
            "name": "release.json",
            "browser_download_url": manifest_url(),
            "size": manifest.len()
        })];
        for (name, body) in files {
            index_assets.push(json!({
                "name": name,
                "browser_download_url": format!(
                    "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{VERSION}/{name}"
                ),
                "size": body.len()
            }));
        }
        let index = json!({
            "tag_name": format!("v{VERSION}"),
            "draft": false,
            "prerelease": false,
            "assets": index_assets
        })
        .to_string();
        routes.insert(LATEST_STABLE_RELEASE_URL.to_owned(), index.into_bytes());
        routes.insert(manifest_url(), manifest.into_bytes());
        routes
    }

    fn options(root: &Path, check: bool) -> UpdateOptions {
        UpdateOptions {
            check,
            install_root: root.to_path_buf(),
            staging_dir: root.join(DEFAULT_STAGING_DIR_NAME),
        }
    }

    fn seed_installed(root: &Path, version: &str) {
        fs::write(root.join("adpi-service.exe"), EXE).unwrap();
        fs::write(
            root.join("install.json"),
            json!({ "version": version, "channel": "stable" }).to_string(),
        )
        .unwrap();
    }

    #[test]
    fn update_options_require_an_explicit_install_root() {
        let command = CliCommand::Update { check: true };
        let error = UpdateOptions::from_command(&command, |_| None).unwrap_err();
        assert!(matches!(error, CliError::Usage(message) if message.contains(INSTALL_ROOT_ENV)));
    }

    #[test]
    fn update_options_default_staging_lives_inside_the_install_root() {
        let command = CliCommand::Update { check: true };
        let options = UpdateOptions::from_command(&command, |key| match key {
            INSTALL_ROOT_ENV => Some(OsString::from("C:\\AdaptiveDPI")),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            options.staging_dir,
            PathBuf::from("C:\\AdaptiveDPI").join(DEFAULT_STAGING_DIR_NAME)
        );
        assert!(options.staging_dir.starts_with(&options.install_root));
    }

    #[test]
    fn update_options_read_environment() {
        let command = CliCommand::Update { check: false };
        let options = UpdateOptions::from_command(&command, |key| match key {
            INSTALL_ROOT_ENV => Some(OsString::from("C:\\AdaptiveDPI")),
            STAGING_DIR_ENV => Some(OsString::from("C:\\AdaptiveDPI\\.staging")),
            _ => None,
        })
        .unwrap();
        assert!(!options.check);
        assert_eq!(options.install_root, PathBuf::from("C:\\AdaptiveDPI"));
        assert_eq!(
            options.staging_dir,
            PathBuf::from("C:\\AdaptiveDPI\\.staging")
        );
    }

    #[test]
    fn staging_outside_the_install_root_is_rejected() {
        let root = temp_dir("prefix-root");
        let outside = temp_dir("prefix-outside");
        let mut options = options(&root, false);
        options.staging_dir = outside.clone();

        let transport = FakeTransport {
            routes: routes(false),
            requests: Vec::new(),
        };
        let error = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(matches!(&error, UpdateError::Host(message) if message.contains("staging")));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(outside);
    }

    #[test]
    fn staging_path_traversal_and_relative_roots_are_rejected() {
        let root = temp_dir("traversal-root");
        let mut opts = options(&root, false);
        opts.staging_dir = root
            .join(DEFAULT_STAGING_DIR_NAME)
            .join("..")
            .join("..")
            .join("Temp");
        let error = run_update(
            &opts,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();
        assert!(matches!(&error, UpdateError::Host(message) if message.contains("staging")));

        let mut relative = options(&root, false);
        relative.install_root = PathBuf::from("AdaptiveDPI");
        relative.staging_dir = PathBuf::from("AdaptiveDPI").join(DEFAULT_STAGING_DIR_NAME);

        let error = run_update(
            &relative,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();
        assert!(matches!(&error, UpdateError::Host(message) if message.contains("staging")));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn release_with_cli_binary_and_flat_configs_installs_into_the_root() {
        let root = temp_dir("cli-assets-root");
        seed_installed(&root, "0.1.0");
        let options = options(&root, false);
        let transport = FakeTransport {
            routes: cli_release_routes(),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        let report = outcome.report.expect("update report");
        assert_eq!(report.status, UpdateStatus::Installed);
        assert_eq!(fs::read(root.join("adpi-cli.exe")).unwrap(), CLI_EXE);
        assert_eq!(
            fs::read(root.join("adpi-service.exe")).unwrap(),
            CLI_SERVICE_EXE
        );
        assert_eq!(
            fs::read_to_string(root.join("strategies.toml")).unwrap(),
            CLI_STRATEGIES
        );
        assert_eq!(
            InstallRoot::new(&root)
                .installed_state()
                .unwrap()
                .unwrap()
                .version,
            ReleaseVersion::new(0, 2, 0)
        );
        assert!(!root.join(".update-backup").exists());
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn corrupt_install_state_blocks_update() {
        let root = temp_dir("corrupt-state");
        fs::write(root.join("install.json"), b"not-json").unwrap();
        let options = options(&root, false);

        let error = run_update(
            &options,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(
            matches!(&error, UpdateError::Parse(message) if message.contains("install state")),
            "unexpected error: {error}"
        );
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn check_mode_does_not_touch_the_installation() {
        let root = temp_dir("check-root");
        let options = options(&root, true);
        let transport = FakeTransport {
            routes: routes(false),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        assert!(outcome.check_only);
        assert_eq!(outcome.available, ReleaseVersion::new(0, 2, 0));
        assert!(outcome.report.is_none());
        assert_eq!(outcome.exit_code(), ExitCode::Ok);
        assert!(outcome.to_json().contains("\"available\":\"0.2.0\""));
        assert!(!root.join("install.json").exists());
        assert!(!root.join("adpi-service.exe").exists());
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn installed_state_comes_from_the_install_root() {
        let root = temp_dir("installed-root");
        seed_installed(&root, "0.2.0");
        let options = options(&root, false);
        let transport = FakeTransport {
            routes: routes(false),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        let report = outcome.report.expect("up-to-date report");
        assert_eq!(report.status, UpdateStatus::UpToDate);
        assert_eq!(report.installed_version, ReleaseVersion::new(0, 2, 0));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());
        assert!(!root.join(".update-backup").exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn apply_mode_installs_into_the_configured_root() {
        let root = temp_dir("apply-root");
        fs::write(root.join("adpi-service.exe"), b"old-exe").unwrap();
        fs::write(
            root.join("install.json"),
            json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
        )
        .unwrap();
        let options = options(&root, false);
        let transport = FakeTransport {
            routes: routes(true),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        let report = outcome.report.expect("update report");
        assert_eq!(report.status, UpdateStatus::Installed);
        assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), EXE);
        let state = InstallRoot::new(&root).installed_state().unwrap();
        assert_eq!(state.unwrap().version, ReleaseVersion::new(0, 2, 0));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());
        // A committed update drops the rollback backup instead of leaving it
        // behind in the protected install root.
        assert!(!root.join(".update-backup").exists());

        let _ = fs::remove_dir_all(root);
    }
}
