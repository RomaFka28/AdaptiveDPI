//! Local adpi update workflow: check, verify and apply a GitHub release.
//!
//! The CLI drives the updater because the running service cannot replace its
//! own executable. Network access and signature verification are injected:
//! this crate ships no HTTPS client and no pinned release key, so the binary
//! reports the missing release transport instead of guessing.

use std::ffi::OsString;
use std::path::PathBuf;

use adpi_service::update::{
    apply_update, AttestationTrust, ReleaseClient, ReleaseTransport, ReleaseVersion, UpdateError,
    UpdateHost, UpdatePlan, UpdateReport, UpdateStatus,
};

use crate::{CliCommand, CliError, ExitCode};

/// Environment variable with the installation directory.
pub const INSTALL_ROOT_ENV: &str = "ADPI_INSTALL_ROOT";
/// Environment variable with the staging directory.
pub const STAGING_DIR_ENV: &str = "ADPI_STAGING_DIR";

/// Parameters of one local update run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOptions {
    /// Only check the release; do not stage or install it.
    pub check: bool,
    /// Directory with the installed AdaptiveDPI files.
    pub install_root: PathBuf,
    /// Parent directory for verified staged releases.
    pub staging_dir: PathBuf,
}

impl UpdateOptions {
    /// Builds options from the parsed command and an environment lookup.
    ///
    /// The install root has no implicit default: an update must never guess at
    /// a real installation.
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
            .unwrap_or_else(|| std::env::temp_dir().join("AdaptiveDPI-update"));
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
            return format!("update {} is available", self.available);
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

/// Runs one check or update against an injected transport, trust and host.
pub fn run_update<Transport, Host>(
    options: &UpdateOptions,
    transport: Transport,
    trust: &dyn AttestationTrust,
    host: &mut Host,
    installed: ReleaseVersion,
) -> Result<UpdateOutcome, UpdateError>
where
    Transport: ReleaseTransport,
    Host: UpdateHost,
{
    if options.staging_dir.starts_with(&options.install_root) {
        return Err(UpdateError::Host(
            "staging directory must be outside the install root".to_owned(),
        ));
    }

    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable()?;

    if metadata.version == installed {
        let plan = UpdatePlan::new(installed, metadata.version, options.staging_dir.clone())?;
        let report = apply_update(host, &plan)?;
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
    let report = apply_update(host, &plan)?;
    Ok(UpdateOutcome {
        check_only: false,
        available: metadata.version,
        report: Some(report),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use adpi_service::update::{
        sha256, AttestationStatement, AttestationTrust, HttpRequest, HttpResponse, UpdateError,
        UpdatePlan, LATEST_STABLE_RELEASE_URL,
    };
    use serde_json::json;

    use super::*;

    const VERSION: &str = "0.2.0";
    const EXE: &[u8] = b"exe";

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

    fn fixture() -> BTreeMap<String, Vec<u8>> {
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

    #[derive(Default)]
    struct RecordingHost {
        calls: Vec<&'static str>,
    }

    impl UpdateHost for RecordingHost {
        fn enter_maintenance(&mut self) -> Result<(), UpdateError> {
            self.calls.push("enter_maintenance");
            Ok(())
        }

        fn stop_service(&mut self) -> Result<(), UpdateError> {
            self.calls.push("stop");
            Ok(())
        }

        fn install_release(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
            self.calls.push("install");
            Ok(())
        }

        fn start_service(&mut self) -> Result<(), UpdateError> {
            self.calls.push("start");
            Ok(())
        }

        fn self_test(&mut self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
            self.calls.push("self_test");
            Ok(())
        }

        fn restore_previous(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
            self.calls.push("restore");
            Ok(())
        }

        fn leave_maintenance(&mut self) -> Result<(), UpdateError> {
            self.calls.push("leave_maintenance");
            Ok(())
        }
    }

    #[test]
    fn update_options_require_an_explicit_install_root() {
        let command = CliCommand::Update { check: true };
        let error = UpdateOptions::from_command(&command, |_| None).unwrap_err();
        assert!(matches!(error, CliError::Usage(message) if message.contains(INSTALL_ROOT_ENV)));
    }

    #[test]
    fn update_options_read_environment() {
        let command = CliCommand::Update { check: false };
        let options = UpdateOptions::from_command(&command, |key| match key {
            INSTALL_ROOT_ENV => Some(OsString::from("C:\\AdaptiveDPI")),
            STAGING_DIR_ENV => Some(OsString::from("C:\\stage")),
            _ => None,
        })
        .unwrap();
        assert!(!options.check);
        assert_eq!(options.install_root, PathBuf::from("C:\\AdaptiveDPI"));
        assert_eq!(options.staging_dir, PathBuf::from("C:\\stage"));
    }

    #[test]
    fn staging_inside_the_install_root_is_rejected() {
        let options = UpdateOptions {
            check: false,
            install_root: std::env::temp_dir().join("adpi-cli-update-root"),
            staging_dir: std::env::temp_dir()
                .join("adpi-cli-update-root")
                .join("staging"),
        };
        let mut host = RecordingHost::default();
        let transport = FakeTransport {
            routes: fixture(),
            requests: Vec::new(),
        };

        let error = run_update(
            &options,
            transport,
            &AcceptingTrust,
            &mut host,
            ReleaseVersion::new(0, 1, 0),
        )
        .unwrap_err();

        assert!(matches!(&error, UpdateError::Host(message) if message.contains("staging")));
        assert!(host.calls.is_empty());
    }

    #[test]
    fn check_mode_does_not_touch_the_installation() {
        let options = UpdateOptions {
            check: true,
            install_root: PathBuf::from("unused"),
            staging_dir: std::env::temp_dir().join("adpi-cli-update-check"),
        };
        let mut host = RecordingHost::default();
        let transport = FakeTransport {
            routes: fixture(),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            &mut host,
            ReleaseVersion::new(0, 1, 0),
        )
        .unwrap();

        assert!(outcome.check_only);
        assert_eq!(outcome.available, ReleaseVersion::new(0, 2, 0));
        assert!(outcome.report.is_none());
        assert_eq!(outcome.exit_code(), ExitCode::Ok);
        assert!(host.calls.is_empty());
        assert!(outcome.to_json().contains("\"available\":\"0.2.0\""));
    }
}
