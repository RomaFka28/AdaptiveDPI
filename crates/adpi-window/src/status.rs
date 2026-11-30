//! Observed pipeline status through `adpi-cli status --json`.
//!
//! After start, an SCM `Running` observation alone does not prove the
//! AdaptiveDPI pipeline is attached: the name-keyed SCM query cannot tell a
//! foreign WinDivert driver from this window's service. The orchestrator polls
//! this seam until the status document reports an attached pipeline, then
//! binds the observed service name, binary path, config version, filter id
//! and counters into evidence. The before-probe sample proves the pipeline
//! the probe ran against; the after-probe sample captures the real counters.

use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cli::{CliRunner, CliStep};
use crate::text::{is_ascii_text, sanitize};

/// How long the production sampler waits between attached polls.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// One observed `adpi-cli status --json` document.
///
/// Expected stdout shape (one JSON document):
/// `{"status":"ok","service":"WinDivert","binary_path":"C:/...","config_version":4,"filter_id":"filter-4","pipeline_attached":true,"injected":10,"direct":5,"fail_open":0,"queue_drops":0}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusSnapshot {
    /// Service the status document describes.
    pub service: String,
    /// Installed service binary path reported by the status document.
    pub binary_path: String,
    /// Configuration version the running service reports.
    pub config_version: u64,
    /// Filter id the running service reports.
    pub filter_id: String,
    /// True when the pipeline is attached.
    pub attached: bool,
    /// Packets injected by the pipeline.
    pub injected: u64,
    /// Packets passed through directly.
    pub direct: u64,
    /// Packets passed through while fail-open.
    pub fail_open: u64,
    /// Packets dropped by queue overflow.
    pub queue_drops: u64,
}

/// Successful poll: the attached document plus the attempts it took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusPoll {
    /// First document that reported an attached pipeline.
    pub document: StatusSnapshot,
    /// One-based count of status invocations until attachment.
    pub attempts: u32,
}

/// Narrow seam over `adpi-cli status --json`.
///
/// Tests inject a scripted sampler; production polls the prebuilt CLI with a
/// bounded timeout and never blocks forever.
pub trait StatusSampler {
    /// Polls until the pipeline is attached or the timeout expires.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when every attempt fails, no document reports
    /// an attached pipeline before the deadline, or a document is malformed.
    fn poll_until_attached(&self, timeout: Duration) -> Result<StatusPoll, String>;

    /// Takes a single status sample and requires an attached pipeline.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the command fails, the document is
    /// malformed, or the pipeline is not attached.
    fn sample_once(&self) -> Result<StatusSnapshot, String>;
}

/// Production sampler over the prebuilt CLI.
#[derive(Clone, Copy)]
pub struct CliStatusSampler<'a> {
    /// Prebuilt CLI runner; `status --json` runs inside its job object.
    pub cli: &'a dyn CliRunner,
}

impl<'a> CliStatusSampler<'a> {
    /// Creates a sampler bound to one CLI runner.
    #[must_use]
    pub const fn new(cli: &'a dyn CliRunner) -> Self {
        Self { cli }
    }
}

impl StatusSampler for CliStatusSampler<'_> {
    fn poll_until_attached(&self, timeout: Duration) -> Result<StatusPoll, String> {
        let deadline = Instant::now() + timeout;
        let mut attempts = 0u32;
        let mut last: Option<String>;
        loop {
            attempts = attempts.saturating_add(1);
            match self.cli.run(CliStep::Status) {
                Ok(outcome) => match parse_status_document(&outcome.stdout) {
                    Ok(document) if document.attached => {
                        return Ok(StatusPoll { document, attempts });
                    }
                    Ok(_) => last = Some("pipeline is not attached".to_owned()),
                    Err(message) => last = Some(message),
                },
                Err(error) => {
                    last = Some(sanitize(&format!(
                        "status command failed: {}",
                        error.message
                    )));
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(POLL_INTERVAL));
        }
        Err(sanitize(&format!(
            "pipeline was not attached after {attempts} status poll(s): {}",
            last.unwrap_or_else(|| "no status sample was taken".to_owned())
        )))
    }

    fn sample_once(&self) -> Result<StatusSnapshot, String> {
        let outcome = self
            .cli
            .run(CliStep::Status)
            .map_err(|error| sanitize(&format!("status command failed: {}", error.message)))?;
        let document = parse_status_document(&outcome.stdout)?;
        if !document.attached {
            return Err("pipeline is not attached after the probe".to_owned());
        }
        Ok(document)
    }
}

/// Parses one `adpi-cli status --json` stdout document.
///
/// # Errors
///
/// Returns a precise ASCII message for a non-JSON document, a non-ok status,
/// or a missing or malformed field.
pub fn parse_status_document(text: &str) -> Result<StatusSnapshot, String> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| sanitize(&format!("status stdout is not JSON: {error}")))?;
    if value.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
        return Err("status document does not report status ok".to_owned());
    }
    let text_field = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty() && is_ascii_text(text))
            .map(str::to_owned)
            .ok_or_else(|| format!("status document has no usable text field '{name}'"))
    };
    let count_field = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("status document has no usable count field '{name}'"))
    };
    let attached = value
        .get("pipeline_attached")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| "status document has no usable field 'pipeline_attached'".to_owned())?;
    Ok(StatusSnapshot {
        service: text_field("service")?,
        binary_path: text_field("binary_path")?,
        config_version: count_field("config_version")?,
        filter_id: text_field("filter_id")?,
        attached,
        injected: count_field("injected")?,
        direct: count_field("direct")?,
        fail_open: count_field("fail_open")?,
        queue_drops: count_field("queue_drops")?,
    })
}

/// Compares a status-document binary path with a canonical install path.
///
/// The document carries a plain path while canonicalization may add the
/// `\\?\` prefix; comparison is case-insensitive with normalized
/// separators so the same file agrees in both spellings.
#[must_use]
pub fn same_binary_path(document: &str, canonical: &Path) -> bool {
    normalize_binary_path(document) == normalize_binary_path(&canonical.to_string_lossy())
}

fn normalize_binary_path(path: &str) -> String {
    let lowered = path.to_ascii_lowercase().replace('/', "\\");
    lowered
        .strip_prefix("\\\\?\\")
        .unwrap_or(&lowered)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::{parse_status_document, same_binary_path};

    const DOCUMENT: &str = r#"{"status":"ok","service":"WinDivert","binary_path":"C:/svc/adpi-service.exe","config_version":4,"filter_id":"filter-4","pipeline_attached":true,"injected":10,"direct":5,"fail_open":0,"queue_drops":1}"#;

    #[test]
    fn valid_document_parses_with_counters() {
        let snapshot = parse_status_document(DOCUMENT).expect("valid");
        assert_eq!(snapshot.service, "WinDivert");
        assert_eq!(snapshot.binary_path, "C:/svc/adpi-service.exe");
        assert_eq!(snapshot.config_version, 4);
        assert_eq!(snapshot.filter_id, "filter-4");
        assert!(snapshot.attached);
        assert_eq!(snapshot.injected, 10);
        assert_eq!(snapshot.direct, 5);
        assert_eq!(snapshot.fail_open, 0);
        assert_eq!(snapshot.queue_drops, 1);
    }

    #[test]
    fn error_document_and_garbage_are_rejected() {
        assert!(parse_status_document("not json")
            .expect_err("garbage")
            .contains("not JSON"));
        assert!(parse_status_document(
            r#"{"status":"error","code":"already_installed","message":"x"}"#
        )
        .expect_err("error status")
        .contains("does not report status ok"));
    }

    #[test]
    fn missing_fields_are_rejected_with_names() {
        assert!(parse_status_document(r#"{"status":"ok"}"#)
            .expect_err("bare ok")
            .contains("pipeline_attached"));
        let without_service = r#"{"status":"ok","binary_path":"C:/s.exe","config_version":4,"filter_id":"f","pipeline_attached":true,"injected":0,"direct":0,"fail_open":0,"queue_drops":0}"#;
        assert!(parse_status_document(without_service)
            .expect_err("no service")
            .contains("service"));
        let without_counters = r#"{"status":"ok","service":"WinDivert","binary_path":"C:/s.exe","config_version":4,"filter_id":"f","pipeline_attached":true}"#;
        assert!(parse_status_document(without_counters)
            .expect_err("no counters")
            .contains("injected"));
        let without_attached = r#"{"status":"ok","service":"WinDivert","binary_path":"C:/s.exe","config_version":4,"filter_id":"f","injected":0,"direct":0,"fail_open":0,"queue_drops":0}"#;
        assert!(parse_status_document(without_attached)
            .expect_err("no attached flag")
            .contains("pipeline_attached"));
    }

    #[test]
    fn detached_document_parses_but_reports_detached() {
        let snapshot = parse_status_document(&DOCUMENT.replace("true", "false")).expect("parse");
        assert!(!snapshot.attached);
    }

    #[test]
    fn binary_path_comparison_ignores_case_separators_and_prefix() {
        assert!(same_binary_path(
            "C:/svc/adpi-service.exe",
            std::path::Path::new("c:\\svc\\adpi-service.exe")
        ));
        assert!(same_binary_path(
            "C:\\svc\\adpi-service.exe",
            std::path::Path::new("\\\\?\\C:\\svc\\adpi-service.exe")
        ));
        assert!(!same_binary_path(
            "C:/other/adpi-service.exe",
            std::path::Path::new("C:\\svc\\adpi-service.exe")
        ));
    }
}
