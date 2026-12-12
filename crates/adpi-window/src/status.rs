//! Observed pipeline status through `adpi-cli status --json`.
//!
//! After start, an SCM `Running` observation alone does not prove the
//! AdaptiveDPI pipeline is attached: the name-keyed SCM query cannot tell a
//! foreign WinDivert driver from this window's service. The orchestrator polls
//! this seam until the status document reports an attached pipeline, then
//! binds the observed service name, state and config version into evidence.
//! The before-probe sample proves the pipeline the probe ran against; the
//! after-probe sample captures the real counters.
//!
//! The parser matches the document the real CLI prints (relayed from the
//! service over IPC), not a Task 9 invention:
//! `{"service":"AdaptiveDPI","state":"running","pipeline":"attached",
//! "config":{"version":N},"metrics":{"snapshot":{"success":..,"failure":..,
//! "fail_open":..,"queue_drops":..,"strategy_switches":..,...}}}`.
//! There is no top-level `status`, no `binary_path` and no `filter_id` in
//! the product: the live gate checks the service name and the config version
//! against the run inputs, and an operator `--filter-id` expectation is
//! enforced when present (a document that reports no filter id fails the
//! expectation instead of ignoring it); `filter_id` stays bound in evidence
//! only when the document reports one.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cli::{CliRunner, CliStep};
use crate::text::{is_ascii_text, sanitize};

/// How long the production sampler waits between attached polls.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Service name the real status document reports.
pub const STATUS_SERVICE_NAME: &str = "AdaptiveDPI";

/// Service state the real status document reports when the pipeline can run.
pub const STATUS_STATE_RUNNING: &str = "running";

/// Pipeline value that proves the data path is attached.
const ATTACHED_PIPELINE: &str = "attached";

/// One observed `adpi-cli status --json` document.
///
/// Only the fields the live gate and the counters need are kept; the real
/// document carries more (version, uptime, domains, latency percentiles),
/// which the parser ignores so additive service fields never break the
/// window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusSnapshot {
    /// Service the status document describes.
    pub service: String,
    /// Service state text (`running`, `stopped`, `paused`, `stopping`).
    pub state: String,
    /// Pipeline text (`attached`, `control_only`, `closing`, ...).
    pub pipeline: String,
    /// Top-level `applied` flag from the real status document. An attached
    /// pipeline with `applied=false` is still a degraded service and must
    /// never satisfy the live gate.
    pub applied: bool,
    /// Sticky fatal state from the service. A latched failure can still
    /// answer `running`/`attached`, so readiness must reject it explicitly.
    #[serde(default)]
    pub fatal: bool,
    /// Configuration version the running service reports.
    pub config_version: u64,
    /// Optional filter id reported by the status document. The shipped
    /// AdaptiveDPI status document carries none, so this stays `None` until
    /// the service grows the additive field; evidence binds it only when it
    /// is observed here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_id: Option<String>,
    /// Successful handshake completions.
    pub success: u64,
    /// Failed handshake completions.
    pub failure: u64,
    /// Fail-open events with a delivered original packet.
    pub fail_open: u64,
    /// Adapter packets truly lost by the queue.
    pub queue_drops: u64,
    /// Real strategy switches.
    pub strategy_switches: u64,
    /// Full `metrics.snapshot.counters` map, including `pipeline.direct`
    /// and `pipeline.packets`. The real document only carries touched
    /// counters, so missing keys are read as zero and an untouched counter
    /// (for example `pipeline.injected`) parses as absent, not as an error.
    #[serde(default)]
    pub counters: BTreeMap<String, u64>,
}

impl StatusSnapshot {
    /// Reads one named pipeline counter, defaulting to zero when absent.
    #[must_use]
    pub fn counter(&self, name: &str) -> u64 {
        self.counters.get(name).copied().unwrap_or(0)
    }

    /// True when the document reports an attached pipeline.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.pipeline == ATTACHED_PIPELINE
    }

    /// True when the service is running and reports an applied pipeline.
    ///
    /// A paused or not-yet-applied service can still report an attached
    /// pipeline, so attachment alone is not a live gate.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.is_attached() && self.state == STATUS_STATE_RUNNING && self.applied && !self.fatal
    }
}

/// Successful poll: the attached document plus the attempts it took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusPoll {
    /// First document that reported an attached pipeline.
    pub document: StatusSnapshot,
    /// One-based count of status invocations until attachment.
    pub attempts: u32,
}

/// One status invocation observed for the command journal.
///
/// The orchestrator records every attempt as a repeatable `status` command
/// with its exit code, wall time and captured streams, so polling is visible
/// in evidence instead of bypassing the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusAttempt {
    /// Process exit code, when the CLI produced one.
    pub exit_code: Option<i32>,
    /// Wall time of the invocation.
    pub wall_ms: u64,
    /// Captured stdout (lossy, capped by the CLI runner).
    pub stdout: String,
    /// Captured stderr (lossy, capped by the CLI runner).
    pub stderr: String,
}

/// Narrow seam over `adpi-cli status --json`.
///
/// Tests inject a scripted sampler; production polls the prebuilt CLI with a
/// bounded timeout and never blocks forever. Every invocation is appended to
/// the caller-supplied journal, including the attempts of a failed poll.
pub trait StatusSampler {
    /// Polls until the pipeline is ready (attached, running and applied)
    /// or the timeout expires.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when every attempt fails, no document reports
    /// a ready pipeline before the deadline, or a document is malformed.
    fn poll_until_attached(
        &self,
        timeout: Duration,
        attempts: &mut Vec<StatusAttempt>,
    ) -> Result<StatusPoll, String>;

    /// Takes a single status sample and requires a ready pipeline
    /// (attached, running and applied).
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the command fails, the document is
    /// malformed, or the pipeline is not ready.
    fn sample_once(&self, attempts: &mut Vec<StatusAttempt>) -> Result<StatusSnapshot, String>;
}

/// Production sampler over the prebuilt CLI.
pub struct CliStatusSampler<'a> {
    /// Prebuilt CLI runner; `status --json` runs inside its job object.
    pub cli: &'a dyn CliRunner,
    /// Bound on one CLI invocation; each poll attempt is additionally capped
    /// by the remaining poll deadline so the total can never reach twice the
    /// command timeout.
    pub command_timeout: Duration,
}

impl<'a> CliStatusSampler<'a> {
    /// Creates a sampler bound to one CLI runner.
    #[must_use]
    pub const fn new(cli: &'a dyn CliRunner, command_timeout: Duration) -> Self {
        Self {
            cli,
            command_timeout,
        }
    }
}

impl StatusSampler for CliStatusSampler<'_> {
    fn poll_until_attached(
        &self,
        timeout: Duration,
        attempts: &mut Vec<StatusAttempt>,
    ) -> Result<StatusPoll, String> {
        let deadline = Instant::now() + timeout;
        let mut count = 0u32;
        let mut last: Option<String>;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last = Some("poll deadline expired before the next attempt".to_owned());
                break;
            }
            // One attempt may never outlive the poll deadline: without this
            // cap a slow CLI invocation started just before the deadline
            // would run a second full command timeout.
            let attempt_timeout = remaining.min(self.command_timeout);
            count = count.saturating_add(1);
            match self.cli.run(CliStep::Status, attempt_timeout) {
                Ok(outcome) => {
                    attempts.push(StatusAttempt {
                        exit_code: Some(outcome.exit_code),
                        wall_ms: outcome.wall_ms,
                        stdout: outcome.stdout.clone(),
                        stderr: outcome.stderr.clone(),
                    });
                    match parse_status_document(&outcome.stdout) {
                        Ok(document) if document.is_ready() => {
                            return Ok(StatusPoll {
                                document,
                                attempts: count,
                            });
                        }
                        Ok(document) => last = Some(not_ready_reason(&document)),
                        Err(message) => last = Some(message),
                    }
                }
                Err(error) => {
                    attempts.push(StatusAttempt {
                        exit_code: error.exit_code,
                        wall_ms: error.wall_ms,
                        stdout: error.stdout.clone(),
                        stderr: error.stderr.clone(),
                    });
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
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(remaining.min(POLL_INTERVAL));
        }
        Err(sanitize(&format!(
            "pipeline was not ready after {count} status poll(s): {}",
            last.unwrap_or_else(|| "no status sample was taken".to_owned())
        )))
    }

    fn sample_once(&self, attempts: &mut Vec<StatusAttempt>) -> Result<StatusSnapshot, String> {
        let outcome = self
            .cli
            .run(CliStep::Status, self.command_timeout)
            .map_err(|error| {
                attempts.push(StatusAttempt {
                    exit_code: error.exit_code,
                    wall_ms: error.wall_ms,
                    stdout: error.stdout.clone(),
                    stderr: error.stderr.clone(),
                });
                sanitize(&format!("status command failed: {}", error.message))
            })?;
        attempts.push(StatusAttempt {
            exit_code: Some(outcome.exit_code),
            wall_ms: outcome.wall_ms,
            stdout: outcome.stdout.clone(),
            stderr: outcome.stderr.clone(),
        });
        let document = parse_status_document(&outcome.stdout)?;
        if !document.is_ready() {
            return Err(sanitize(&format!(
                "{} after the probe",
                not_ready_reason(&document)
            )));
        }
        Ok(document)
    }
}

/// Explains why a parsed document is not a ready pipeline.
///
/// The poll keeps the last reason so a failure names the blocking condition
/// (detached pipeline, non-running service or unapplied config) instead of
/// a bare timeout.
fn not_ready_reason(document: &StatusSnapshot) -> String {
    if !document.is_attached() {
        return "pipeline is not attached".to_owned();
    }
    if document.state != STATUS_STATE_RUNNING {
        return format!(
            "service state is '{}'; expected 'running'",
            sanitize(&document.state)
        );
    }
    if !document.applied {
        return "pipeline reports applied=false; the pipeline is not ready".to_owned();
    }
    if document.fatal {
        return "pipeline reports a fatal failure".to_owned();
    }
    "pipeline is not ready".to_owned()
}

/// Parses one `adpi-cli status --json` stdout document.
///
/// The shape mirrors the service `status_json` relayed by the CLI: the
/// service name, state and pipeline are top-level text, the config version is
/// `config.version`, and the counters are `metrics.snapshot` fields.
/// Extra service fields (version, uptime, latency, the counters map) are
/// ignored so additive service output never breaks the window.
///
/// # Errors
///
/// Returns a precise ASCII message for a non-JSON document or a missing or
/// malformed field.
pub fn parse_status_document(text: &str) -> Result<StatusSnapshot, String> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| sanitize(&format!("status stdout is not JSON: {error}")))?;
    let text_field = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty() && is_ascii_text(text))
            .map(str::to_owned)
            .ok_or_else(|| format!("status document has no usable text field '{name}'"))
    };
    let config_version = value
        .get("config")
        .and_then(|config| config.get("version"))
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "status document has no usable count field 'config.version'".to_owned())?;
    let applied = value
        .get("applied")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| "status document has no usable boolean field 'applied'".to_owned())?;
    // A present but non-boolean fatal is malformed: defaulting it to false
    // would fail open toward ready.
    let fatal = match value.get("fatal") {
        None => false,
        Some(fatal) => fatal
            .as_bool()
            .ok_or_else(|| "status document has a malformed boolean field 'fatal'".to_owned())?,
    };
    let snapshot = value
        .get("metrics")
        .and_then(|metrics| metrics.get("snapshot"))
        .ok_or_else(|| {
            "status document has no usable object field 'metrics.snapshot'".to_owned()
        })?;
    let count_field = |name: &str| {
        snapshot
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                format!("status document has no usable count field 'metrics.snapshot.{name}'")
            })
    };
    // The real service keeps every touched counter in this map
    // (`pipeline.direct`, `pipeline.packets`, and whichever others fired).
    // Preserve it: the live gate needs a nonzero combined delta of the two
    // always-touched counters between the before/after samples, and unknown
    // additive counters must not break parsing.
    let mut counters = BTreeMap::new();
    if let Some(map) = snapshot.get("counters") {
        let map = map.as_object().ok_or_else(|| {
            "status document has no usable object field 'metrics.snapshot.counters'".to_owned()
        })?;
        for (name, value) in map {
            let count = value.as_u64().ok_or_else(|| {
                format!(
                    "status document has no usable count field 'metrics.snapshot.counters.{name}'"
                )
            })?;
            counters.insert(name.clone(), count);
        }
    }
    let filter_id = value
        .get("filter_id")
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty() && is_ascii_text(text))
        .map(str::to_owned);
    Ok(StatusSnapshot {
        service: text_field("service")?,
        state: text_field("state")?,
        pipeline: text_field("pipeline")?,
        applied,
        fatal,
        config_version,
        filter_id,
        success: count_field("success")?,
        failure: count_field("failure")?,
        fail_open: count_field("fail_open")?,
        queue_drops: count_field("queue_drops")?,
        strategy_switches: count_field("strategy_switches")?,
        counters,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use super::{
        not_ready_reason, parse_status_document, CliStatusSampler, StatusSampler,
        STATUS_SERVICE_NAME,
    };
    use crate::cli::{CliError, CliOutcome, CliRunner, CliStep};

    /// Builds the exact document the real service emits (relayed by
    /// `adpi-cli status --json`), serialized the way the CLI prints it: one
    /// compact JSON document. No service runs here; the shape mirrors
    /// `ServiceApp::status_json` with a `metrics.snapshot` projection.
    fn real_status_stdout(pipeline: &str, config_version: u64) -> String {
        serde_json::json!({
            "service": "AdaptiveDPI",
            "version": "0.1.0",
            "state": "running",
            "paused": false,
            "uptime_secs": 12,
            "domains": 2,
            "ipc_requests": 3,
            "windivert": "loaded",
            "pipeline": pipeline,
            "applied": true,
            "fatal": false,
            "pipeline_version": 4,
            "skipped_rules": [],
            "selection": {"auto_switch": false, "domains": []},
            "config": {"storage": "file", "version": config_version},
            "maintenance_scope": "scm",
            "metrics": {
                "scope": "pipeline",
                "driver_composition": true,
                "snapshot": {
                    "success": 10,
                    "failure": 1,
                    "fail_open": 2,
                    "queue_drops": 3,
                    "strategy_switches": 0,
                    "latency": {
                        "samples": 4,
                        "window": 4,
                        "p50_micros": 100,
                        "p95_micros": 200,
                        "max_micros": 300
                    },
                    // The real document only carries touched counters, so
                    // `pipeline.injected` is deliberately absent: it must
                    // read as zero, not as a parse error.
                    "counters": {
                        "handshake.success": 10,
                        "pipeline.direct": 9,
                        "pipeline.packets": 11
                    }
                }
            }
        })
        .to_string()
    }

    /// Real `adpi-cli status --json` output captured from a live service on
    /// 2026-11-30 (live-evidence minimal-window log, attached pipeline,
    /// running state, config version 1). The pipe name carries a redacted
    /// machine SID; the parser ignores that field, so every asserted value
    /// below is byte-exact from the captured document.
    const REAL_STATUS_FIXTURE: &str = include_str!("../tests/fixtures/real-status-20261130.json");

    #[test]
    fn parses_a_document_captured_from_the_real_cli_status_shape() {
        let snapshot = parse_status_document(REAL_STATUS_FIXTURE).expect("real shape");
        assert_eq!(snapshot.service, STATUS_SERVICE_NAME);
        assert_eq!(snapshot.service, "AdaptiveDPI");
        assert_eq!(snapshot.state, "running");
        assert_eq!(snapshot.pipeline, "attached");
        assert!(snapshot.applied);
        assert!(snapshot.is_attached());
        assert!(snapshot.is_ready());
        assert_eq!(snapshot.config_version, 1);
        assert_eq!(snapshot.success, 0);
        assert_eq!(snapshot.failure, 0);
        assert_eq!(snapshot.fail_open, 0);
        assert_eq!(snapshot.queue_drops, 0);
        assert_eq!(snapshot.strategy_switches, 0);
        assert_eq!(snapshot.counter("pipeline.direct"), 9);
        // Untouched counters are absent from the real document and read as
        // zero instead of failing the parse.
        assert_eq!(snapshot.counter("pipeline.injected"), 0);
        assert_eq!(snapshot.counter("pipeline.packets"), 9);
        assert_eq!(snapshot.counter("missing"), 0);
    }

    /// Gated, read-only contract check against a real `adpi-cli status --json`
    /// document captured in the gitignored live-evidence log. Nothing is
    /// started, installed or written: set the variable to a log path to run.
    /// Without the variable the test skips so the default suite stays hermetic.
    #[test]
    fn real_adpi_cli_status_document_parses_when_log_is_supplied() {
        let Ok(path) = std::env::var("ADPI_WINDOW_REAL_STATUS_LOG") else {
            eprintln!("skip: ADPI_WINDOW_REAL_STATUS_LOG is not set");
            return;
        };
        let log = std::fs::read_to_string(&path).expect("read the supplied status log");
        let line = log
            .lines()
            .find_map(|line| line.split_once("status: ").map(|(_, json)| json))
            .expect("a `status:` line in the supplied log");
        let snapshot = parse_status_document(line).expect("real status document");
        assert_eq!(snapshot.service, STATUS_SERVICE_NAME);
        assert_eq!(snapshot.state, "running");
        assert!(snapshot.applied);
        assert!(snapshot.is_attached());
        assert!(snapshot.is_ready());
        assert_eq!(snapshot.config_version, 1);
        assert_eq!(snapshot.success, 0);
        assert_eq!(snapshot.counter("pipeline.direct"), 9);
        assert_eq!(snapshot.counter("pipeline.injected"), 0);
    }

    #[test]
    fn detached_pipeline_parses_but_is_not_attached() {
        let snapshot =
            parse_status_document(&real_status_stdout("control_only", 7)).expect("parse");
        assert!(!snapshot.is_attached());
        assert!(!snapshot.is_ready());
    }

    #[test]
    fn paused_or_unapplied_documents_are_not_ready() {
        let mut paused: serde_json::Value =
            serde_json::from_str(&real_status_stdout("attached", 7)).expect("fixture");
        paused["state"] = serde_json::json!("paused");
        let paused = parse_status_document(&paused.to_string()).expect("parse paused");
        assert!(paused.is_attached());
        assert!(!paused.is_ready());

        let mut unapplied: serde_json::Value =
            serde_json::from_str(&real_status_stdout("attached", 7)).expect("fixture");
        unapplied["applied"] = serde_json::json!(false);
        let unapplied = parse_status_document(&unapplied.to_string()).expect("parse unapplied");
        assert!(unapplied.is_attached());
        assert!(!unapplied.is_ready());

        // A latched fatal can still answer running/attached/applied.
        let mut fatal: serde_json::Value =
            serde_json::from_str(&real_status_stdout("attached", 7)).expect("fixture");
        fatal["fatal"] = serde_json::json!(true);
        let fatal = parse_status_document(&fatal.to_string()).expect("parse fatal");
        assert!(fatal.is_attached());
        assert!(fatal.applied);
        assert!(!fatal.is_ready());
        assert!(not_ready_reason(&fatal).contains("fatal"));

        // The first blocking condition wins: an unapplied config is named
        // before a fatal latch.
        let mut both: serde_json::Value =
            serde_json::from_str(&real_status_stdout("attached", 7)).expect("fixture");
        both["applied"] = serde_json::json!(false);
        both["fatal"] = serde_json::json!(true);
        let both = parse_status_document(&both.to_string()).expect("parse both");
        assert!(not_ready_reason(&both).contains("applied=false"));

        let mut malformed: serde_json::Value =
            serde_json::from_str(&real_status_stdout("attached", 7)).expect("fixture");
        malformed["fatal"] = serde_json::json!("yes");
        assert!(parse_status_document(&malformed.to_string()).is_err());

        // Older documents have no fatal field at all and stay ready.
        let mut absent: serde_json::Value =
            serde_json::from_str(&real_status_stdout("attached", 7)).expect("fixture");
        absent.as_object_mut().expect("object").remove("fatal");
        let absent = parse_status_document(&absent.to_string()).expect("parse without fatal");
        assert!(absent.is_ready());
    }

    #[test]
    fn error_document_and_garbage_are_rejected() {
        assert!(parse_status_document("not json")
            .expect_err("garbage")
            .contains("not JSON"));
        // A machine-readable error document is not a status document: the
        // parser names the first missing status field.
        assert!(parse_status_document(
            r#"{"status":"error","code":"timeout","message":"outcome is unknown"}"#
        )
        .expect_err("error document")
        .contains("config.version"));
    }

    #[test]
    fn missing_nested_fields_are_rejected_with_names() {
        assert!(parse_status_document(r#"{"service":"AdaptiveDPI"}"#)
            .expect_err("bare service")
            .contains("config.version"));
        let without_snapshot = serde_json::json!({
            "service": "AdaptiveDPI",
            "state": "running",
            "pipeline": "attached",
            "applied": true,
            "config": {"storage": "file", "version": 7},
            "metrics": {"scope": "pipeline"}
        })
        .to_string();
        assert!(parse_status_document(&without_snapshot)
            .expect_err("no snapshot")
            .contains("metrics.snapshot"));
        let without_counter = serde_json::json!({
            "service": "AdaptiveDPI",
            "state": "running",
            "pipeline": "attached",
            "applied": true,
            "config": {"storage": "file", "version": 7},
            "metrics": {"snapshot": {
                "success": 10, "failure": 1, "fail_open": 2, "strategy_switches": 0
            }}
        })
        .to_string();
        assert!(parse_status_document(&without_counter)
            .expect_err("no queue_drops")
            .contains("metrics.snapshot.queue_drops"));
        let without_state = serde_json::json!({
            "service": "AdaptiveDPI",
            "pipeline": "attached",
            "applied": true,
            "config": {"storage": "file", "version": 7},
            "metrics": {"snapshot": {
                "success": 0, "failure": 0, "fail_open": 0,
                "queue_drops": 0, "strategy_switches": 0
            }}
        })
        .to_string();
        assert!(parse_status_document(&without_state)
            .expect_err("no state")
            .contains("state"));
    }

    struct TimeoutRecorder {
        timeouts: RefCell<Vec<Duration>>,
        stdout: String,
    }

    impl CliRunner for TimeoutRecorder {
        fn run(&self, _step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
            self.timeouts.borrow_mut().push(timeout);
            Ok(CliOutcome {
                exit_code: 0,
                wall_ms: 1,
                stdout: self.stdout.clone(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn poll_bounds_each_attempt_by_the_remaining_deadline() {
        let poll_timeout = Duration::from_millis(150);
        let runner = TimeoutRecorder {
            timeouts: RefCell::new(Vec::new()),
            stdout: real_status_stdout("control_only", 4),
        };
        let sampler = CliStatusSampler::new(&runner, Duration::from_secs(30));
        let mut attempts = Vec::new();
        let error = sampler
            .poll_until_attached(poll_timeout, &mut attempts)
            .expect_err("never attached");
        assert!(error.contains("pipeline was not ready"), "{error}");
        let timeouts = runner.timeouts.borrow();
        assert!(!timeouts.is_empty(), "at least one attempt must run");
        assert_eq!(attempts.len(), timeouts.len());
        for timeout in timeouts.iter() {
            assert!(
                *timeout <= poll_timeout,
                "attempt {timeout:?} outlives the poll deadline {poll_timeout:?}"
            );
        }
    }

    #[test]
    fn sample_records_one_attempt_and_requires_attachment() {
        let runner = TimeoutRecorder {
            timeouts: RefCell::new(Vec::new()),
            stdout: real_status_stdout("attached", 4),
        };
        let sampler = CliStatusSampler::new(&runner, Duration::from_secs(30));
        let mut attempts = Vec::new();
        let snapshot = sampler.sample_once(&mut attempts).expect("attached");
        assert!(snapshot.is_attached());
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].exit_code, Some(0));

        let runner = TimeoutRecorder {
            timeouts: RefCell::new(Vec::new()),
            stdout: real_status_stdout("control_only", 4),
        };
        let sampler = CliStatusSampler::new(&runner, Duration::from_secs(30));
        let mut attempts = Vec::new();
        let error = sampler.sample_once(&mut attempts).expect_err("detached");
        assert!(error.contains("not attached"), "{error}");
        assert_eq!(attempts.len(), 1);
    }
}
