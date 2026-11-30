//! Task 14 guided journeys and bounded soak evidence gate.
//!
//! The pure planner, statistics, stop logic and evidence validator are tested
//! by the default suite. The three ignored cases at the end need both live
//! gates and are the only paths that may open a network request; CI never runs
//! them. The harness stores only coarse tokens and numbers: no page body,
//! header, cookie, token or session URL can enter the evidence schema.
//!
//! This target is deliberately separate from `live_site_matrix` and
//! `live_browser_baseline` so a Task 10 command cannot pick up a soak test.

#[path = "site_matrix.rs"]
mod site_matrix;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use site_matrix::{is_utc_timestamp, ErrorCategory, Phase, SiteId, LIVE_GATE_ENV};

/// Second gate for Task 14 guided journeys. It is required in addition to
/// LIVE_GATE_ENV, so an approved site-matrix window cannot be silently
/// reused for a soak run.
pub const LIVE_JOURNEY_GATE_ENV: &str = "ADPI_LIVE_JOURNEYS";

/// Optional bounded soak duration, in seconds. Absent means the default; an
/// empty, non-numeric or out-of-range value is BLOCKED, never clamped.
pub const SOAK_SECONDS_ENV: &str = "ADPI_SOAK_SECONDS";

/// Path to the operator-written Task 14 JSON evidence file, outside the repo.
pub const SOAK_EVIDENCE_ENV: &str = "ADPI_SOAK_EVIDENCE";

/// Commit under test, required by the evidence gate. The operator sets it from
/// `git rev-parse HEAD`; the evidence `candidate_commit` must equal it.
pub const CANDIDATE_COMMIT_ENV: &str = "ADPI_CANDIDATE_COMMIT";

/// Default soak budget when the operator does not set SOAK_SECONDS_ENV.
pub const SOAK_DEFAULT_SECONDS: u64 = 600;

/// Hard upper bound for an approved soak window.
pub const SOAK_MAX_SECONDS: u64 = 900;

/// Minimum iterations per measured step: the runbook loop runs ten probes or
/// actions per step, and a pass row must account for all of them.
pub const MIN_STEP_ITERATIONS: u64 = 10;

/// Iterations of the operator's control loop in runbook step 3.
pub const CONTROL_PROBE_ITERATIONS: u64 = MIN_STEP_ITERATIONS;

/// Upper bound of one HTTPS control probe, in seconds. Matches the
/// `--max-time 10` used by `control_https_probe` and the runbook step-3 loop:
/// every probe may consume its full `--max-time` before the operator records
/// `network_loss`.
pub const CONTROL_PROBE_MAX_SECONDS: u64 = 10;

/// Full control observations per run: step 3 feeds the evidence statistics and
/// step 7 repeats the same ten-probe loop as a provenance-only post-run check.
/// Either observation can cost the full loop in the worst case.
pub const CONTROL_OBSERVATIONS: u64 = 2;

/// Upper bound of one service journey step, in seconds.
pub const JOURNEY_STEP_CAP_SECONDS: u64 = 30;

/// Service start/stop, status calls, evidence write and the gate itself.
pub const SOAK_OVERHEAD_SECONDS: u64 = 120;

/// Worst-case approved-window cost in seconds: five capped journey steps, two
/// full control observations and overhead.
/// `= 5*30 + 2*10*10 + 120 = 470`, covered by the 600 s default budget.
#[must_use]
pub fn worst_case_soak_seconds() -> u64 {
    Journey::SERVICES.len() as u64 * JOURNEY_STEP_CAP_SECONDS
        + CONTROL_OBSERVATIONS * CONTROL_PROBE_ITERATIONS * CONTROL_PROBE_MAX_SECONDS
        + SOAK_OVERHEAD_SECONDS
}

/// Control site: outside the AdaptiveDPI allowlist matrix, measured with
/// AdaptiveDPI disabled before any target journey.
pub const CONTROL_HOST: &str = "example.com";
/// HTTPS URL shown to the operator for the control baseline.
pub const CONTROL_URL: &str = "https://example.com/";

/// Fixed public clone target. No credentials, query string or fragment is
/// allowed; evidence records the service slug, never this URL.
pub const GITHUB_CLONE_URL: &str = "https://github.com/octocat/Hello-World.git";

/// Only evidence schema version accepted by the Task 14 validator.
pub const SOAK_SCHEMA_VERSION: &str = "task14-journey-soak-v2";

/// One guided journey in the approved window. The control baseline is first
/// and uses a site outside the Task 10 allowlist matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Journey {
    /// Reachability of the Discord web app.
    DiscordConnect,
    /// Voice channel join and short audio check, confirmed by the operator.
    DiscordVoice,
    /// Public video playback start and continued playback.
    YouTubePlayback,
    /// Public feed load; authenticated content stays out of scope.
    TwitterFeed,
    /// Shallow clone of the fixed public GitHub repository.
    GitHubClone,
    /// Baseline control probe against a site outside the allowlist.
    ControlBaseline,
}

impl Journey {
    /// Control first, then the four target services in runbook order.
    pub const ALL: [Self; 6] = [
        Self::ControlBaseline,
        Self::DiscordConnect,
        Self::DiscordVoice,
        Self::YouTubePlayback,
        Self::TwitterFeed,
        Self::GitHubClone,
    ];

    /// The five measured services; the control is kept separate in evidence.
    pub const SERVICES: [Self; 5] = [
        Self::DiscordConnect,
        Self::DiscordVoice,
        Self::YouTubePlayback,
        Self::TwitterFeed,
        Self::GitHubClone,
    ];

    /// Stable lowercase slug used as a JSON token.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::DiscordConnect => "discord_connect",
            Self::DiscordVoice => "discord_voice",
            Self::YouTubePlayback => "youtube_playback",
            Self::TwitterFeed => "twitter_feed",
            Self::GitHubClone => "github_clone",
            Self::ControlBaseline => "control_baseline",
        }
    }

    /// Task 10 site covered by this journey, if any.
    #[must_use]
    pub const fn site(self) -> Option<SiteId> {
        match self {
            Self::DiscordConnect | Self::DiscordVoice => Some(SiteId::Discord),
            Self::YouTubePlayback => Some(SiteId::YouTube),
            Self::TwitterFeed => Some(SiteId::TwitterX),
            Self::GitHubClone => Some(SiteId::GitHub),
            Self::ControlBaseline => None,
        }
    }

    /// Fixed URL used to launch or verify the journey. No session parameters.
    #[must_use]
    pub const fn url(self) -> &'static str {
        match self {
            Self::DiscordConnect => "https://discord.com/app",
            Self::DiscordVoice => "https://discord.com/app",
            Self::YouTubePlayback => "https://www.youtube.com/",
            Self::TwitterFeed => "https://x.com/",
            Self::GitHubClone => GITHUB_CLONE_URL,
            Self::ControlBaseline => CONTROL_URL,
        }
    }

    /// Whether this is the out-of-allowlist control probe.
    #[must_use]
    pub const fn is_control(self) -> bool {
        matches!(self, Self::ControlBaseline)
    }

    /// A/B phase this journey must be recorded under: the control runs with
    /// AdaptiveDPI disabled, every service journey runs with it enabled.
    #[must_use]
    pub const fn required_phase(self) -> Phase {
        match self {
            Self::ControlBaseline => Phase::Baseline,
            Self::DiscordConnect
            | Self::DiscordVoice
            | Self::YouTubePlayback
            | Self::TwitterFeed
            | Self::GitHubClone => Phase::Adaptive,
        }
    }

    /// Parses the evidence token.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|journey| journey.slug() == token)
    }
}

impl fmt::Display for Journey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.slug())
    }
}

/// Outcome of one guided journey. Blocked is not a performance result: it
/// means the run stopped before the journey could be measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoakStatus {
    /// The operator confirmed the journey in the approved window.
    Pass,
    /// A coarse failure was observed.
    Fail,
    /// The step was not attempted; it cannot close coverage.
    NotRun,
    /// The run was stopped by a loss or a stop condition.
    Blocked,
}

impl SoakStatus {
    /// Stable token used in evidence JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::NotRun => "not_run",
            Self::Blocked => "blocked",
        }
    }

    /// Parses the evidence token.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "pass" => Some(Self::Pass),
            "fail" => Some(Self::Fail),
            "not_run" => Some(Self::NotRun),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// Why a soak run ended. Only completed can close the evidence gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// The full bounded plan finished.
    Completed,
    /// The control probe failed; the run is BLOCKED.
    NetworkLoss,
    /// The approved duration elapsed before completion.
    DurationExceeded,
    /// CPU, memory or queue-drop telemetry was unavailable or unhealthy.
    MetricsUnavailable,
    /// The owner aborted the window.
    OwnerAbort,
}

impl StopReason {
    /// Stable token used in evidence JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::NetworkLoss => "network_loss",
            Self::DurationExceeded => "duration_exceeded",
            Self::MetricsUnavailable => "metrics_unavailable",
            Self::OwnerAbort => "owner_abort",
        }
    }

    /// Parses the evidence token.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "completed" => Some(Self::Completed),
            "network_loss" => Some(Self::NetworkLoss),
            "duration_exceeded" => Some(Self::DurationExceeded),
            "metrics_unavailable" => Some(Self::MetricsUnavailable),
            "owner_abort" => Some(Self::OwnerAbort),
            _ => None,
        }
    }
}

/// Pure stop decision for one soak iteration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunDecision {
    /// Continue with the next journey iteration.
    Continue,
    /// The bounded duration ended normally.
    Finish,
    /// Stop immediately and mark the run BLOCKED.
    Blocked(StopReason),
}

/// Decides whether the run continues, finishes or is BLOCKED.
///
/// Loss takes precedence over the budget: a failed control probe is never
/// reported as a successful soak just because time ran out.
#[must_use]
pub fn run_decision(control_reachable: bool, elapsed: Duration, budget: Duration) -> RunDecision {
    if !control_reachable {
        return RunDecision::Blocked(StopReason::NetworkLoss);
    }
    if elapsed >= budget {
        return RunDecision::Finish;
    }
    RunDecision::Continue
}

/// Nearest-rank percentile over microsecond samples.
fn percentile_us(sorted: &[u64], percent: u64) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let len = u128::try_from(sorted.len()).ok()?;
    let rank = (len * u128::from(percent)).div_ceil(100).max(1);
    let index = usize::try_from(rank - 1).ok()?;
    sorted.get(index).copied()
}

/// Nearest-rank p50/p95 summary. Empty input is not a measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatencySummary {
    /// Number of latency samples.
    pub samples: u64,
    /// 50th percentile, in microseconds.
    pub p50_us: u64,
    /// 95th percentile, in microseconds.
    pub p95_us: u64,
}

impl LatencySummary {
    /// Builds a summary from microsecond samples.
    #[must_use]
    pub fn from_us(samples: &[u64]) -> Option<Self> {
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        Some(Self {
            samples: u64::try_from(samples.len()).ok()?,
            p50_us: percentile_us(&sorted, 50)?,
            p95_us: percentile_us(&sorted, 95)?,
        })
    }

    /// Builds a summary from durations, truncated to whole microseconds.
    #[must_use]
    pub fn from_durations(samples: &[Duration]) -> Option<Self> {
        let values: Vec<u64> = samples
            .iter()
            .map(|sample| u64::try_from(sample.as_micros()).unwrap_or(u64::MAX))
            .collect();
        Self::from_us(&values)
    }
}

/// Completed journeys per minute, using integer arithmetic so the value is
/// reproducible from the stored iteration count and elapsed time.
#[must_use]
pub fn throughput_ops_per_minute(iterations: u64, elapsed: Duration) -> u64 {
    let millis = elapsed.as_millis();
    if millis == 0 {
        return 0;
    }
    let value = u128::from(iterations) * 60_000 / millis;
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Peak resource numbers for one journey. Only numbers are stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceSummary {
    /// Peak normalized CPU use, 0..=100.
    pub cpu_peak_percent: u32,
    /// Peak working set, in MiB.
    pub memory_peak_mb: u64,
    /// Adapter queue drops observed during the journey.
    pub queue_drops: u64,
}

impl ResourceSummary {
    /// Builds a resource summary, rejecting impossible ranges.
    pub fn new(
        cpu_peak_percent: u32,
        memory_peak_mb: u64,
        queue_drops: u64,
    ) -> Result<Self, EvidenceError> {
        if cpu_peak_percent > 100 || memory_peak_mb > 1_048_576 {
            return Err(EvidenceError::InvalidValue { field: "resources" });
        }
        Ok(Self {
            cpu_peak_percent,
            memory_peak_mb,
            queue_drops,
        })
    }
}

/// One measured service result: the control and each of the five journeys use
/// the same shape, so no free-text field can be added for one of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceResult {
    /// Journey that produced the numbers.
    pub journey: Journey,
    /// A/B phase: baseline for the control, adaptive for every service.
    pub phase: Phase,
    /// Coarse outcome.
    pub status: SoakStatus,
    /// Coarse failure category.
    pub error_category: ErrorCategory,
    /// Completed iterations inside the bounded window.
    pub iterations: u64,
    /// Measured duration of the journey, in milliseconds.
    pub elapsed_ms: u64,
    /// Per-iteration journey latency summary.
    pub latency: LatencySummary,
    /// Throughput recomputed from iterations and elapsed time.
    pub throughput_ops_per_minute: u64,
    /// Peak CPU, memory and queue drops.
    pub resources: ResourceSummary,
}

impl ServiceResult {
    /// Builds a result and recomputes throughput to detect inconsistent input.
    #[allow(clippy::too_many_arguments)] // all fields are evidence columns, not optional knobs
    pub fn new(
        journey: Journey,
        phase: Phase,
        status: SoakStatus,
        error_category: ErrorCategory,
        iterations: u64,
        elapsed_ms: u64,
        latency: LatencySummary,
        throughput_ops_per_minute: u64,
        resources: ResourceSummary,
    ) -> Result<Self, EvidenceError> {
        if phase != journey.required_phase() {
            return Err(EvidenceError::InvalidValue { field: "phase" });
        }
        match (status, error_category) {
            (SoakStatus::Fail, ErrorCategory::None) => {
                return Err(EvidenceError::InvalidValue {
                    field: "error_category",
                });
            }
            (SoakStatus::Pass | SoakStatus::NotRun | SoakStatus::Blocked, category)
                if category != ErrorCategory::None =>
            {
                return Err(EvidenceError::InvalidValue {
                    field: "error_category",
                });
            }
            _ => {}
        }
        if latency.samples > iterations {
            return Err(EvidenceError::InvalidValue { field: "samples" });
        }
        // A recorded pass means the journey produced at least one real
        // latency sample; zero percentiles are not a measurement.
        if status == SoakStatus::Pass && latency.p50_us == 0 {
            return Err(EvidenceError::InvalidValue { field: "p50_us" });
        }
        if status == SoakStatus::Pass && latency.p95_us == 0 {
            return Err(EvidenceError::InvalidValue { field: "p95_us" });
        }
        if latency.p50_us > latency.p95_us {
            return Err(EvidenceError::InvalidValue { field: "p50_us" });
        }
        if status != SoakStatus::NotRun && (iterations == 0 || latency.samples == 0) {
            return Err(EvidenceError::InvalidValue {
                field: "iterations",
            });
        }
        if status != SoakStatus::NotRun && elapsed_ms == 0 {
            return Err(EvidenceError::InvalidValue {
                field: "elapsed_ms",
            });
        }
        if latency.p95_us > elapsed_ms.saturating_mul(1_000) {
            return Err(EvidenceError::InvalidValue { field: "p95_us" });
        }
        // A pass row records one latency sample per completed iteration, and a
        // real step runs the full ten-iteration loop. Fewer samples than
        // iterations, or a shorter loop, is not the procedure the runbook
        // measures, so it cannot close the gate as a pass. Failed or blocked
        // rows may record a partial loop; the gate rejects them for their
        // stop reason, not for the counts.
        if status == SoakStatus::Pass && latency.samples != iterations {
            return Err(EvidenceError::InvalidValue { field: "samples" });
        }
        if status == SoakStatus::Pass && iterations < MIN_STEP_ITERATIONS {
            return Err(EvidenceError::InvalidValue {
                field: "iterations",
            });
        }
        let elapsed = Duration::from_millis(elapsed_ms);
        if throughput_ops_per_minute != Self::expected_throughput(iterations, elapsed) {
            return Err(EvidenceError::InvalidValue {
                field: "throughput_ops_per_minute",
            });
        }
        Ok(Self {
            journey,
            phase,
            status,
            error_category,
            iterations,
            elapsed_ms,
            latency,
            throughput_ops_per_minute,
            resources,
        })
    }

    fn expected_throughput(iterations: u64, elapsed: Duration) -> u64 {
        throughput_ops_per_minute(iterations, elapsed)
    }
}

/// Identity and timing of an approved soak window. Every string is a restricted
/// token, so a pasted credential cannot be smuggled into the evidence file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoakMetadata {
    /// Identifier of the owner-approved window.
    pub window_id: String,
    /// Operator role that ran and recorded the window.
    pub operator: String,
    /// Candidate commit under test.
    pub candidate_commit: String,
    /// Config version applied in the window.
    pub config_version: String,
    /// Filter identifier applied in the window.
    pub filter_id: String,
    /// Start of the window, RFC 3339 UTC.
    pub started_at_utc: String,
    /// End of the window, RFC 3339 UTC.
    pub ended_at_utc: String,
    /// Approved duration budget in seconds, at most SOAK_MAX_SECONDS.
    pub duration_budget_seconds: u64,
}

impl SoakMetadata {
    /// Validates metadata tokens, timestamps and the duration budget.
    #[allow(clippy::too_many_arguments)] // all fields are evidence columns, not optional knobs
    pub fn new(
        window_id: &str,
        operator: &str,
        candidate_commit: &str,
        config_version: &str,
        filter_id: &str,
        started_at_utc: &str,
        ended_at_utc: &str,
        duration_budget_seconds: u64,
    ) -> Result<Self, EvidenceError> {
        validate_token(window_id, "window_id")?;
        validate_token(operator, "operator")?;
        validate_commit(candidate_commit, "candidate_commit")?;
        validate_token(config_version, "config_version")?;
        validate_token(filter_id, "filter_id")?;
        if !is_utc_timestamp(started_at_utc) {
            return Err(EvidenceError::InvalidValue {
                field: "started_at_utc",
            });
        }
        if !is_utc_timestamp(ended_at_utc) || ended_at_utc < started_at_utc {
            return Err(EvidenceError::InvalidValue {
                field: "ended_at_utc",
            });
        }
        if !(1..=SOAK_MAX_SECONDS).contains(&duration_budget_seconds) {
            return Err(EvidenceError::InvalidValue {
                field: "duration_budget_seconds",
            });
        }
        let span =
            utc_span_seconds(started_at_utc, ended_at_utc).ok_or(EvidenceError::InvalidValue {
                field: "ended_at_utc",
            })?;
        // A zero-length window cannot bound any measurement, and a window
        // longer than the approved budget is not the approved window.
        if span == 0 || span > duration_budget_seconds {
            return Err(EvidenceError::InvalidValue {
                field: "ended_at_utc",
            });
        }
        Ok(Self {
            window_id: window_id.to_owned(),
            operator: operator.to_owned(),
            candidate_commit: candidate_commit.to_owned(),
            config_version: config_version.to_owned(),
            filter_id: filter_id.to_owned(),
            started_at_utc: started_at_utc.to_owned(),
            ended_at_utc: ended_at_utc.to_owned(),
            duration_budget_seconds,
        })
    }
}

/// Complete Task 14 evidence document: metadata, control baseline and one
/// result per service. It contains no body, header, cookie or token field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoakEvidence {
    /// Fixed schema token.
    pub schema_version: String,
    /// Approved window identity and timing.
    pub metadata: SoakMetadata,
    /// Why the run ended.
    pub stop_reason: StopReason,
    /// Control-site baseline with AdaptiveDPI disabled.
    pub control: ServiceResult,
    /// Per-service results, one per Journey::SERVICES member.
    pub services: Vec<ServiceResult>,
}

/// Why an evidence document cannot be used as a Task 14 result. Values and
/// unknown field names are never rendered: only known field names are named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    /// No evidence path was supplied.
    MissingInput,
    /// The evidence path cannot be read.
    Unreadable {
        /// Operating-system error kind.
        kind: std::io::ErrorKind,
        /// Path that was read.
        path: PathBuf,
    },
    /// The document is not a JSON object.
    BadJson,
    /// A field outside the fixed schema appeared; the name is redacted.
    UnexpectedField,
    /// A required field is absent.
    MissingField(&'static str),
    /// A value failed its range or token check.
    InvalidValue {
        /// Known field name.
        field: &'static str,
    },
    /// Coverage or health requirement was not met.
    Incomplete(&'static str),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingInput => write!(
                formatter,
                "no soak evidence supplied: set {SOAK_EVIDENCE_ENV} to a completed JSON file"
            ),
            Self::Unreadable { kind, path } => write!(
                formatter,
                "soak evidence cannot be read ({kind:?}): {}",
                path.display()
            ),
            Self::BadJson => formatter.write_str("soak evidence is not valid UTF-8 JSON"),
            Self::UnexpectedField => {
                formatter.write_str("field outside the Task 14 evidence schema (name redacted)")
            }
            Self::MissingField(field) => write!(formatter, "missing field: {field}"),
            Self::InvalidValue { field } => {
                write!(formatter, "invalid value for {field} (value redacted)")
            }
            Self::Incomplete(detail) => write!(formatter, "incomplete soak evidence: {detail}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// civil-from-days inverse). The timestamp was already validated.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Seconds since the Unix epoch for a validated `YYYY-MM-DDTHH:MM:SSZ` value.
fn utc_epoch_seconds(value: &str) -> Option<u64> {
    if !is_utc_timestamp(value) {
        return None;
    }
    let year = value.get(0..4)?.parse::<i64>().ok()?;
    let month = value.get(5..7)?.parse::<i64>().ok()?;
    let day = value.get(8..10)?.parse::<i64>().ok()?;
    let hour = value.get(11..13)?.parse::<u64>().ok()?;
    let minute = value.get(14..16)?.parse::<u64>().ok()?;
    let second = value.get(17..19)?.parse::<u64>().ok()?;
    let days = u64::try_from(days_from_civil(year, month, day)).ok()?;
    days.checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)
}

/// Wall-clock span of the approved window in whole seconds.
fn utc_span_seconds(started_at_utc: &str, ended_at_utc: &str) -> Option<u64> {
    utc_epoch_seconds(ended_at_utc)?.checked_sub(utc_epoch_seconds(started_at_utc)?)
}

fn validate_token(value: &str, field: &'static str) -> Result<(), EvidenceError> {
    let bytes = value.as_bytes();
    let lowered = value.to_ascii_lowercase();
    let looks_like_secret = [
        "bearer",
        "token",
        "secret",
        "cookie",
        "password",
        "credential",
        "authorization",
        "session",
    ]
    .iter()
    .any(|word| lowered.contains(word));
    if bytes.is_empty()
        || bytes.len() > 128
        || looks_like_secret
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(EvidenceError::InvalidValue { field });
    }
    Ok(())
}

fn validate_commit(value: &str, field: &'static str) -> Result<(), EvidenceError> {
    let bytes = value.as_bytes();
    // Evidence carries the full digest. Short forms are fixture-only: a short
    // SHA cannot be compared with `git rev-parse HEAD`.
    if bytes.len() != 40 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(EvidenceError::InvalidValue { field });
    }
    Ok(())
}

fn expect_object<'a>(
    value: &'a serde_json::Value,
    field: &'static str,
) -> Result<&'a serde_json::Map<String, serde_json::Value>, EvidenceError> {
    value
        .as_object()
        .ok_or(EvidenceError::InvalidValue { field })
}

fn expect_keys(
    object: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&'static str],
) -> Result<(), EvidenceError> {
    if let Some(missing) = allowed.iter().find(|key| !object.contains_key(**key)) {
        return Err(EvidenceError::MissingField(missing));
    }
    if object.len() != allowed.len() {
        return Err(EvidenceError::UnexpectedField);
    }
    Ok(())
}

fn string_field<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    key: &'static str,
) -> Result<&'a str, EvidenceError> {
    object
        .get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or(EvidenceError::InvalidValue { field: key })
}

fn number_field(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &'static str,
) -> Result<u64, EvidenceError> {
    object
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .ok_or(EvidenceError::InvalidValue { field: key })
}

fn service_to_json(result: &ServiceResult) -> serde_json::Value {
    serde_json::json!({
        "journey": result.journey.slug(),
        "phase": result.phase.as_str(),
        "status": result.status.as_str(),
        "error_category": result.error_category.as_str(),
        "iterations": result.iterations,
        "elapsed_ms": result.elapsed_ms,
        "latency": {
            "samples": result.latency.samples,
            "p50_us": result.latency.p50_us,
            "p95_us": result.latency.p95_us,
        },
        "throughput_ops_per_minute": result.throughput_ops_per_minute,
        "resources": {
            "cpu_peak_percent": result.resources.cpu_peak_percent,
            "memory_peak_mb": result.resources.memory_peak_mb,
            "queue_drops": result.resources.queue_drops,
        },
    })
}

const SERVICE_KEYS: [&str; 9] = [
    "journey",
    "phase",
    "status",
    "error_category",
    "iterations",
    "elapsed_ms",
    "latency",
    "throughput_ops_per_minute",
    "resources",
];

fn parse_service(value: &serde_json::Value) -> Result<ServiceResult, EvidenceError> {
    let object = expect_object(value, "service")?;
    expect_keys(object, &SERVICE_KEYS)?;
    let journey = Journey::from_token(string_field(object, "journey")?)
        .ok_or(EvidenceError::InvalidValue { field: "journey" })?;
    let phase = Phase::from_token(string_field(object, "phase")?)
        .ok_or(EvidenceError::InvalidValue { field: "phase" })?;
    let status = SoakStatus::from_token(string_field(object, "status")?)
        .ok_or(EvidenceError::InvalidValue { field: "status" })?;
    let error_category = ErrorCategory::from_token(string_field(object, "error_category")?).ok_or(
        EvidenceError::InvalidValue {
            field: "error_category",
        },
    )?;
    let iterations = number_field(object, "iterations")?;
    let elapsed_ms = number_field(object, "elapsed_ms")?;
    let throughput = number_field(object, "throughput_ops_per_minute")?;

    let latency_object = expect_object(
        object
            .get("latency")
            .ok_or(EvidenceError::MissingField("latency"))?,
        "latency",
    )?;
    expect_keys(latency_object, &["samples", "p50_us", "p95_us"])?;
    let latency = LatencySummary {
        samples: number_field(latency_object, "samples")?,
        p50_us: number_field(latency_object, "p50_us")?,
        p95_us: number_field(latency_object, "p95_us")?,
    };
    if latency.samples > iterations {
        return Err(EvidenceError::InvalidValue { field: "samples" });
    }

    let resources_object = expect_object(
        object
            .get("resources")
            .ok_or(EvidenceError::MissingField("resources"))?,
        "resources",
    )?;
    expect_keys(
        resources_object,
        &["cpu_peak_percent", "memory_peak_mb", "queue_drops"],
    )?;
    let resources = ResourceSummary::new(
        u32::try_from(number_field(resources_object, "cpu_peak_percent")?).map_err(|_| {
            EvidenceError::InvalidValue {
                field: "cpu_peak_percent",
            }
        })?,
        number_field(resources_object, "memory_peak_mb")?,
        number_field(resources_object, "queue_drops")?,
    )?;

    ServiceResult::new(
        journey,
        phase,
        status,
        error_category,
        iterations,
        elapsed_ms,
        latency,
        throughput,
        resources,
    )
}

impl SoakEvidence {
    /// Builds an evidence document from validated metadata and results.
    #[must_use]
    pub fn new(
        metadata: SoakMetadata,
        stop_reason: StopReason,
        control: ServiceResult,
        services: Vec<ServiceResult>,
    ) -> Self {
        Self {
            schema_version: SOAK_SCHEMA_VERSION.to_owned(),
            metadata,
            stop_reason,
            control,
            services,
        }
    }

    /// Serializes only the fixed schema fields as pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let document = serde_json::json!({
            "schema_version": self.schema_version,
            "window_id": self.metadata.window_id,
            "operator": self.metadata.operator,
            "candidate_commit": self.metadata.candidate_commit,
            "config_version": self.metadata.config_version,
            "filter_id": self.metadata.filter_id,
            "started_at_utc": self.metadata.started_at_utc,
            "ended_at_utc": self.metadata.ended_at_utc,
            "duration_budget_seconds": self.metadata.duration_budget_seconds,
            "stop_reason": self.stop_reason.as_str(),
            "control": service_to_json(&self.control),
            "services": self.services.iter().map(service_to_json).collect::<Vec<_>>(),
        });
        serde_json::to_string_pretty(&document).expect("fixed schema is serializable")
    }

    /// Parses an evidence document, rejecting any field outside the schema.
    pub fn parse_json(text: &str) -> Result<Self, EvidenceError> {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|_| EvidenceError::BadJson)?;
        let object = expect_object(&value, "schema_version")?;
        expect_keys(
            object,
            &[
                "schema_version",
                "window_id",
                "operator",
                "candidate_commit",
                "config_version",
                "filter_id",
                "started_at_utc",
                "ended_at_utc",
                "duration_budget_seconds",
                "stop_reason",
                "control",
                "services",
            ],
        )?;
        if string_field(object, "schema_version")? != SOAK_SCHEMA_VERSION {
            return Err(EvidenceError::InvalidValue {
                field: "schema_version",
            });
        }
        let metadata = SoakMetadata::new(
            string_field(object, "window_id")?,
            string_field(object, "operator")?,
            string_field(object, "candidate_commit")?,
            string_field(object, "config_version")?,
            string_field(object, "filter_id")?,
            string_field(object, "started_at_utc")?,
            string_field(object, "ended_at_utc")?,
            number_field(object, "duration_budget_seconds")?,
        )?;
        let stop_reason = StopReason::from_token(string_field(object, "stop_reason")?).ok_or(
            EvidenceError::InvalidValue {
                field: "stop_reason",
            },
        )?;
        let control = parse_service(
            object
                .get("control")
                .ok_or(EvidenceError::MissingField("control"))?,
        )?;
        let services_value = object
            .get("services")
            .and_then(serde_json::Value::as_array)
            .ok_or(EvidenceError::InvalidValue { field: "services" })?;
        let services = services_value
            .iter()
            .map(parse_service)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(metadata, stop_reason, control, services))
    }

    /// Checks coverage and health. A failed or stopped run is BLOCKED, not a
    /// successful soak result; a missing service cannot be inferred from a
    /// replay or a synthetic loopback.
    pub fn ensure_complete(&self) -> Result<(), EvidenceError> {
        if self.schema_version != SOAK_SCHEMA_VERSION {
            return Err(EvidenceError::InvalidValue {
                field: "schema_version",
            });
        }
        if self.stop_reason != StopReason::Completed {
            return Err(EvidenceError::Incomplete(
                "the run did not complete; its stop reason marks it BLOCKED",
            ));
        }
        if !self.control.journey.is_control()
            || self.control.phase != Phase::Baseline
            || self.control.status != SoakStatus::Pass
            || self.control.error_category != ErrorCategory::None
        {
            return Err(EvidenceError::Incomplete(
                "the control baseline is not a healthy pass",
            ));
        }
        if self.services.len() != Journey::SERVICES.len() {
            return Err(EvidenceError::Incomplete(
                "expected exactly one result per service journey",
            ));
        }
        for journey in Journey::SERVICES {
            let matches = self
                .services
                .iter()
                .filter(|result| result.journey == journey)
                .count();
            if matches != 1 {
                return Err(EvidenceError::Incomplete(
                    "each service journey must appear exactly once",
                ));
            }
        }
        // The runbook measures the services in a fixed order; a reordered
        // array is not the recorded procedure.
        for (result, journey) in self.services.iter().zip(Journey::SERVICES) {
            if result.journey != journey {
                return Err(EvidenceError::Incomplete(
                    "service results must follow the fixed runbook order",
                ));
            }
        }
        let mut total_elapsed_ms = 0u64;
        for result in self.services.iter().chain(std::iter::once(&self.control)) {
            if result.phase != result.journey.required_phase() {
                return Err(EvidenceError::Incomplete(
                    "a result is recorded under the wrong A/B phase",
                ));
            }
            if result.status != SoakStatus::Pass || result.error_category != ErrorCategory::None {
                return Err(EvidenceError::Incomplete(
                    "a non-pass or blocked service result cannot close the gate",
                ));
            }
            // StopReason::Completed was established above. A positive
            // queue-drop delta contradicts a healthy completed pass: the
            // runbook makes any growth a metrics_unavailable stop, so the row
            // cannot close the gate. A non-completed row may record drops.
            if result.resources.queue_drops > 0 {
                return Err(EvidenceError::Incomplete(
                    "a completed pass row reports queue drops; stop_reason must be metrics_unavailable",
                ));
            }
            if result.iterations == 0 || result.latency.samples == 0 || result.elapsed_ms == 0 {
                return Err(EvidenceError::Incomplete(
                    "a service result without measured samples is not evidence",
                ));
            }
            // The control row legitimately records 0/0 because AdaptiveDPI
            // is off. Copying that pair into a service row copies "not
            // applicable", not a measurement, so the gate stays incomplete.
            if !result.journey.is_control() {
                if result.resources.cpu_peak_percent == 0 && result.resources.memory_peak_mb == 0 {
                    return Err(EvidenceError::Incomplete(
                        "a service pass row copied the control 0/0 resource pair",
                    ));
                }
                if result.resources.memory_peak_mb == 0 {
                    return Err(EvidenceError::Incomplete(
                        "a service pass row has no memory measurement",
                    ));
                }
            }
            let elapsed = Duration::from_millis(result.elapsed_ms);
            if elapsed > Duration::from_secs(self.metadata.duration_budget_seconds) {
                return Err(EvidenceError::InvalidValue {
                    field: "elapsed_ms",
                });
            }
            total_elapsed_ms = total_elapsed_ms.checked_add(result.elapsed_ms).ok_or(
                EvidenceError::InvalidValue {
                    field: "elapsed_ms",
                },
            )?;
            if result.throughput_ops_per_minute
                != ServiceResult::expected_throughput(result.iterations, elapsed)
            {
                return Err(EvidenceError::InvalidValue {
                    field: "throughput_ops_per_minute",
                });
            }
            // The constructor enforces the same rules; re-check them here so a
            // hand-built struct literal cannot bypass the gate as a pass.
            if result.status == SoakStatus::Pass && result.latency.samples != result.iterations {
                return Err(EvidenceError::InvalidValue { field: "samples" });
            }
            if result.status == SoakStatus::Pass && result.iterations < MIN_STEP_ITERATIONS {
                return Err(EvidenceError::InvalidValue {
                    field: "iterations",
                });
            }
            // The control runs with AdaptiveDPI off, so 0/0 is its only honest
            // value: any nonzero control CPU or memory is fabricated, not
            // measured.
            if result.journey.is_control()
                && (result.resources.cpu_peak_percent != 0 || result.resources.memory_peak_mb != 0)
            {
                return Err(EvidenceError::Incomplete(
                    "control resources must be 0/0: AdaptiveDPI is off, nonzero control resources are fabricated",
                ));
            }
        }
        // The background counter collects during every service step. An
        // all-zero CPU column across the five service rows means the
        // collection was dead; a single zero next to a measured memory value
        // stays allowed. The control row is exempt: 0/0 is its only honest
        // value and is checked above, not here.
        if self
            .services
            .iter()
            .all(|result| result.resources.cpu_peak_percent == 0)
        {
            return Err(EvidenceError::Incomplete(
                "every service row reports zero CPU: the background counter column is dead",
            ));
        }
        let budget_ms = self.metadata.duration_budget_seconds.saturating_mul(1_000);
        if total_elapsed_ms > budget_ms {
            return Err(EvidenceError::InvalidValue {
                field: "elapsed_ms",
            });
        }
        let span = utc_span_seconds(&self.metadata.started_at_utc, &self.metadata.ended_at_utc)
            .ok_or(EvidenceError::InvalidValue {
                field: "ended_at_utc",
            })?;
        // A completed document must fit inside its own window: the six step
        // durations cannot add up to more wall-clock time than the window
        // actually covered, and a zero-length window proves nothing.
        if span == 0 {
            return Err(EvidenceError::InvalidValue {
                field: "ended_at_utc",
            });
        }
        if span > self.metadata.duration_budget_seconds {
            return Err(EvidenceError::InvalidValue {
                field: "ended_at_utc",
            });
        }
        if total_elapsed_ms > span.saturating_mul(1_000) {
            return Err(EvidenceError::InvalidValue {
                field: "elapsed_ms",
            });
        }
        Ok(())
    }
}

/// Binds the evidence candidate to the operator-declared commit and, when the
/// harness runs inside a checkout, to the current HEAD.
///
/// The environment value is required. A missing value, a different declared
/// commit or a different HEAD is incomplete evidence, never a pass.
pub fn verify_candidate_commit(
    evidence_commit: &str,
    declared_commit: Option<&str>,
    git_head: Option<&str>,
) -> Result<(), EvidenceError> {
    let declared =
        declared_commit
            .filter(|value| !value.is_empty())
            .ok_or(EvidenceError::Incomplete(
                "ADPI_CANDIDATE_COMMIT is required and was not set",
            ))?;
    if evidence_commit != declared {
        return Err(EvidenceError::Incomplete(
            "candidate_commit does not match ADPI_CANDIDATE_COMMIT",
        ));
    }
    if let Some(head) = git_head.filter(|value| !value.is_empty()) {
        if evidence_commit != head {
            return Err(EvidenceError::Incomplete(
                "candidate_commit does not match git rev-parse HEAD",
            ));
        }
    }
    Ok(())
}

/// Validates the range an approved soak may use. A budget shorter than the
/// documented worst case cannot contain the run; anything above the ceiling
/// was never approved. This is the executable minimum gate.
fn validate_soak_budget_seconds(seconds: u64) -> Result<(), EvidenceError> {
    if seconds < worst_case_soak_seconds() || seconds > SOAK_MAX_SECONDS {
        return Err(EvidenceError::InvalidValue {
            field: "duration_budget_seconds",
        });
    }
    Ok(())
}

/// Links the evidence budget to the operator's `ADPI_SOAK_SECONDS` value.
///
/// A gate that reads a different budget than the run was approved for cannot
/// prove the run was bounded, so a mismatch is incomplete evidence. A budget
/// below the worst case is rejected before the equality check.
pub fn verify_soak_budget(metadata: &SoakMetadata, budget: Duration) -> Result<(), EvidenceError> {
    validate_soak_budget_seconds(metadata.duration_budget_seconds)?;
    if metadata.duration_budget_seconds != budget.as_secs() {
        return Err(EvidenceError::Incomplete(
            "duration_budget_seconds does not match ADPI_SOAK_SECONDS",
        ));
    }
    Ok(())
}

/// Rejects evidence recorded from a checkout with uncommitted changes. A
/// candidate commit cannot be bound to a tree that differs from that commit;
/// the flag comes from `git status --porcelain` at the live gate only.
pub fn verify_clean_checkout(dirty: bool) -> Result<(), EvidenceError> {
    if dirty {
        return Err(EvidenceError::Incomplete(
            "the checkout has uncommitted changes; commit or stash before recording evidence",
        ));
    }
    Ok(())
}

/// Parses the optional soak budget. Absent means the default; any present but
/// invalid or too-short value is BLOCKED and never silently clamped.
fn parse_soak_budget(value: Option<&str>) -> Result<Duration, EvidenceError> {
    let Some(value) = value else {
        return Ok(Duration::from_secs(SOAK_DEFAULT_SECONDS));
    };
    let seconds = value
        .parse::<u64>()
        .map_err(|_| EvidenceError::InvalidValue {
            field: "duration_budget_seconds",
        })?;
    validate_soak_budget_seconds(seconds)?;
    Ok(Duration::from_secs(seconds))
}

fn soak_budget_from_env() -> Result<Duration, EvidenceError> {
    let value = std::env::var(SOAK_SECONDS_ENV).ok();
    parse_soak_budget(value.as_deref())
}

fn site_matrix_gate() -> Result<(), String> {
    match std::env::var(LIVE_GATE_ENV).as_deref() {
        Ok("1") => Ok(()),
        _ => Err(format!(
            "live site matrix is gated: set {LIVE_GATE_ENV}=1 inside an approved window"
        )),
    }
}

fn journey_gate() -> Result<(), String> {
    site_matrix_gate()?;
    match std::env::var(LIVE_JOURNEY_GATE_ENV).as_deref() {
        Ok("1") => Ok(()),
        _ => Err(format!(
            "journey/soak harness is gated: set {LIVE_JOURNEY_GATE_ENV}=1 in addition to              {LIVE_GATE_ENV}=1 inside an owner-approved window"
        )),
    }
}

fn require_journey_live() {
    if let Err(reason) = journey_gate() {
        panic!("BLOCKED: {reason}");
    }
}

fn blocked_soak(error: &EvidenceError) -> ! {
    panic!(
        "BLOCKED: {error}
         Task 14 journey/soak evidence is missing, invalid or not healthy.          Do not fabricate results and do not turn this test into a no-op."
    )
}

fn soak_evidence_path() -> Result<PathBuf, EvidenceError> {
    match std::env::var_os(SOAK_EVIDENCE_ENV) {
        Some(path) if !path.is_empty() => Ok(PathBuf::from(path)),
        _ => Err(EvidenceError::MissingInput),
    }
}

/// Parses evidence bytes, mapping undecodable input to `BadJson`: an
/// encoding failure is a malformed document, not an unreadable file.
fn parse_evidence_bytes(bytes: &[u8]) -> Result<SoakEvidence, EvidenceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| EvidenceError::BadJson)?;
    SoakEvidence::parse_json(text)
}

/// Lexical containment on already-canonicalized paths. Canonicalization itself
/// happens in `reject_evidence_inside_repo`; this predicate stays pure so
/// default tests can pin it without touching the filesystem.
fn path_inside_dir(path: &Path, dir: &Path) -> bool {
    path.starts_with(dir)
}

/// Repository root for the in-repo evidence rejection, if the harness runs
/// inside a checkout. A read-only local command, used only by the live gate.
fn repo_root() -> Option<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let root = text.trim();
    (!root.is_empty()).then(|| PathBuf::from(root))
}

/// Rejects an evidence path inside the repository. `git status --porcelain`
/// cannot see ignored paths, so an in-repo artifact would otherwise pass the
/// cleanliness check while still polluting the worktree; the canonicalized
/// prefix comparison holds independent of git status and ignore rules.
fn reject_evidence_inside_repo(path: &Path) -> Result<(), EvidenceError> {
    let root = match repo_root() {
        Some(root) => root,
        // Outside a checkout there is no worktree to protect.
        None => return Ok(()),
    };
    let canonical_root = fs::canonicalize(&root).unwrap_or(root);
    // The file must exist to be read; if it does not, the read below reports
    // Unreadable. Resolve what can be resolved so a missing file inside the
    // repo is still rejected before the read.
    let canonical_path = fs::canonicalize(path).ok().or_else(|| {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())?;
        let file = path.file_name()?;
        fs::canonicalize(parent).ok().map(|dir| dir.join(file))
    });
    let inside = canonical_path
        .map(|candidate| path_inside_dir(&candidate, &canonical_root))
        .unwrap_or(false);
    if inside {
        return Err(EvidenceError::Incomplete(
            "soak evidence must be written outside the repository: an in-repo path is rejected even when git ignores it",
        ));
    }
    Ok(())
}

fn load_soak_evidence() -> Result<SoakEvidence, EvidenceError> {
    let path = soak_evidence_path()?;
    reject_evidence_inside_repo(&path)?;
    let bytes = fs::read(&path).map_err(|error| EvidenceError::Unreadable {
        kind: error.kind(),
        path,
    })?;
    parse_evidence_bytes(&bytes)
}

/// Parses the status code from the first line of an HTTP response head.
fn parse_status_line(head: &str) -> Option<u16> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let status = parts.next()?.parse::<u16>().ok()?;
    (100..=599).contains(&status).then_some(status)
}

/// A healthy control response is 2xx or 3xx; everything else stops the run.
fn control_status_ok(status: u16) -> bool {
    (200..400).contains(&status)
}

/// Performs one real HTTPS/443 exchange with the control site.
///
/// The probe goes through the same TLS path a browser journey uses (the system
/// `curl` with the system trust store), not a plaintext port-80 socket. Only a
/// parsed 2xx/3xx status line is accepted; a network error, a missing `curl`
/// binary, a 4xx/5xx or an unparsable head is a lost control and BLOCKS the run.
/// Response heads are dropped and never printed or stored.
fn control_https_probe(host: &str) -> bool {
    let url = format!("https://{host}/");
    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--head",
            "--proto",
            "=https",
            "--max-redirs",
            "0",
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            url.as_str(),
        ])
        .output();
    match output {
        Ok(output) if output.status.success() => {
            let head = String::from_utf8_lossy(&output.stdout);
            parse_status_line(&head).is_some_and(control_status_ok)
        }
        Ok(_) | Err(_) => false,
    }
}

/// Current HEAD when the harness runs inside a checkout; absent otherwise.
fn git_head() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let head = text.trim();
    (!head.is_empty()).then(|| head.to_owned())
}

/// Whether the checkout has uncommitted changes. A missing or failing `git`
/// call is treated as dirty: the gate cannot prove a clean candidate tree.
/// Read-only local command, used only by the ignored evidence gate.
fn git_checkout_dirty() -> bool {
    let Ok(output) = Command::new("git").args(["status", "--porcelain"]).output() else {
        return true;
    };
    if !output.status.success() {
        return true;
    }
    !String::from_utf8_lossy(&output.stdout).trim().is_empty()
}

/// Validates the `ADPI_SOAK_SECONDS` value only. `parse_soak_budget` has
/// already blocked every out-of-range or non-numeric value, so this case
/// confirms the approved value was accepted, is non-zero and is the value the
/// gate actually uses. The aggregate sum/span gate is the third live test,
/// `task14_live_journey_soak_evidence_is_complete_and_unblocked`, which runs
/// `ensure_complete` on the operator's JSON.
#[test]
#[ignore = "Task 14 soak budget env value: needs ADPI_LIVE_SITE_MATRIX=1 and ADPI_LIVE_JOURNEYS=1; no network"]
fn task14_live_soak_budget_env_value_is_valid() {
    require_journey_live();
    let budget = soak_budget_from_env().unwrap_or_else(|error| blocked_soak(&error));
    assert!(
        (worst_case_soak_seconds()..=SOAK_MAX_SECONDS).contains(&budget.as_secs()),
        "the approved soak budget must cover {}+ seconds and fit {SOAK_MAX_SECONDS}s",
        worst_case_soak_seconds()
    );
    if let Ok(value) = std::env::var(SOAK_SECONDS_ENV) {
        assert_eq!(
            budget.as_secs(),
            value
                .parse::<u64>()
                .expect("the gate already validated the env value"),
            "the gate must use the operator's approved budget"
        );
    }
}

#[test]
#[ignore = "Task 14 control probe: opens one real HTTPS/443 request to example.com; needs both live gates"]
fn task14_live_control_probe_marks_loss_as_blocked() {
    require_journey_live();
    let budget = soak_budget_from_env().unwrap_or_else(|error| blocked_soak(&error));
    let started = Instant::now();
    let reachable = control_https_probe(CONTROL_HOST);
    if let RunDecision::Blocked(reason) = run_decision(reachable, started.elapsed(), budget) {
        panic!(
            "BLOCKED: the HTTPS control probe did not return 2xx/3xx ({}); the run stops before any journey",
            reason.as_str()
        );
    }
}

#[test]
#[ignore = "Task 14 evidence gate: needs ADPI_SOAK_EVIDENCE from an owner-approved window"]
fn task14_live_journey_soak_evidence_is_complete_and_unblocked() {
    require_journey_live();
    let budget = soak_budget_from_env().unwrap_or_else(|error| blocked_soak(&error));
    let evidence = load_soak_evidence().unwrap_or_else(|error| blocked_soak(&error));
    verify_soak_budget(&evidence.metadata, budget).unwrap_or_else(|error| blocked_soak(&error));
    let declared = std::env::var(CANDIDATE_COMMIT_ENV).ok();
    verify_candidate_commit(
        &evidence.metadata.candidate_commit,
        declared.as_deref(),
        git_head().as_deref(),
    )
    .unwrap_or_else(|error| blocked_soak(&error));
    verify_clean_checkout(git_checkout_dirty()).unwrap_or_else(|error| blocked_soak(&error));
    evidence
        .ensure_complete()
        .unwrap_or_else(|error| blocked_soak(&error));
}

#[cfg(test)]
mod task14_tests {
    use super::*;

    /// Synthetic 40-hex candidate used by the fixtures. Real evidence carries
    /// the full `git rev-parse HEAD`; short forms are fixture-only and the
    /// validator rejects them.
    const FIXTURE_COMMIT: &str = "bada87e0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6";

    /// Second synthetic digest used for mismatch cases.
    const OTHER_COMMIT: &str = "df03517a1b2c3d4e5f60718293a4b5c6d7e8f901";

    fn latency() -> LatencySummary {
        LatencySummary::from_us(&[1_000; 10]).expect("ten samples")
    }

    /// The control runs with AdaptiveDPI off, so 0/0 is its only honest value
    /// (not applicable, not zero load); every service step measures 12/512.
    fn resources_for(journey: Journey) -> ResourceSummary {
        if journey.is_control() {
            ResourceSummary::new(0, 0, 0).expect("control records 0/0")
        } else {
            ResourceSummary::new(12, 512, 0).expect("valid resources")
        }
    }

    fn result(journey: Journey) -> ServiceResult {
        // Ten iterations in six seconds = 100 operations per minute.
        ServiceResult::new(
            journey,
            journey.required_phase(),
            SoakStatus::Pass,
            ErrorCategory::None,
            10,
            6_000,
            latency(),
            100,
            resources_for(journey),
        )
        .expect("valid result")
    }

    fn result_with(journey: Journey, elapsed_ms: u64) -> ServiceResult {
        let iterations = 10;
        ServiceResult::new(
            journey,
            journey.required_phase(),
            SoakStatus::Pass,
            ErrorCategory::None,
            iterations,
            elapsed_ms,
            latency(),
            throughput_ops_per_minute(iterations, Duration::from_millis(elapsed_ms)),
            resources_for(journey),
        )
        .expect("valid result")
    }

    fn metadata() -> SoakMetadata {
        SoakMetadata::new(
            "window-2026-11-30-01",
            "owner",
            FIXTURE_COMMIT,
            "config-v3",
            "filter-v2",
            "2026-11-30T10:00:00Z",
            "2026-11-30T10:02:00Z",
            120,
        )
        .expect("valid metadata")
    }

    fn evidence() -> SoakEvidence {
        SoakEvidence::new(
            metadata(),
            StopReason::Completed,
            result(Journey::ControlBaseline),
            Journey::SERVICES
                .iter()
                .map(|journey| result(*journey))
                .collect(),
        )
    }

    #[test]
    fn journey_plan_covers_control_and_the_four_services_exactly_once() {
        assert_eq!(Journey::ALL.len(), 6);
        assert_eq!(Journey::SERVICES.len(), 5);
        let mut slugs: Vec<&str> = Journey::ALL.iter().map(|journey| journey.slug()).collect();
        slugs.sort_unstable();
        slugs.dedup();
        assert_eq!(slugs.len(), 6);
        assert_eq!(Journey::ControlBaseline.site(), None);
        assert_eq!(Journey::DiscordConnect.site(), Some(SiteId::Discord));
        assert_eq!(Journey::DiscordVoice.site(), Some(SiteId::Discord));
        assert_eq!(Journey::YouTubePlayback.site(), Some(SiteId::YouTube));
        assert_eq!(Journey::TwitterFeed.site(), Some(SiteId::TwitterX));
        assert_eq!(Journey::GitHubClone.site(), Some(SiteId::GitHub));
        for journey in Journey::ALL {
            assert_eq!(Journey::from_token(journey.slug()), Some(journey));
            assert!(journey.url().starts_with("https://"));
        }
    }

    #[test]
    fn journey_urls_carry_no_credentials_or_session_parameters() {
        for journey in Journey::ALL {
            let url = journey.url();
            assert!(!url.contains('@'), "{url} contains userinfo");
            assert!(!url.contains('?'), "{url} contains a query string");
            assert!(!url.contains('#'), "{url} contains a fragment");
        }
        assert_eq!(
            GITHUB_CLONE_URL,
            "https://github.com/octocat/Hello-World.git"
        );
        assert!(
            SiteId::ALL
                .iter()
                .all(|site| site.allowlist_domain() != CONTROL_HOST),
            "control stays outside the allowlist"
        );
    }

    #[test]
    fn nearest_rank_percentiles_use_one_based_ranks() {
        let summary = LatencySummary::from_us(&[5, 1, 3, 2, 4]).expect("samples");
        assert_eq!(summary.samples, 5);
        assert_eq!(summary.p50_us, 3);
        assert_eq!(summary.p95_us, 5);
        let even = LatencySummary::from_us(&[10, 20, 30, 40]).expect("samples");
        assert_eq!((even.p50_us, even.p95_us), (20, 40));
        assert_eq!(LatencySummary::from_us(&[]), None);
        assert_eq!(
            LatencySummary::from_durations(&[Duration::from_micros(7)]),
            Some(LatencySummary {
                samples: 1,
                p50_us: 7,
                p95_us: 7
            })
        );
    }

    #[test]
    fn throughput_is_reproducible_from_iterations_and_elapsed_time() {
        assert_eq!(throughput_ops_per_minute(10, Duration::from_secs(6)), 100);
        assert_eq!(
            throughput_ops_per_minute(1, Duration::from_millis(500)),
            120
        );
        assert_eq!(throughput_ops_per_minute(1, Duration::ZERO), 0);
    }

    #[test]
    fn budget_accepts_default_and_rejects_out_of_range_or_garbage() {
        assert_eq!(
            parse_soak_budget(None),
            Ok(Duration::from_secs(SOAK_DEFAULT_SECONDS))
        );
        assert_eq!(parse_soak_budget(Some("470")), Ok(Duration::from_secs(470)));
        assert_eq!(parse_soak_budget(Some("600")), Ok(Duration::from_secs(600)));
        assert_eq!(parse_soak_budget(Some("900")), Ok(Duration::from_secs(900)));
        // Anything below the measured 470 s worst case is BLOCKED, never
        // silently extended to the default.
        for bad in ["", "0", "120", "300", "469", "901", "-1", "60s", "1.5"] {
            assert_eq!(
                parse_soak_budget(Some(bad)),
                Err(EvidenceError::InvalidValue {
                    field: "duration_budget_seconds"
                }),
                "{bad} must be BLOCKED"
            );
        }
    }

    #[test]
    fn network_loss_takes_precedence_over_the_budget() {
        assert_eq!(
            run_decision(false, Duration::from_secs(1_000), Duration::from_secs(1)),
            RunDecision::Blocked(StopReason::NetworkLoss)
        );
        assert_eq!(
            run_decision(true, Duration::from_secs(900), Duration::from_secs(900)),
            RunDecision::Finish
        );
        assert_eq!(
            run_decision(true, Duration::from_secs(1), Duration::from_secs(900)),
            RunDecision::Continue
        );
    }

    #[test]
    fn valid_evidence_round_trips_through_json_and_passes_the_gate() {
        let original = evidence();
        let json = original.to_json();
        let parsed = SoakEvidence::parse_json(&json).expect("fixture parses");
        assert_eq!(parsed, original);
        assert!(parsed.ensure_complete().is_ok());
        for field in [
            "window_id",
            "candidate_commit",
            "config_version",
            "filter_id",
            "phase",
            "control",
            "services",
            "throughput_ops_per_minute",
            "queue_drops",
        ] {
            assert!(json.contains(field), "missing evidence field: {field}");
        }
    }

    #[test]
    fn evidence_rejects_unknown_fields_without_echoing_them() {
        let mut value: serde_json::Value =
            serde_json::from_str(&evidence().to_json()).expect("fixture JSON");
        let secret = "TOPSECRET-COOKIE-VALUE";
        value
            .as_object_mut()
            .expect("object")
            .insert(secret.to_owned(), serde_json::json!("x"));
        let text = serde_json::to_string(&value).expect("serialized");
        let error = SoakEvidence::parse_json(&text).expect_err("extra field is rejected");
        let rendered = error.to_string();
        assert!(!rendered.contains(secret), "leaked field name: {rendered}");
        assert_eq!(error, EvidenceError::UnexpectedField);
    }

    #[test]
    fn evidence_rejects_credentials_in_token_fields() {
        let secret = "Bearer-abcdef-token";
        let error = SoakMetadata::new(
            secret,
            "owner",
            FIXTURE_COMMIT,
            "config-v3",
            "filter-v2",
            "2026-11-30T10:00:00Z",
            "2026-11-30T10:02:00Z",
            120,
        )
        .expect_err("a credential is not a window id");
        assert_eq!(error, EvidenceError::InvalidValue { field: "window_id" });
        assert!(
            !error.to_string().contains(secret),
            "parser error leaked a rejected value"
        );
    }

    #[test]
    fn blocked_or_incomplete_runs_cannot_close_the_gate() {
        let stopped = SoakEvidence::new(
            metadata(),
            StopReason::NetworkLoss,
            result(Journey::ControlBaseline),
            Journey::SERVICES
                .iter()
                .map(|journey| result(*journey))
                .collect(),
        );
        assert!(matches!(
            stopped.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));

        let mut blocked_service = result(Journey::DiscordVoice);
        blocked_service.status = SoakStatus::Blocked;
        let mut services: Vec<ServiceResult> = Journey::SERVICES
            .iter()
            .map(|journey| result(*journey))
            .collect();
        services[1] = blocked_service;
        let blocked = SoakEvidence::new(
            metadata(),
            StopReason::Completed,
            result(Journey::ControlBaseline),
            services,
        );
        assert!(matches!(
            blocked.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));

        let missing = SoakEvidence::new(
            metadata(),
            StopReason::Completed,
            result(Journey::ControlBaseline),
            Journey::SERVICES[..4]
                .iter()
                .map(|journey| result(*journey))
                .collect(),
        );
        assert!(matches!(
            missing.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));
    }

    #[test]
    fn control_must_be_a_healthy_pass_outside_the_allowlist() {
        let mut control = result(Journey::ControlBaseline);
        control.status = SoakStatus::Fail;
        let error = SoakEvidence::new(
            metadata(),
            StopReason::Completed,
            control,
            Journey::SERVICES
                .iter()
                .map(|journey| result(*journey))
                .collect(),
        )
        .ensure_complete()
        .expect_err("a failed control is not a baseline");
        assert!(matches!(error, EvidenceError::Incomplete(_)));
    }

    #[test]
    fn inconsistent_numbers_and_resource_ranges_are_rejected() {
        let mut service = result(Journey::GitHubClone);
        service.throughput_ops_per_minute = 999;
        assert_eq!(
            ServiceResult::new(
                service.journey,
                service.phase,
                service.status,
                service.error_category,
                service.iterations,
                service.elapsed_ms,
                service.latency,
                service.throughput_ops_per_minute,
                service.resources,
            ),
            Err(EvidenceError::InvalidValue {
                field: "throughput_ops_per_minute"
            })
        );
        assert_eq!(
            ResourceSummary::new(101, 512, 0),
            Err(EvidenceError::InvalidValue { field: "resources" })
        );
        assert_eq!(
            ServiceResult::new(
                Journey::DiscordConnect,
                Phase::Adaptive,
                SoakStatus::Fail,
                ErrorCategory::None,
                1,
                1,
                latency(),
                60_000,
                ResourceSummary::new(1, 1, 0).expect("resources"),
            ),
            Err(EvidenceError::InvalidValue {
                field: "error_category"
            })
        );
    }

    #[test]
    fn phase_is_mandatory_and_tied_to_the_journey() {
        assert_eq!(result(Journey::ControlBaseline).phase, Phase::Baseline);
        assert_eq!(result(Journey::DiscordVoice).phase, Phase::Adaptive);
        assert_eq!(
            ServiceResult::new(
                Journey::DiscordConnect,
                Phase::Baseline,
                SoakStatus::Pass,
                ErrorCategory::None,
                1,
                1_000,
                latency(),
                60_000,
                ResourceSummary::new(1, 1, 0).expect("resources"),
            ),
            Err(EvidenceError::InvalidValue { field: "phase" })
        );

        let mut value: serde_json::Value =
            serde_json::from_str(&evidence().to_json()).expect("fixture JSON");
        value["services"][0]
            .as_object_mut()
            .expect("service object")
            .remove("phase");
        let text = serde_json::to_string(&value).expect("serialized");
        assert_eq!(
            SoakEvidence::parse_json(&text).expect_err("phase is mandatory"),
            EvidenceError::MissingField("phase")
        );

        let mut wrong = evidence();
        wrong.services[0].phase = Phase::Baseline;
        assert!(matches!(
            wrong.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));
    }

    #[test]
    fn summed_steps_and_window_span_must_fit_the_budget() {
        assert_eq!(
            utc_epoch_seconds("1970-01-01T00:00:00Z"),
            Some(0),
            "epoch anchor"
        );
        assert_eq!(
            utc_span_seconds("2026-11-30T10:00:00Z", "2026-11-30T10:02:00Z"),
            Some(120)
        );

        let over_budget = SoakEvidence::new(
            metadata(),
            StopReason::Completed,
            result_with(Journey::ControlBaseline, 30_000),
            Journey::SERVICES
                .iter()
                .map(|journey| result_with(*journey, 30_000))
                .collect(),
        );
        assert_eq!(
            over_budget
                .ensure_complete()
                .expect_err("six 30s steps exceed 120s"),
            EvidenceError::InvalidValue {
                field: "elapsed_ms"
            }
        );

        assert_eq!(
            SoakMetadata::new(
                "window-2026-11-30-01",
                "owner",
                FIXTURE_COMMIT,
                "config-v3",
                "filter-v2",
                "2026-11-30T10:00:00Z",
                "2026-11-30T10:02:01Z",
                120,
            ),
            Err(EvidenceError::InvalidValue {
                field: "ended_at_utc"
            })
        );
    }

    #[test]
    fn candidate_commit_is_bound_to_the_declared_commit_and_head() {
        assert!(verify_candidate_commit(
            FIXTURE_COMMIT,
            Some(FIXTURE_COMMIT),
            Some(FIXTURE_COMMIT)
        )
        .is_ok());
        assert!(verify_candidate_commit(FIXTURE_COMMIT, Some(FIXTURE_COMMIT), None).is_ok());
        for (declared, head) in [
            (None, Some(FIXTURE_COMMIT)),
            (Some(OTHER_COMMIT), Some(FIXTURE_COMMIT)),
            (Some(FIXTURE_COMMIT), Some(OTHER_COMMIT)),
        ] {
            assert!(
                matches!(
                    verify_candidate_commit(FIXTURE_COMMIT, declared, head),
                    Err(EvidenceError::Incomplete(_))
                ),
                "declared {declared:?} and HEAD {head:?} must not close the gate"
            );
        }
    }

    #[test]
    fn candidate_commit_requires_the_full_forty_hex_digest() {
        assert_eq!(FIXTURE_COMMIT.len(), 40);
        assert_eq!(OTHER_COMMIT.len(), 40);

        let build = |commit: &str| {
            SoakMetadata::new(
                "window-2026-11-30-01",
                "owner",
                commit,
                "config-v3",
                "filter-v2",
                "2026-11-30T10:00:00Z",
                "2026-11-30T10:02:00Z",
                120,
            )
        };
        for short in ["bada87e", "bada87ef1c2d", ""] {
            assert_eq!(
                build(short),
                Err(EvidenceError::InvalidValue {
                    field: "candidate_commit"
                }),
                "{short} is a fixture-only short form"
            );
        }
        let too_long = format!("{FIXTURE_COMMIT}0");
        assert_eq!(
            build(&too_long),
            Err(EvidenceError::InvalidValue {
                field: "candidate_commit"
            })
        );
        assert!(build(FIXTURE_COMMIT).is_ok());
    }

    #[test]
    fn soak_budget_must_cover_the_worst_case_and_match_the_approved_metadata() {
        let with_budget = |seconds| {
            SoakMetadata::new(
                "window-2026-11-30-01",
                "owner",
                FIXTURE_COMMIT,
                "config-v3",
                "filter-v2",
                "2026-11-30T10:00:00Z",
                "2026-11-30T10:02:00Z",
                seconds,
            )
            .expect("valid metadata")
        };
        // The procedure's worst case is 470 s. A shorter approved window
        // cannot contain it, whatever the evidence claims.
        for short in [120, 300] {
            assert_eq!(
                verify_soak_budget(&with_budget(short), Duration::from_secs(short)),
                Err(EvidenceError::InvalidValue {
                    field: "duration_budget_seconds"
                }),
                "{short}s cannot cover the worst case"
            );
        }
        for approved in [470, 600, 900] {
            assert!(
                verify_soak_budget(&with_budget(approved), Duration::from_secs(approved)).is_ok(),
                "{approved}s is an approved budget"
            );
        }
        assert!(matches!(
            verify_soak_budget(&with_budget(600), Duration::from_secs(601)),
            Err(EvidenceError::Incomplete(_))
        ));
    }

    #[test]
    fn control_probe_accepts_only_2xx_and_3xx_status_lines() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(parse_status_line("HTTP/2 301\r\n"), Some(301));
        assert_eq!(parse_status_line("HTTP/1.0 599 X"), Some(599));
        assert_eq!(parse_status_line("HTTP/1.1 99 X"), None);
        assert_eq!(parse_status_line("200 OK"), None);
        assert_eq!(parse_status_line(""), None);
        for ok in [200u16, 204, 302, 399] {
            assert!(control_status_ok(ok), "{ok} must be healthy");
        }
        for blocked in [100u16, 199, 400, 404, 500] {
            assert!(!control_status_ok(blocked), "{blocked} must stop the run");
        }
    }

    #[test]
    fn impossible_latency_and_elapsed_values_are_rejected() {
        let build = |latency: LatencySummary, iterations: u64, elapsed_ms: u64| {
            ServiceResult::new(
                Journey::DiscordConnect,
                Phase::Adaptive,
                SoakStatus::Pass,
                ErrorCategory::None,
                iterations,
                elapsed_ms,
                latency,
                throughput_ops_per_minute(iterations, Duration::from_millis(elapsed_ms)),
                ResourceSummary::new(1, 1, 0).expect("resources"),
            )
        };
        assert_eq!(
            build(latency(), 10, 0).expect_err("zero elapsed is not a measurement"),
            EvidenceError::InvalidValue {
                field: "elapsed_ms"
            }
        );
        assert_eq!(
            build(
                LatencySummary {
                    samples: 11,
                    p50_us: 1,
                    p95_us: 2
                },
                10,
                1_000
            )
            .expect_err("more samples than iterations"),
            EvidenceError::InvalidValue { field: "samples" }
        );
        assert_eq!(
            build(
                LatencySummary {
                    samples: 1,
                    p50_us: 3,
                    p95_us: 2
                },
                1,
                1_000
            )
            .expect_err("p50 above p95"),
            EvidenceError::InvalidValue { field: "p50_us" }
        );
        assert_eq!(
            build(
                LatencySummary {
                    samples: 1,
                    p50_us: 1,
                    p95_us: 2_000_000
                },
                1,
                1
            )
            .expect_err("p95 longer than the step"),
            EvidenceError::InvalidValue { field: "p95_us" }
        );
        assert_eq!(
            build(
                LatencySummary {
                    samples: 1,
                    p50_us: 0,
                    p95_us: 0
                },
                1,
                1_000
            )
            .expect_err("a pass row cannot claim zero p50"),
            EvidenceError::InvalidValue { field: "p50_us" }
        );
        assert_eq!(
            build(
                LatencySummary {
                    samples: 1,
                    p50_us: 1,
                    p95_us: 0
                },
                1,
                1_000
            )
            .expect_err("a pass row cannot claim zero p95"),
            EvidenceError::InvalidValue { field: "p95_us" }
        );
    }

    #[test]
    fn completed_rows_must_fit_the_window_span_and_span_must_be_positive() {
        // A zero-length approved window cannot bound any measurement.
        assert_eq!(
            SoakMetadata::new(
                "window-2026-11-30-01",
                "owner",
                FIXTURE_COMMIT,
                "config-v3",
                "filter-v2",
                "2026-11-30T10:00:00Z",
                "2026-11-30T10:00:00Z",
                120,
            ),
            Err(EvidenceError::InvalidValue {
                field: "ended_at_utc"
            })
        );

        // Every row fits the 300s budget, but six 30s rows need 180s while the
        // recorded window is only 120s. The sum-vs-span invariant must catch
        // what the independent per-row budget check cannot.
        let wide_budget = SoakMetadata::new(
            "window-2026-11-30-01",
            "owner",
            FIXTURE_COMMIT,
            "config-v3",
            "filter-v2",
            "2026-11-30T10:00:00Z",
            "2026-11-30T10:02:00Z",
            300,
        )
        .expect("valid metadata");
        let wider_than_span = SoakEvidence::new(
            wide_budget,
            StopReason::Completed,
            result_with(Journey::ControlBaseline, 30_000),
            Journey::SERVICES
                .iter()
                .map(|journey| result_with(*journey, 30_000))
                .collect(),
        );
        assert_eq!(
            wider_than_span
                .ensure_complete()
                .expect_err("six 30s rows do not fit a 120s span"),
            EvidenceError::InvalidValue {
                field: "elapsed_ms"
            }
        );

        // A metadata value that bypassed the constructor is rejected as well.
        let mut zero_span = evidence();
        zero_span.metadata.ended_at_utc = zero_span.metadata.started_at_utc.clone();
        assert_eq!(
            zero_span
                .ensure_complete()
                .expect_err("a completed document needs a positive span"),
            EvidenceError::InvalidValue {
                field: "ended_at_utc"
            }
        );

        // Boundary: six 20s rows exactly fill the 120s span and budget.
        let exact = SoakEvidence::new(
            metadata(),
            StopReason::Completed,
            result_with(Journey::ControlBaseline, 20_000),
            Journey::SERVICES
                .iter()
                .map(|journey| result_with(*journey, 20_000))
                .collect(),
        );
        assert!(
            exact.ensure_complete().is_ok(),
            "sum == span*1000 == budget must be allowed"
        );
    }

    #[test]
    fn completed_pass_rows_must_have_zero_queue_drops() {
        // Hand-written fixture: every field is valid and the document parses,
        // but one service row reports a positive queue-drop delta while the
        // stop reason says the run completed. The gate must reject it.
        let fixture = r#"{
  "schema_version": "task14-journey-soak-v2",
  "window_id": "window-2026-11-30-01",
  "operator": "owner",
  "candidate_commit": "bada87e0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6",
  "config_version": "config-v3",
  "filter_id": "filter-v2",
  "started_at_utc": "2026-11-30T10:00:00Z",
  "ended_at_utc": "2026-11-30T10:02:00Z",
  "duration_budget_seconds": 120,
  "stop_reason": "completed",
  "control": {
    "journey": "control_baseline",
    "phase": "baseline",
    "status": "pass",
    "error_category": "none",
    "iterations": 10,
    "elapsed_ms": 6000,
    "latency": { "samples": 10, "p50_us": 1000, "p95_us": 1000 },
    "throughput_ops_per_minute": 100,
    "resources": { "cpu_peak_percent": 0, "memory_peak_mb": 0, "queue_drops": 0 }
  },
  "services": [
    {
      "journey": "discord_connect",
      "phase": "adaptive",
      "status": "pass",
      "error_category": "none",
      "iterations": 10,
      "elapsed_ms": 6000,
      "latency": { "samples": 10, "p50_us": 1000, "p95_us": 1000 },
      "throughput_ops_per_minute": 100,
      "resources": { "cpu_peak_percent": 12, "memory_peak_mb": 512, "queue_drops": 3 }
    },
    {
      "journey": "discord_voice",
      "phase": "adaptive",
      "status": "pass",
      "error_category": "none",
      "iterations": 10,
      "elapsed_ms": 6000,
      "latency": { "samples": 10, "p50_us": 1000, "p95_us": 1000 },
      "throughput_ops_per_minute": 100,
      "resources": { "cpu_peak_percent": 12, "memory_peak_mb": 512, "queue_drops": 0 }
    },
    {
      "journey": "youtube_playback",
      "phase": "adaptive",
      "status": "pass",
      "error_category": "none",
      "iterations": 10,
      "elapsed_ms": 6000,
      "latency": { "samples": 10, "p50_us": 1000, "p95_us": 1000 },
      "throughput_ops_per_minute": 100,
      "resources": { "cpu_peak_percent": 12, "memory_peak_mb": 512, "queue_drops": 0 }
    },
    {
      "journey": "twitter_feed",
      "phase": "adaptive",
      "status": "pass",
      "error_category": "none",
      "iterations": 10,
      "elapsed_ms": 6000,
      "latency": { "samples": 10, "p50_us": 1000, "p95_us": 1000 },
      "throughput_ops_per_minute": 100,
      "resources": { "cpu_peak_percent": 12, "memory_peak_mb": 512, "queue_drops": 0 }
    },
    {
      "journey": "github_clone",
      "phase": "adaptive",
      "status": "pass",
      "error_category": "none",
      "iterations": 10,
      "elapsed_ms": 6000,
      "latency": { "samples": 10, "p50_us": 1000, "p95_us": 1000 },
      "throughput_ops_per_minute": 100,
      "resources": { "cpu_peak_percent": 12, "memory_peak_mb": 512, "queue_drops": 0 }
    }
  ]
}"#;
        let parsed = SoakEvidence::parse_json(fixture).expect("hand-written fixture parses");
        assert!(matches!(
            parsed.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));

        // The same gate applies to the control row: repair the service row and
        // move the positive delta into the control baseline.
        let mut value: serde_json::Value = serde_json::from_str(fixture).expect("fixture JSON");
        value["services"][0]["resources"]["queue_drops"] = serde_json::json!(0);
        value["control"]["resources"]["queue_drops"] = serde_json::json!(2);
        let control_dirty = SoakEvidence::parse_json(&value.to_string()).expect("parses");
        assert!(matches!(
            control_dirty.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));

        // A failed/stopped run may still record a positive delta; the gate
        // rejects that stop reason anyway, so the parser stays permissive.
        ResourceSummary::new(12, 512, 3).expect("a metric-failure row records drops");
    }

    #[test]
    fn soak_budget_covers_the_real_two_observation_worst_case() {
        // Runbook 10.3: five journey steps capped at 30 s each, two full
        // control observations of ten probes at up to 10 s (`--max-time`)
        // each, plus service start/stop, status calls, evidence write and gate
        // overhead. The worst case is computed from the same constants the
        // procedure and the validator use, then pinned to its literal value
        // so a silent constant change breaks this test instead of the budget.
        assert_eq!(JOURNEY_STEP_CAP_SECONDS, 30);
        assert_eq!(CONTROL_PROBE_ITERATIONS, MIN_STEP_ITERATIONS);
        assert_eq!(CONTROL_PROBE_MAX_SECONDS, 10);
        assert_eq!(CONTROL_OBSERVATIONS, 2);
        assert_eq!(SOAK_OVERHEAD_SECONDS, 120);
        assert_eq!(
            worst_case_soak_seconds(),
            Journey::SERVICES.len() as u64 * JOURNEY_STEP_CAP_SECONDS
                + CONTROL_OBSERVATIONS * CONTROL_PROBE_ITERATIONS * CONTROL_PROBE_MAX_SECONDS
                + SOAK_OVERHEAD_SECONDS,
        );
        assert_eq!(worst_case_soak_seconds(), 470);
        assert!(
            SOAK_DEFAULT_SECONDS >= worst_case_soak_seconds(),
            "the default budget must cover the real worst case"
        );
        assert!(worst_case_soak_seconds() <= SOAK_MAX_SECONDS);
    }

    #[test]
    fn control_resource_template_cannot_close_a_service_row() {
        let mut value: serde_json::Value =
            serde_json::from_str(&evidence().to_json()).expect("fixture JSON");
        // The runbook records 0/0 for the control row (AdaptiveDPI off).
        let control_resources = serde_json::json!({
            "cpu_peak_percent": 0,
            "memory_peak_mb": 0,
            "queue_drops": 0
        });
        value["control"]["resources"] = control_resources.clone();

        // The exact control 0/0 pair copied into each service row must not
        // pass as a service measurement, even though the phase stays adaptive.
        for service in value["services"].as_array_mut().expect("services") {
            service["resources"] = control_resources.clone();
        }
        let copied = SoakEvidence::parse_json(&value.to_string()).expect("parses");
        assert!(matches!(
            copied.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));

        // A nonzero CPU reading cannot stand in for a missing memory sample.
        let mut value: serde_json::Value =
            serde_json::from_str(&evidence().to_json()).expect("fixture JSON");
        for service in value["services"].as_array_mut().expect("services") {
            service["resources"]["cpu_peak_percent"] = serde_json::json!(12);
            service["resources"]["memory_peak_mb"] = serde_json::json!(0);
        }
        let no_memory = SoakEvidence::parse_json(&value.to_string()).expect("parses");
        assert!(matches!(
            no_memory.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));

        assert!(evidence().ensure_complete().is_ok());
    }

    #[test]
    fn nearest_rank_p50_is_not_a_wall_clock_sum_bound() {
        let build = |p50_us: u64, p95_us: u64, elapsed_ms: u64| {
            ServiceResult::new(
                Journey::DiscordConnect,
                Phase::Adaptive,
                SoakStatus::Pass,
                ErrorCategory::None,
                10,
                elapsed_ms,
                LatencySummary {
                    samples: 10,
                    p50_us,
                    p95_us,
                },
                throughput_ops_per_minute(10, Duration::from_millis(elapsed_ms)),
                ResourceSummary::new(12, 512, 0).expect("resources"),
            )
        };
        // Nearest-rank p50 is the fifth of ten ascending samples, so at least
        // six samples are >= p50. Multiplying p50 by all ten samples invents
        // an invariant the operator cannot record and rejects a real step:
        // 6*166_000 us fits 1_000 ms, while 10*166_000 us does not.
        assert!(
            build(166_000, 900_000, 1_000).is_ok(),
            "p50 must not be multiplied by every sample"
        );
        // The bounds that can actually be recorded still apply.
        assert_eq!(
            build(166_000, 1_000_001, 1_000).expect_err("p95 above the step"),
            EvidenceError::InvalidValue { field: "p95_us" }
        );
        assert_eq!(
            build(1_000_001, 1_000_001, 1_000).expect_err("p50 above the step"),
            EvidenceError::InvalidValue { field: "p95_us" }
        );
    }

    #[test]
    fn bad_json_error_names_the_utf8_json_requirement() {
        assert_eq!(
            EvidenceError::BadJson.to_string(),
            "soak evidence is not valid UTF-8 JSON"
        );
        let bom = format!("\u{feff}{}", evidence().to_json());
        assert_eq!(
            SoakEvidence::parse_json(&bom).expect_err("a BOM is not valid evidence"),
            EvidenceError::BadJson
        );
    }

    #[test]
    fn dirty_checkout_cannot_close_the_gate() {
        assert!(verify_clean_checkout(false).is_ok());
        assert!(matches!(
            verify_clean_checkout(true),
            Err(EvidenceError::Incomplete(_))
        ));
    }

    #[test]
    fn pass_rows_need_one_sample_per_iteration_and_a_full_loop() {
        // Constructor: a pass row records one latency sample per iteration.
        let mismatch = ServiceResult::new(
            Journey::DiscordConnect,
            Phase::Adaptive,
            SoakStatus::Pass,
            ErrorCategory::None,
            10,
            6_000,
            LatencySummary {
                samples: 9,
                p50_us: 1_000,
                p95_us: 1_000,
            },
            throughput_ops_per_minute(10, Duration::from_millis(6_000)),
            ResourceSummary::new(12, 512, 0).expect("resources"),
        );
        assert_eq!(
            mismatch,
            Err(EvidenceError::InvalidValue { field: "samples" })
        );
        // A short loop is not the ten-iteration procedure the runbook runs.
        let short = ServiceResult::new(
            Journey::DiscordConnect,
            Phase::Adaptive,
            SoakStatus::Pass,
            ErrorCategory::None,
            5,
            3_000,
            LatencySummary {
                samples: 5,
                p50_us: 1_000,
                p95_us: 1_000,
            },
            throughput_ops_per_minute(5, Duration::from_millis(3_000)),
            ResourceSummary::new(12, 512, 0).expect("resources"),
        );
        assert_eq!(
            short,
            Err(EvidenceError::InvalidValue {
                field: "iterations"
            })
        );
        // A failed row may record a partial loop; the gate rejects it for its
        // stop reason, not for the counts, so the parser stays permissive.
        let partial_fail = ServiceResult::new(
            Journey::DiscordConnect,
            Phase::Adaptive,
            SoakStatus::Fail,
            ErrorCategory::Timeout,
            5,
            3_000,
            LatencySummary {
                samples: 5,
                p50_us: 1_000,
                p95_us: 1_000,
            },
            throughput_ops_per_minute(5, Duration::from_millis(3_000)),
            ResourceSummary::new(12, 512, 0).expect("resources"),
        );
        assert!(partial_fail.is_ok());
        // The gate re-checks the same rules so a struct literal bypassing the
        // constructor (all fields are public) still cannot close it as a pass.
        let mut services: Vec<ServiceResult> = Journey::SERVICES
            .iter()
            .map(|journey| result(*journey))
            .collect();
        services[0].latency.samples = 9;
        let bypassed = SoakEvidence::new(
            metadata(),
            StopReason::Completed,
            result(Journey::ControlBaseline),
            services,
        );
        assert_eq!(
            bypassed.ensure_complete(),
            Err(EvidenceError::InvalidValue { field: "samples" })
        );
    }

    #[test]
    fn service_results_follow_the_fixed_runbook_order() {
        let mut shuffled = evidence();
        shuffled.services.swap(0, 1);
        assert!(matches!(
            shuffled.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));
        assert!(evidence().ensure_complete().is_ok());
    }

    #[test]
    fn dead_cpu_column_cannot_close_the_gate() {
        // Every service row at zero CPU means the background collection never
        // delivered a sample, even though memory and latency look measured.
        let mut value: serde_json::Value =
            serde_json::from_str(&evidence().to_json()).expect("fixture JSON");
        for service in value["services"].as_array_mut().expect("services") {
            service["resources"]["cpu_peak_percent"] = serde_json::json!(0);
        }
        let dead = SoakEvidence::parse_json(&value.to_string()).expect("parses");
        assert!(matches!(
            dead.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));
        // One measured service CPU proves the column is alive; the control
        // row stays 0/0 throughout and is exempt from the column rule.
        value["services"][0]["resources"]["cpu_peak_percent"] = serde_json::json!(12);
        assert_eq!(
            value["control"]["resources"]["cpu_peak_percent"],
            serde_json::json!(0)
        );
        let alive = SoakEvidence::parse_json(&value.to_string()).expect("parses");
        assert!(alive.ensure_complete().is_ok());
    }

    #[test]
    fn control_resources_must_stay_zero() {
        // AdaptiveDPI is off for the control: any nonzero control resources
        // are fabricated, not measured, and cannot close the gate.
        let mut fabricated = evidence();
        fabricated.control.resources = ResourceSummary::new(12, 512, 0).expect("resources");
        assert!(matches!(
            fabricated.ensure_complete(),
            Err(EvidenceError::Incomplete(_))
        ));
        assert!(evidence().ensure_complete().is_ok());
    }

    #[test]
    fn invalid_encoding_is_bad_json_not_unreadable() {
        assert_eq!(
            parse_evidence_bytes(b"\xff\xfe{\"schema_version\": 1}")
                .expect_err("invalid UTF-8 is a malformed document"),
            EvidenceError::BadJson
        );
        assert!(parse_evidence_bytes(evidence().to_json().as_bytes()).is_ok());
    }

    #[test]
    fn evidence_inside_the_repo_is_rejected_even_when_ignored() {
        assert!(path_inside_dir(
            Path::new("/repo/adpi-task14-soak.json"),
            Path::new("/repo")
        ));
        assert!(!path_inside_dir(
            Path::new("/tmp/adpi-task14-soak.json"),
            Path::new("/repo")
        ));
        // Behavioural: the live gate resolves the real checkout root, so an
        // in-repo path is rejected even if git status cannot see it. A harness
        // started outside a checkout has no worktree to protect: skip this
        // half cleanly instead of panicking.
        let Some(root) = repo_root() else {
            return;
        };
        assert!(reject_evidence_inside_repo(&root.join("tests/live/journey_soak.rs")).is_err());
        assert!(reject_evidence_inside_repo(
            &std::env::temp_dir().join("adpi-task14-outside.json")
        )
        .is_ok());
    }
}
