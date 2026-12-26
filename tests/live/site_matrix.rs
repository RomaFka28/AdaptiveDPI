//! Typed live-verification matrix for the four target services.
//!
//! The matrix describes what a live record must contain and which targets are in
//! scope. It deliberately contains no measured availability: browser results are
//! collected only in an approved run and saved as status, UTC time and error
//! category. Cookies, tokens and page content never enter this format.
//!
//! These types check shape and completeness only. They cannot authenticate a
//! record; proof that a run happened lives in the operator-attached evidence
//! (MCP log, file hash, window id), as the runbook requires.
//!
//! Rejection errors name a known field or the token position but never echo the
//! rejected value or an unknown field name: a pasted credential must not
//! surface in a log or a CI transcript.
//!
//! Everything here is pure: no browser, socket or WinDivert call is made. The
//! module is shared by the live_site_matrix and live_browser_baseline targets, so
//! its tests run in both binaries; that is intentional and costs nothing.

use std::fmt;

/// One target service from the specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiteId {
    /// Discord.
    Discord,
    /// YouTube.
    YouTube,
    /// Twitter/X.
    TwitterX,
    /// GitHub.
    GitHub,
}

impl SiteId {
    /// Every target, in the order used by the runbook.
    pub const ALL: [Self; 4] = [Self::Discord, Self::YouTube, Self::TwitterX, Self::GitHub];

    /// Stable lowercase slug used in evidence files.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Discord => "discord",
            Self::YouTube => "youtube",
            Self::TwitterX => "twitter_x",
            Self::GitHub => "github",
        }
    }

    /// Human-readable name for reports.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Discord => "Discord",
            Self::YouTube => "YouTube",
            Self::TwitterX => "Twitter/X",
            Self::GitHub => "GitHub",
        }
    }

    /// URLs the browser check loads for this target.
    #[must_use]
    pub const fn probe_urls(self) -> &'static [&'static str] {
        match self {
            Self::Discord => &["https://discord.com/app"],
            Self::YouTube => &["https://www.youtube.com/"],
            Self::TwitterX => &["https://x.com/"],
            Self::GitHub => &["https://github.com/"],
        }
    }

    /// Domain this target is allowed to match in the production allowlist.
    #[must_use]
    pub const fn allowlist_domain(self) -> &'static str {
        match self {
            Self::Discord => "discord.com",
            Self::YouTube => "youtube.com",
            Self::TwitterX => "x.com",
            Self::GitHub => "github.com",
        }
    }

    /// Parses the evidence-file slug.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|site| site.slug() == token)
    }
}

impl fmt::Display for SiteId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.display_name())
    }
}

/// Which side of the A/B comparison a record belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// AdaptiveDPI disabled or not installed.
    Baseline,
    /// AdaptiveDPI running with the real adapter.
    Adaptive,
}

impl Phase {
    /// Both phases in comparison order.
    pub const ALL: [Self; 2] = [Self::Baseline, Self::Adaptive];

    /// Stable token used in evidence files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Adaptive => "adaptive",
        }
    }

    /// Parses the evidence-file token.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|phase| phase.as_str() == token)
    }
}

/// Outcome of one browser attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    /// The page loaded and no error was observed.
    Pass,
    /// The attempt failed.
    Fail,
    /// The attempt was not executed, for example because the window was not approved.
    NotRun,
}

impl Availability {
    /// Stable token used in evidence files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::NotRun => "not_run",
        }
    }

    /// Parses the evidence-file token.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "pass" => Some(Self::Pass),
            "fail" => Some(Self::Fail),
            "not_run" => Some(Self::NotRun),
            _ => None,
        }
    }
}

/// Coarse error category. Free-text error messages are not stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCategory {
    /// No error.
    None,
    /// Name resolution failed.
    Dns,
    /// TLS handshake or certificate failure.
    Tls,
    /// Connection or page timeout.
    Timeout,
    /// The server answered with an unexpected HTTP status.
    HttpStatus,
    /// The browser reported a navigation or render failure.
    Navigation,
    /// The failure did not fit the categories above.
    Unknown,
}

impl ErrorCategory {
    /// Stable token used in evidence files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Dns => "dns",
            Self::Tls => "tls",
            Self::Timeout => "timeout",
            Self::HttpStatus => "http_status",
            Self::Navigation => "navigation",
            Self::Unknown => "unknown",
        }
    }

    /// Parses the evidence-file token.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "none" => Some(Self::None),
            "dns" => Some(Self::Dns),
            "tls" => Some(Self::Tls),
            "timeout" => Some(Self::Timeout),
            "http_status" => Some(Self::HttpStatus),
            "navigation" => Some(Self::Navigation),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Canonical evidence fields, in the order written by StatusRecord::evidence_line.
pub const STATUS_FIELDS: [&str; 5] = [
    "site",
    "phase",
    "status",
    "observed_at_utc",
    "error_category",
];

/// Rejection reason for a live record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// A token has no key=value shape. The token itself is not stored: it may
    /// contain a pasted credential, so only its position in the line is kept.
    MalformedToken {
        /// One-based position of the rejected token in the line.
        position: usize,
    },
    /// A required field is absent.
    MissingField(&'static str),
    /// A field appears twice.
    DuplicateField(String),
    /// A field outside STATUS_FIELDS appears, for example a cookie.
    /// Only its position is kept: an unknown key may itself be a pasted
    /// credential (for example a base64 token with trailing '=' padding).
    UnknownField {
        /// One-based position of the rejected token in the line.
        position: usize,
    },
    /// A value is not accepted by its field. The value is not stored or
    /// rendered: a pasted token must not leak through an error message.
    InvalidValue {
        /// Field name.
        field: &'static str,
    },
    /// Status and error category contradict each other.
    Inconsistent {
        /// Recorded status.
        status: Availability,
        /// Recorded error category.
        error_category: ErrorCategory,
    },
}

impl fmt::Display for RecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedToken { position } => write!(
                formatter,
                "malformed token at position {position}: expected key=value (value redacted)"
            ),
            Self::MissingField(field) => write!(formatter, "missing field: {field}"),
            Self::DuplicateField(field) => write!(formatter, "duplicate field: {field}"),
            Self::UnknownField { position } => write!(
                formatter,
                "field outside the evidence schema at position {position} (name redacted)"
            ),
            Self::InvalidValue { field } => {
                write!(formatter, "invalid value for {field} (value redacted)")
            }
            Self::Inconsistent {
                status,
                error_category,
            } => write!(
                formatter,
                "status {} cannot be combined with error category {}",
                status.as_str(),
                error_category.as_str()
            ),
        }
    }
}

impl std::error::Error for RecordError {}

/// One browser observation. Holds no page content and no credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusRecord {
    /// Target service.
    pub site: SiteId,
    /// A/B phase.
    pub phase: Phase,
    /// RFC 3339 UTC timestamp, for example 2026-11-29T10:00:00Z.
    pub observed_at_utc: String,
    /// Outcome.
    pub status: Availability,
    /// Coarse failure category.
    pub error_category: ErrorCategory,
}

impl StatusRecord {
    /// Builds a record after validating the timestamp and the status/error pair.
    pub fn new(
        site: SiteId,
        phase: Phase,
        observed_at_utc: &str,
        status: Availability,
        error_category: ErrorCategory,
    ) -> Result<Self, RecordError> {
        if !is_utc_timestamp(observed_at_utc) {
            return Err(RecordError::InvalidValue {
                field: "observed_at_utc",
            });
        }
        match (status, error_category) {
            (Availability::Fail, ErrorCategory::None) => {
                return Err(RecordError::Inconsistent {
                    status,
                    error_category,
                })
            }
            (Availability::Pass | Availability::NotRun, category)
                if category != ErrorCategory::None =>
            {
                return Err(RecordError::Inconsistent {
                    status,
                    error_category: category,
                })
            }
            _ => {}
        }
        Ok(Self {
            site,
            phase,
            observed_at_utc: observed_at_utc.to_owned(),
            status,
            error_category,
        })
    }

    /// Serializes the record into the canonical evidence line.
    #[must_use]
    pub fn evidence_line(&self) -> String {
        let site = self.site.slug();
        let phase = self.phase.as_str();
        let status = self.status.as_str();
        let observed_at_utc = self.observed_at_utc.as_str();
        let error_category = self.error_category.as_str();
        format!(
            "site={site} phase={phase} status={status} observed_at_utc={observed_at_utc} error_category={error_category}"
        )
    }

    /// Parses one evidence line and rejects anything outside the schema.
    pub fn parse_line(line: &str) -> Result<Self, RecordError> {
        let mut site = None;
        let mut phase = None;
        let mut observed_at_utc = None;
        let mut status = None;
        let mut error_category = None;

        for (index, token) in line.split_whitespace().enumerate() {
            let position = index + 1;
            let Some((key, value)) = token.split_once('=') else {
                return Err(RecordError::MalformedToken { position });
            };
            if value.is_empty() {
                return Err(RecordError::MalformedToken { position });
            }
            match key {
                "site" => {
                    if site.is_some() {
                        return Err(RecordError::DuplicateField(key.to_owned()));
                    }
                    site = Some(
                        SiteId::from_token(value)
                            .ok_or(RecordError::InvalidValue { field: "site" })?,
                    );
                }
                "phase" => {
                    if phase.is_some() {
                        return Err(RecordError::DuplicateField(key.to_owned()));
                    }
                    phase = Some(
                        Phase::from_token(value)
                            .ok_or(RecordError::InvalidValue { field: "phase" })?,
                    );
                }
                "status" => {
                    if status.is_some() {
                        return Err(RecordError::DuplicateField(key.to_owned()));
                    }
                    status = Some(
                        Availability::from_token(value)
                            .ok_or(RecordError::InvalidValue { field: "status" })?,
                    );
                }
                "observed_at_utc" => {
                    if observed_at_utc.is_some() {
                        return Err(RecordError::DuplicateField(key.to_owned()));
                    }
                    observed_at_utc = Some(value.to_owned());
                }
                "error_category" => {
                    if error_category.is_some() {
                        return Err(RecordError::DuplicateField(key.to_owned()));
                    }
                    error_category = Some(ErrorCategory::from_token(value).ok_or(
                        RecordError::InvalidValue {
                            field: "error_category",
                        },
                    )?);
                }
                _ => return Err(RecordError::UnknownField { position }),
            }
        }

        let site = site.ok_or(RecordError::MissingField("site"))?;
        let phase = phase.ok_or(RecordError::MissingField("phase"))?;
        let observed_at_utc =
            observed_at_utc.ok_or(RecordError::MissingField("observed_at_utc"))?;
        let status = status.ok_or(RecordError::MissingField("status"))?;
        let error_category = error_category.ok_or(RecordError::MissingField("error_category"))?;

        Self::new(site, phase, &observed_at_utc, status, error_category)
    }
}

/// Returns the site/phase pairs that have no record yet.
#[must_use]
pub fn missing_records(records: &[StatusRecord]) -> Vec<(SiteId, Phase)> {
    let mut missing = Vec::new();
    for site in SiteId::ALL {
        for phase in Phase::ALL {
            let present = records
                .iter()
                .any(|record| record.site == site && record.phase == phase);
            if !present {
                missing.push((site, phase));
            }
        }
    }
    missing
}

/// Returns the site/phase pairs recorded more than once.
#[must_use]
pub fn duplicate_records(records: &[StatusRecord]) -> Vec<(SiteId, Phase)> {
    let mut duplicates = Vec::new();
    for site in SiteId::ALL {
        for phase in Phase::ALL {
            let count = records
                .iter()
                .filter(|record| record.site == site && record.phase == phase)
                .count();
            if count > 1 {
                duplicates.push((site, phase));
            }
        }
    }
    duplicates
}

/// Checks the RFC 3339 UTC shape and calendar ranges accepted by the runbook.
///
/// Offsets, fractional seconds, leap seconds and local time are rejected on
/// purpose: the runbook fixes one timestamp format for every record.
#[must_use]
pub fn is_utc_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 20 {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return false;
    }
    let digit_groups = [(0, 4), (5, 7), (8, 10), (11, 13), (14, 16), (17, 19)];
    if !digit_groups
        .iter()
        .all(|(start, end)| digits(bytes, *start, *end))
    {
        return false;
    }

    let year = number(&bytes[0..4]);
    let month = number(&bytes[5..7]);
    let day = number(&bytes[8..10]);
    let hour = number(&bytes[11..13]);
    let minute = number(&bytes[14..16]);
    let second = number(&bytes[17..19]);

    year >= 1900
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour <= 23
        && minute <= 59
        && second <= 59
}

fn digits(bytes: &[u8], start: usize, end: usize) -> bool {
    bytes[start..end].iter().all(u8::is_ascii_digit)
}

fn number(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0, |value, digit| value * 10 + u32::from(digit - b'0'))
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap_year(year) => 29,
        _ => 28,
    }
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_covers_every_spec_target_once() {
        assert_eq!(SiteId::ALL.len(), 4, "spec names exactly four services");
        let mut slugs: Vec<&str> = SiteId::ALL.iter().map(|site| site.slug()).collect();
        slugs.sort_unstable();
        slugs.dedup();
        assert_eq!(slugs.len(), 4, "site slugs must be unique");
        for site in SiteId::ALL {
            assert_eq!(SiteId::from_token(site.slug()), Some(site));
            assert!(!site.display_name().is_empty());
        }
    }

    #[test]
    fn probe_urls_are_https_and_belong_to_the_allowlist_domain() {
        for site in SiteId::ALL {
            let domain = site.allowlist_domain();
            assert!(
                !site.probe_urls().is_empty(),
                "{} has no probe URL",
                site.display_name()
            );
            for url in site.probe_urls() {
                let host = url
                    .strip_prefix("https://")
                    .unwrap_or_else(|| panic!("{url} must use https"))
                    .split('/')
                    .next()
                    .unwrap_or_default();
                assert!(
                    host == domain || host.ends_with(&format!(".{domain}")),
                    "{url} is outside the allowlist domain {domain}"
                );
            }
        }
    }

    #[test]
    fn status_fields_match_the_documented_schema() {
        assert_eq!(
            STATUS_FIELDS,
            [
                "site",
                "phase",
                "status",
                "observed_at_utc",
                "error_category"
            ]
        );
    }

    #[test]
    fn record_round_trips_through_the_evidence_line() {
        let record = StatusRecord::new(
            SiteId::GitHub,
            Phase::Baseline,
            "2026-11-29T10:00:00Z",
            Availability::Pass,
            ErrorCategory::None,
        )
        .expect("valid record");
        let line = record.evidence_line();
        assert_eq!(line.split_whitespace().count(), STATUS_FIELDS.len());
        assert_eq!(StatusRecord::parse_line(&line), Ok(record));
    }

    #[test]
    fn pass_and_not_run_require_no_error_while_fail_requires_a_category() {
        let pass = StatusRecord::new(
            SiteId::Discord,
            Phase::Baseline,
            "2026-11-29T10:00:00Z",
            Availability::Pass,
            ErrorCategory::None,
        );
        assert!(pass.is_ok());

        let pass_with_error = StatusRecord::new(
            SiteId::Discord,
            Phase::Baseline,
            "2026-11-29T10:00:00Z",
            Availability::Pass,
            ErrorCategory::Timeout,
        );
        assert!(matches!(
            pass_with_error,
            Err(RecordError::Inconsistent { .. })
        ));

        let fail_without_error = StatusRecord::new(
            SiteId::Discord,
            Phase::Baseline,
            "2026-11-29T10:00:00Z",
            Availability::Fail,
            ErrorCategory::None,
        );
        assert!(matches!(
            fail_without_error,
            Err(RecordError::Inconsistent { .. })
        ));

        let deferred = StatusRecord::new(
            SiteId::Discord,
            Phase::Adaptive,
            "2026-11-29T10:00:00Z",
            Availability::NotRun,
            ErrorCategory::None,
        );
        assert!(deferred.is_ok());
    }

    #[test]
    fn timestamps_accept_utc_only_and_reject_bad_ranges() {
        assert!(is_utc_timestamp("2026-11-29T10:30:00Z"));
        assert!(is_utc_timestamp("2024-02-29T00:00:00Z"));
        assert!(!is_utc_timestamp("2026-02-29T00:00:00Z"));
        assert!(!is_utc_timestamp("2026-11-29T10:30:00+03:00"));
        assert!(!is_utc_timestamp("2026-11-29 10:30:00Z"));
        assert!(!is_utc_timestamp("2026-11-29T10:30:00"));
        assert!(!is_utc_timestamp("2026-13-01T10:30:00Z"));
        assert!(!is_utc_timestamp("2026-11-31T10:30:00Z"));
        assert!(!is_utc_timestamp("2026-11-29T24:00:00Z"));
        assert!(!is_utc_timestamp("2026-11-29T10:60:00Z"));
        assert!(!is_utc_timestamp("2026-11-29T10:30:60Z"));
    }

    #[test]
    fn parsing_rejects_fields_outside_the_schema() {
        let line = "site=discord phase=baseline status=pass observed_at_utc=2026-11-29T10:00:00Z error_category=none";
        assert!(StatusRecord::parse_line(line).is_ok());

        let with_cookie = format!("{line} cookie=abc");
        let error =
            StatusRecord::parse_line(&with_cookie).expect_err("unknown fields are rejected");
        assert!(matches!(&error, RecordError::UnknownField { .. }));
        let rendered = error.to_string();
        assert!(
            !rendered.contains("cookie"),
            "unknown field name leaked: {rendered}"
        );

        let duplicated = "site=discord site=github phase=baseline status=pass observed_at_utc=2026-11-29T10:00:00Z error_category=none";
        assert!(matches!(
            StatusRecord::parse_line(duplicated),
            Err(RecordError::DuplicateField(_))
        ));

        let missing =
            "site=discord phase=baseline status=pass observed_at_utc=2026-11-29T10:00:00Z";
        assert!(matches!(
            StatusRecord::parse_line(missing),
            Err(RecordError::MissingField("error_category"))
        ));

        let malformed = "site=discord phase baseline";
        assert!(matches!(
            StatusRecord::parse_line(malformed),
            Err(RecordError::MalformedToken { .. })
        ));
    }

    #[test]
    fn rejected_values_are_redacted_in_parser_errors() {
        let secret = "SECRET-TOKEN-9f3a";

        let bad_site = format!(
            "site={secret} phase=baseline status=pass observed_at_utc=2026-11-29T10:00:00Z error_category=none"
        );
        let error = StatusRecord::parse_line(&bad_site).expect_err("unknown site is rejected");
        let rendered = error.to_string();
        assert!(
            !rendered.contains(secret),
            "parser error leaked a rejected value: {rendered}"
        );
        assert!(rendered.contains("site"), "error must name the field");
        assert!(matches!(error, RecordError::InvalidValue { field: "site" }));

        let malformed = format!("Authorization: Bearer {secret}");
        let error = StatusRecord::parse_line(&malformed).expect_err("token without = is rejected");
        let rendered = error.to_string();
        assert!(
            !rendered.contains(secret),
            "parser error leaked a rejected token: {rendered}"
        );
        assert!(matches!(error, RecordError::MalformedToken { .. }));
    }

    #[test]
    fn unknown_field_names_are_redacted_in_parser_errors() {
        let secret = "TOPSECRET9f3a";
        let line = format!(
            "site=discord phase=baseline status=pass observed_at_utc=2026-11-29T10:00:00Z error_category=none {secret}=abc"
        );
        let error = StatusRecord::parse_line(&line).expect_err("unknown fields are rejected");
        let rendered = error.to_string();
        let debug = format!("{error:?}");
        assert!(
            !rendered.contains(secret),
            "parser error leaked an unknown field key: {rendered}"
        );
        assert!(
            !debug.contains(secret),
            "debug output leaked an unknown field key: {debug}"
        );
        assert!(rendered.contains("position"), "error must name a position");
        assert!(matches!(error, RecordError::UnknownField { .. }));
    }

    #[test]
    fn coverage_helpers_report_missing_and_duplicate_pairs() {
        let line = |site: SiteId, phase: Phase| {
            StatusRecord::new(
                site,
                phase,
                "2026-11-29T10:00:00Z",
                Availability::Pass,
                ErrorCategory::None,
            )
            .expect("valid record")
        };

        let records = vec![line(SiteId::Discord, Phase::Baseline)];
        assert_eq!(
            missing_records(&records).len(),
            7,
            "only one of eight pairs is present"
        );
        assert!(duplicate_records(&records).is_empty());

        let duplicated = vec![
            line(SiteId::Discord, Phase::Baseline),
            line(SiteId::Discord, Phase::Baseline),
        ];
        assert_eq!(
            duplicate_records(&duplicated),
            vec![(SiteId::Discord, Phase::Baseline)]
        );
    }
}

// ---------------------------------------------------------------------------
// Task 10 — real outbound TCP 80/443 live harness
// ---------------------------------------------------------------------------
//
// The tests below are ignored and env-gated on purpose. The default and CI
// runs compile them but never open a socket: `#[ignore]` keeps them out of a
// normal run, and `require_live` refuses to proceed unless the operator sets
// `ADPI_LIVE_SITE_MATRIX=1` for an approved window. A normal run therefore
// proves the matrix shape only; real capture evidence is deferred until the
// approved window.
//
// The harness captures the exact bytes it sends to each allowlisted target and
// classifies them with the production parser. It never stores a response body,
// a header, a cookie or a token: only the sent request bytes and a coarse
// outcome leave the check.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::{classify_payload, Pipeline, PipelineConfig, PipelineStep, HTTP_PORT, TLS_PORT};
use adpi_model::DomainName;

#[allow(dead_code)]
#[path = "../fixtures/generate.rs"]
mod generate;

/// Explicit live-run opt-in. Without it the live tests fail instead of passing.
pub const LIVE_GATE_ENV: &str = "ADPI_LIVE_SITE_MATRIX";

/// Upper bound for a live connect, write and read.
const LIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Response bytes read only to make the exchange a real round trip.
const LIVE_READ_LIMIT: usize = 512;

/// Why a live exchange did not produce a real server response.
///
/// A successful live check requires at least one byte back. EOF, a timeout, a
/// reset and every other I/O error are failures: an ignored test that "passes"
/// because the server closed the connection proves nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseError {
    /// The peer closed the connection without sending any byte.
    Eof,
    /// The read timed out or would block.
    Timeout,
    /// The peer reset, aborted or broke the connection.
    Reset,
    /// Any other I/O failure.
    Io(std::io::ErrorKind),
}

impl fmt::Display for ResponseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => formatter.write_str("the peer closed the connection without a response"),
            Self::Timeout => formatter.write_str("the response read timed out"),
            Self::Reset => formatter.write_str("the peer reset the connection"),
            Self::Io(kind) => write!(formatter, "the response read failed ({kind:?})"),
        }
    }
}

/// Requires a bounded, non-empty response from one real exchange.
///
/// The returned count is the number of bytes read into the caller's bounded
/// buffer; the bytes themselves are never returned, stored or logged. Zero
/// bytes is EOF, not success.
fn accepted_response(read: std::io::Result<usize>) -> Result<usize, ResponseError> {
    match read {
        Ok(0) => Err(ResponseError::Eof),
        Ok(received) => Ok(received),
        Err(error) => Err(match error.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ResponseError::Timeout,
            std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe => ResponseError::Reset,
            kind => ResponseError::Io(kind),
        }),
    }
}

/// Returns Ok only when the operator explicitly enabled the live harness.
fn live_gate() -> Result<(), String> {
    match std::env::var(LIVE_GATE_ENV).as_deref() {
        Ok("1") => Ok(()),
        _ => Err(format!(
            "live site matrix is gated: set {LIVE_GATE_ENV}=1 inside an approved window; a missing opt-in is not a pass"
        )),
    }
}

/// Fails loudly when the live harness was not explicitly enabled.
fn require_live() {
    if let Err(reason) = live_gate() {
        panic!("{reason}");
    }
}

/// Opens a real TCP connection to a matrix host.
fn open(host: &str, port: u16) -> TcpStream {
    let addresses = (host, port).to_socket_addrs().unwrap_or_else(|error| {
        panic!("resolve {host}:{port} failed: {error}");
    });
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, LIVE_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(LIVE_TIMEOUT));
                let _ = stream.set_write_timeout(Some(LIVE_TIMEOUT));
                return stream;
            }
            Err(error) => last_error = Some(error),
        }
    }
    panic!(
        "connect {host}:{port} failed: {}",
        last_error.map_or_else(|| "no address".to_owned(), |error| error.to_string())
    );
}

/// Sends one real request and returns the exact bytes sent.
///
/// The response is read with a bound and dropped: only the fact that a real
/// round trip happened is used, never the server content.
fn exchange(host: &str, port: u16, request: &[u8]) -> Vec<u8> {
    let mut stream = open(host, port);
    stream
        .write_all(request)
        .unwrap_or_else(|error| panic!("write {host}:{port} failed: {error}"));
    stream
        .flush()
        .unwrap_or_else(|error| panic!("flush {host}:{port} failed: {error}"));
    let mut response = [0u8; LIVE_READ_LIMIT];
    // A real exchange must return at least one byte. The buffer is bounded and
    // the bytes are discarded: only the fact that the server answered counts.
    let received = accepted_response(stream.read(&mut response))
        .unwrap_or_else(|error| panic!("read {host}:{port} failed: {error}"));
    debug_assert!(received > 0 && received <= LIVE_READ_LIMIT);
    request.to_vec()
}

/// Minimal HTTP/1.1 Host request used by the live harness.
fn http_request(host: &str) -> Vec<u8> {
    format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: AdaptiveDPI-live-check\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Returns the matrix site whose allowlist domain covers `domain`.
fn matrix_site(domain: &str) -> Option<SiteId> {
    SiteId::ALL.into_iter().find(|site| {
        let allowed = site.allowlist_domain();
        domain == allowed || domain.ends_with(&format!(".{allowed}"))
    })
}

#[test]
fn non_target_domains_are_outside_the_live_allowlist_matrix() {
    for host in ["unlisted.example.net", "cdn.example.org"] {
        let request = http_request(host);
        let classified = classify_payload(HTTP_PORT, &request);
        assert_eq!(
            classified.domain().map(DomainName::as_str),
            Some(host),
            "the parser must classify the non-target request before the direct decision"
        );
        assert_eq!(
            matrix_site(host),
            None,
            "a non-target domain must stay outside the allowlist matrix"
        );
    }
}

#[test]
#[ignore = "live network: real TLS/HTTP to the four targets; needs ADPI_LIVE_SITE_MATRIX=1"]
fn live_tls_sni_and_http_host_classify_every_target() {
    require_live();
    for site in SiteId::ALL {
        let host = site.allowlist_domain();
        assert_eq!(matrix_site(host), Some(site), "the matrix covers {host}");

        let tls = exchange(host, TLS_PORT, &generate::tls_client_hello_payload(host));
        let tls_classification = classify_payload(TLS_PORT, &tls);
        assert_eq!(
            tls_classification.domain().map(DomainName::as_str),
            Some(host),
            "{} TLS SNI",
            site.display_name()
        );
        assert_eq!(
            tls_classification.evidence,
            adpi_core::ClassificationEvidence::TlsSni,
            "{} must be classified from the real ClientHello",
            site.display_name()
        );

        let http = exchange(host, HTTP_PORT, &http_request(host));
        let http_classification = classify_payload(HTTP_PORT, &http);
        assert_eq!(
            http_classification.domain().map(DomainName::as_str),
            Some(host),
            "{} HTTP Host",
            site.display_name()
        );
        assert_eq!(
            http_classification.evidence,
            adpi_core::ClassificationEvidence::HttpHost,
            "{} must be classified from the real Host header",
            site.display_name()
        );
    }
}

#[test]
#[ignore = "live matrix behaviour: needs ADPI_LIVE_SITE_MATRIX=1; uses synthetic captured bytes only"]
fn live_preexisting_and_interrupted_flows_stay_direct() {
    require_live();

    // A connection that started before capture: the first captured segment is
    // post-handshake TLS application data, so no SNI is present.
    let preexisting =
        generate::tcp_packet(443, 4_000, 0x18, b"\x17\x03\x03\x00\x10application-data");

    // The sniffed stream began in the middle of a ClientHello, so the prefix is
    // an incomplete handshake.
    let hello = generate::tls_client_hello_payload("discord.com");
    let interrupted = generate::tcp_packet(443, 7_000, 0x18, &hello[..8]);

    let expected_preexisting = preexisting.clone();
    let expected_interrupted = interrupted.clone();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new([preexisting, interrupted]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected_preexisting.clone()),
        "a pre-existing flow must fail open and stay direct"
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected_interrupted.clone()),
        "an interrupted handshake must fail open and stay direct"
    );
    assert_eq!(
        pipeline.sink().sent(),
        &[expected_preexisting, expected_interrupted],
        "both flows must be reinjected byte-identically"
    );
}

#[cfg(test)]
mod live_response_tests {
    use super::{accepted_response, ResponseError};
    use std::io::{Error, ErrorKind};

    #[test]
    fn zero_byte_eof_is_not_a_response() {
        assert_eq!(accepted_response(Ok(0)), Err(ResponseError::Eof));
    }

    #[test]
    fn would_block_and_timed_out_are_timeouts() {
        assert_eq!(
            accepted_response(Err(Error::from(ErrorKind::WouldBlock))),
            Err(ResponseError::Timeout)
        );
        assert_eq!(
            accepted_response(Err(Error::from(ErrorKind::TimedOut))),
            Err(ResponseError::Timeout)
        );
    }

    #[test]
    fn reset_and_aborted_connections_are_resets() {
        assert_eq!(
            accepted_response(Err(Error::from(ErrorKind::ConnectionReset))),
            Err(ResponseError::Reset)
        );
        assert_eq!(
            accepted_response(Err(Error::from(ErrorKind::ConnectionAborted))),
            Err(ResponseError::Reset)
        );
        assert_eq!(
            accepted_response(Err(Error::from(ErrorKind::BrokenPipe))),
            Err(ResponseError::Reset)
        );
    }

    #[test]
    fn any_other_io_error_stays_an_io_failure() {
        let error = Error::from(ErrorKind::UnexpectedEof);
        assert_eq!(
            accepted_response(Err(error)),
            Err(ResponseError::Io(ErrorKind::UnexpectedEof))
        );
    }

    #[test]
    fn one_or_more_response_bytes_are_accepted() {
        assert_eq!(accepted_response(Ok(1)), Ok(1));
        assert_eq!(accepted_response(Ok(512)), Ok(512));
    }
}
