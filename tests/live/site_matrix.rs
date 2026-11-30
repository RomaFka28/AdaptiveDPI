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
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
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

// ---------------------------------------------------------------------------
// Task 14 — guided journey and bounded soak harness (code-only preparation)
// ---------------------------------------------------------------------------
//
// Nothing in this section runs in the default suite. The planner, statistics,
// stop logic and evidence validator are pure and tested below. The three
// ignored cases at the end need both live gates and are the only paths that
// may touch the network; CI never runs them. Qualitative steps (voice,
// playback, feed) are confirmed by the operator inside the approved window
// using the fixed URLs in this module and the runbook procedure. The harness
// stores only coarse tokens and numbers: no page body, header, cookie, token
// or session URL can enter the evidence schema.

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

/// Second gate for Task 14 guided journeys. It is required in addition to
/// LIVE_GATE_ENV, so an approved site-matrix window cannot be silently
/// reused for a soak run.
pub const LIVE_JOURNEY_GATE_ENV: &str = "ADPI_LIVE_JOURNEYS";

/// Optional bounded soak duration, in seconds. Absent means the default; an
/// empty, non-numeric or out-of-range value is BLOCKED, never clamped.
pub const SOAK_SECONDS_ENV: &str = "ADPI_SOAK_SECONDS";

/// Path to the operator-written Task 14 JSON evidence file, outside the repo.
pub const SOAK_EVIDENCE_ENV: &str = "ADPI_SOAK_EVIDENCE";

/// Default soak budget when the operator does not set SOAK_SECONDS_ENV.
pub const SOAK_DEFAULT_SECONDS: u64 = 120;

/// Hard upper bound for an approved soak window.
pub const SOAK_MAX_SECONDS: u64 = 900;

/// Control site: outside the AdaptiveDPI allowlist matrix, measured with
/// AdaptiveDPI disabled before any target journey.
pub const CONTROL_HOST: &str = "example.com";
/// HTTPS URL shown to the operator for the control baseline.
pub const CONTROL_URL: &str = "https://example.com/";

/// Fixed public clone target. No credentials, query string or fragment is
/// allowed; evidence records the service slug, never this URL.
pub const GITHUB_CLONE_URL: &str = "https://github.com/octocat/Hello-World.git";

/// Only evidence schema version accepted by the Task 14 validator.
pub const SOAK_SCHEMA_VERSION: &str = "task14-journey-soak-v1";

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
    /// A control probe lost the network; the run is BLOCKED.
    NetworkLoss,
    /// The control site could not be used as a baseline; the run is BLOCKED.
    ControlUnavailable,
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
            Self::ControlUnavailable => "control_unavailable",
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
            "control_unavailable" => Some(Self::ControlUnavailable),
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
        status: SoakStatus,
        error_category: ErrorCategory,
        iterations: u64,
        elapsed_ms: u64,
        latency: LatencySummary,
        throughput_ops_per_minute: u64,
        resources: ResourceSummary,
    ) -> Result<Self, EvidenceError> {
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
        if status != SoakStatus::NotRun && (iterations == 0 || latency.samples == 0) {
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
            Self::BadJson => formatter.write_str("soak evidence is not a JSON object"),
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
    if !(7..=40).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_hexdigit) {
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
    allowed: &[&str],
) -> Result<(), EvidenceError> {
    if object.len() != allowed.len() || allowed.iter().any(|key| !object.contains_key(*key)) {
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

const SERVICE_KEYS: [&str; 8] = [
    "journey",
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
        for result in self.services.iter().chain(std::iter::once(&self.control)) {
            if result.status != SoakStatus::Pass || result.error_category != ErrorCategory::None {
                return Err(EvidenceError::Incomplete(
                    "a non-pass or blocked service result cannot close the gate",
                ));
            }
            if result.iterations == 0 || result.latency.samples == 0 {
                return Err(EvidenceError::Incomplete(
                    "a service result without measured samples is not evidence",
                ));
            }
            let elapsed = Duration::from_millis(result.elapsed_ms);
            if elapsed > Duration::from_secs(self.metadata.duration_budget_seconds) {
                return Err(EvidenceError::InvalidValue {
                    field: "elapsed_ms",
                });
            }
            if result.throughput_ops_per_minute
                != ServiceResult::expected_throughput(result.iterations, elapsed)
            {
                return Err(EvidenceError::InvalidValue {
                    field: "throughput_ops_per_minute",
                });
            }
        }
        Ok(())
    }
}

/// Parses the optional soak budget. Absent means the default; any present but
/// invalid value is BLOCKED and never silently clamped.
fn parse_soak_budget(value: Option<&str>) -> Result<Duration, EvidenceError> {
    let Some(value) = value else {
        return Ok(Duration::from_secs(SOAK_DEFAULT_SECONDS));
    };
    let seconds = value
        .parse::<u64>()
        .map_err(|_| EvidenceError::InvalidValue {
            field: "duration_budget_seconds",
        })?;
    if !(1..=SOAK_MAX_SECONDS).contains(&seconds) {
        return Err(EvidenceError::InvalidValue {
            field: "duration_budget_seconds",
        });
    }
    Ok(Duration::from_secs(seconds))
}

fn soak_budget_from_env() -> Result<Duration, EvidenceError> {
    let value = std::env::var(SOAK_SECONDS_ENV).ok();
    parse_soak_budget(value.as_deref())
}

fn journey_gate() -> Result<(), String> {
    live_gate()?;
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

fn load_soak_evidence() -> Result<SoakEvidence, EvidenceError> {
    let path = soak_evidence_path()?;
    let text = fs::read_to_string(&path).map_err(|error| EvidenceError::Unreadable {
        kind: error.kind(),
        path,
    })?;
    SoakEvidence::parse_json(&text)
}

#[test]
#[ignore = "Task 14 soak budget: needs ADPI_LIVE_SITE_MATRIX=1 and ADPI_LIVE_JOURNEYS=1; no network"]
fn task14_live_soak_budget_is_bounded() {
    require_journey_live();
    let budget = soak_budget_from_env().unwrap_or_else(|error| blocked_soak(&error));
    assert!(
        budget <= Duration::from_secs(SOAK_MAX_SECONDS),
        "the approved soak budget must not exceed {SOAK_MAX_SECONDS}s"
    );
}

#[test]
#[ignore = "Task 14 control probe: opens one real HTTP request to example.com; needs both live gates"]
fn task14_live_control_probe_marks_loss_as_blocked() {
    require_journey_live();
    let budget = soak_budget_from_env().unwrap_or_else(|error| blocked_soak(&error));
    let started = Instant::now();
    // A real round trip: a closed connection or timeout is a loss, not a pass.
    // The host, port and request are fixed; no response byte is retained.
    let reachable = std::panic::catch_unwind(|| {
        exchange(CONTROL_HOST, HTTP_PORT, &http_request(CONTROL_HOST));
    })
    .is_ok();
    if let RunDecision::Blocked(reason) = run_decision(reachable, started.elapsed(), budget) {
        panic!(
            "BLOCKED: the control probe lost the network ({}); the run stops before any journey",
            reason.as_str()
        );
    }
}

#[test]
#[ignore = "Task 14 evidence gate: needs ADPI_SOAK_EVIDENCE from an owner-approved window"]
fn task14_live_journey_soak_evidence_is_complete_and_unblocked() {
    require_journey_live();
    let evidence = load_soak_evidence().unwrap_or_else(|error| blocked_soak(&error));
    evidence
        .ensure_complete()
        .unwrap_or_else(|error| blocked_soak(&error));
}

#[cfg(test)]
mod task14_tests {
    use super::*;

    fn latency() -> LatencySummary {
        LatencySummary::from_us(&[1_000; 10]).expect("ten samples")
    }

    fn result(journey: Journey) -> ServiceResult {
        // Ten iterations in six seconds = 100 operations per minute.
        ServiceResult::new(
            journey,
            SoakStatus::Pass,
            ErrorCategory::None,
            10,
            6_000,
            latency(),
            100,
            ResourceSummary::new(12, 512, 0).expect("valid resources"),
        )
        .expect("valid result")
    }

    fn metadata() -> SoakMetadata {
        SoakMetadata::new(
            "window-2026-11-30-01",
            "owner",
            "bada87e",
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
        assert_eq!(
            matrix_site(CONTROL_HOST),
            None,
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
        assert_eq!(parse_soak_budget(Some("120")), Ok(Duration::from_secs(120)));
        assert_eq!(parse_soak_budget(Some("900")), Ok(Duration::from_secs(900)));
        for bad in ["", "0", "901", "-1", "60s", "1.5"] {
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
            "bada87e",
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
}
