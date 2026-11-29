//! Scaffolding for the live browser A/B check (Task 14).
//!
//! The tests that need the outside world are #[ignore] on purpose: they require
//! an evidence file produced in an approved browser run and fail loudly when it
//! is absent. None of them can pass because nothing was measured.
//!
//! The operator runs them only after a completed run:
//!
//! ```text
//! set ADPI_LIVE_EVIDENCE=C:\path\to\evidence.txt
//! cargo test -p adpi-core --test live_browser_baseline -- --ignored
//! ```
//!
//! The evidence file contains one line per site and phase:
//!
//! ```text
//! site=discord phase=baseline status=pass observed_at_utc=2026-11-29T10:00:00Z error_category=none
//! ```
//!
//! Nothing else is accepted, including comments. Cookies, tokens, headers and
//! page content have no field in the schema and make a line invalid.
//!
//! Scope of the gate: it validates the shape and the completeness of the A/B
//! matrix. It cannot prove that the rows came from a real browser run — a
//! hand-written file with the same fields would pass. Authenticity rests on the
//! operator-attached MCP log, the evidence file hash and the window id required
//! by docs/testing/live-runbook.md, not on this test.

#[path = "site_matrix.rs"]
mod site_matrix;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use site_matrix::{duplicate_records, missing_records, Availability, StatusRecord};

/// Environment variable pointing at a completed evidence file.
const EVIDENCE_ENV: &str = "ADPI_LIVE_EVIDENCE";

/// Why an evidence file cannot be used as proof.
#[derive(Debug, PartialEq, Eq)]
enum EvidenceError {
    /// No path was supplied.
    MissingInput,
    /// The path cannot be read; the OS error kind and path are preserved.
    Unreadable {
        /// Kind reported by the operating system.
        kind: std::io::ErrorKind,
        /// Path that was read.
        path: PathBuf,
    },
    /// The file has no records.
    Empty,
    /// A line is outside the schema.
    Invalid(String),
    /// The A/B matrix is incomplete or has duplicates.
    Incomplete(String),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingInput => write!(
                formatter,
                "no live evidence supplied: set {EVIDENCE_ENV} to a completed evidence file"
            ),
            Self::Unreadable { kind, path } => write!(
                formatter,
                "the live evidence file cannot be read ({kind:?}): {}",
                path.display()
            ),
            Self::Empty => formatter.write_str("the live evidence file has no records"),
            Self::Invalid(detail) => {
                write!(formatter, "the live evidence file is invalid: {detail}")
            }
            Self::Incomplete(detail) => {
                write!(formatter, "the live evidence file is incomplete: {detail}")
            }
        }
    }
}

impl std::error::Error for EvidenceError {}

fn parse_evidence(text: &str) -> Result<Vec<StatusRecord>, EvidenceError> {
    let mut records = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let number = index + 1;
        if line.starts_with('#') {
            return Err(EvidenceError::Invalid(format!(
                "line {number}: comments are not allowed in evidence files"
            )));
        }
        let record = StatusRecord::parse_line(line)
            .map_err(|error| EvidenceError::Invalid(format!("line {number}: {error}")))?;
        records.push(record);
    }
    if records.is_empty() {
        return Err(EvidenceError::Empty);
    }
    Ok(records)
}

fn load_evidence(path: Option<&Path>) -> Result<Vec<StatusRecord>, EvidenceError> {
    let Some(path) = path else {
        return Err(EvidenceError::MissingInput);
    };
    if path.as_os_str().is_empty() {
        return Err(EvidenceError::MissingInput);
    }
    let text = fs::read_to_string(path).map_err(|error| EvidenceError::Unreadable {
        kind: error.kind(),
        path: path.to_path_buf(),
    })?;
    parse_evidence(&text)
}

fn ensure_ab_complete(records: &[StatusRecord]) -> Result<(), EvidenceError> {
    let duplicates = duplicate_records(records);
    if !duplicates.is_empty() {
        return Err(EvidenceError::Incomplete(format!(
            "duplicate site/phase pairs: {duplicates:?}"
        )));
    }
    let missing = missing_records(records);
    if !missing.is_empty() {
        return Err(EvidenceError::Incomplete(format!(
            "missing site/phase pairs: {missing:?}"
        )));
    }
    Ok(())
}

fn evidence_path() -> Option<PathBuf> {
    std::env::var_os(EVIDENCE_ENV).map(PathBuf::from)
}

fn blocked(error: &EvidenceError) -> ! {
    panic!(
        "BLOCKED: {error}\n\
         This test is Task 14 scaffolding. It validates only the shape and \
         completeness of the A/B matrix, not the authenticity of the rows. \
         Browser evidence is currently unavailable: the Browser MCP is not \
         reachable and no maintenance window is approved. Do not fabricate rows, \
         and do not replace this test with a no-op."
    )
}

#[test]
#[ignore = "requires ADPI_LIVE_EVIDENCE from an approved browser run"]
fn live_ab_evidence_covers_all_four_targets() {
    let path = evidence_path();
    let records = match load_evidence(path.as_deref()) {
        Ok(records) => records,
        Err(error) => blocked(&error),
    };
    if let Err(error) = ensure_ab_complete(&records) {
        blocked(&error);
    }
    assert_eq!(
        records.len(),
        8,
        "expected one baseline and one adaptive record per target"
    );
}

#[test]
#[ignore = "requires ADPI_LIVE_EVIDENCE from an approved browser run"]
fn live_ab_evidence_has_no_deferred_rows() {
    let path = evidence_path();
    let records = match load_evidence(path.as_deref()) {
        Ok(records) => records,
        Err(error) => blocked(&error),
    };
    if let Err(error) = ensure_ab_complete(&records) {
        blocked(&error);
    }
    let deferred: Vec<&StatusRecord> = records
        .iter()
        .filter(|record| record.status == Availability::NotRun)
        .collect();
    assert!(
        deferred.is_empty(),
        "not_run rows mean the live step is still blocked: {deferred:?}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITES: [&str; 4] = ["discord", "youtube", "twitter_x", "github"];
    const PHASES: [&str; 2] = ["baseline", "adaptive"];

    fn line(site: &str, phase: &str, status: &str, error_category: &str) -> String {
        format!(
            "site={site} phase={phase} status={status} observed_at_utc=2026-11-29T10:00:00Z error_category={error_category}"
        )
    }

    fn complete_evidence() -> String {
        let mut text = String::new();
        for site in SITES {
            for phase in PHASES {
                text.push_str(&line(site, phase, "pass", "none"));
                text.push('\n');
            }
        }
        text
    }

    #[test]
    fn missing_evidence_input_is_an_error_not_a_pass() {
        assert_eq!(load_evidence(None), Err(EvidenceError::MissingInput));
        assert_eq!(
            load_evidence(Some(Path::new(""))),
            Err(EvidenceError::MissingInput)
        );
    }

    #[test]
    fn blank_evidence_is_rejected() {
        assert_eq!(parse_evidence(""), Err(EvidenceError::Empty));
        assert_eq!(parse_evidence("\n   \n\t\n"), Err(EvidenceError::Empty));
    }

    #[test]
    fn comments_are_rejected() {
        let error = parse_evidence("# synthetic fixture, not a live result\n")
            .expect_err("comments must not be accepted");
        assert!(
            matches!(&error, EvidenceError::Invalid(detail) if detail.contains("comments")),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn unreadable_evidence_preserves_kind_and_path() {
        let path =
            std::env::temp_dir().join(format!("adpi-missing-evidence-{}.txt", std::process::id()));
        let error = load_evidence(Some(&path)).expect_err("a missing file is not evidence");
        match error {
            EvidenceError::Unreadable {
                kind,
                path: reported,
            } => {
                assert_eq!(kind, std::io::ErrorKind::NotFound);
                assert_eq!(reported, path);
            }
            other => panic!("expected Unreadable, got {other:?}"),
        }
    }

    #[test]
    fn complete_synthetic_evidence_passes_the_gate() {
        let records = parse_evidence(&complete_evidence()).expect("fixture parses");
        assert_eq!(records.len(), 8);
        assert!(ensure_ab_complete(&records).is_ok());
    }

    #[test]
    fn baseline_only_evidence_is_rejected() {
        let mut text = String::new();
        for site in SITES {
            text.push_str(&line(site, "baseline", "pass", "none"));
            text.push('\n');
        }
        let records = parse_evidence(&text).expect("fixture parses");
        let error = ensure_ab_complete(&records).expect_err("baseline-only evidence must not pass");
        assert!(
            matches!(&error, EvidenceError::Incomplete(detail) if detail.contains("missing")),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn duplicate_pairs_are_rejected() {
        let mut text = complete_evidence();
        text.push_str(&line("github", "adaptive", "pass", "none"));
        text.push('\n');
        let records = parse_evidence(&text).expect("fixture parses");
        assert!(
            matches!(ensure_ab_complete(&records), Err(EvidenceError::Incomplete(detail)) if detail.contains("duplicate"))
        );
    }

    #[test]
    fn evidence_with_secret_bearing_field_is_rejected() {
        let mut text = complete_evidence();
        text.push_str(&format!(
            "{} cookie=session",
            line("discord", "baseline", "pass", "none")
        ));
        let error = parse_evidence(&text).expect_err("extra fields must not parse");
        assert!(
            matches!(&error, EvidenceError::Invalid(detail) if detail.contains("cookie")),
            "unexpected error: {error:?}"
        );
    }
}
