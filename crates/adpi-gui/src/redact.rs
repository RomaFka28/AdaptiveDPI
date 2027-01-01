//! Secret redaction and compact Issue report formatting backed by `adpi_model::redact`.

use adpi_model::redact::{sanitize_text, SanitizeMode, Sanitizer};

use crate::state::GuiState;

/// Redacts credentials, tokens, passwords, keys, auth headers, proxy URL userinfo,
/// user profile names, and UNC host/share names from free-form text.
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    sanitize_text(input, SanitizeMode::Detailed)
}

/// Formats a compact, strictly redacted diagnostic report suitable for pasting into a GitHub Issue.
///
/// Uses [`SanitizeMode::Public`] so secrets, user/UNC paths, public IPs (`<IP-N>`),
/// and non-allowlisted domains (`<DOMAIN-N>`) are never exposed.
#[must_use]
pub fn format_issue_report(state: &GuiState) -> String {
    let mut sanitizer = Sanitizer::public();
    let mut report = String::new();
    report.push_str("### AdaptiveDPI GUI Report\n\n");
    report.push_str(&format!("- Mode: `{}`\n", state.mode.label()));
    report.push_str(&format!(
        "- Service IPC: `{}`\n",
        if state.service_available {
            "available"
        } else {
            "unavailable"
        }
    ));
    if let Some(version) = &state.snapshot.version {
        report.push_str(&format!("- Service version: `{version}`\n"));
    }
    if let Some(err) = &state.last_error {
        report.push_str(&format!(
            "- Last error: {}\n",
            sanitizer.sanitize(err.trim())
        ));
    }

    report.push_str("\n#### Status Pills\n");
    for pill in state.status_pills() {
        report.push_str(&format!(
            "- **{}**: [{}] {} ({})\n",
            pill.label,
            pill.status.tag(),
            pill.value,
            sanitizer.sanitize(&pill.detail)
        ));
    }

    if !state.verdicts.is_empty() {
        report.push_str("\n#### Verdict Board\n");
        for row in &state.verdicts {
            let masked_domain = sanitizer.sanitize_domain(&row.domain);
            let traffic = match (row.server_bytes_after_hello, row.client_bytes_after_hello) {
                (Some(srv), Some(cli)) => format!("server={srv}B client={cli}B"),
                (Some(srv), None) => format!("server={srv}B"),
                (None, Some(cli)) => format!("client={cli}B"),
                (None, None) => "traffic=n/a".to_owned(),
            };
            report.push_str(&format!(
                "- `{masked_domain}`: strategy=`{}` verdict=`{}` switches={} {traffic}\n",
                row.active_strategy,
                row.kind.tag(),
                row.switches
            ));
        }
    }

    if !state.ladder.is_empty() {
        report.push_str("\n#### Ladder\n");
        for entry in &state.ladder {
            report.push_str(&format!(
                "- `{}`: score={} goodput={}B domains={} state=`{}`\n",
                entry.strategy,
                entry.score,
                entry.goodput_bytes,
                entry.domains_count,
                entry.state_label
            ));
        }
    }

    if let Some(output) = &state.last_action_output {
        if !output.trim().is_empty() {
            report.push_str("\n#### Last Action Output\n```\n");
            report.push_str(&sanitizer.sanitize(output.trim()));
            report.push_str("\n```\n");
        }
    }

    sanitizer.sanitize(&report)
}
