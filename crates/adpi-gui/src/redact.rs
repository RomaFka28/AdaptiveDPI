//! Secret redaction and compact Issue report formatting.

use crate::state::GuiState;

const REDACTED: &str = "[REDACTED]";
const SECRET_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "api_key",
    "api-key",
    "apikey",
    "x-api-key",
    "authorization",
    "proxy-authorization",
    "credential",
    "private_key",
    "private-key",
    "cookie",
    "set-cookie",
    "session",
];

/// Redacts credentials, tokens, passwords, keys, auth headers, and proxy URL userinfo from free-form text.
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());

    for (line_idx, line) in input.split('\n').enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        let step1 = redact_proxy_urls(line);
        let step2 = redact_bearer_tokens(&step1);
        let step3 = redact_key_values(&step2);
        out.push_str(&step3);
    }

    out
}

fn redact_proxy_urls(line: &str) -> String {
    let mut result = String::with_capacity(line.len());
    let mut rest = line;

    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        result.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];

        let authority_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            result.push_str(REDACTED);
            result.push('@');
            result.push_str(&authority[at_pos + 1..]);
        } else {
            result.push_str(authority);
        }
        rest = &rest[authority_end..];
    }

    result.push_str(rest);
    result
}

fn redact_bearer_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;

    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(pos) = lower.find("bearer ") else {
            out.push_str(rest);
            break;
        };
        let prefix_end = pos + "bearer ".len();
        out.push_str(&rest[..prefix_end]);
        let after = &rest[prefix_end..];
        let token_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'))
            .unwrap_or(after.len());
        out.push_str(REDACTED);
        rest = &after[token_end..];
    }

    out
}

fn redact_key_values(line: &str) -> String {
    let mut out = line.to_owned();

    for sep in ['=', ':'] {
        let mut rebuilt = String::with_capacity(out.len());
        let mut cursor = 0;
        while let Some(rel) = out[cursor..].find(sep) {
            let sep_idx = cursor + rel;
            let key_token_start = find_key_start(&out, sep_idx);
            let raw_key = out[key_token_start..sep_idx]
                .trim()
                .trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | ',' | '['));
            let is_secret = is_secret_key(raw_key);
            let is_auth_header = is_auth_header_key(raw_key);

            rebuilt.push_str(&out[cursor..=sep_idx]);
            cursor = sep_idx + 1;

            if is_secret {
                let mut val_start = cursor;
                while let Some(ch) = out[val_start..].chars().next() {
                    if ch.is_whitespace() {
                        rebuilt.push(ch);
                        val_start += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                let (val_end, open_quote, closed_quote) =
                    find_value_end(&out, val_start, is_auth_header);
                if let Some(q) = open_quote {
                    rebuilt.push(q);
                    rebuilt.push_str(REDACTED);
                    if closed_quote {
                        rebuilt.push(q);
                    }
                } else if val_end > val_start {
                    rebuilt.push_str(REDACTED);
                }
                cursor = val_end;
            }
        }
        rebuilt.push_str(&out[cursor..]);
        out = rebuilt;
    }

    out
}

fn find_key_start(text: &str, sep_idx: usize) -> usize {
    text[..sep_idx]
        .char_indices()
        .rev()
        .find(|&(_, c)| c.is_whitespace() || matches!(c, ',' | ';' | '{' | '(' | '&' | '?'))
        .map_or(0, |(idx, c)| idx + c.len_utf8())
}

fn is_secret_key(raw_key: &str) -> bool {
    let lower = raw_key.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    SECRET_KEYS.iter().any(|needle| lower.contains(needle))
}

fn is_auth_header_key(raw_key: &str) -> bool {
    let lower = raw_key.to_ascii_lowercase();
    lower.contains("authorization") || lower == "cookie" || lower == "set-cookie"
}

fn find_value_end(text: &str, start: usize, allow_spaces: bool) -> (usize, Option<char>, bool) {
    let rest = &text[start..];
    if let Some(first) = rest.chars().next() {
        if first == '"' || first == '\'' {
            let mut escaped = false;
            let content = &rest[first.len_utf8()..];
            for (idx, ch) in content.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == first {
                    return (
                        start + first.len_utf8() + idx + ch.len_utf8(),
                        Some(first),
                        true,
                    );
                }
            }
            return (text.len(), Some(first), false);
        }
    }
    let end = rest
        .find(|c: char| {
            (!allow_spaces && c.is_whitespace()) || matches!(c, ',' | ';' | '}' | ')' | '&')
        })
        .map_or(text.len(), |rel| start + rel);
    (end, None, false)
}

/// Formats a compact, redacted diagnostic report suitable for pasting into a GitHub Issue.
#[must_use]
pub fn format_issue_report(state: &GuiState) -> String {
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
        report.push_str(&format!("- Last error: {}\n", err.trim()));
    }

    report.push_str("\n#### Status Pills\n");
    for pill in state.status_pills() {
        report.push_str(&format!(
            "- **{}**: [{}] {} ({})\n",
            pill.label,
            pill.status.tag(),
            pill.value,
            pill.detail
        ));
    }

    if !state.verdicts.is_empty() {
        report.push_str("\n#### Verdict Board\n");
        for row in &state.verdicts {
            let traffic = match (row.server_bytes_after_hello, row.client_bytes_after_hello) {
                (Some(srv), Some(cli)) => format!("server={srv}B client={cli}B"),
                (Some(srv), None) => format!("server={srv}B"),
                (None, Some(cli)) => format!("client={cli}B"),
                (None, None) => "traffic=n/a".to_owned(),
            };
            report.push_str(&format!(
                "- `{}`: strategy=`{}` verdict=`{}` switches={} {traffic}\n",
                row.domain,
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
            report.push_str(output.trim());
            report.push_str("\n```\n");
        }
    }

    redact_secrets(&report)
}
