//! Pure Clash Verge / Mihomo `.yaml` direct-rules patcher, inspector and restorer.
//!
//! This module performs zero filesystem I/O. It manages a single marker-delimited
//! comment block placed at the top of the top-level `rules:` sequence so user
//! `proxies`, `proxy-groups`, `proxy-providers`, secrets, comments and line endings
//! outside that block are preserved byte-for-byte.

use std::collections::BTreeSet;
use std::fmt;

use adpi_model::Ipv4Cidr;
use serde::{Deserialize, Serialize};

use crate::schema::{DomainRule, RuleAction};

/// Beginning marker of the managed AdaptiveDPI rule block.
pub const CLASH_BLOCK_BEGIN: &str = "# BEGIN AdaptiveDPI";

/// Ending marker of the managed AdaptiveDPI rule block.
pub const CLASH_BLOCK_END: &str = "# END AdaptiveDPI";

/// Failure while validating, patching or restoring a Clash Verge YAML profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClashPatchError {
    /// The input contains binary NUL bytes.
    BinaryContent,
    /// Managed block markers are nested, duplicated, orphaned or unterminated.
    MalformedMarkers(String),
    /// A generated or supplied rule string contains invalid characters.
    InvalidRule(String),
    /// The top-level `rules:` section is syntactically invalid for safe patching.
    InvalidRulesSection(String),
}

impl fmt::Display for ClashPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BinaryContent => f.write_str("clash profile contains binary NUL bytes"),
            Self::MalformedMarkers(message) => {
                write!(
                    f,
                    "malformed AdaptiveDPI markers in clash profile: {message}"
                )
            }
            Self::InvalidRule(message) => write!(f, "invalid clash direct rule: {message}"),
            Self::InvalidRulesSection(message) => {
                write!(f, "invalid clash rules section: {message}")
            }
        }
    }
}

impl std::error::Error for ClashPatchError {}

/// Result of patching a Clash Verge YAML profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClashPatchOutcome {
    /// Resulting YAML content.
    pub yaml: String,
    /// True when `yaml` differs from the input.
    pub changed: bool,
    /// Number of managed rules inside the AdaptiveDPI block.
    pub rule_count: usize,
}

/// Result of removing the AdaptiveDPI managed block from a Clash Verge YAML profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClashRestoreOutcome {
    /// Resulting YAML content.
    pub yaml: String,
    /// True when a managed block was removed.
    pub changed: bool,
    /// Number of managed rule entries removed.
    pub removed_rules: usize,
}

/// Secret-free summary of a Clash Verge YAML profile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashProfileStatus {
    /// True when a valid AdaptiveDPI managed block is present.
    pub patched: bool,
    /// Number of managed rule entries inside the valid block.
    pub managed_rule_count: usize,
    /// True when a top-level `rules:` key exists.
    pub has_rules_section: bool,
    /// True when markers are nested, duplicated, orphaned or unterminated.
    pub malformed_markers: bool,
}

/// Collects deterministic `DIRECT` Clash rules from AdaptiveDPI domain rules.
///
/// Wildcard rules (`*.suffix`) are omitted whenever any global `Exclude` rule
/// or per-rule exclusion targets `suffix` or any subdomain of `suffix`, so an
/// excluded domain is never routed as `DIRECT`.
#[must_use]
pub fn collect_direct_rules(rules: &[DomainRule]) -> Vec<String> {
    let global_excludes: Vec<String> = rules
        .iter()
        .filter(|rule| rule.action == RuleAction::Exclude)
        .map(|rule| normalize_pattern(&rule.pattern))
        .collect();
    let global_exclude_cidrs: Vec<Ipv4Cidr> = global_excludes
        .iter()
        .filter_map(|pattern| parse_ipv4_cidr_or_host(pattern))
        .collect();

    let mut out = BTreeSet::new();
    for rule in rules {
        if rule.action != RuleAction::Allow {
            continue;
        }
        let pattern = normalize_pattern(&rule.pattern);
        if pattern.is_empty() {
            continue;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            let blocked_by_global = global_excludes
                .iter()
                .any(|ex| exclusion_overlaps_suffix(ex, suffix));
            let blocked_by_local = rule
                .exclusions
                .iter()
                .map(|ex| normalize_pattern(ex))
                .any(|ex| exclusion_overlaps_suffix(&ex, suffix));
            if !blocked_by_global && !blocked_by_local {
                out.insert(format!("DOMAIN-SUFFIX,{suffix},DIRECT"));
            }
        } else if pattern.contains('/') {
            if let Ok(cidr) = pattern.parse::<Ipv4Cidr>() {
                if !global_exclude_cidrs
                    .iter()
                    .any(|excluded| cidrs_overlap(cidr, *excluded))
                {
                    out.insert(format!("IP-CIDR,{pattern},DIRECT,no-resolve"));
                }
            }
        } else {
            let blocked_by_global = global_excludes
                .iter()
                .any(|ex| exclusion_matches_exact(ex, &pattern));
            let blocked_by_local = rule
                .exclusions
                .iter()
                .map(|ex| normalize_pattern(ex))
                .any(|ex| exclusion_matches_exact(&ex, &pattern));
            if !blocked_by_global && !blocked_by_local {
                out.insert(format!("DOMAIN,{pattern},DIRECT"));
            }
        }
    }
    out.into_iter().collect()
}

fn parse_ipv4_cidr_or_host(pattern: &str) -> Option<Ipv4Cidr> {
    if let Ok(cidr) = pattern.parse::<Ipv4Cidr>() {
        return Some(cidr);
    }
    if let Ok(ip) = pattern.parse::<std::net::Ipv4Addr>() {
        return format!("{ip}/32").parse::<Ipv4Cidr>().ok();
    }
    None
}

fn cidr_range(cidr: Ipv4Cidr) -> (u32, u32) {
    let base = cidr.network();
    let prefix = cidr.prefix();
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = base & mask;
    let end = start | !mask;
    (start, end)
}

fn cidrs_overlap(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    let (a_start, a_end) = cidr_range(a);
    let (b_start, b_end) = cidr_range(b);
    a_start <= b_end && b_start <= a_end
}

fn normalize_pattern(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn exclusion_matches_exact(exclusion: &str, domain: &str) -> bool {
    if let Some(ex_suffix) = exclusion.strip_prefix("*.") {
        domain.ends_with(&format!(".{ex_suffix}"))
    } else {
        exclusion == domain
    }
}

fn exclusion_overlaps_suffix(exclusion: &str, suffix: &str) -> bool {
    if let Some(ex_suffix) = exclusion.strip_prefix("*.") {
        // *.a overlaps *.b when one is equal to or a subdomain of the other.
        ex_suffix == suffix
            || ex_suffix.ends_with(&format!(".{suffix}"))
            || suffix.ends_with(&format!(".{ex_suffix}"))
    } else {
        exclusion == suffix || exclusion.ends_with(&format!(".{suffix}"))
    }
}

fn validate_rules(direct_rules: &[String]) -> Result<(), ClashPatchError> {
    for rule in direct_rules {
        if rule.is_empty() {
            return Err(ClashPatchError::InvalidRule(
                "rule string must not be empty".to_owned(),
            ));
        }
        if rule.chars().any(char::is_control) {
            return Err(ClashPatchError::InvalidRule(
                "rule string contains control characters".to_owned(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct LineSpan<'a> {
    start: usize,
    end: usize,
    content: &'a str,
    ending: &'a str,
}

fn split_lines_preserving(input: &str) -> Vec<LineSpan<'_>> {
    let mut lines = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let (content_end, ending) = if i > start && bytes[i - 1] == b'\r' {
                (i - 1, "\r\n")
            } else {
                (i, "\n")
            };
            lines.push(LineSpan {
                start,
                end: i + 1,
                content: &input[start..content_end],
                ending,
            });
            start = i + 1;
        }
        i += 1;
    }
    if start < input.len() {
        lines.push(LineSpan {
            start,
            end: input.len(),
            content: &input[start..],
            ending: "",
        });
    }
    lines
}

struct BlockRange {
    /// Line index of BEGIN marker (inclusive).
    begin_line: usize,
    /// Line index of END marker (inclusive).
    end_line: usize,
    /// Detected indentation before BEGIN marker.
    indent: String,
    /// Number of rule lines (`- ...`) inside the block.
    rule_count: usize,
}

fn find_managed_block(lines: &[LineSpan<'_>]) -> Result<Option<BlockRange>, ClashPatchError> {
    let mut found: Option<BlockRange> = None;
    let mut open_begin: Option<(usize, String)> = None;
    let mut rule_count = 0_usize;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.content.trim();
        if trimmed == CLASH_BLOCK_BEGIN {
            if open_begin.is_some() {
                return Err(ClashPatchError::MalformedMarkers(
                    "nested BEGIN marker".to_owned(),
                ));
            }
            if found.is_some() {
                return Err(ClashPatchError::MalformedMarkers(
                    "multiple AdaptiveDPI blocks found".to_owned(),
                ));
            }
            let indent_len = line.content.len() - line.content.trim_start().len();
            open_begin = Some((idx, line.content[..indent_len].to_owned()));
            rule_count = 0;
        } else if trimmed == CLASH_BLOCK_END {
            let Some((begin_line, indent)) = open_begin.take() else {
                return Err(ClashPatchError::MalformedMarkers(
                    "END marker without matching BEGIN".to_owned(),
                ));
            };
            found = Some(BlockRange {
                begin_line,
                end_line: idx,
                indent,
                rule_count,
            });
        } else if open_begin.is_some() && trimmed.starts_with("- ") {
            rule_count += 1;
        }
    }

    if open_begin.is_some() {
        return Err(ClashPatchError::MalformedMarkers(
            "unterminated BEGIN marker".to_owned(),
        ));
    }

    Ok(found)
}

fn is_top_level_rules_line(content: &str) -> bool {
    if content.starts_with(' ') || content.starts_with('\t') {
        return false;
    }
    let Some(rest) = content.strip_prefix("rules:") else {
        return false;
    };
    rest.is_empty()
        || rest.starts_with(' ')
        || rest.starts_with('\t')
        || rest.starts_with('#')
        || rest.starts_with('[')
}

fn format_block(indent: &str, direct_rules: &[String], newline: &str) -> String {
    let mut out = String::new();
    out.push_str(indent);
    out.push_str(CLASH_BLOCK_BEGIN);
    out.push_str(newline);
    for rule in direct_rules {
        out.push_str(indent);
        out.push_str("- ");
        out.push_str(rule);
        out.push_str(newline);
    }
    out.push_str(indent);
    out.push_str(CLASH_BLOCK_END);
    out.push_str(newline);
    out
}

fn detect_newline(yaml: &str) -> &'static str {
    if yaml.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn strip_inline_comment(value: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0
                    || bytes[i - 1] == b' '
                    || bytes[i - 1] == b'\t'
                    || bytes[i - 1] == b']' =>
                {
                    return &value[..i];
                }
                _ => {}
            }
        }
        i += 1;
    }
    value
}

fn validate_rules_body(
    lines: &[LineSpan<'_>],
    rules_idx: usize,
) -> Result<String, ClashPatchError> {
    let mut detected_indent: Option<String> = None;
    for line in &lines[rules_idx + 1..] {
        let content = line.content;
        let trimmed = content.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let leading_ws_len = content.len() - content.trim_start().len();
        let leading_ws = &content[..leading_ws_len];
        if leading_ws.contains('\t') {
            return Err(ClashPatchError::InvalidRulesSection(
                "tab-indented line in rules: is not valid YAML".to_owned(),
            ));
        }
        // Top-level key terminates the rules section.
        if leading_ws_len == 0 && !trimmed.starts_with('-') {
            break;
        }
        if !trimmed.starts_with('-') {
            return Err(ClashPatchError::InvalidRulesSection(
                "unexpected non-sequence entry inside rules:".to_owned(),
            ));
        }
        if detected_indent.is_none() {
            detected_indent = Some(leading_ws.to_owned());
        }
    }
    Ok(detected_indent.unwrap_or_else(|| "  ".to_owned()))
}

/// Inserts or updates the managed AdaptiveDPI block at the top of `rules:`.
pub fn patch_clash_profile(
    yaml: &str,
    direct_rules: &[String],
) -> Result<ClashPatchOutcome, ClashPatchError> {
    if yaml.as_bytes().contains(&0) {
        return Err(ClashPatchError::BinaryContent);
    }
    validate_rules(direct_rules)?;

    let newline = detect_newline(yaml);
    let lines = split_lines_preserving(yaml);
    let existing_block = find_managed_block(&lines)?;

    // If a valid managed block already exists, replace it in-place to preserve
    // all surrounding bytes verbatim.
    if let Some(block) = existing_block {
        let start = lines[block.begin_line].start;
        let end = lines[block.end_line].end;
        let replacement = format_block(&block.indent, direct_rules, newline);
        let current = &yaml[start..end];
        if current == replacement {
            return Ok(ClashPatchOutcome {
                yaml: yaml.to_owned(),
                changed: false,
                rule_count: direct_rules.len(),
            });
        }
        let mut out = String::with_capacity(yaml.len() - current.len() + replacement.len());
        out.push_str(&yaml[..start]);
        out.push_str(&replacement);
        out.push_str(&yaml[end..]);
        return Ok(ClashPatchOutcome {
            yaml: out,
            changed: true,
            rule_count: direct_rules.len(),
        });
    }

    // Locate the top-level `rules:` line.
    let rules_line_idx = lines
        .iter()
        .position(|line| is_top_level_rules_line(line.content));

    let Some(rules_idx) = rules_line_idx else {
        // Append a new `rules:` section at EOF.
        let mut out = String::with_capacity(yaml.len() + 64 + direct_rules.len() * 32);
        out.push_str(yaml);
        if !yaml.is_empty() && !yaml.ends_with('\n') {
            out.push_str(newline);
        }
        out.push_str("rules:");
        out.push_str(newline);
        out.push_str(&format_block("  ", direct_rules, newline));
        return Ok(ClashPatchOutcome {
            yaml: out,
            changed: true,
            rule_count: direct_rules.len(),
        });
    };

    let rules_line = lines[rules_idx];
    let after_key = rules_line
        .content
        .strip_prefix("rules:")
        .unwrap_or("")
        .trim();
    let after_key_no_comment = strip_inline_comment(after_key).trim();

    if after_key_no_comment.starts_with('[') {
        if !after_key_no_comment.ends_with(']') {
            return Err(ClashPatchError::InvalidRulesSection(
                "unclosed flow array in rules:".to_owned(),
            ));
        }
        let inner = after_key_no_comment[1..after_key_no_comment.len() - 1].trim();
        if !inner.is_empty() {
            return Err(ClashPatchError::InvalidRulesSection(
                "non-empty inline flow-style rules array is not supported; use block sequence"
                    .to_owned(),
            ));
        }
        let block = format_block("  ", direct_rules, newline);
        let mut out = String::with_capacity(yaml.len() + block.len());
        out.push_str(&yaml[..rules_line.start]);
        out.push_str("rules:");
        out.push_str(newline);
        out.push_str(&block);
        out.push_str(&yaml[rules_line.end..]);
        return Ok(ClashPatchOutcome {
            yaml: out,
            changed: true,
            rule_count: direct_rules.len(),
        });
    }
    if !after_key_no_comment.is_empty() {
        return Err(ClashPatchError::InvalidRulesSection(
            "unexpected scalar value on rules: header".to_owned(),
        ));
    }

    let indent = validate_rules_body(&lines, rules_idx)?;
    let block = format_block(&indent, direct_rules, newline);
    let insert_pos = rules_line.end;
    let mut out = String::with_capacity(yaml.len() + block.len() + newline.len());
    out.push_str(&yaml[..insert_pos]);
    if rules_line.ending.is_empty() {
        out.push_str(newline);
    }
    out.push_str(&block);
    out.push_str(&yaml[insert_pos..]);
    Ok(ClashPatchOutcome {
        yaml: out,
        changed: true,
        rule_count: direct_rules.len(),
    })
}

/// Removes only the managed AdaptiveDPI block, preserving all other bytes verbatim.
pub fn restore_clash_profile(yaml: &str) -> Result<ClashRestoreOutcome, ClashPatchError> {
    if yaml.as_bytes().contains(&0) {
        return Err(ClashPatchError::BinaryContent);
    }
    let lines = split_lines_preserving(yaml);
    let Some(block) = find_managed_block(&lines)? else {
        return Ok(ClashRestoreOutcome {
            yaml: yaml.to_owned(),
            changed: false,
            removed_rules: 0,
        });
    };
    let start = lines[block.begin_line].start;
    let end = lines[block.end_line].end;
    let mut out = String::with_capacity(yaml.len().saturating_sub(end - start));
    out.push_str(&yaml[..start]);
    out.push_str(&yaml[end..]);
    Ok(ClashRestoreOutcome {
        yaml: out,
        changed: true,
        removed_rules: block.rule_count,
    })
}

/// Inspects a Clash Verge YAML profile without returning raw YAML or secrets.
pub fn inspect_clash_profile(yaml: &str) -> Result<ClashProfileStatus, ClashPatchError> {
    if yaml.as_bytes().contains(&0) {
        return Err(ClashPatchError::BinaryContent);
    }
    let lines = split_lines_preserving(yaml);
    let has_rules_section = lines
        .iter()
        .any(|line| is_top_level_rules_line(line.content));
    match find_managed_block(&lines) {
        Ok(Some(block)) => Ok(ClashProfileStatus {
            patched: true,
            managed_rule_count: block.rule_count,
            has_rules_section,
            malformed_markers: false,
        }),
        Ok(None) => Ok(ClashProfileStatus {
            patched: false,
            managed_rule_count: 0,
            has_rules_section,
            malformed_markers: false,
        }),
        Err(_) => Ok(ClashProfileStatus {
            patched: false,
            managed_rule_count: 0,
            has_rules_section,
            malformed_markers: true,
        }),
    }
}
