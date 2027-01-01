use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_config::{
    canonical_rule_pattern, parse_user_domains, read_user_domains, validate_bundle,
    validate_local_config_path, ConfigBundle, ConfigError, DirectoryLock, ACTIVE_FILE_NAME,
    DOMAINS_FILE, DOMAINS_USER_FILE, SERVICE_FILE, STRATEGIES_FILE,
};

use serde_json::Value;

use super::probe::{
    classify_paired_outcome, CalibrationCompleteness, PairedOutcome, Stage2Verdict,
    TargetCalibration,
};
use super::report::describe_tally;
use super::{CalibrateIpc, CalibrateService, CalibrateTarget, CliFailure};

pub(super) static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Сводка применения конфигурации при `--apply`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ApplySummary {
    pub(crate) requested: bool,
    pub(crate) saved: bool,
    // Служба может установить правила в конвейер до перезапуска захвата или DNS.
    pub(crate) applied: bool,
    pub(crate) restart_required: bool,
    pub(crate) state: Option<&'static str>,
    pub(crate) new_version: Option<u64>,
    pub(crate) config_dir: Option<String>,
    pub(crate) updated_patterns: Vec<String>,
    pub(crate) added_patterns: Vec<String>,
    pub(crate) notes: Vec<String>,
    pub(crate) apply_blocked_reason: Option<String>,
    pub(crate) error: Option<String>,
}

impl ApplySummary {
    pub(super) fn from_response(response: &Value) -> Self {
        let applied = response["applied"].as_bool().unwrap_or(false);
        let state = response["state"].as_str();
        let restart_required =
            response["restart_required"] == true || state == Some("requires_restart");
        let state = match state {
            Some("failed") => "failed",
            _ if restart_required => "requires_restart",
            Some("active") | None if applied => "active",
            _ => "pending",
        };
        Self {
            requested: true,
            saved: true,
            applied,
            restart_required,
            state: Some(state),
            new_version: response["new_version"].as_u64(),
            ..Self::default()
        }
    }
}

/// Подтверждает только полную доступность настроенного HTTPS-ресурса выбранного кандидата.
fn applicable_winner(item: &TargetCalibration) -> Option<&str> {
    if item.direct_accessible
        || item.stage2_schannel_inconclusive
        || item.completeness != CalibrationCompleteness::Full
    {
        return None;
    }
    let service = item.service?;
    if !item
        .resolution
        .domain
        .eq_ignore_ascii_case(service.probe_domain())
        || item.stage2_url.as_deref()? != service.stage2_url()?
    {
        return None;
    }
    let winner = item.winner.as_deref()?;
    let trial = item
        .strategy_trials
        .iter()
        .find(|trial| trial.strategy == winner)?;
    match trial.stage2_verdict.as_ref()? {
        Stage2Verdict::Pass {
            bytes_read,
            content_length: Some(length),
        } if *bytes_read > 0 && *length == *bytes_read as u64 => Some(winner),
        _ => None,
    }
}

#[must_use]
pub(super) fn sweep_completeness(results: &[TargetCalibration]) -> CalibrationCompleteness {
    if results.is_empty() {
        return CalibrationCompleteness::Failed;
    }
    let all_direct = results
        .iter()
        .all(|item| item.completeness == CalibrationCompleteness::Direct);
    if all_direct {
        return CalibrationCompleteness::Direct;
    }
    let all_full_or_direct = results.iter().all(|item| {
        matches!(
            item.completeness,
            CalibrationCompleteness::Full | CalibrationCompleteness::Direct
        )
    });
    if all_full_or_direct {
        return CalibrationCompleteness::Full;
    }
    let any_ok_or_partial = results.iter().any(|item| {
        matches!(
            item.completeness,
            CalibrationCompleteness::Full
                | CalibrationCompleteness::Partial
                | CalibrationCompleteness::Direct
        )
    });
    if any_ok_or_partial {
        CalibrationCompleteness::Partial
    } else {
        CalibrationCompleteness::Failed
    }
}

#[must_use]
pub(super) fn has_applicable_winners(results: &[TargetCalibration]) -> bool {
    results.iter().any(|item| applicable_winner(item).is_some())
}

/// Определяет, можно ли перезаписывать `strategy_candidates` правила в групповом режиме.
///
/// Не перетираем правила без TLS-стратегий (например HTTP-only или voice) и
/// специализированные правила с единственным кастомным `"tls_split"`.
#[must_use]
fn eligible_for_group_update(candidates: &[String]) -> bool {
    let has_tls = candidates.iter().any(|item| item.starts_with("tls_"));
    if !has_tls {
        return false;
    }
    !(candidates.len() == 1 && candidates[0] == "tls_split")
}

/// Ставит `winner` на индекс `#0`, сохраняя остальные существующие кандидаты без дубликатов.
#[must_use]
fn reorder_candidates(winner: &str, existing: &[String]) -> Vec<String> {
    let mut result = Vec::with_capacity(existing.len() + 1);
    result.push(winner.to_owned());
    for item in existing {
        if item != winner && !result.iter().any(|seen| seen == item) {
            result.push(item.clone());
        }
    }
    result
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CandidateItemMeta {
    value: String,
    preceding_comments: Vec<String>,
    inline_comment: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ArrayCommentsMeta {
    opening_comment: Option<String>,
    leading_comments: Vec<String>,
    items: Vec<CandidateItemMeta>,
    trailing_comments: Vec<String>,
    item_indent: String,
}

#[derive(Clone, Debug)]
struct CandidatesSpan {
    bracket_start: usize,
    bracket_end: usize,
    existing: Vec<String>,
    is_multiline: bool,
    indent: String,
    meta: ArrayCommentsMeta,
}

#[derive(Clone, Debug)]
pub(super) struct RuleSpan {
    pattern: Option<String>,
    action: Option<String>,
    candidates: Option<CandidatesSpan>,
}

struct PatchEdit {
    start: usize,
    end_inclusive: usize,
    replacement: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DomainsPatchOutcome {
    pub(crate) content: String,
    pub(crate) updated_patterns: Vec<String>,
    pub(crate) added_patterns: Vec<String>,
    pub(crate) notes: Vec<String>,
}

/// Точечно обновляет `strategy_candidates` в `domains.toml`, сохраняя комментарии,
/// пустые строки, порядок секций и стиль (однострочный или многострочный) массивов.
#[cfg(test)]
pub(crate) fn patch_domains_toml(
    original: &str,
    target: &CalibrateTarget,
    results: &[TargetCalibration],
) -> Result<DomainsPatchOutcome, String> {
    patch_domain_source(original, target, results, &BTreeSet::new(), true)
}

fn patch_domain_source(
    original: &str,
    target: &CalibrateTarget,
    results: &[TargetCalibration],
    shadowed: &BTreeSet<&str>,
    allow_addition: bool,
) -> Result<DomainsPatchOutcome, String> {
    let line_ending = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut rules = scan_rule_spans(original)?;
    for rule in &mut rules {
        if let Some(pattern) = &mut rule.pattern {
            *pattern = canonical_rule_pattern(pattern)?;
        }
    }
    rules.retain(|rule| {
        !rule
            .pattern
            .as_deref()
            .is_some_and(|pattern| shadowed.contains(pattern))
    });
    let mut edits: Vec<PatchEdit> = Vec::new();
    let mut updated_patterns = Vec::new();
    let mut added_patterns = Vec::new();
    let mut notes = Vec::new();
    let mut additions: Vec<String> = Vec::new();

    match target {
        CalibrateTarget::Service(_) => {
            for item in results {
                let Some(service) = item.service else {
                    continue;
                };
                if item.direct_accessible {
                    notes.push(format!(
                        "{}: наблюдался ServerHello напрямую — правила не изменены",
                        service.label_ru()
                    ));
                    continue;
                }
                let Some(winner) = item.winner.as_deref() else {
                    notes.push(format!(
                        "{}: подтверждение HTTPS отсутствует — правила не изменены",
                        service.label_ru()
                    ));
                    continue;
                };
                let mut matched_any = false;
                for rule in &rules {
                    let Some(pattern) = rule.pattern.as_deref() else {
                        continue;
                    };
                    if !service.matches_rule_pattern(pattern) {
                        continue;
                    }
                    if rule.action.as_deref() != Some("allow") {
                        continue;
                    }
                    let Some(span) = rule.candidates.as_ref() else {
                        continue;
                    };
                    if !eligible_for_group_update(&span.existing) {
                        notes.push(format!(
                            "правило {pattern} пропущено (специализированное или не-TLS)"
                        ));
                        continue;
                    }
                    matched_any = true;
                    let updated = reorder_candidates(winner, &span.existing);
                    if updated != span.existing {
                        let span_style = if span.is_multiline {
                            ArrayStyle::Multiline
                        } else {
                            ArrayStyle::Inline
                        };
                        edits.push(PatchEdit {
                            start: span.bracket_start,
                            end_inclusive: span.bracket_end,
                            replacement: format_candidates_array(
                                &updated,
                                span_style,
                                &span.indent,
                                line_ending,
                                Some(&span.meta),
                            ),
                        });
                        updated_patterns.push(pattern.to_owned());
                    }
                }
                if !matched_any {
                    notes.push(format!(
                        "{}: в domains.toml не найдено подходящих allow-правил",
                        service.label_ru()
                    ));
                }
            }
        }
        CalibrateTarget::Domain(domain) => {
            let Some(item) = results.first() else {
                return Ok(DomainsPatchOutcome {
                    content: original.to_owned(),
                    updated_patterns,
                    added_patterns,
                    notes,
                });
            };
            if item.direct_accessible {
                notes.push(format!(
                    "{domain}: наблюдался ServerHello напрямую — domains.toml не изменён"
                ));
            } else if let Some(winner) = item.winner.as_deref() {
                let target_norm = canonical_rule_pattern(domain)?;
                let exact_rule = rules.iter().find(|rule| {
                    rule.pattern
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(&target_norm))
                });
                match exact_rule {
                    Some(rule) => {
                        if rule.action.as_deref() != Some("allow") {
                            notes.push(format!(
                                "{domain}: правило имеет action = \"{}\" — не изменено",
                                rule.action.as_deref().unwrap_or("unknown")
                            ));
                        } else if let Some(span) = rule.candidates.as_ref() {
                            let updated = reorder_candidates(winner, &span.existing);
                            let span_style = if span.is_multiline {
                                ArrayStyle::Multiline
                            } else {
                                ArrayStyle::Inline
                            };
                            if updated != span.existing {
                                edits.push(PatchEdit {
                                    start: span.bracket_start,
                                    end_inclusive: span.bracket_end,
                                    replacement: format_candidates_array(
                                        &updated,
                                        span_style,
                                        &span.indent,
                                        line_ending,
                                        Some(&span.meta),
                                    ),
                                });
                                updated_patterns.push(target_norm);
                            } else {
                                notes.push(format!(
                                    "{domain}: стратегия {winner} уже стоит первой (#0)"
                                ));
                            }
                        } else {
                            notes.push(format!(
                                "{domain}: правило не содержит strategy_candidates — не изменено"
                            ));
                        }
                    }
                    None if allow_addition => {
                        let mut new_candidates = vec![winner.to_owned()];
                        for trial in &item.strategy_trials {
                            if trial.strategy != winner
                                && trial.recheck_attempts > 0
                                && trial.recheck_successes > 0
                                && !new_candidates.iter().any(|c| c == &trial.strategy)
                            {
                                new_candidates.push(trial.strategy.clone());
                            }
                        }
                        let formatted = format_candidates_array(
                            &new_candidates,
                            ArrayStyle::Inline,
                            "",
                            line_ending,
                            None,
                        );
                        additions.push(format!(
                            "[[rules]]{line_ending}pattern = \"{domain}\"{line_ending}action = \"allow\"{line_ending}strategy_candidates = {formatted}"
                        ));
                        added_patterns.push(target_norm);
                    }
                    None => {}
                }
            } else {
                notes.push(format!(
                    "{domain}: подтверждение HTTPS отсутствует — domains.toml не изменён"
                ));
            }
        }
    }

    edits.sort_by_key(|edit| edit.start);
    let mut patched = String::with_capacity(original.len() + 128);
    let mut cursor = 0_usize;
    for edit in edits {
        if edit.start < cursor {
            return Err("overlapping strategy_candidates spans in domains.toml".to_owned());
        }
        patched.push_str(&original[cursor..edit.start]);
        patched.push_str(&edit.replacement);
        cursor = edit.end_inclusive + 1;
    }
    patched.push_str(&original[cursor..]);

    for block in additions {
        if !patched.is_empty() && !patched.ends_with('\n') {
            patched.push_str(line_ending);
        }
        if !patched.ends_with(&format!("{line_ending}{line_ending}")) && !patched.is_empty() {
            patched.push_str(line_ending);
        }
        patched.push_str(&block);
        patched.push_str(line_ending);
    }

    Ok(DomainsPatchOutcome {
        content: patched,
        updated_patterns,
        added_patterns,
        notes,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArrayStyle {
    Inline,
    Multiline,
}

fn format_candidates_array(
    items: &[String],
    style: ArrayStyle,
    indent: &str,
    line_ending: &str,
    meta: Option<&ArrayCommentsMeta>,
) -> String {
    if style == ArrayStyle::Inline {
        let joined = items
            .iter()
            .map(|item| format!("\"{}\"", escape_toml_basic(item)))
            .collect::<Vec<_>>()
            .join(", ");
        return format!("[{joined}]");
    }
    let fallback_indent = format!("{indent}  ");
    let item_indent = meta
        .map(|m| m.item_indent.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&fallback_indent);
    let mut out = String::from("[");
    if let Some(opening) = meta.and_then(|m| m.opening_comment.as_deref()) {
        out.push_str(opening);
    }
    out.push_str(line_ending);
    if let Some(meta) = meta {
        for line in &meta.leading_comments {
            out.push_str(line);
            out.push_str(line_ending);
        }
    }
    for item in items {
        let existing_meta = meta.and_then(|m| m.items.iter().find(|entry| entry.value == *item));
        if let Some(entry) = existing_meta {
            for comment_line in &entry.preceding_comments {
                out.push_str(comment_line);
                out.push_str(line_ending);
            }
        }
        out.push_str(item_indent);
        out.push('"');
        out.push_str(&escape_toml_basic(item));
        out.push_str("\",");
        if let Some(inline) = existing_meta.and_then(|entry| entry.inline_comment.as_deref()) {
            out.push_str(inline);
        }
        out.push_str(line_ending);
    }
    if let Some(meta) = meta {
        for line in &meta.trailing_comments {
            out.push_str(line);
            out.push_str(line_ending);
        }
    }
    out.push_str(indent);
    out.push(']');
    out
}

fn escape_toml_basic(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &byte) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_double = false;
            }
        } else if in_single {
            if byte == b'\'' {
                in_single = false;
            }
        } else {
            match byte {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string_literal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next()? {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(inner.to_owned());
    }
    None
}

pub(super) fn scan_rule_spans(content: &str) -> Result<Vec<RuleSpan>, String> {
    let mut rules = Vec::new();
    let mut current: Option<RuleSpan> = None;
    let bytes = content.as_bytes();
    let mut offset = 0_usize;

    while offset < bytes.len() {
        let line_start = offset;
        let line_end = content[offset..]
            .find('\n')
            .map_or(bytes.len(), |rel| offset + rel);
        let raw_line = content[line_start..line_end].trim_end_matches('\r');
        let next_offset = if line_end < bytes.len() {
            line_end + 1
        } else {
            bytes.len()
        };

        let code = strip_line_comment(raw_line).trim();
        if code == "[[rules]]" {
            if let Some(done) = current.take() {
                rules.push(done);
            }
            current = Some(RuleSpan {
                pattern: None,
                action: None,
                candidates: None,
            });
            offset = next_offset;
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            if let Some(done) = current.take() {
                rules.push(done);
            }
            offset = next_offset;
            continue;
        }

        if let Some(rule) = current.as_mut() {
            if let Some((key_raw, val_raw)) = code.split_once('=') {
                let key = key_raw.trim();
                let val = val_raw.trim();
                match key {
                    "pattern" => {
                        rule.pattern = parse_toml_string_literal(val);
                    }
                    "action" => {
                        rule.action = parse_toml_string_literal(val);
                    }
                    "strategy_candidates" => {
                        let eq_pos = raw_line
                            .find('=')
                            .ok_or_else(|| "malformed strategy_candidates assignment".to_owned())?;
                        let rhs_code = strip_line_comment(&raw_line[eq_pos + 1..]);
                        let bracket_rel = rhs_code
                            .find('[')
                            .ok_or_else(|| "strategy_candidates must be a TOML array".to_owned())?;
                        let bracket_start = line_start + eq_pos + 1 + bracket_rel;
                        let (bracket_end, parsed_items) =
                            parse_toml_array_span(content, bracket_start)?;
                        let indent: String = raw_line
                            .chars()
                            .take_while(|ch| *ch == ' ' || *ch == '\t')
                            .collect();
                        let is_multiline = content[bracket_start..=bracket_end].contains('\n');
                        let span_style = if is_multiline {
                            ArrayStyle::Multiline
                        } else {
                            ArrayStyle::Inline
                        };
                        let meta = extract_array_comments_meta(
                            content,
                            bracket_start,
                            bracket_end,
                            &parsed_items,
                            &indent,
                            span_style,
                        );
                        let existing = parsed_items.into_iter().map(|item| item.value).collect();
                        rule.candidates = Some(CandidatesSpan {
                            bracket_start,
                            bracket_end,
                            existing,
                            is_multiline,
                            indent,
                            meta,
                        });
                        // Прыгаем на строку после закрывающей скобки `]`.
                        let after_bracket = bracket_end + 1;
                        offset = content[after_bracket..]
                            .find('\n')
                            .map_or(bytes.len(), |rel| after_bracket + rel + 1);
                        continue;
                    }
                    _ => {}
                }
            }
        }
        offset = next_offset;
    }

    if let Some(done) = current.take() {
        rules.push(done);
    }
    Ok(rules)
}

struct ParsedArrayItem {
    value: String,
    start: usize,
    end: usize,
}

fn extract_comment_or_blank_lines(slice: &str) -> Vec<String> {
    if slice.is_empty() {
        return Vec::new();
    }
    slice
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            trimmed.is_empty() || trimmed.starts_with('#')
        })
        .map(str::to_owned)
        .collect()
}

fn extract_array_comments_meta(
    content: &str,
    bracket_start: usize,
    bracket_end: usize,
    items: &[ParsedArrayItem],
    indent: &str,
    style: ArrayStyle,
) -> ArrayCommentsMeta {
    let default_indent = format!("{indent}  ");
    if style == ArrayStyle::Inline {
        return ArrayCommentsMeta {
            opening_comment: None,
            leading_comments: Vec::new(),
            items: items
                .iter()
                .map(|item| CandidateItemMeta {
                    value: item.value.clone(),
                    preceding_comments: Vec::new(),
                    inline_comment: None,
                })
                .collect(),
            trailing_comments: Vec::new(),
            item_indent: default_indent,
        };
    }

    let first_nl = content[bracket_start..=bracket_end]
        .find('\n')
        .map_or(bracket_end, |rel| bracket_start + rel);
    let last_nl = content[bracket_start..=bracket_end]
        .rfind('\n')
        .map_or(bracket_start, |rel| bracket_start + rel);
    let first_item_on_open_line = items.first().is_some_and(|first| first.start < first_nl);

    let opening_comment = if first_item_on_open_line {
        None
    } else {
        let after_open = content[bracket_start + 1..first_nl].trim_end_matches('\r');
        after_open.find('#').map(|_| after_open.to_owned())
    };

    let mut detected_indent = None;
    for item in items {
        let item_line_start = content[..item.start].rfind('\n').map_or(0, |pos| pos + 1);
        if item_line_start > bracket_start {
            let prefix = &content[item_line_start..item.start];
            if prefix.chars().all(|ch| ch == ' ' || ch == '\t') {
                detected_indent = Some(prefix.to_owned());
                break;
            }
        }
    }
    let item_indent = detected_indent.unwrap_or(default_indent);

    let leading_comments = if items.is_empty() {
        if first_nl < last_nl {
            extract_comment_or_blank_lines(&content[first_nl + 1..=last_nl])
        } else {
            Vec::new()
        }
    } else if !first_item_on_open_line {
        let first_item_line_start = content[..items[0].start]
            .rfind('\n')
            .map_or(0, |pos| pos + 1);
        if first_nl + 1 < first_item_line_start {
            extract_comment_or_blank_lines(&content[first_nl + 1..first_item_line_start])
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let mut item_metas = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let item_line_start = content[..item.start].rfind('\n').map_or(0, |pos| pos + 1);
        let item_line_end = content[item.end..]
            .find('\n')
            .map_or(content.len(), |rel| item.end + rel);
        let preceding_comments = if idx == 0 {
            Vec::new()
        } else {
            let prev_end = items[idx - 1].end;
            let prev_line_end = content[prev_end..]
                .find('\n')
                .map_or(content.len(), |rel| prev_end + rel);
            if prev_line_end < item_line_start {
                extract_comment_or_blank_lines(&content[prev_line_end + 1..item_line_start])
            } else {
                Vec::new()
            }
        };

        let line_limit = item_line_end.min(bracket_end);
        let next_same_line = items
            .get(idx + 1)
            .is_some_and(|next| next.start < line_limit);
        let inline_comment = if next_same_line {
            None
        } else {
            let tail = content[item.end..line_limit].trim_end_matches('\r');
            tail.find('#').map(|hash_rel| {
                let before_hash = &tail[..hash_rel];
                let ws_before_hash = match before_hash.find(',') {
                    Some(comma_rel) => &before_hash[comma_rel + 1..],
                    None => before_hash,
                };
                format!("{ws_before_hash}{}", &tail[hash_rel..])
            })
        };

        item_metas.push(CandidateItemMeta {
            value: item.value.clone(),
            preceding_comments,
            inline_comment,
        });
    }

    let trailing_comments = if let Some(last) = items.last() {
        let last_line_end = content[last.end..]
            .find('\n')
            .map_or(content.len(), |rel| last.end + rel);
        if last_line_end < last_nl {
            extract_comment_or_blank_lines(&content[last_line_end + 1..=last_nl])
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    ArrayCommentsMeta {
        opening_comment,
        leading_comments,
        items: item_metas,
        trailing_comments,
        item_indent,
    }
}

fn parse_toml_array_span(
    content: &str,
    bracket_start: usize,
) -> Result<(usize, Vec<ParsedArrayItem>), String> {
    let bytes = content.as_bytes();
    let mut idx = bracket_start;
    let mut depth = 0_usize;
    let mut in_comment = false;
    let mut items = Vec::new();

    while idx < bytes.len() {
        let byte = bytes[idx];
        if in_comment {
            if byte == b'\n' {
                in_comment = false;
            }
            idx += 1;
            continue;
        }
        match byte {
            b'#' => {
                in_comment = true;
                idx += 1;
            }
            b'[' => {
                depth += 1;
                idx += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok((idx, items));
                }
                idx += 1;
            }
            b'"' => {
                let start = idx;
                idx += 1;
                let mut escaped = false;
                let mut closed = false;
                while idx < bytes.len() {
                    let ch = bytes[idx];
                    idx += 1;
                    if escaped {
                        escaped = false;
                    } else if ch == b'\\' {
                        escaped = true;
                    } else if ch == b'"' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated string in strategy_candidates".to_owned());
                }
                if depth == 1 {
                    let parsed =
                        parse_toml_string_literal(&content[start..idx]).ok_or_else(|| {
                            "invalid string literal in strategy_candidates".to_owned()
                        })?;
                    items.push(ParsedArrayItem {
                        value: parsed,
                        start,
                        end: idx,
                    });
                }
            }
            b'\'' => {
                let start = idx;
                idx += 1;
                let mut closed = false;
                while idx < bytes.len() {
                    let ch = bytes[idx];
                    idx += 1;
                    if ch == b'\'' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated literal string in strategy_candidates".to_owned());
                }
                if depth == 1 {
                    let parsed =
                        parse_toml_string_literal(&content[start..idx]).ok_or_else(|| {
                            "invalid literal string in strategy_candidates".to_owned()
                        })?;
                    items.push(ParsedArrayItem {
                        value: parsed,
                        start,
                        end: idx,
                    });
                }
            }
            _ => {
                idx += 1;
            }
        }
    }

    Err("unclosed strategy_candidates array in domains.toml".to_owned())
}

enum CasRollbackOutcome {
    Restored,
    Conflict(String),
    Failed(String),
}

struct DomainSource<'a> {
    name: &'static str,
    original: &'a str,
    patched: &'a str,
}

impl DomainSource<'_> {
    fn changed(&self) -> bool {
        self.original != self.patched
    }
}

struct RollbackContext<'a> {
    dir: &'a Path,
    base: DomainSource<'a>,
    user: Option<DomainSource<'a>>,
    backups: &'a [PathBuf],
    baseline_active: &'a Option<Vec<u8>>,
    expected_bundle: &'a ConfigBundle,
    baseline_store_version: Option<u64>,
}

impl RollbackContext<'_> {
    fn sources(&self) -> impl Iterator<Item = &DomainSource<'_>> {
        std::iter::once(&self.base).chain(self.user.iter())
    }

    fn remove_backups(&self) {
        for backup in self.backups {
            let _ = fs::remove_file(backup);
        }
    }

    fn backup_paths(&self) -> String {
        self.backups
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn is_pre_persist_apply_error(code: &str) -> bool {
    matches!(
        code,
        "invalid_config"
            | "config_locked"
            | "config_unreadable"
            | "config_io_error"
            | "config_stale"
            | "stale_state"
            | "config_apply_unavailable"
            | "config_store_unavailable"
            | "config_path_required"
            | "service_paused"
            | "access_denied"
            | "permission_denied"
            | "unauthorized"
            | "invalid_request"
            | "unknown_command"
            | "version_mismatch"
    )
}

fn read_active_snapshot(dir: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let path = dir.join(ACTIVE_FILE_NAME);
    validate_local_config_path(&path).map_err(std::io::Error::other)?;
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn rollback_domains_if_unchanged(
    ctx: &RollbackContext<'_>,
    require_unchanged_active: bool,
) -> CasRollbackOutcome {
    let dir = ctx.dir;
    let lock = match DirectoryLock::acquire(dir) {
        Ok(lock) => lock,
        Err(ConfigError::Locked { .. }) => {
            return CasRollbackOutcome::Conflict(
                "каталог конфигурации заблокирован другим процессом во время отката".to_owned(),
            );
        }
        Err(error) => {
            return CasRollbackOutcome::Failed(format!(
                "не удалось захватить блокировку каталога конфигурации для отката: {error}"
            ));
        }
    };

    let active = match read_active_snapshot(dir) {
        Ok(active) => active,
        Err(error) => {
            return CasRollbackOutcome::Failed(format!(
                "не удалось перечитать active.toml: {error}"
            ))
        }
    };
    if &active != ctx.baseline_active
        && (require_unchanged_active || !is_calibration_snapshot(dir, ctx))
    {
        return CasRollbackOutcome::Conflict(
            "active.toml изменился после записи domains.toml".to_owned(),
        );
    }

    let base_path = dir.join(DOMAINS_FILE);
    let current_base = validate_local_config_path(&base_path)
        .map_err(std::io::Error::other)
        .and_then(|()| fs::read_to_string(&base_path));
    let current_user = read_user_domains(dir);
    match (current_base, current_user) {
        (Ok(base), Ok(user)) => {
            if base != ctx.base.patched
                || user.as_deref() != ctx.user.as_ref().map(|source| source.patched)
            {
                return CasRollbackOutcome::Conflict(
                    "domains.toml или domains.user.toml был изменён другим процессом после записи; чужие правки не перезаписаны".to_owned(),
                );
            }
        }
        (Err(error), _) => {
            return CasRollbackOutcome::Failed(format!(
                "не удалось перечитать domains.toml: {error}"
            ))
        }
        (_, Err(error)) => {
            return CasRollbackOutcome::Failed(format!(
                "не удалось перечитать domains.user.toml: {error}"
            ))
        }
    }
    let restored = replace_domain_sources(dir, ctx.sources(), true);
    drop(lock);
    match restored {
        Ok(()) => CasRollbackOutcome::Restored,
        Err(error) => CasRollbackOutcome::Failed(error),
    }
}

fn is_calibration_snapshot(dir: &Path, ctx: &RollbackContext<'_>) -> bool {
    use adpi_config::ConfigVersionProvider as _;
    use adpi_config::{ConfigStore, FileConfigStore, SystemClock};
    FileConfigStore::open(dir, std::sync::Arc::new(SystemClock::new())).is_ok_and(|store| {
        ctx.baseline_store_version
            .and_then(|version| version.checked_add(1))
            == Some(store.current_version().get())
            && store.current().as_ref() == ctx.expected_bundle
    })
}

fn format_cas_failure_detail(
    prefix: &str,
    outcome: CasRollbackOutcome,
    ctx: &RollbackContext<'_>,
) -> String {
    match outcome {
        CasRollbackOutcome::Restored => {
            ctx.remove_backups();
            format!("{prefix}; файлы правил откачены к резервной копии")
        }
        CasRollbackOutcome::Conflict(reason) => format!(
            "{prefix}; откат файлов правил отменён из-за конфликта ({reason}); резервная копия сохранена в {}",
            ctx.backup_paths()
        ),
        CasRollbackOutcome::Failed(reason) => format!(
            "{prefix}; откат файлов правил не удался ({reason}); резервная копия сохранена в {}",
            ctx.backup_paths()
        ),
    }
}

fn handle_apply_failure(
    failure: &CliFailure,
    ctx: &RollbackContext<'_>,
    ipc: &mut dyn CalibrateIpc,
    baseline_store_version: Option<u64>,
) -> String {
    let code = failure.payload.code.as_str();
    let base = format!(
        "ConfigCommand::Apply завершился ошибкой ({})",
        failure.payload.message
    );

    if is_pre_persist_apply_error(code) {
        let outcome = rollback_domains_if_unchanged(ctx, true);
        return format_cas_failure_detail(&base, outcome, ctx);
    }

    if code == "policy_apply_failed" {
        return match rollback_domains_if_unchanged(ctx, false) {
            CasRollbackOutcome::Restored => match ipc.apply_config(ctx.dir) {
                Ok(_) => {
                    ctx.remove_backups();
                    format!(
                        "{base}; файлы правил и active.toml синхронизированы обратно к исходной конфигурации"
                    )
                }
                Err(comp_err) if comp_err.payload.code == "policy_apply_failed" => {
                    ctx.remove_backups();
                    format!(
                        "{base}; файлы правил и active.toml возвращены к исходной конфигурации, но повторный ConfigCommand::Apply также вернул policy_apply_failed ({}) — проверьте состояние runtime policy или перезапустите службу",
                        comp_err.payload.message
                    )
                }
                Err(comp_err) => format!(
                    "{base}; файлы правил откачены к исходной конфигурации, но компенсирующий ConfigCommand::Apply завершился ошибкой ({}: {}) — возможно расхождение между файлами правил и active.toml; резервная копия сохранена в {}",
                    comp_err.payload.code,
                    comp_err.payload.message,
                    ctx.backup_paths()
                ),
            },
            CasRollbackOutcome::Conflict(reason) => format!(
                "{base}; active.toml уже продвинулся, но откат файлов правил отменён из-за конфликта ({reason}) — возможно расхождение между файлами правил и active.toml; резервная копия сохранена в {}",
                ctx.backup_paths()
            ),
            CasRollbackOutcome::Failed(reason) => format!(
                "{base}; active.toml уже продвинулся, но откат файлов правил не удался ({reason}) — возможно расхождение между файлами правил и active.toml; резервная копия сохранена в {}",
                ctx.backup_paths()
            ),
        };
    }

    let status_result = ipc.status();
    let after_store_version = status_result.as_ref().ok().and_then(|status| {
        status
            .get("config")
            .and_then(|config| config.get("version"))
            .and_then(Value::as_u64)
    });

    if let (Some(baseline), Some(after)) = (baseline_store_version, after_store_version) {
        if after == baseline {
            let outcome = rollback_domains_if_unchanged(ctx, true);
            return format_cas_failure_detail(
                &format!("{base} (версия store {baseline} не изменилась)"),
                outcome,
                ctx,
            );
        }
        return format!(
            "{base}; исход применения неопределён — версия store изменилась с {baseline} на {after}, поэтому файлы правил не перезаписаны; резервная копия сохранена в {}; проверьте состояние через 'adpi-cli status' и при необходимости выполните 'adpi-cli config apply'",
            ctx.backup_paths()
        );
    }

    let reason = match status_result {
        Err(status_err) => format!(
            "не удалось запросить статус службы ({})",
            status_err.payload.message
        ),
        Ok(_) if baseline_store_version.is_none() => {
            "базовая версия store до применения неизвестна".to_owned()
        }
        Ok(_) => "в ответе status отсутствует версия config.version".to_owned(),
    };
    format!(
        "{base}; исход применения неопределён ({reason}), поэтому файлы правил не перезаписаны; резервная копия сохранена в {}; проверьте состояние через 'adpi-cli status' и при необходимости выполните 'adpi-cli config apply'",
        ctx.backup_paths()
    )
}

/// Возвращает причину блокировки автоприменения, если серия небезопасна или неполна.
#[must_use]
pub(super) fn check_apply_blocked_reason(
    control_ok: bool,
    results: &[TargetCalibration],
    allow_partial: bool,
) -> Option<String> {
    if !control_ok {
        return Some("контрольный домен недоступен — автоприменение заблокировано".to_owned());
    }
    if results
        .iter()
        .any(|item| classify_paired_outcome(item) == PairedOutcome::Regressed)
    {
        return Some(
            "обнаружена регрессия относительно текущей стратегии — автоприменение заблокировано"
                .to_owned(),
        );
    }
    if sweep_completeness(results) == CalibrationCompleteness::Partial && !allow_partial {
        return Some(
            "серия калибровки неполна — автоприменение заблокировано (используйте --allow-partial)"
                .to_owned(),
        );
    }
    None
}

#[cfg(test)]
pub(super) fn apply_calibration_results(
    target: &CalibrateTarget,
    results: &[TargetCalibration],
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    baseline_store_version: Option<u64>,
    allow_partial: bool,
) -> ApplySummary {
    apply_calibration_results_with_control(
        target,
        results,
        true,
        data_root,
        ipc,
        baseline_store_version,
        allow_partial,
    )
}

pub(super) fn apply_calibration_results_with_control(
    target: &CalibrateTarget,
    results: &[TargetCalibration],
    control_ok: bool,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    baseline_store_version: Option<u64>,
    allow_partial: bool,
) -> ApplySummary {
    if let Some(blocked_reason) = check_apply_blocked_reason(control_ok, results, allow_partial) {
        let note = if sweep_completeness(results) == CalibrationCompleteness::Partial
            && !allow_partial
            && control_ok
            && !results
                .iter()
                .any(|item| classify_paired_outcome(item) == PairedOutcome::Regressed)
        {
            if has_applicable_winners(results) {
                format!(
                    "частичный результат ({}) — domains.toml не изменён (используйте --allow-partial, чтобы применить только подтверждённые сервисы)",
                    describe_tally(results)
                )
            } else {
                format!(
                    "частичный результат ({}) — подтверждённых сервисов для применения нет, domains.toml не изменён",
                    describe_tally(results)
                )
            }
        } else {
            blocked_reason.clone()
        };
        return ApplySummary {
            requested: true,
            config_dir: data_root.map(|dir| dir.display().to_string()),
            notes: vec![note],
            apply_blocked_reason: Some(blocked_reason),
            ..ApplySummary::default()
        };
    }

    if !has_applicable_winners(results) {
        let notes = results
            .iter()
            .map(|item| {
                let label = match item.service {
                    Some(service) => service.label_ru(),
                    None => item.resolution.domain.as_str(),
                };
                if item.direct_accessible {
                    format!("{label}: наблюдался ServerHello напрямую — domains.toml не изменён")
                } else {
                    format!("{label}: подтверждение HTTPS отсутствует — domains.toml не изменён")
                }
            })
            .collect();
        return ApplySummary {
            requested: true,
            config_dir: data_root.map(|dir| dir.display().to_string()),
            notes,
            ..ApplySummary::default()
        };
    }

    let Some(dir) = data_root else {
        return ApplySummary {
            requested: true,
            error: Some(
                "переменная окружения ProgramData не задана — невозможно найти domains.toml"
                    .to_owned(),
            ),
            ..ApplySummary::default()
        };
    };

    let dir_display = dir.display().to_string();
    let dir_lock = match DirectoryLock::acquire(dir) {
        Ok(lock) => lock,
        Err(error) => {
            let detail = match error {
                ConfigError::Locked { .. } => format!(
                    "каталог конфигурации {} заблокирован другим процессом ({error}); повторите попытку позже",
                    dir.display()
                ),
                other => format!(
                    "не удалось захватить блокировку каталога конфигурации {}: {other}",
                    dir.display()
                ),
            };
            return ApplySummary {
                requested: true,
                config_dir: Some(dir_display),
                error: Some(detail),
                ..ApplySummary::default()
            };
        }
    };

    let failed = |error| ApplySummary {
        requested: true,
        config_dir: Some(dir_display.clone()),
        error: Some(error),
        ..ApplySummary::default()
    };
    let read = |name| -> Result<String, String> {
        let path = dir.join(name);
        validate_local_config_path(&path).map_err(|error| error.to_string())?;
        fs::read_to_string(&path)
            .map_err(|error| format!("не удалось прочитать {}: {error}", path.display()))
    };
    let old_domains = match read(DOMAINS_FILE) {
        Ok(text) => text,
        Err(error) => return failed(error),
    };
    let user_domains = match read_user_domains(dir) {
        Ok(text) => text,
        Err(error) => return failed(error.to_string()),
    };
    let user_rules = match user_domains.as_deref().map(parse_user_domains).transpose() {
        Ok(rules) => rules,
        Err(error) => return failed(error.to_string()),
    };
    let shadowed: BTreeSet<_> = user_rules
        .iter()
        .flat_map(|file| &file.rules)
        .map(|rule| rule.pattern.as_str())
        .collect();
    let user_owns_exact = match target {
        CalibrateTarget::Domain(domain) => {
            canonical_rule_pattern(domain).is_ok_and(|pattern| shadowed.contains(pattern.as_str()))
        }
        _ => false,
    };
    // В запись передаются только цели с подтверждённым HTTPS-ответом.
    let verified: Vec<_> = results
        .iter()
        .filter(|item| {
            let matches_target = match target {
                CalibrateTarget::Domain(domain) => {
                    item.resolution.domain.eq_ignore_ascii_case(domain)
                }
                CalibrateTarget::Service(service) => {
                    *service == CalibrateService::All || item.service == Some(*service)
                }
            };
            matches_target && applicable_winner(item).is_some()
        })
        .cloned()
        .collect();
    let mut base_patch =
        match patch_domain_source(&old_domains, target, &verified, &shadowed, !user_owns_exact) {
            Ok(outcome) => outcome,
            Err(error) => return failed(format!("ошибка разбора domains.toml: {error}")),
        };
    let add_to_user = user_domains.is_some() && !base_patch.added_patterns.is_empty();
    if add_to_user {
        base_patch.content.clone_from(&old_domains);
        base_patch.added_patterns.clear();
    }
    let user_patch = match user_domains
        .as_deref()
        .map(|text| patch_domain_source(text, target, &verified, &BTreeSet::new(), add_to_user))
        .transpose()
    {
        Ok(outcome) => outcome,
        Err(error) => return failed(format!("ошибка разбора domains.user.toml: {error}")),
    };
    let base = DomainSource {
        name: DOMAINS_FILE,
        original: &old_domains,
        patched: &base_patch.content,
    };
    let user = user_domains
        .as_deref()
        .zip(user_patch.as_ref())
        .map(|(original, patch)| DomainSource {
            name: DOMAINS_USER_FILE,
            original,
            patched: &patch.content,
        });
    let changes = || {
        std::iter::once(&base)
            .chain(user.iter())
            .filter(|source| source.changed())
    };
    if let Some(patch) = &user_patch {
        base_patch
            .updated_patterns
            .extend(patch.updated_patterns.iter().cloned());
        base_patch
            .added_patterns
            .extend(patch.added_patterns.iter().cloned());
        if !patch.updated_patterns.is_empty() || base_patch.updated_patterns.is_empty() {
            base_patch.notes.extend(patch.notes.iter().cloned());
        }
    }
    if changes().next().is_none() {
        return ApplySummary {
            requested: true,
            config_dir: Some(dir_display),
            updated_patterns: base_patch.updated_patterns,
            added_patterns: base_patch.added_patterns,
            notes: base_patch.notes,
            ..ApplySummary::default()
        };
    }

    let service_toml = match read(SERVICE_FILE) {
        Ok(text) => text,
        Err(error) => return failed(error),
    };
    let strategies_toml = match read(STRATEGIES_FILE) {
        Ok(text) => text,
        Err(error) => return failed(error),
    };
    let (bundle, _) = match ConfigBundle::from_toml_sources(
        &service_toml,
        base.patched,
        &strategies_toml,
        user.as_ref().map(|source| source.patched),
    ) {
        Ok(bundle) => bundle,
        Err(error) => {
            return failed(format!(
                "новые правила не прошли разбор ConfigBundle: {error}"
            ))
        }
    };
    if let Err(error) = validate_bundle(&bundle) {
        return failed(format!(
            "новый бандл не прошёл validate_bundle (изменения отменены): {error}"
        ));
    }

    if let Err(failure) = ipc.check_calibration() {
        return failed(format!(
            "сессия калибровки недоступна: {}",
            failure.payload.message
        ));
    }
    let baseline_active = match read_active_snapshot(dir) {
        Ok(active) => active,
        Err(error) => return failed(format!("не удалось прочитать active.toml: {error}")),
    };
    let mut backups = Vec::new();
    for source in changes() {
        match write_unique_temp_file(dir, source.name, source.original.as_bytes()) {
            Ok(path) => backups.push(path),
            Err(error) => {
                for backup in &backups {
                    let _ = fs::remove_file(backup);
                }
                return failed(format!(
                    "не удалось создать резервную копию {}: {error}",
                    source.name
                ));
            }
        }
    }
    let ctx = RollbackContext {
        dir,
        base,
        user,
        backups: &backups,
        baseline_active: &baseline_active,
        expected_bundle: &bundle,
        baseline_store_version,
    };
    if let Err(error) = replace_domain_sources(dir, ctx.sources(), false) {
        return failed(format!(
            "{error}; резервные копии сохранены в {}",
            ctx.backup_paths()
        ));
    }

    // Освобождаем lock каталога до IPC-вызова, чтобы FileConfigStore::apply в службе не получил Locked.
    drop(dir_lock);

    match ipc.apply_config(dir) {
        Ok(response) => {
            ctx.remove_backups();
            let mut summary = ApplySummary::from_response(&response);
            summary.config_dir = Some(dir_display);
            summary.updated_patterns = base_patch.updated_patterns;
            summary.added_patterns = base_patch.added_patterns;
            summary.notes = base_patch.notes;
            if !summary.applied {
                summary.notes.push(
                    "служба не подтвердила применение правил к конвейеру (applied = false)"
                        .to_owned(),
                );
            }
            summary
        }
        Err(failure) => {
            let err_msg = handle_apply_failure(&failure, &ctx, ipc, baseline_store_version);
            ApplySummary {
                requested: true,
                config_dir: Some(dir_display),
                notes: base_patch.notes,
                error: Some(err_msg),
                ..ApplySummary::default()
            }
        }
    }
}

fn next_temp_path(dir: &Path, name: &str) -> PathBuf {
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    dir.join(format!(".{name}.{pid}.{seq}.tmp"))
}

fn write_unique_temp_file(dir: &Path, name: &str, content: &[u8]) -> std::io::Result<PathBuf> {
    for _ in 0..32 {
        let candidate = next_temp_path(dir, name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                if let Err(error) = file.write_all(content).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    return Err(error);
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "cannot allocate unique temporary file",
    ))
}

fn replace_domain_sources<'a>(
    dir: &Path,
    sources: impl Iterator<Item = &'a DomainSource<'a>>,
    rollback: bool,
) -> Result<(), String> {
    let mut pending = Vec::new();
    for source in sources.filter(|source| source.changed()) {
        let content = if rollback {
            source.original
        } else {
            source.patched
        };
        match write_unique_temp_file(dir, source.name, content.as_bytes()) {
            Ok(temp) => pending.push((source, temp)),
            Err(error) => {
                for (_, temp) in pending {
                    let _ = fs::remove_file(temp);
                }
                return Err(format!("не удалось подготовить {}: {error}", source.name));
            }
        }
    }
    for (index, (source, temp)) in pending.iter().enumerate() {
        if let Err(error) = fs::rename(temp, dir.join(source.name)) {
            let mut detail = format!("не удалось атомарно записать {}: {error}", source.name);
            for (applied, _) in pending[..index].iter().rev() {
                let content = if rollback {
                    applied.patched
                } else {
                    applied.original
                };
                let result = write_unique_temp_file(dir, applied.name, content.as_bytes())
                    .and_then(|temp| {
                        let result = fs::rename(&temp, dir.join(applied.name));
                        if result.is_err() {
                            let _ = fs::remove_file(temp);
                        }
                        result
                    });
                if let Err(error) = result {
                    detail.push_str(&format!(
                        "; не удалось восстановить {}: {error}",
                        applied.name
                    ));
                }
            }
            for (_, temp) in &pending[index..] {
                let _ = fs::remove_file(temp);
            }
            return Err(detail);
        }
    }
    Ok(())
}
