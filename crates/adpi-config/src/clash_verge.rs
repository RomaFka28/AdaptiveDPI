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

/// Managed fallback `proxy-group` name injected into Clash Verge profiles.
pub const CLASH_ADAPTIVE_GROUP_NAME: &str = "🛡️ AdaptiveDPI";

/// Beginning marker of the managed AdaptiveDPI `proxy-groups:` block.
pub const CLASH_GROUP_BLOCK_BEGIN: &str = "# BEGIN AdaptiveDPI proxy-group";

/// Ending marker of the managed AdaptiveDPI `proxy-groups:` block.
pub const CLASH_GROUP_BLOCK_END: &str = "# END AdaptiveDPI proxy-group";

/// User-selectable service categories for Clash Verge routing rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClashServiceGroup {
    /// Discord chat, voice and media domains.
    Discord,
    /// Roblox website, API and asset domains.
    Roblox,
    /// X (Twitter) domains.
    X,
    /// GitHub website and asset domains.
    Github,
    /// YouTube and Google video/static domains.
    Youtube,
    /// All other domains, user custom domains, and IPv4 CIDRs.
    Other,
}

impl ClashServiceGroup {
    /// All supported service groups in UI display order.
    pub const ALL: [Self; 6] = [
        Self::Discord,
        Self::Roblox,
        Self::X,
        Self::Github,
        Self::Other,
        Self::Youtube,
    ];

    /// Default service groups enabled for Clash Verge (excludes YouTube).
    pub const DEFAULT_CLASH: [Self; 5] = [
        Self::Discord,
        Self::Roblox,
        Self::X,
        Self::Github,
        Self::Other,
    ];

    /// Stable CLI/JSON identifier for this service group.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discord => "discord",
            Self::Roblox => "roblox",
            Self::X => "x",
            Self::Github => "github",
            Self::Youtube => "youtube",
            Self::Other => "other",
        }
    }

    /// Parses a service group name (case-insensitive; accepts `twitter` as an alias for `x`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "discord" => Some(Self::Discord),
            "roblox" => Some(Self::Roblox),
            "x" | "twitter" => Some(Self::X),
            "github" => Some(Self::Github),
            "youtube" => Some(Self::Youtube),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

/// Classifies a domain or wildcard pattern into a [`ClashServiceGroup`].
#[must_use]
pub fn classify_domain_group(pattern: &str) -> ClashServiceGroup {
    const YOUTUBE: &[&str] = &[
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "ggpht.com",
        "yt3.googleusercontent.com",
        "gvt1.com",
        "gstatic.com",
        "youtube-nocookie.com",
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "yt.be",
        "youtubekids.com",
        "withyoutube.com",
        "youtube-ui.l.google.com",
    ];
    const DISCORD: &[&str] = &[
        "discord.com",
        "discord.gg",
        "discord.co",
        "discordcdn.com",
        "discordstatus.com",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "discordactivities.com",
        "dis.gd",
        "betterttv.net",
        "frankerfacez.com",
    ];
    const ROBLOX: &[&str] = &[
        "roblox.com",
        "rbxcdn.com",
        "rbx.com",
        "rblx.com",
        "rbxinfra.net",
        "roblox.net",
        "roblox.org",
        "roblox-api.arkoselabs.com",
    ];
    const X: &[&str] = &["x.com", "twitter.com", "t.co", "twimg.com"];
    const GITHUB: &[&str] = &["github.com", "githubusercontent.com", "githubassets.com"];

    let mut host = pattern.trim().to_ascii_lowercase();
    if let Some(stripped) = host.strip_prefix("*.") {
        host = stripped.to_owned();
    }
    while host.ends_with('.') {
        host.pop();
    }
    if host.is_empty() {
        return ClashServiceGroup::Other;
    }

    if matches_any_domain(&host, YOUTUBE) {
        ClashServiceGroup::Youtube
    } else if matches_any_domain(&host, DISCORD) {
        ClashServiceGroup::Discord
    } else if matches_any_domain(&host, ROBLOX) {
        ClashServiceGroup::Roblox
    } else if matches_any_domain(&host, X) {
        ClashServiceGroup::X
    } else if matches_any_domain(&host, GITHUB) {
        ClashServiceGroup::Github
    } else {
        ClashServiceGroup::Other
    }
}

fn matches_any_domain(host: &str, domains: &[&str]) -> bool {
    domains.iter().any(|base| {
        host == *base
            || host
                .strip_suffix(base)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Selects the fallback group health-check URL matching the chosen services.
#[must_use]
pub fn select_health_check_url(selected: &[ClashServiceGroup]) -> &'static str {
    if selected.contains(&ClashServiceGroup::Discord) {
        "https://discord.com/robots.txt"
    } else if selected.contains(&ClashServiceGroup::X) {
        "https://x.com/robots.txt"
    } else if selected.contains(&ClashServiceGroup::Roblox) {
        "https://www.roblox.com/robots.txt"
    } else if selected.contains(&ClashServiceGroup::Youtube) {
        "https://www.youtube.com/generate_204"
    } else if selected.contains(&ClashServiceGroup::Github) {
        "https://github.com/robots.txt"
    } else {
        "https://discord.com/robots.txt"
    }
}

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

/// Result of patching a Clash Verge YAML profile with a managed fallback group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClashFallbackPatchOutcome {
    /// Resulting YAML content.
    pub yaml: String,
    /// True when `yaml` differs from the input.
    pub changed: bool,
    /// Number of managed rules inside the AdaptiveDPI block.
    pub rule_count: usize,
    /// Effective rule target (`🛡️ AdaptiveDPI` or `DIRECT`).
    pub target: String,
    /// Auto-detected fallback proxy group, when available.
    pub fallback_group: Option<String>,
    /// True when the managed `🛡️ AdaptiveDPI` fallback group is present.
    pub has_adaptive_group: bool,
    /// Deduplicated, sorted list of selected service group names.
    pub selected_services: Vec<String>,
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
    /// True when a top-level `proxy-groups:` key exists.
    #[serde(default)]
    pub has_proxy_groups_section: bool,
    /// True when a managed `🛡️ AdaptiveDPI` proxy-group block is present.
    #[serde(default)]
    pub has_adaptive_group: bool,
    /// Fallback proxy group name (from managed block if present, else auto-detected).
    #[serde(default)]
    pub fallback_group: Option<String>,
    /// Sorted unique service group names inferred from the managed rules block.
    #[serde(default)]
    pub active_services: Vec<String>,
}

/// Collects deterministic `DIRECT` Clash rules from AdaptiveDPI domain rules.
///
/// Wildcard rules (`*.suffix`) are omitted whenever any global `Exclude` rule
/// or per-rule exclusion targets `suffix` or any subdomain of `suffix`, so an
/// excluded domain is never routed as `DIRECT`.
#[must_use]
pub fn collect_direct_rules(rules: &[DomainRule]) -> Vec<String> {
    collect_target_rules(rules, "DIRECT", &ClashServiceGroup::ALL)
}

/// Collects deterministic Clash rules targeting `target`, filtered by `selected` service groups.
///
/// IPv4 CIDR allow rules belong to [`ClashServiceGroup::Other`]. Wildcard rules
/// (`*.suffix`) are omitted whenever any global `Exclude` rule or per-rule
/// exclusion targets `suffix` or any subdomain of `suffix`.
#[must_use]
pub fn collect_target_rules(
    rules: &[DomainRule],
    target: &str,
    selected: &[ClashServiceGroup],
) -> Vec<String> {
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
            if !selected.contains(&classify_domain_group(&pattern)) {
                continue;
            }
            let blocked_by_global = global_excludes
                .iter()
                .any(|ex| exclusion_overlaps_suffix(ex, suffix));
            let blocked_by_local = rule
                .exclusions
                .iter()
                .map(|ex| normalize_pattern(ex))
                .any(|ex| exclusion_overlaps_suffix(&ex, suffix));
            if !blocked_by_global && !blocked_by_local {
                out.insert(format!("DOMAIN-SUFFIX,{suffix},{target}"));
            }
        } else if pattern.contains('/') {
            if !selected.contains(&ClashServiceGroup::Other) {
                continue;
            }
            if let Ok(cidr) = pattern.parse::<Ipv4Cidr>() {
                if !global_exclude_cidrs
                    .iter()
                    .any(|excluded| cidrs_overlap(cidr, *excluded))
                {
                    out.insert(format!("IP-CIDR,{pattern},{target},no-resolve"));
                }
            }
        } else {
            if !selected.contains(&classify_domain_group(&pattern)) {
                continue;
            }
            let blocked_by_global = global_excludes
                .iter()
                .any(|ex| exclusion_matches_exact(ex, &pattern));
            let blocked_by_local = rule
                .exclusions
                .iter()
                .map(|ex| normalize_pattern(ex))
                .any(|ex| exclusion_matches_exact(&ex, &pattern));
            if !blocked_by_global && !blocked_by_local {
                out.insert(format!("DOMAIN,{pattern},{target}"));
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
        if !is_safe_yaml_scalar(rule) {
            return Err(ClashPatchError::InvalidRule(
                "rule string must be non-empty and free of control/line-break characters"
                    .to_owned(),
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
    find_delimited_block(lines, CLASH_BLOCK_BEGIN, CLASH_BLOCK_END, "AdaptiveDPI")
}

fn find_managed_group_block(lines: &[LineSpan<'_>]) -> Result<Option<BlockRange>, ClashPatchError> {
    find_delimited_block(
        lines,
        CLASH_GROUP_BLOCK_BEGIN,
        CLASH_GROUP_BLOCK_END,
        "AdaptiveDPI proxy-group",
    )
}

fn find_delimited_block(
    lines: &[LineSpan<'_>],
    begin_marker: &str,
    end_marker: &str,
    label: &str,
) -> Result<Option<BlockRange>, ClashPatchError> {
    let mut found: Option<BlockRange> = None;
    let mut open_begin: Option<(usize, String)> = None;
    let mut rule_count = 0_usize;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.content.trim();
        if trimmed == begin_marker {
            if open_begin.is_some() {
                return Err(ClashPatchError::MalformedMarkers(format!(
                    "nested BEGIN marker ({label})"
                )));
            }
            if found.is_some() {
                return Err(ClashPatchError::MalformedMarkers(format!(
                    "multiple {label} blocks found"
                )));
            }
            let indent_len = line.content.len() - line.content.trim_start().len();
            open_begin = Some((idx, line.content[..indent_len].to_owned()));
            rule_count = 0;
        } else if trimmed == end_marker {
            let Some((begin_line, indent)) = open_begin.take() else {
                return Err(ClashPatchError::MalformedMarkers(format!(
                    "END marker without matching BEGIN ({label})"
                )));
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
        return Err(ClashPatchError::MalformedMarkers(format!(
            "unterminated BEGIN marker ({label})"
        )));
    }

    Ok(found)
}

fn is_top_level_section_line(content: &str, key: &str) -> bool {
    if content.starts_with(' ') || content.starts_with('\t') {
        return false;
    }
    let Some(rest) = content.strip_prefix(key) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(':') else {
        return false;
    };
    rest.is_empty()
        || rest.starts_with(' ')
        || rest.starts_with('\t')
        || rest.starts_with('#')
        || rest.starts_with('[')
}

fn is_top_level_rules_line(content: &str) -> bool {
    is_top_level_section_line(content, "rules")
}

fn is_top_level_proxy_groups_line(content: &str) -> bool {
    is_top_level_section_line(content, "proxy-groups")
}

fn escape_single_quoted(value: &str) -> String {
    value.replace('\'', "''")
}

fn is_safe_yaml_scalar(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}'))
}

fn ensure_blocks_disjoint(
    a: Option<&BlockRange>,
    b: Option<&BlockRange>,
) -> Result<(), ClashPatchError> {
    if let (Some(a), Some(b)) = (a, b) {
        if a.begin_line <= b.end_line && b.begin_line <= a.end_line {
            return Err(ClashPatchError::MalformedMarkers(
                "overlapping AdaptiveDPI rule and proxy-group blocks".to_owned(),
            ));
        }
    }
    Ok(())
}

fn parse_hex_digits(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    count: usize,
) -> Option<u32> {
    let mut val = 0_u32;
    for _ in 0..count {
        let ch = chars.next()?;
        let digit = ch.to_digit(16)?;
        val = (val << 4) | digit;
    }
    Some(val)
}

fn strip_bom(input: &str) -> (&str, &str) {
    if let Some(rest) = input.strip_prefix('\u{FEFF}') {
        ("\u{FEFF}", rest)
    } else {
        ("", input)
    }
}

fn is_yaml_block_scalar_indicator(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first != '|' && first != '>' {
        return false;
    }
    // YAML 1.2 block scalar header allows optional chomping ('-', '+') and
    // indentation indicator ('1'..='9') in either order, then end or comment.
    let mut seen_chomp = false;
    let mut seen_indent = false;
    for ch in chars {
        match ch {
            '-' | '+' if !seen_chomp => seen_chomp = true,
            '1'..='9' if !seen_indent => seen_indent = true,
            ' ' | '\t' => return true,
            _ => return false,
        }
    }
    true
}

fn strip_plain_inline_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return &value[..i];
        }
    }
    value
}

fn unquote_yaml_value(raw: &str) -> Option<String> {
    let mut trimmed = raw.trim();
    // Strip leading YAML anchor (&anchor) if present.
    if let Some(after_amp) = trimmed.strip_prefix('&') {
        let mut split = after_amp.splitn(2, [' ', '\t']);
        let anchor_name = split.next().unwrap_or("");
        if anchor_name.is_empty() {
            return None;
        }
        trimmed = split.next()?.trim();
        if trimmed.is_empty() {
            return None;
        }
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    out.push('\'');
                    chars.next();
                } else {
                    return Some(out);
                }
            } else {
                out.push(ch);
            }
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let esc = chars.next()?;
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    '/' => out.push('/'),
                    ' ' => out.push(' '),
                    '_' => out.push('\u{00A0}'),
                    '0' => out.push('\0'),
                    'a' => out.push('\x07'),
                    'b' => out.push('\x08'),
                    't' => out.push('\t'),
                    'n' => out.push('\n'),
                    'v' => out.push('\x0b'),
                    'f' => out.push('\x0c'),
                    'r' => out.push('\r'),
                    'e' => out.push('\x1b'),
                    'x' => {
                        let code = parse_hex_digits(&mut chars, 2)?;
                        out.push(char::from_u32(code)?);
                    }
                    'u' => {
                        let code = parse_hex_digits(&mut chars, 4)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if chars.next()? != '\\' || chars.next()? != 'u' {
                                return None;
                            }
                            let low = parse_hex_digits(&mut chars, 4)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            let combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                            out.push(char::from_u32(combined)?);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return None;
                        } else {
                            out.push(char::from_u32(code)?);
                        }
                    }
                    'U' => {
                        let code = parse_hex_digits(&mut chars, 8)?;
                        out.push(char::from_u32(code)?);
                    }
                    _ => return None,
                }
            } else if ch == '"' {
                return Some(out);
            } else {
                out.push(ch);
            }
        }
        return None;
    }
    let plain = strip_plain_inline_comment(trimmed).trim();
    if plain.is_empty()
        || plain.starts_with('*')
        || plain.starts_with('!')
        || is_yaml_block_scalar_indicator(plain)
    {
        return None;
    }
    Some(plain.to_owned())
}

fn extract_yaml_field_value(line: &str, field: &str) -> Option<String> {
    let mut trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("- ") {
        trimmed = rest.trim();
    }
    let rest = trimmed.strip_prefix(field)?.strip_prefix(':')?;
    let val = rest.trim();
    if val.is_empty() {
        return None;
    }
    unquote_yaml_value(val)
}

fn split_flow_entries(inner: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    let mut start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut can_open_quote = true;
    let mut bracket_depth = 0_usize;
    let mut brace_depth = 0_usize;
    let bytes = inner.as_bytes();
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
                can_open_quote = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                    can_open_quote = false;
                }
            }
        } else {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => {}
                b'"' if can_open_quote => in_double = true,
                b'\'' if can_open_quote => in_single = true,
                b'[' => {
                    bracket_depth += 1;
                    can_open_quote = true;
                }
                b']' => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    can_open_quote = false;
                }
                b'{' => {
                    brace_depth += 1;
                    can_open_quote = true;
                }
                b'}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    can_open_quote = false;
                }
                b':' => {
                    can_open_quote = true;
                }
                b',' if bracket_depth == 0 && brace_depth == 0 => {
                    entries.push(&inner[start..i]);
                    start = i + 1;
                    can_open_quote = true;
                }
                b',' => {
                    can_open_quote = true;
                }
                _ => {
                    can_open_quote = false;
                }
            }
        }
        i += 1;
    }
    if start <= inner.len() {
        entries.push(&inner[start..]);
    }
    entries
}

fn split_flow_key_value(entry: &str) -> Option<(String, &str)> {
    let e = entry.trim();
    if e.is_empty() {
        return None;
    }
    if let Some(first) = e.as_bytes().first().copied() {
        if first == b'"' || first == b'\'' {
            let in_single = first == b'\'';
            let in_double = first == b'"';
            let mut escaped = false;
            let bytes = e.as_bytes();
            let mut i = 1;
            while i < bytes.len() {
                let b = bytes[i];
                if in_double {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        let key = unquote_yaml_value(&e[..=i])?;
                        let val = e[i + 1..].trim_start().strip_prefix(':')?;
                        return Some((key, val));
                    }
                } else if in_single && b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 1;
                    } else {
                        let key = unquote_yaml_value(&e[..=i])?;
                        let val = e[i + 1..].trim_start().strip_prefix(':')?;
                        return Some((key, val));
                    }
                }
                i += 1;
            }
            return None;
        }
    }
    let (raw_key, val) = e.split_once(':')?;
    Some((raw_key.trim().to_owned(), val))
}

fn parse_flow_group_mapping(after_dash: &str) -> Option<(Option<String>, Option<String>)> {
    let no_comment = strip_inline_comment(after_dash).trim();
    let inner = no_comment.strip_prefix('{')?.strip_suffix('}')?;
    let mut name: Option<String> = None;
    let mut kind: Option<String> = None;
    for entry in split_flow_entries(inner) {
        let Some((key, rest)) = split_flow_key_value(entry) else {
            continue;
        };
        if key == "name" {
            name = unquote_yaml_value(rest);
        } else if key == "type" {
            kind = unquote_yaml_value(rest);
        }
    }
    Some((name, kind))
}

fn is_yaml_doc_marker(content: &str) -> bool {
    let Some(rest) = content
        .strip_prefix("---")
        .or_else(|| content.strip_prefix("..."))
    else {
        return false;
    };
    rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') || rest.starts_with('#')
}

fn section_end_line(lines: &[LineSpan<'_>], header_idx: usize) -> usize {
    for (idx, line) in lines.iter().enumerate().skip(header_idx + 1) {
        let content = line.content;
        if content.is_empty() {
            continue;
        }
        if is_yaml_doc_marker(content) {
            return idx;
        }
        let first = content.as_bytes()[0];
        if first != b' '
            && first != b'\t'
            && first != b'#'
            && first != b'-'
            && content.contains(':')
        {
            return idx;
        }
    }
    lines.len()
}

fn flow_brace_delta(text: &str) -> isize {
    let mut delta = 0_isize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut can_open_quote = true;
    let bytes = text.as_bytes();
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
                can_open_quote = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                    can_open_quote = false;
                }
            }
        } else {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => {}
                b'#' if i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t' => break,
                b'"' if can_open_quote => in_double = true,
                b'\'' if can_open_quote => in_single = true,
                b'{' => {
                    delta += 1;
                    can_open_quote = true;
                }
                b'}' => {
                    delta -= 1;
                    can_open_quote = false;
                }
                b':' | b',' | b'[' => {
                    can_open_quote = true;
                }
                _ => {
                    can_open_quote = false;
                }
            }
        }
        i += 1;
    }
    delta
}

fn parse_unmanaged_proxy_groups(
    lines: &[LineSpan<'_>],
    header_idx: usize,
) -> Vec<(Option<String>, Option<String>)> {
    let end_idx = section_end_line(lines, header_idx);
    let mut groups: Vec<(Option<String>, Option<String>)> = Vec::new();
    let mut current: Option<(Option<String>, Option<String>, Option<usize>)> = None;
    let mut item_indent: Option<usize> = None;
    let mut in_managed_block = false;
    let mut flow_buf: Option<(String, isize)> = None;

    for line in &lines[header_idx + 1..end_idx] {
        let trimmed = line.content.trim();
        if trimmed == CLASH_GROUP_BLOCK_BEGIN {
            if let Some((n, k, _)) = current.take() {
                groups.push((n, k));
            }
            flow_buf = None;
            in_managed_block = true;
            continue;
        }
        if trimmed == CLASH_GROUP_BLOCK_END {
            in_managed_block = false;
            continue;
        }
        if in_managed_block {
            continue;
        }
        if let Some((mut buf, mut depth)) = flow_buf.take() {
            let clean = strip_inline_comment(trimmed).trim();
            if clean.is_empty() {
                flow_buf = Some((buf, depth));
                continue;
            }
            buf.push(' ');
            buf.push_str(clean);
            depth += flow_brace_delta(clean);
            if depth <= 0 {
                if let Some(parsed) = parse_flow_group_mapping(&buf) {
                    groups.push(parsed);
                }
            } else {
                flow_buf = Some((buf, depth));
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let leading_ws_len = line.content.len() - line.content.trim_start().len();
        if trimmed.starts_with('-') {
            if item_indent.is_none() {
                item_indent = Some(leading_ws_len);
            }
            if Some(leading_ws_len) == item_indent {
                if let Some((n, k, _)) = current.take() {
                    groups.push((n, k));
                }
                let after_dash_raw = trimmed.strip_prefix('-').unwrap_or("");
                let after_dash_ws = after_dash_raw.len() - after_dash_raw.trim_start().len();
                let after_dash = after_dash_raw.trim_start();
                if after_dash.starts_with('{') {
                    let clean_after = strip_inline_comment(after_dash).trim();
                    let depth = flow_brace_delta(clean_after);
                    if depth <= 0 {
                        if let Some(parsed) = parse_flow_group_mapping(clean_after) {
                            groups.push(parsed);
                        }
                    } else {
                        flow_buf = Some((clean_after.to_owned(), depth));
                    }
                    continue;
                }
                let inline_indent = if after_dash.is_empty() {
                    None
                } else {
                    Some(leading_ws_len + 1 + after_dash_ws)
                };
                let name = extract_yaml_field_value(line.content, "name");
                let kind = extract_yaml_field_value(line.content, "type");
                current = Some((name, kind, inline_indent));
            }
            continue;
        }
        if let Some((ref mut name, ref mut kind, ref mut key_indent)) = current {
            let expected = *key_indent.get_or_insert(leading_ws_len);
            if leading_ws_len != expected {
                continue;
            }
            if name.is_none() {
                if let Some(n) = extract_yaml_field_value(line.content, "name") {
                    *name = Some(n);
                }
            }
            if kind.is_none() {
                if let Some(t) = extract_yaml_field_value(line.content, "type") {
                    *kind = Some(t);
                }
            }
        }
    }
    if let Some((n, k, _)) = current {
        groups.push((n, k));
    }
    groups
}

fn has_unmanaged_adaptive_group(lines: &[LineSpan<'_>], header_idx: usize) -> bool {
    parse_unmanaged_proxy_groups(lines, header_idx)
        .into_iter()
        .any(|(name, _)| name.as_deref() == Some(CLASH_ADAPTIVE_GROUP_NAME))
}

/// Auto-detects the best existing proxy group to use as fallback behind AdaptiveDPI.
///
/// Ignores the managed AdaptiveDPI block and any group named [`CLASH_ADAPTIVE_GROUP_NAME`].
/// Preference order:
/// 1. `"🚀 Proxy"` or `"Proxy"` (case-insensitive)
/// 2. First group with `type: select` (case-insensitive)
/// 3. First remaining group
#[must_use]
pub fn detect_fallback_group(yaml: &str) -> Option<String> {
    let (_, body) = strip_bom(yaml);
    let lines = split_lines_preserving(body);
    let header_idx = lines
        .iter()
        .position(|line| is_top_level_proxy_groups_line(line.content))?;
    let groups = parse_unmanaged_proxy_groups(&lines, header_idx);

    let candidates: Vec<(String, Option<String>)> = groups
        .into_iter()
        .filter_map(|(name, kind)| name.map(|n| (n, kind)))
        .filter(|(name, _)| name != CLASH_ADAPTIVE_GROUP_NAME && is_safe_yaml_scalar(name))
        .collect();

    if let Some((name, _)) = candidates.iter().find(|(name, _)| {
        name.eq_ignore_ascii_case("🚀 Proxy") || name.eq_ignore_ascii_case("Proxy")
    }) {
        return Some(name.clone());
    }
    if let Some((name, _)) = candidates.iter().find(|(_, kind)| {
        kind.as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("select"))
    }) {
        return Some(name.clone());
    }
    candidates.into_iter().next().map(|(name, _)| name)
}

fn format_group_block(
    indent: &str,
    fallback_group: &str,
    health_check_url: &str,
    newline: &str,
) -> Result<String, ClashPatchError> {
    if !is_safe_yaml_scalar(fallback_group) {
        return Err(ClashPatchError::InvalidRule(
            "fallback proxy-group name contains invalid control characters".to_owned(),
        ));
    }
    if !is_safe_yaml_scalar(health_check_url) {
        return Err(ClashPatchError::InvalidRule(
            "health-check URL contains invalid control characters".to_owned(),
        ));
    }
    let mut out = String::new();
    let push = |out: &mut String, text: &str| {
        out.push_str(indent);
        out.push_str(text);
        out.push_str(newline);
    };
    push(&mut out, CLASH_GROUP_BLOCK_BEGIN);
    push(
        &mut out,
        &format!(
            "- name: '{}'",
            escape_single_quoted(CLASH_ADAPTIVE_GROUP_NAME)
        ),
    );
    push(&mut out, "  type: fallback");
    push(&mut out, "  proxies:");
    push(&mut out, "    - DIRECT");
    push(
        &mut out,
        &format!("    - '{}'", escape_single_quoted(fallback_group)),
    );
    push(
        &mut out,
        &format!("  url: '{}'", escape_single_quoted(health_check_url)),
    );
    push(&mut out, "  interval: 30");
    push(&mut out, "  timeout: 3000");
    push(&mut out, "  max-failed-times: 2");
    push(&mut out, "  lazy: false");
    push(&mut out, CLASH_GROUP_BLOCK_END);
    Ok(out)
}

fn detect_proxy_groups_indent(
    lines: &[LineSpan<'_>],
    header_idx: usize,
) -> Result<String, ClashPatchError> {
    let end_idx = section_end_line(lines, header_idx);
    for line in &lines[header_idx + 1..end_idx] {
        let trimmed = line.content.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let ws_len = line.content.len() - line.content.trim_start().len();
        let ws = &line.content[..ws_len];
        if ws.contains('\t') {
            return Err(ClashPatchError::InvalidRulesSection(
                "tab-indented line in proxy-groups: is not valid YAML".to_owned(),
            ));
        }
        if trimmed.starts_with('-') {
            return Ok(ws.to_owned());
        }
    }
    Ok("  ".to_owned())
}

fn extract_fallback_from_managed_block(
    lines: &[LineSpan<'_>],
    block: &BlockRange,
) -> Option<String> {
    let mut in_proxies = false;
    for line in &lines[block.begin_line + 1..block.end_line] {
        let trimmed = line.content.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("proxies:") {
            let inline = strip_inline_comment(rest).trim();
            if let Some(inner) = inline.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                for entry in split_flow_entries(inner) {
                    let Some(candidate) = unquote_yaml_value(entry) else {
                        continue;
                    };
                    if is_safe_yaml_scalar(&candidate) && !candidate.eq_ignore_ascii_case("DIRECT")
                    {
                        return Some(candidate);
                    }
                }
                return None;
            }
            in_proxies = true;
            continue;
        }
        if in_proxies {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let Some(candidate) = unquote_yaml_value(rest) else {
                    continue;
                };
                if is_safe_yaml_scalar(&candidate) && !candidate.eq_ignore_ascii_case("DIRECT") {
                    return Some(candidate);
                }
            } else if trimmed.contains(':') {
                in_proxies = false;
            }
        }
    }
    None
}

fn infer_active_services_from_block(lines: &[LineSpan<'_>], block: &BlockRange) -> Vec<String> {
    let mut services = BTreeSet::new();
    for line in &lines[block.begin_line + 1..block.end_line] {
        let trimmed = line.content.trim();
        let Some(rest) = trimmed.strip_prefix("- ") else {
            continue;
        };
        let Some(body) = unquote_yaml_value(rest) else {
            continue;
        };
        let mut parts = body.split(',');
        let Some(rule_type) = parts.next().map(|s| s.trim().to_ascii_uppercase()) else {
            continue;
        };
        let Some(value) = parts.next().map(str::trim) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let group = if rule_type == "IP-CIDR" || rule_type == "IP-CIDR6" {
            ClashServiceGroup::Other
        } else if rule_type == "DOMAIN" || rule_type == "DOMAIN-SUFFIX" {
            classify_domain_group(value)
        } else {
            continue;
        };
        services.insert(group.as_str().to_owned());
    }
    services.into_iter().collect()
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
    let mut can_open_quote = true;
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
                can_open_quote = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                    can_open_quote = false;
                }
            }
        } else {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => {}
                b'"' if can_open_quote => in_double = true,
                b'\'' if can_open_quote => in_single = true,
                b'#' if i == 0
                    || bytes[i - 1] == b' '
                    || bytes[i - 1] == b'\t'
                    || bytes[i - 1] == b']' =>
                {
                    return &value[..i];
                }
                b':' | b',' | b'[' | b'{' => {
                    can_open_quote = true;
                }
                _ => {
                    can_open_quote = false;
                }
            }
        }
        i += 1;
    }
    value
}

fn is_null_yaml_scalar(value: &str) -> bool {
    value == "~" || value.eq_ignore_ascii_case("null")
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
        if is_yaml_doc_marker(content) {
            break;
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

    let (bom, body) = strip_bom(yaml);
    let newline = detect_newline(body);
    let lines = split_lines_preserving(body);
    let existing_block = find_managed_block(&lines)?;
    let existing_group_block = find_managed_group_block(&lines)?;
    ensure_blocks_disjoint(existing_block.as_ref(), existing_group_block.as_ref())?;

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut append_rules_at_eof: Option<String> = None;

    // Remove any stale managed proxy-group block when switching back to DIRECT.
    if let Some(group_block) = existing_group_block {
        edits.push((
            lines[group_block.begin_line].start,
            lines[group_block.end_line].end,
            String::new(),
        ));
    }

    // If a valid managed block already exists, replace it in-place to preserve
    // all surrounding bytes verbatim.
    if let Some(block) = existing_block {
        let start = lines[block.begin_line].start;
        let end = lines[block.end_line].end;
        let replacement = format_block(&block.indent, direct_rules, newline);
        if body[start..end] != replacement {
            edits.push((start, end, replacement));
        }
    } else if let Some(rules_idx) = lines
        .iter()
        .position(|line| is_top_level_rules_line(line.content))
    {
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
            let mut replacement = String::from("rules:");
            replacement.push_str(newline);
            replacement.push_str(&format_block("  ", direct_rules, newline));
            edits.push((rules_line.start, rules_line.end, replacement));
        } else if is_null_yaml_scalar(after_key_no_comment) {
            let mut replacement = String::from("rules:");
            replacement.push_str(newline);
            replacement.push_str(&format_block("  ", direct_rules, newline));
            edits.push((rules_line.start, rules_line.end, replacement));
        } else if !after_key_no_comment.is_empty() {
            return Err(ClashPatchError::InvalidRulesSection(
                "unexpected scalar value on rules: header".to_owned(),
            ));
        } else {
            let indent = validate_rules_body(&lines, rules_idx)?;
            let mut replacement = format_block(&indent, direct_rules, newline);
            if rules_line.ending.is_empty() {
                replacement.insert_str(0, newline);
            }
            edits.push((rules_line.end, rules_line.end, replacement));
        }
    } else {
        let mut appended = String::with_capacity(64 + direct_rules.len() * 32);
        if !body.is_empty() && !body.ends_with('\n') {
            appended.push_str(newline);
        }
        appended.push_str("rules:");
        appended.push_str(newline);
        appended.push_str(&format_block("  ", direct_rules, newline));
        append_rules_at_eof = Some(appended);
    }

    if edits.is_empty() && append_rules_at_eof.is_none() {
        return Ok(ClashPatchOutcome {
            yaml: yaml.to_owned(),
            changed: false,
            rule_count: direct_rules.len(),
        });
    }

    edits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut patched_body = body.to_owned();
    for (start, end, replacement) in edits {
        patched_body.replace_range(start..end, &replacement);
    }
    if let Some(appended) = append_rules_at_eof {
        patched_body.push_str(&appended);
    }
    let mut out = String::with_capacity(bom.len() + patched_body.len());
    out.push_str(bom);
    out.push_str(&patched_body);
    Ok(ClashPatchOutcome {
        yaml: out,
        changed: true,
        rule_count: direct_rules.len(),
    })
}

/// Inserts or updates the managed AdaptiveDPI fallback `proxy-group` and `rules:` blocks.
///
/// When a top-level `proxy-groups:` section with at least one other group is present,
/// rules target [`CLASH_ADAPTIVE_GROUP_NAME`] (`type: fallback` with `DIRECT` first and
/// the auto-detected proxy group as fallback) and are single-quoted in YAML.
/// Otherwise, this falls back gracefully to `DIRECT` rules and removes any stale
/// managed proxy-group block.
pub fn patch_clash_profile_with_fallback(
    yaml: &str,
    rules: &[DomainRule],
    selected: &[ClashServiceGroup],
) -> Result<ClashFallbackPatchOutcome, ClashPatchError> {
    if yaml.as_bytes().contains(&0) {
        return Err(ClashPatchError::BinaryContent);
    }

    let (bom, body) = strip_bom(yaml);
    let newline = detect_newline(body);
    let lines = split_lines_preserving(body);
    let existing_rules_block = find_managed_block(&lines)?;
    let existing_group_block = find_managed_group_block(&lines)?;
    ensure_blocks_disjoint(existing_rules_block.as_ref(), existing_group_block.as_ref())?;

    let groups_idx = lines
        .iter()
        .position(|line| is_top_level_proxy_groups_line(line.content));
    let fallback_group = detect_fallback_group(body);
    let candidate_rules = collect_target_rules(rules, CLASH_ADAPTIVE_GROUP_NAME, selected);
    let use_adaptive_group =
        groups_idx.is_some() && fallback_group.is_some() && !candidate_rules.is_empty();

    if use_adaptive_group {
        if let Some(idx) = groups_idx {
            if has_unmanaged_adaptive_group(&lines, idx) {
                return Err(ClashPatchError::MalformedMarkers(format!(
                    "unmanaged proxy group named '{CLASH_ADAPTIVE_GROUP_NAME}' already exists"
                )));
            }
        }
    }

    let (target, formatted_rules) = if use_adaptive_group {
        validate_rules(&candidate_rules)?;
        let quoted = candidate_rules
            .iter()
            .map(|r| format!("'{}'", escape_single_quoted(r)))
            .collect::<Vec<_>>();
        (CLASH_ADAPTIVE_GROUP_NAME.to_owned(), quoted)
    } else {
        let raw_rules = collect_target_rules(rules, "DIRECT", selected);
        validate_rules(&raw_rules)?;
        ("DIRECT".to_owned(), raw_rules)
    };

    let selected_services: Vec<String> = selected
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|g| g.as_str().to_owned())
        .collect();

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut append_rules_at_eof: Option<String> = None;

    // Plan proxy-groups edit.
    if use_adaptive_group {
        let fb = fallback_group.as_deref().unwrap_or("");
        let health_url = select_health_check_url(selected);
        if let Some(block) = existing_group_block {
            let start = lines[block.begin_line].start;
            let end = lines[block.end_line].end;
            let replacement = format_group_block(&block.indent, fb, health_url, newline)?;
            if body[start..end] != replacement {
                edits.push((start, end, replacement));
            }
        } else if let Some(idx) = groups_idx {
            let header = lines[idx];
            let indent = detect_proxy_groups_indent(&lines, idx)?;
            let mut replacement = format_group_block(&indent, fb, health_url, newline)?;
            if header.ending.is_empty() {
                replacement.insert_str(0, newline);
            }
            edits.push((header.end, header.end, replacement));
        }
    } else if let Some(block) = existing_group_block {
        let start = lines[block.begin_line].start;
        let end = lines[block.end_line].end;
        edits.push((start, end, String::new()));
    }

    // Plan rules edit.
    if let Some(block) = existing_rules_block {
        let start = lines[block.begin_line].start;
        let end = lines[block.end_line].end;
        let replacement = format_block(&block.indent, &formatted_rules, newline);
        if body[start..end] != replacement {
            edits.push((start, end, replacement));
        }
    } else if let Some(rules_idx) = lines
        .iter()
        .position(|line| is_top_level_rules_line(line.content))
    {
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
            let mut replacement = String::from("rules:");
            replacement.push_str(newline);
            replacement.push_str(&format_block("  ", &formatted_rules, newline));
            edits.push((rules_line.start, rules_line.end, replacement));
        } else if is_null_yaml_scalar(after_key_no_comment) {
            let mut replacement = String::from("rules:");
            replacement.push_str(newline);
            replacement.push_str(&format_block("  ", &formatted_rules, newline));
            edits.push((rules_line.start, rules_line.end, replacement));
        } else if !after_key_no_comment.is_empty() {
            return Err(ClashPatchError::InvalidRulesSection(
                "unexpected scalar value on rules: header".to_owned(),
            ));
        } else {
            let indent = validate_rules_body(&lines, rules_idx)?;
            let mut replacement = format_block(&indent, &formatted_rules, newline);
            if rules_line.ending.is_empty() {
                replacement.insert_str(0, newline);
            }
            edits.push((rules_line.end, rules_line.end, replacement));
        }
    } else {
        let mut appended = String::new();
        if !body.is_empty() && !body.ends_with('\n') {
            appended.push_str(newline);
        }
        appended.push_str("rules:");
        appended.push_str(newline);
        appended.push_str(&format_block("  ", &formatted_rules, newline));
        append_rules_at_eof = Some(appended);
    }

    let changed = !edits.is_empty() || append_rules_at_eof.is_some();
    let rule_count = formatted_rules.len();
    if !changed {
        return Ok(ClashFallbackPatchOutcome {
            yaml: yaml.to_owned(),
            changed: false,
            rule_count,
            target,
            fallback_group,
            has_adaptive_group: use_adaptive_group,
            selected_services,
        });
    }

    // Apply edits bottom-to-top so byte offsets stay valid regardless of section order.
    edits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut patched_body = body.to_owned();
    for (start, end, replacement) in edits {
        patched_body.replace_range(start..end, &replacement);
    }
    if let Some(appended) = append_rules_at_eof {
        patched_body.push_str(&appended);
    }
    let mut out = String::with_capacity(bom.len() + patched_body.len());
    out.push_str(bom);
    out.push_str(&patched_body);

    Ok(ClashFallbackPatchOutcome {
        yaml: out,
        changed: true,
        rule_count,
        target,
        fallback_group,
        has_adaptive_group: use_adaptive_group,
        selected_services,
    })
}

/// Removes managed AdaptiveDPI blocks (`proxy-groups:` and `rules:`), preserving all other bytes verbatim.
pub fn restore_clash_profile(yaml: &str) -> Result<ClashRestoreOutcome, ClashPatchError> {
    if yaml.as_bytes().contains(&0) {
        return Err(ClashPatchError::BinaryContent);
    }
    let (bom, body) = strip_bom(yaml);
    let lines = split_lines_preserving(body);
    let rules_block = find_managed_block(&lines)?;
    let group_block = find_managed_group_block(&lines)?;
    ensure_blocks_disjoint(rules_block.as_ref(), group_block.as_ref())?;

    let mut removals: Vec<(usize, usize)> = Vec::new();
    let mut removed_rules = 0_usize;
    if let Some(block) = rules_block {
        removed_rules = block.rule_count;
        removals.push((lines[block.begin_line].start, lines[block.end_line].end));
    }
    if let Some(block) = group_block {
        removals.push((lines[block.begin_line].start, lines[block.end_line].end));
    }

    if removals.is_empty() {
        return Ok(ClashRestoreOutcome {
            yaml: yaml.to_owned(),
            changed: false,
            removed_rules: 0,
        });
    }

    removals.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut patched_body = body.to_owned();
    for (start, end) in removals {
        patched_body.replace_range(start..end, "");
    }
    let mut out = String::with_capacity(bom.len() + patched_body.len());
    out.push_str(bom);
    out.push_str(&patched_body);
    Ok(ClashRestoreOutcome {
        yaml: out,
        changed: true,
        removed_rules,
    })
}

/// Inspects a Clash Verge YAML profile without returning raw YAML or secrets.
pub fn inspect_clash_profile(yaml: &str) -> Result<ClashProfileStatus, ClashPatchError> {
    if yaml.as_bytes().contains(&0) {
        return Err(ClashPatchError::BinaryContent);
    }
    let (_, body) = strip_bom(yaml);
    let lines = split_lines_preserving(body);
    let has_rules_section = lines
        .iter()
        .any(|line| is_top_level_rules_line(line.content));
    let has_proxy_groups_section = lines
        .iter()
        .any(|line| is_top_level_proxy_groups_line(line.content));
    let detected_fallback = detect_fallback_group(body);

    let rules_res = find_managed_block(&lines);
    let group_res = find_managed_group_block(&lines);

    match (rules_res, group_res) {
        (Ok(rules_block), Ok(group_block))
            if ensure_blocks_disjoint(rules_block.as_ref(), group_block.as_ref()).is_ok() =>
        {
            let (patched, managed_rule_count, active_services) = match rules_block {
                Some(ref block) => (
                    true,
                    block.rule_count,
                    infer_active_services_from_block(&lines, block),
                ),
                None => (false, 0, Vec::new()),
            };
            let has_adaptive_group = group_block.is_some();
            let fallback_group = group_block
                .as_ref()
                .and_then(|block| extract_fallback_from_managed_block(&lines, block))
                .or(detected_fallback);

            Ok(ClashProfileStatus {
                patched,
                managed_rule_count,
                has_rules_section,
                malformed_markers: false,
                has_proxy_groups_section,
                has_adaptive_group,
                fallback_group,
                active_services,
            })
        }
        _ => Ok(ClashProfileStatus {
            patched: false,
            managed_rule_count: 0,
            has_rules_section,
            malformed_markers: true,
            has_proxy_groups_section,
            has_adaptive_group: false,
            fallback_group: detected_fallback,
            active_services: Vec::new(),
        }),
    }
}
