//! Local, idempotent Clash Verge `.yaml` auto-patcher for Windows.
//!
//! On Windows, WinDivert intercepts traffic at the packet level directly, so
//! local SOCKS5 proxies are not needed. This patcher inserts `DIRECT` rules for
//! allow-listed domains from `domains.toml` (and optional `domains.user.toml`)
//! at the top of the `rules:` section (immediately after `rules:`), so broader
//! `RULE-SET` / `GEOSITE` / `DOMAIN-KEYWORD` rules cannot intercept them first,
//! while preserving all other sections, comments, formatting, and user secrets
//! untouched.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use adpi_config::{
    load_domains_file, parse_user_domains, read_user_domains, DomainsFile, RuleAction, DOMAINS_FILE,
};

use crate::commands::{error_output, ExitCode, RunResult};

/// Start marker for the idempotent managed rule block.
pub const MARKER_BEGIN: &str = "# BEGIN AdaptiveDPI DIRECT rules";
/// End marker for the idempotent managed rule block.
pub const MARKER_END: &str = "# END AdaptiveDPI DIRECT rules";

/// Maximum supported Clash Verge YAML file size (16 MiB).
const MAX_YAML_BYTES: u64 = 16 * 1024 * 1024;

/// Summary returned after patching a Clash Verge YAML document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchReport {
    /// Patched YAML document ready to be written to disk.
    pub content: String,
    /// Number of `DIRECT` rules emitted inside the managed block.
    pub rule_count: usize,
    /// True when an existing AdaptiveDPI managed block was replaced in place.
    pub updated_existing_block: bool,
}

/// Errors that can occur while patching a Clash Verge YAML document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchError {
    /// The YAML document does not contain a top-level `rules:` section.
    MissingRulesSection,
    /// A begin marker was found without a matching end marker, or vice versa.
    MalformedManagedBlock,
    /// No allow-listed domain rules were found in `domains.toml`.
    NoDomainRules,
}

impl PatchError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MissingRulesSection => "missing_rules_section",
            Self::MalformedManagedBlock => "malformed_managed_block",
            Self::NoDomainRules => "no_domain_rules",
        }
    }

    /// Human-readable error message (never includes user YAML contents or secrets).
    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self {
            Self::MissingRulesSection => {
                "Clash Verge YAML does not contain a top-level 'rules:' section"
            }
            Self::MalformedManagedBlock => {
                "Clash Verge YAML contains an unclosed or malformed AdaptiveDPI marker block"
            }
            Self::NoDomainRules => "no allow-listed domain rules found in domains.toml",
        }
    }
}

/// Builds deduplicated Clash `DIRECT` rule strings (`DOMAIN,...` / `DOMAIN-SUFFIX,...`)
/// from parsed `domains.toml` (and optional `domains.user.toml`) documents.
///
/// Only `RuleAction::Allow` domain patterns are emitted; `Exclude` rules and
/// IPv4 CIDR rules are skipped.
#[must_use]
pub fn build_direct_rules(
    domains: &DomainsFile,
    user_domains: Option<&DomainsFile>,
) -> Vec<String> {
    let mut excluded: HashSet<String> = HashSet::new();
    let mut all_rules = domains.rules.clone();
    if let Some(user) = user_domains {
        all_rules.extend(user.rules.iter().cloned());
    }

    for rule in &all_rules {
        if rule.action == RuleAction::Exclude {
            excluded.insert(rule.pattern.clone());
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for rule in &all_rules {
        if rule.action != RuleAction::Allow {
            continue;
        }
        if excluded.contains(&rule.pattern) {
            continue;
        }
        // Skip IPv4 CIDR rules (not domain rules).
        if rule.pattern.contains('/') {
            continue;
        }
        let clash_rule = if let Some(suffix) = rule.pattern.strip_prefix("*.") {
            format!("DOMAIN-SUFFIX,{suffix},DIRECT")
        } else {
            format!("DOMAIN,{},DIRECT", rule.pattern)
        };
        if seen.insert(clash_rule.clone()) {
            out.push(clash_rule);
        }
    }
    out
}

/// Patches a Clash Verge YAML document in memory, preserving all other
/// sections, comments, line endings, and secrets verbatim.
pub fn patch_clash_yaml(yaml: &str, direct_rules: &[String]) -> Result<PatchReport, PatchError> {
    if direct_rules.is_empty() {
        return Err(PatchError::NoDomainRules);
    }

    let line_ending = if yaml.contains("\r\n") { "\r\n" } else { "\n" };
    let has_trailing_newline = yaml.ends_with('\n');
    let lines: Vec<&str> = yaml
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    // If the input ended with a newline, `split('\n')` produced a trailing empty element.
    let logical_lines = if has_trailing_newline && lines.last() == Some(&"") {
        &lines[..lines.len() - 1]
    } else {
        &lines[..]
    };

    // Check for an existing managed block first (idempotency).
    let begin_idx = logical_lines
        .iter()
        .position(|line| line.trim() == MARKER_BEGIN);
    let end_idx = logical_lines
        .iter()
        .position(|line| line.trim() == MARKER_END);

    match (begin_idx, end_idx) {
        (Some(start), Some(end)) if start < end => {
            let indent = leading_whitespace(logical_lines[start]);
            let block = format_managed_block(indent, direct_rules);
            let mut result: Vec<String> =
                Vec::with_capacity(logical_lines.len() - (end - start + 1) + block.len());
            for line in &logical_lines[..start] {
                result.push((*line).to_owned());
            }
            result.extend(block);
            for line in &logical_lines[end + 1..] {
                result.push((*line).to_owned());
            }
            return Ok(PatchReport {
                content: join_lines(&result, line_ending, has_trailing_newline),
                rule_count: direct_rules.len(),
                updated_existing_block: true,
            });
        }
        (Some(_), _) | (_, Some(_)) => return Err(PatchError::MalformedManagedBlock),
        (None, None) => {}
    }

    // Locate the top-level `rules:` key.
    let Some(rules_header_idx) = logical_lines
        .iter()
        .position(|line| is_top_level_rules(line))
    else {
        return Err(PatchError::MissingRulesSection);
    };

    // Determine the end of the `rules:` section (next top-level key or EOF).
    let mut rules_end_idx = logical_lines.len();
    for (idx, line) in logical_lines.iter().enumerate().skip(rules_header_idx + 1) {
        if is_top_level_key(line) {
            rules_end_idx = idx;
            break;
        }
    }

    // Detect list item indentation inside `rules:`.
    let mut detected_indent: Option<&str> = None;
    for line in logical_lines
        .iter()
        .take(rules_end_idx)
        .skip(rules_header_idx + 1)
    {
        let trimmed = line.trim_start();
        if let Some(after_dash) = trimmed.strip_prefix('-') {
            if after_dash.is_empty() || after_dash.starts_with(char::is_whitespace) {
                detected_indent = Some(leading_whitespace(line));
                break;
            }
        }
    }

    let indent = detected_indent.unwrap_or("  ");
    let insert_at = rules_header_idx + 1;
    let block = format_managed_block(indent, direct_rules);

    let mut result: Vec<String> = Vec::with_capacity(logical_lines.len() + block.len());
    for line in &logical_lines[..insert_at] {
        result.push((*line).to_owned());
    }
    result.extend(block);
    for line in &logical_lines[insert_at..] {
        result.push((*line).to_owned());
    }

    Ok(PatchReport {
        content: join_lines(&result, line_ending, has_trailing_newline),
        rule_count: direct_rules.len(),
        updated_existing_block: false,
    })
}

fn leading_whitespace(line: &str) -> &str {
    let trimmed = line.trim_start();
    &line[..line.len() - trimmed.len()]
}

fn is_top_level_rules(line: &str) -> bool {
    if line.starts_with(char::is_whitespace) || line.starts_with('#') {
        return false;
    }
    let Some(rest) = line.strip_prefix("rules:") else {
        return false;
    };
    let rest = rest.trim();
    rest.is_empty() || rest.starts_with('#')
}

fn is_top_level_key(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    if line.starts_with(char::is_whitespace) || line.starts_with('-') {
        return false;
    }
    trimmed.contains(':')
}

fn format_managed_block(indent: &str, direct_rules: &[String]) -> Vec<String> {
    let mut lines = Vec::with_capacity(direct_rules.len() + 2);
    lines.push(format!("{indent}{MARKER_BEGIN}"));
    for rule in direct_rules {
        lines.push(format!("{indent}- {rule}"));
    }
    lines.push(format!("{indent}{MARKER_END}"));
    lines
}

fn join_lines(lines: &[String], line_ending: &str, trailing_newline: bool) -> String {
    let mut out = lines.join(line_ending);
    if trailing_newline {
        out.push_str(line_ending);
    }
    out
}

/// Resolves the `domains.toml` path when `--domains` is not explicitly provided.
fn resolve_domains_path(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(PathBuf::from(path));
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(program_data) = std::env::var("ProgramData") {
        candidates.push(
            PathBuf::from(program_data)
                .join("AdaptiveDPI")
                .join(DOMAINS_FILE),
        );
    }
    candidates.push(PathBuf::from("config").join(DOMAINS_FILE));
    candidates.push(PathBuf::from(DOMAINS_FILE));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(DOMAINS_FILE));
            candidates.push(dir.join("config").join(DOMAINS_FILE));
        }
    }

    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }

    Err(format!(
        "could not locate {DOMAINS_FILE}; pass --domains <path> explicitly"
    ))
}

/// Executes `adpi-cli clash patch <input.yaml> -o <output.yaml> [--domains <domains.toml>]`.
pub fn run_patch(input: &str, output: &str, domains_path: Option<&str>, json: bool) -> RunResult {
    let domains_file_path = match resolve_domains_path(domains_path) {
        Ok(path) => path,
        Err(message) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "domains_not_found", &message),
            );
        }
    };

    let domains = match load_domains_file(&domains_file_path) {
        Ok(parsed) => parsed,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "domains_load_failed", &error.to_string()),
            );
        }
    };

    let user_domains = domains_file_path.parent().and_then(|dir| {
        read_user_domains(dir)
            .ok()
            .flatten()
            .and_then(|raw| parse_user_domains(&raw).ok())
    });

    let direct_rules = build_direct_rules(&domains, user_domains.as_ref());

    let input_path = Path::new(input);
    let meta = match fs::metadata(input_path) {
        Ok(meta) => meta,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(
                    json,
                    "input_read_failed",
                    &format!("failed to read {}: {error}", input_path.display()),
                ),
            );
        }
    };
    if meta.len() > MAX_YAML_BYTES {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(
                json,
                "input_too_large",
                &format!("input YAML exceeds {MAX_YAML_BYTES} bytes"),
            ),
        );
    }

    let raw_yaml = match fs::read_to_string(input_path) {
        Ok(content) => content,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(
                    json,
                    "input_read_failed",
                    &format!("failed to read {}: {error}", input_path.display()),
                ),
            );
        }
    };

    let report = match patch_clash_yaml(&raw_yaml, &direct_rules) {
        Ok(report) => report,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, error.code(), error.message()),
            );
        }
    };

    let output_path = Path::new(output);
    if let Err(error) = fs::write(output_path, &report.content) {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(
                json,
                "output_write_failed",
                &format!("failed to write {}: {error}", output_path.display()),
            ),
        );
    }

    let rendered = if json {
        serde_json::json!({
            "status": "ok",
            "input": input,
            "output": output,
            "domains_source": domains_file_path.display().to_string(),
            "rules_written": report.rule_count,
            "updated_existing_block": report.updated_existing_block,
        })
        .to_string()
    } else {
        let action = if report.updated_existing_block {
            "Updated"
        } else {
            "Inserted"
        };
        format!(
            "{action} {} AdaptiveDPI DIRECT rules in {}",
            report.rule_count, output
        )
    };

    RunResult::ok(ExitCode::Ok, rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use adpi_config::parse_domains_file;

    const SAMPLE_DOMAINS_TOML: &str = r#"
version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_fake_sni"]

[[rules]]
pattern = "*.youtube.com"
action = "allow"
strategy_candidates = ["tls_multidisorder"]

[[rules]]
pattern = "roblox.com"
action = "allow"
strategy_candidates = ["tls_fake_sni"]

[[rules]]
pattern = "*.rbxcdn.com"
action = "allow"
strategy_candidates = ["tls_fake_sni"]

[[rules]]
pattern = "excluded.example.com"
action = "exclude"

[[rules]]
pattern = "203.0.113.0/24"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

    const SAMPLE_CLASH_YAML: &str = "\
# User Clash Verge profile
port: 7890
mixed-port: 7897
proxies:
  - name: \"my-vless-node\"
    type: vless
    server: example.vpn.invalid
    port: 443
    uuid: \"11111111-2222-3333-4444-555555555555\"
    password: \"super-secret-password-do-not-touch\"
    servername: \"secret-sni.example.net\"
    reality-opts:
      public-key: \"SECRET_PUBLIC_KEY_XYZ\"
      short-id: \"deadbeef\"

proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - my-vless-node

rules:
  # Local LAN bypass
  - IP-CIDR,192.168.0.0/16,DIRECT
  - GEOIP,LAN,DIRECT
  - MATCH,Proxy
";

    #[test]
    fn patches_clean_config_at_start_of_rules_and_preserves_secrets() {
        let domains = parse_domains_file(SAMPLE_DOMAINS_TOML).expect("valid domains.toml");
        let rules = build_direct_rules(&domains, None);
        assert_eq!(
            rules,
            vec![
                "DOMAIN,discord.com,DIRECT",
                "DOMAIN-SUFFIX,youtube.com,DIRECT",
                "DOMAIN,roblox.com,DIRECT",
                "DOMAIN-SUFFIX,rbxcdn.com,DIRECT",
            ]
        );

        let report = patch_clash_yaml(SAMPLE_CLASH_YAML, &rules).expect("patch succeeds");
        assert!(!report.updated_existing_block);
        assert_eq!(report.rule_count, 4);

        // Secrets and comments remain byte-for-byte intact.
        assert!(report
            .content
            .contains("uuid: \"11111111-2222-3333-4444-555555555555\""));
        assert!(report
            .content
            .contains("password: \"super-secret-password-do-not-touch\""));
        assert!(report
            .content
            .contains("servername: \"secret-sni.example.net\""));
        assert!(report
            .content
            .contains("public-key: \"SECRET_PUBLIC_KEY_XYZ\""));
        assert!(report.content.contains("# User Clash Verge profile"));
        assert!(report.content.contains("# Local LAN bypass"));

        // Managed block appears immediately after `rules:` and before existing rules.
        let rules_pos = report.content.find("rules:\n").expect("rules header");
        let block_pos = report.content.find(MARKER_BEGIN).expect("begin marker");
        let end_pos = report.content.find(MARKER_END).expect("end marker");
        let lan_pos = report
            .content
            .find("# Local LAN bypass")
            .expect("existing rule");
        let match_pos = report.content.find("- MATCH,Proxy").expect("MATCH rule");
        assert!(rules_pos < block_pos);
        assert!(block_pos < end_pos);
        assert!(end_pos < lan_pos);
        assert!(lan_pos < match_pos);
        assert!(report
            .content
            .contains(&format!("rules:\n  {MARKER_BEGIN}\n")));
    }

    #[test]
    fn repeated_run_is_byte_for_byte_idempotent() {
        let domains = parse_domains_file(SAMPLE_DOMAINS_TOML).expect("valid domains.toml");
        let rules = build_direct_rules(&domains, None);

        let first = patch_clash_yaml(SAMPLE_CLASH_YAML, &rules).expect("first patch");
        let second = patch_clash_yaml(&first.content, &rules).expect("second patch");

        assert!(second.updated_existing_block);
        assert_eq!(first.content, second.content);
        assert_eq!(second.content.matches(MARKER_BEGIN).count(), 1);
        assert_eq!(
            second.content.matches("DOMAIN,discord.com,DIRECT").count(),
            1
        );
    }

    #[test]
    fn preserves_crlf_line_endings() {
        let crlf_yaml = SAMPLE_CLASH_YAML.replace('\n', "\r\n");
        let rules = vec!["DOMAIN,github.com,DIRECT".to_owned()];

        let report = patch_clash_yaml(&crlf_yaml, &rules).expect("patch succeeds");
        assert!(report.content.contains("\r\n"));
        assert!(!report.content.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn rejects_missing_rules_section_and_malformed_markers() {
        let rules = vec!["DOMAIN,github.com,DIRECT".to_owned()];

        let no_rules = "port: 7890\nproxies: []\n";
        assert_eq!(
            patch_clash_yaml(no_rules, &rules),
            Err(PatchError::MissingRulesSection)
        );

        let broken_marker = format!("rules:\n  {MARKER_BEGIN}\n  - MATCH,Proxy\n");
        assert_eq!(
            patch_clash_yaml(&broken_marker, &rules),
            Err(PatchError::MalformedManagedBlock)
        );
    }
}
