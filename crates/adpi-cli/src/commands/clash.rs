//! `adpi-cli clash status|patch|restore` — safe Clash Verge `.yaml` integration.
//!
//! Only the marker-delimited AdaptiveDPI block inside top-level `rules:` is
//! touched. Secrets, proxies, proxy-groups and raw YAML lines are never logged
//! or printed.

#[cfg(test)]
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use adpi_config::clash_verge::{
    collect_direct_rules, inspect_clash_profile, patch_clash_profile,
    patch_clash_profile_with_fallback, restore_clash_profile, ClashProfileStatus,
    ClashServiceGroup,
};
use adpi_config::schema::{DomainRule, MAX_CONFIG_FILE_BYTES};
use adpi_config::{
    load_domains_file, parse_domains_file, parse_user_domains, read_user_domains,
    validate_local_config_path, DOMAINS_FILE,
};
#[cfg(test)]
use adpi_config::{DomainsFile, RuleAction};
use adpi_win::vpn::replace_file_atomic;
use serde_json::json;

use super::{error_output, ExitCode, RunResult};

/// Maximum accepted Clash Verge profile size (8 MiB).
pub const MAX_CLASH_PROFILE_BYTES: u64 = 8 * 1024 * 1024;

static TEMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Parsed `adpi-cli clash ...` subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClashAction {
    /// Report secret-free status of the managed AdaptiveDPI block.
    Status {
        /// Explicit profile path override, or auto-discover when `None`.
        profile: Option<String>,
    },
    /// Insert or update the managed AdaptiveDPI fallback group and routing rules.
    Patch {
        /// Explicit profile path override, or auto-discover when `None`.
        profile: Option<String>,
        /// Optional configuration directory containing `domains.toml`.
        config_dir: Option<String>,
        /// Optional service group filter (defaults to [`ClashServiceGroup::DEFAULT_CLASH`]).
        services: Option<Vec<ClashServiceGroup>>,
    },
    /// Remove the managed block or restore from `<profile>.adpi-backup`.
    Restore {
        /// Explicit profile path override, or auto-discover when `None`.
        profile: Option<String>,
        /// Restore the full file from `<profile>.adpi-backup` instead of stripping markers.
        from_backup: bool,
    },
}

/// Parses arguments after the leading `clash` keyword.
pub fn parse_args(rest: &[String]) -> Result<ClashAction, String> {
    let Some((sub, flags)) = rest.split_first() else {
        return Err("clash requires a subcommand: status, patch, or restore".to_owned());
    };
    let mut profile: Option<String> = None;
    let mut config_dir: Option<String> = None;
    let mut services: Option<Vec<ClashServiceGroup>> = None;
    let mut from_backup = false;
    let mut i = 0;
    while i < flags.len() {
        match flags[i].as_str() {
            "--profile" if i + 1 < flags.len() => {
                if flags[i + 1].starts_with("--") {
                    return Err("--profile requires a value".to_owned());
                }
                if profile.is_some() {
                    return Err("duplicate --profile flag".to_owned());
                }
                profile = Some(flags[i + 1].clone());
                i += 2;
            }
            "--config-dir" if sub == "patch" && i + 1 < flags.len() => {
                if flags[i + 1].starts_with("--") {
                    return Err("--config-dir requires a value".to_owned());
                }
                if config_dir.is_some() {
                    return Err("duplicate --config-dir flag".to_owned());
                }
                config_dir = Some(flags[i + 1].clone());
                i += 2;
            }
            "--services" if sub == "patch" && i + 1 < flags.len() => {
                if flags[i + 1].starts_with("--") {
                    return Err("--services requires a value".to_owned());
                }
                if services.is_some() {
                    return Err("duplicate --services flag".to_owned());
                }
                services = Some(parse_services_csv(&flags[i + 1])?);
                i += 2;
            }
            "--from-backup" if sub == "restore" => {
                from_backup = true;
                i += 1;
            }
            other => return Err(format!("unexpected clash {sub} argument: {other}")),
        }
    }
    match sub.as_str() {
        "status" => Ok(ClashAction::Status { profile }),
        "patch" => Ok(ClashAction::Patch {
            profile,
            config_dir,
            services,
        }),
        "restore" => Ok(ClashAction::Restore {
            profile,
            from_backup,
        }),
        other => Err(format!(
            "unknown clash subcommand '{other}'; expected status, patch, or restore"
        )),
    }
}

fn parse_services_csv(raw: &str) -> Result<Vec<ClashServiceGroup>, String> {
    let mut result: Vec<ClashServiceGroup> = Vec::new();
    for item in raw.split(',') {
        let token = item.trim();
        if token.is_empty() {
            continue;
        }
        let group = ClashServiceGroup::parse(token).ok_or_else(|| {
            format!(
                "unknown service '{token}' in --services; expected discord, roblox, x, github, other, or youtube"
            )
        })?;
        if !result.contains(&group) {
            result.push(group);
        }
    }
    if result.is_empty() {
        return Err("--services must specify at least one service group".to_owned());
    }
    Ok(result)
}

/// Executes a parsed `adpi-cli clash ...` action.
#[must_use]
pub fn run(action: &ClashAction, json_output: bool) -> RunResult {
    let result = match action {
        ClashAction::Status { profile } => run_status(profile.as_deref(), json_output),
        ClashAction::Patch {
            profile,
            config_dir,
            services,
        } => run_profile_patch(
            profile.as_deref(),
            config_dir.as_deref(),
            services.as_deref(),
            json_output,
        ),
        ClashAction::Restore {
            profile,
            from_backup,
        } => run_restore(profile.as_deref(), *from_backup, json_output),
    };
    match result {
        Ok(output) => RunResult::ok(ExitCode::Ok, output),
        Err((code, message)) => {
            RunResult::failed(ExitCode::Runtime, error_output(json_output, code, &message))
        }
    }
}

fn run_status(profile: Option<&str>, json_output: bool) -> Result<String, (&'static str, String)> {
    let path = resolve_profile_path(profile)?;
    let yaml = read_safe_profile(&path)?;
    let status: ClashProfileStatus =
        inspect_clash_profile(&yaml).map_err(|e| ("clash_profile_invalid", e.to_string()))?;
    let backup_exists = backup_path(&path).exists();
    if json_output {
        Ok(json!({
            "profile": path.display().to_string(),
            "patched": status.patched,
            "managed_rule_count": status.managed_rule_count,
            "has_rules_section": status.has_rules_section,
            "malformed_markers": status.malformed_markers,
            "backup_exists": backup_exists,
            "has_proxy_groups_section": status.has_proxy_groups_section,
            "has_adaptive_group": status.has_adaptive_group,
            "fallback_group": status.fallback_group,
            "active_services": status.active_services,
        })
        .to_string())
    } else {
        let fb = status.fallback_group.as_deref().unwrap_or("-");
        let services = if status.active_services.is_empty() {
            "-".to_owned()
        } else {
            status.active_services.join(",")
        };
        Ok(format!(
            "profile: {}\npatched: {}\nmanaged_rules: {}\nhas_rules_section: {}\nmalformed_markers: {}\nbackup_exists: {}\nhas_proxy_groups_section: {}\nhas_adaptive_group: {}\nfallback_group: {}\nactive_services: {}\n",
            path.display(),
            status.patched,
            status.managed_rule_count,
            status.has_rules_section,
            status.malformed_markers,
            backup_exists,
            status.has_proxy_groups_section,
            status.has_adaptive_group,
            fb,
            services,
        ))
    }
}

fn run_profile_patch(
    profile: Option<&str>,
    config_dir: Option<&str>,
    services: Option<&[ClashServiceGroup]>,
    json_output: bool,
) -> Result<String, (&'static str, String)> {
    let path = resolve_profile_path(profile)?;
    let cfg_dir = resolve_config_dir(config_dir)?;
    let domain_rules = load_domain_rules_from_dir(&cfg_dir)?;
    let selected = services.unwrap_or(&ClashServiceGroup::DEFAULT_CLASH);
    let yaml = read_safe_profile(&path)?;
    let outcome = patch_clash_profile_with_fallback(&yaml, &domain_rules, selected)
        .map_err(|e| ("clash_patch_failed", e.to_string()))?;
    let mut backup_created = false;
    if outcome.changed {
        backup_created = ensure_backup(&path, yaml.as_bytes())?;
        atomic_write_file(&path, outcome.yaml.as_bytes())?;
    }
    if json_output {
        Ok(json!({
            "profile": path.display().to_string(),
            "changed": outcome.changed,
            "managed_rule_count": outcome.rule_count,
            "backup_created": backup_created,
            "target": outcome.target,
            "fallback_group": outcome.fallback_group,
            "has_adaptive_group": outcome.has_adaptive_group,
            "services": outcome.selected_services,
        })
        .to_string())
    } else {
        let fb = outcome.fallback_group.as_deref().unwrap_or("-");
        Ok(format!(
            "profile: {}\nchanged: {}\nmanaged_rules: {}\nbackup_created: {}\ntarget: {}\nfallback_group: {}\nhas_adaptive_group: {}\nservices: {}\n",
            path.display(),
            outcome.changed,
            outcome.rule_count,
            backup_created,
            outcome.target,
            fb,
            outcome.has_adaptive_group,
            outcome.selected_services.join(","),
        ))
    }
}

fn run_restore(
    profile: Option<&str>,
    from_backup: bool,
    json_output: bool,
) -> Result<String, (&'static str, String)> {
    let path = resolve_profile_path(profile)?;
    validate_safe_path(&path)?;
    if from_backup {
        let backup = backup_path(&path);
        let bytes = read_safe_bytes(&backup)?;
        atomic_write_file(&path, &bytes)?;
        if json_output {
            return Ok(json!({
                "profile": path.display().to_string(),
                "changed": true,
                "restored_from_backup": true,
            })
            .to_string());
        }
        return Ok(format!(
            "profile: {}\nchanged: true\nrestored_from_backup: true\n",
            path.display()
        ));
    }
    let yaml = read_safe_profile(&path)?;
    let outcome =
        restore_clash_profile(&yaml).map_err(|e| ("clash_restore_failed", e.to_string()))?;
    if outcome.changed {
        atomic_write_file(&path, outcome.yaml.as_bytes())?;
    }
    if json_output {
        Ok(json!({
            "profile": path.display().to_string(),
            "changed": outcome.changed,
            "removed_rules": outcome.removed_rules,
            "restored_from_backup": false,
        })
        .to_string())
    } else {
        Ok(format!(
            "profile: {}\nchanged: {}\nremoved_rules: {}\nrestored_from_backup: false\n",
            path.display(),
            outcome.changed,
            outcome.removed_rules,
        ))
    }
}

fn backup_path(profile: &Path) -> PathBuf {
    let mut name = profile.as_os_str().to_owned();
    name.push(".adpi-backup");
    PathBuf::from(name)
}

fn ensure_backup(profile: &Path, original_bytes: &[u8]) -> Result<bool, (&'static str, String)> {
    let backup = backup_path(profile);
    validate_safe_path(&backup)?;
    if backup.exists() {
        return Ok(false);
    }
    atomic_write_file(&backup, original_bytes)?;
    Ok(true)
}

fn resolve_profile_path(explicit: Option<&str>) -> Result<PathBuf, (&'static str, String)> {
    if let Some(raw) = explicit {
        let path = PathBuf::from(raw);
        validate_safe_path(&path)?;
        return Ok(path);
    }
    let appdata = std::env::var_os("APPDATA").ok_or_else(|| {
        (
            "clash_profile_not_found",
            "APPDATA is not set; pass --profile <path>".to_owned(),
        )
    })?;
    discover_active_profile(Path::new(&appdata)).ok_or_else(|| {
        (
            "clash_profile_not_found",
            "could not auto-discover active Clash Verge profile; pass --profile <path>".to_owned(),
        )
    })
}

/// Discovers the active Clash Verge profile `.yaml` under `appdata`.
/// Supports both `<app_dir>/profiles.yaml` (Clash Verge Rev) and `<app_dir>/profiles/profiles.yaml`.
#[must_use]
pub fn discover_active_profile(appdata: &Path) -> Option<PathBuf> {
    let app_dirs = [
        appdata.join("io.github.clash-verge-rev.clash-verge-rev"),
        appdata.join("clash-verge"),
    ];
    for app_dir in app_dirs {
        let profiles_dir = app_dir.join("profiles");
        for index in [
            app_dir.join("profiles.yaml"),
            profiles_dir.join("profiles.yaml"),
        ] {
            let Ok(content) = read_safe_profile(&index) else {
                continue;
            };
            let Some(uid) = parse_current_profile_uid(&content) else {
                continue;
            };
            let profile = profiles_dir.join(format!("{uid}.yaml"));
            if profile.is_file() && validate_safe_path(&profile).is_ok() {
                return Some(profile);
            }
        }
    }
    None
}

fn parse_current_profile_uid(profiles_yaml: &str) -> Option<String> {
    for line in profiles_yaml.lines() {
        // Require top-level `current:` (no leading whitespace).
        let Some(rest) = line.strip_prefix("current:") else {
            continue;
        };
        let value = rest.split('#').next().unwrap_or("").trim();
        let unquoted = value
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(value)
            .trim();
        if unquoted.is_empty()
            || unquoted == "null"
            || unquoted.contains("..")
            || unquoted.contains('/')
            || unquoted.contains('\\')
            || unquoted.contains('\0')
            || unquoted
                .chars()
                .any(|c| matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return None;
        }
        return Some(unquoted.to_owned());
    }
    None
}

fn resolve_config_dir(explicit: Option<&str>) -> Result<PathBuf, (&'static str, String)> {
    let program_data = std::env::var_os("ProgramData").map(PathBuf::from);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let cwd = std::env::current_dir().ok();
    resolve_config_dir_with(
        explicit,
        program_data.as_deref(),
        exe_dir.as_deref(),
        cwd.as_deref(),
    )
}

fn resolve_config_dir_with(
    explicit: Option<&str>,
    program_data: Option<&Path>,
    exe_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<PathBuf, (&'static str, String)> {
    if let Some(raw) = explicit {
        let path = PathBuf::from(raw);
        validate_safe_path(&path)?;
        return Ok(path);
    }
    if let Some(pd) = program_data {
        let data_root = pd.join("AdaptiveDPI");
        if data_root.join(DOMAINS_FILE).is_file() {
            return Ok(data_root);
        }
        let nested_cfg = data_root.join("config");
        if nested_cfg.join(DOMAINS_FILE).is_file() {
            return Ok(nested_cfg);
        }
    }
    if let Some(dir) = exe_dir {
        let candidate = dir.join("config");
        if candidate.join(DOMAINS_FILE).is_file() {
            return Ok(candidate);
        }
    }
    if let Some(dir) = cwd {
        let candidate = dir.join("config");
        if candidate.join(DOMAINS_FILE).is_file() {
            return Ok(candidate);
        }
    }
    Err((
        "config_not_found",
        "domains.toml not found; pass --config-dir <path>".to_owned(),
    ))
}

fn load_domain_rules_from_dir(dir: &Path) -> Result<Vec<DomainRule>, (&'static str, String)> {
    let domains_path = dir.join(DOMAINS_FILE);
    let raw_bytes = read_safe_bytes_limited(&domains_path, MAX_CONFIG_FILE_BYTES)?;
    let raw = String::from_utf8(raw_bytes).map_err(|_| {
        (
            "config_invalid",
            "domains.toml is not valid UTF-8".to_owned(),
        )
    })?;
    let mut rules = parse_domains_file(&raw)
        .map_err(|e| ("config_invalid", e.to_string()))?
        .rules;
    if let Some(user_raw) = read_user_domains(dir).map_err(|e| ("config_invalid", e.to_string()))? {
        let user_rules =
            parse_user_domains(&user_raw).map_err(|e| ("config_invalid", e.to_string()))?;
        let overridden: std::collections::BTreeSet<_> = user_rules
            .rules
            .iter()
            .map(|rule| rule.pattern.as_str())
            .collect();
        rules.retain(|rule| !overridden.contains(rule.pattern.as_str()));
        rules.extend(user_rules.rules);
    }
    Ok(rules)
}

fn validate_safe_path(path: &Path) -> Result<(), (&'static str, String)> {
    validate_local_config_path(path).map_err(|e| ("unsafe_path", e.to_string()))
}

fn read_safe_bytes(path: &Path) -> Result<Vec<u8>, (&'static str, String)> {
    read_safe_bytes_limited(path, MAX_CLASH_PROFILE_BYTES)
}

fn read_safe_bytes_limited(path: &Path, limit: u64) -> Result<Vec<u8>, (&'static str, String)> {
    validate_safe_path(path)?;
    let file = File::open(path).map_err(|e| {
        (
            "clash_io",
            format!("failed to open {}: {e}", path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        (
            "clash_io",
            format!("failed to stat {}: {e}", path.display()),
        )
    })?;
    if meta.len() > limit {
        return Err((
            "clash_profile_too_large",
            format!("file exceeds maximum allowed size of {limit} bytes"),
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| {
            (
                "clash_io",
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
    if bytes.len() as u64 > limit {
        return Err((
            "clash_profile_too_large",
            format!("file exceeds maximum allowed size of {limit} bytes"),
        ));
    }
    Ok(bytes)
}

fn read_safe_profile(path: &Path) -> Result<String, (&'static str, String)> {
    let bytes = read_safe_bytes(path)?;
    if bytes.contains(&0) {
        return Err((
            "clash_profile_invalid",
            "clash profile contains binary NUL bytes".to_owned(),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        (
            "clash_profile_invalid",
            "clash profile is not valid UTF-8".to_owned(),
        )
    })
}

fn atomic_write_file(target: &Path, data: &[u8]) -> Result<(), (&'static str, String)> {
    validate_safe_path(target)?;
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "profile.yaml".to_owned());
    let nonce = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let temp = parent.join(format!(
        ".{file_name}.adpi-tmp-{}-{nonce}-{nanos}",
        std::process::id()
    ));
    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|e| ("clash_io", format!("failed to create temp file: {e}")))?;
    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temp);
        return Err(("clash_io", format!("failed to write temp file: {e}")));
    }
    drop(file);
    if let Err(e) = replace_file_atomic(&temp, target) {
        let _ = fs::remove_file(&temp);
        return Err(("clash_io", format!("failed to replace profile: {e}")));
    }
    Ok(())
}

// Local, idempotent Clash Verge `.yaml` file-to-file patcher (`clash patch <in> -o <out>`).

/// Start marker for the idempotent managed rule block (unified with `adpi_config::clash_verge`).
#[cfg(test)]
pub const MARKER_BEGIN: &str = adpi_config::clash_verge::CLASH_BLOCK_BEGIN;
/// End marker for the idempotent managed rule block (unified with `adpi_config::clash_verge`).
#[cfg(test)]
pub const MARKER_END: &str = adpi_config::clash_verge::CLASH_BLOCK_END;

/// Maximum supported Clash Verge YAML file size (16 MiB).
const MAX_YAML_BYTES: u64 = 16 * 1024 * 1024;

/// Summary returned after patching a Clash Verge YAML document.
#[cfg(test)]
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
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchError {
    /// The YAML document does not contain a top-level `rules:` section.
    MissingRulesSection,
    /// A begin marker was found without a matching end marker, or vice versa.
    MalformedManagedBlock,
    /// No allow-listed domain rules were found in `domains.toml`.
    NoDomainRules,
}

/// Builds deduplicated Clash `DIRECT` rule strings (`DOMAIN,...` / `DOMAIN-SUFFIX,...`)
#[cfg(test)]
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
#[cfg(test)]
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

#[cfg(test)]
fn leading_whitespace(line: &str) -> &str {
    let trimmed = line.trim_start();
    &line[..line.len() - trimmed.len()]
}

#[cfg(test)]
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

#[cfg(test)]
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

#[cfg(test)]
fn format_managed_block(indent: &str, direct_rules: &[String]) -> Vec<String> {
    let mut lines = Vec::with_capacity(direct_rules.len() + 2);
    lines.push(format!("{indent}{MARKER_BEGIN}"));
    for rule in direct_rules {
        lines.push(format!("{indent}- {rule}"));
    }
    lines.push(format!("{indent}{MARKER_END}"));
    lines
}

#[cfg(test)]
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

    let mut rules = domains.rules.clone();
    if let Some(extra) = user_domains.as_ref() {
        let overridden: std::collections::BTreeSet<_> = extra
            .rules
            .iter()
            .map(|rule| rule.pattern.as_str())
            .collect();
        rules.retain(|rule| !overridden.contains(rule.pattern.as_str()));
        rules.extend(extra.rules.iter().cloned());
    }
    let direct_rules = collect_direct_rules(&rules);
    if direct_rules.is_empty() {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(
                json,
                "no_domain_rules",
                "no allow-listed domain rules found in domains.toml",
            ),
        );
    }

    let input_path = Path::new(input);
    let raw_bytes = match read_safe_bytes_limited(input_path, MAX_YAML_BYTES) {
        Ok(bytes) => bytes,
        Err((code, message)) => {
            return RunResult::failed(ExitCode::Runtime, error_output(json, code, &message));
        }
    };
    if raw_bytes.contains(&0) {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(
                json,
                "input_read_failed",
                "input YAML contains unexpected NUL bytes",
            ),
        );
    }
    let raw_yaml = match String::from_utf8(raw_bytes) {
        Ok(content) => content,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(
                    json,
                    "input_read_failed",
                    &format!("input YAML is not valid UTF-8: {error}"),
                ),
            );
        }
    };

    let had_existing_block = inspect_clash_profile(&raw_yaml)
        .map(|status| status.patched)
        .unwrap_or(false);
    let (content, rule_count, updated_existing_block) =
        match patch_clash_profile(&raw_yaml, &direct_rules) {
            Ok(outcome) => (outcome.yaml, outcome.rule_count, had_existing_block),
            Err(error) => {
                return RunResult::failed(
                    ExitCode::Runtime,
                    error_output(json, "clash_patch_failed", &error.to_string()),
                );
            }
        };

    let output_path = Path::new(output);
    if let Err((code, message)) = atomic_write_file(output_path, content.as_bytes()) {
        return RunResult::failed(ExitCode::Runtime, error_output(json, code, &message));
    }

    let rendered = if json {
        serde_json::json!({
            "status": "ok",
            "input": input,
            "output": output,
            "domains_source": domains_file_path.display().to_string(),
            "rules_written": rule_count,
            "updated_existing_block": updated_existing_block,
        })
        .to_string()
    } else {
        let action = if updated_existing_block {
            "Updated"
        } else {
            "Inserted"
        };
        format!("{action} {rule_count} AdaptiveDPI DIRECT rules in {output}")
    };

    RunResult::ok(ExitCode::Ok, rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("adpi-clash-cli-{name}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_clash_subcommands() {
        assert_eq!(
            parse_args(&["status".to_owned()]).unwrap(),
            ClashAction::Status { profile: None }
        );
        assert_eq!(
            parse_args(&[
                "patch".to_owned(),
                "--profile".to_owned(),
                "p.yaml".to_owned(),
                "--config-dir".to_owned(),
                "cfg".to_owned()
            ])
            .unwrap(),
            ClashAction::Patch {
                profile: Some("p.yaml".to_owned()),
                config_dir: Some("cfg".to_owned()),
                services: None,
            }
        );
        assert_eq!(
            parse_args(&[
                "patch".to_owned(),
                "--services".to_owned(),
                "discord,twitter,discord,youtube".to_owned(),
            ])
            .unwrap(),
            ClashAction::Patch {
                profile: None,
                config_dir: None,
                services: Some(vec![
                    ClashServiceGroup::Discord,
                    ClashServiceGroup::X,
                    ClashServiceGroup::Youtube,
                ]),
            }
        );
        assert!(parse_args(&["patch".to_owned(), "--services".to_owned(), "".to_owned()]).is_err());
        assert!(parse_args(&[
            "patch".to_owned(),
            "--services".to_owned(),
            "unknown_svc".to_owned(),
        ])
        .is_err());
        assert!(parse_args(&[
            "patch".to_owned(),
            "--services".to_owned(),
            "discord".to_owned(),
            "--services".to_owned(),
            "roblox".to_owned(),
        ])
        .is_err());
        assert_eq!(
            parse_args(&["restore".to_owned(), "--from-backup".to_owned()]).unwrap(),
            ClashAction::Restore {
                profile: None,
                from_backup: true,
            }
        );
    }

    #[test]
    fn rejects_unc_and_oversized_profiles() {
        assert!(validate_safe_path(Path::new(r"\\server\share\profile.yaml")).is_err());
        assert!(parse_current_profile_uid("current: '../escape'\n").is_none());
        assert_eq!(
            parse_current_profile_uid("current: \"R123abc\" # active\n"),
            Some("R123abc".to_owned())
        );

        let dir = temp_dir("oversize");
        let big = dir.join("big.yaml");
        let f = File::create(&big).unwrap();
        f.set_len(MAX_CLASH_PROFILE_BYTES + 1).unwrap();
        assert!(read_safe_profile(&big).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn patch_status_restore_roundtrip_creates_backup_and_hides_secrets() {
        let dir = temp_dir("roundtrip");
        let cfg = dir.join("cfg");
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            cfg.join("domains.toml"),
            concat!(
                "version = 1\n",
                "[[rules]]\npattern = \"discord.com\"\naction = \"allow\"\nstrategy_candidates = []\n",
                "[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = []\n",
            ),
        )
        .unwrap();

        let profile = dir.join("active.yaml");
        let secret = "ULTRA_SECRET_TOKEN_XYZ";
        let original = format!(
            "secret: \"{secret}\"\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - DIRECT\nrules:\n  - MATCH,PROXY\n"
        );
        fs::write(&profile, &original).unwrap();

        // Default patch excludes YouTube and uses the fallback proxy-group.
        let patched = run(
            &ClashAction::Patch {
                profile: Some(profile.display().to_string()),
                config_dir: Some(cfg.display().to_string()),
                services: None,
            },
            true,
        );
        assert_eq!(patched.code, ExitCode::Ok);
        assert!(!patched.stdout.contains(secret));
        assert!(backup_path(&profile).is_file());
        let patch_json: serde_json::Value = serde_json::from_str(&patched.stdout).unwrap();
        assert_eq!(patch_json["managed_rule_count"], json!(1));
        assert_eq!(patch_json["has_adaptive_group"], json!(true));
        assert_eq!(patch_json["fallback_group"], json!("Proxy"));
        assert_eq!(
            patch_json["target"],
            json!(adpi_config::clash_verge::CLASH_ADAPTIVE_GROUP_NAME)
        );

        let status = run(
            &ClashAction::Status {
                profile: Some(profile.display().to_string()),
            },
            true,
        );
        assert_eq!(status.code, ExitCode::Ok);
        assert!(!status.stdout.contains(secret));
        let v: serde_json::Value = serde_json::from_str(&status.stdout).unwrap();
        assert_eq!(v["patched"], json!(true));
        assert_eq!(v["managed_rule_count"], json!(1));
        assert_eq!(v["has_proxy_groups_section"], json!(true));
        assert_eq!(v["has_adaptive_group"], json!(true));
        assert_eq!(v["fallback_group"], json!("Proxy"));
        assert_eq!(v["active_services"], json!(["discord"]));

        let restored = run(
            &ClashAction::Restore {
                profile: Some(profile.display().to_string()),
                from_backup: false,
            },
            true,
        );
        assert_eq!(restored.code, ExitCode::Ok);
        assert_eq!(fs::read_to_string(&profile).unwrap(), original);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_args_rejects_flag_as_value() {
        assert!(parse_args(&[
            "status".to_owned(),
            "--profile".to_owned(),
            "--json".to_owned(),
        ])
        .is_err());
        assert!(parse_args(&[
            "patch".to_owned(),
            "--config-dir".to_owned(),
            "--services".to_owned(),
        ])
        .is_err());
        assert!(parse_args(&[
            "patch".to_owned(),
            "--services".to_owned(),
            "--profile".to_owned(),
        ])
        .is_err());
    }

    #[test]
    fn load_domain_rules_overrides_base_pattern_with_user_rule() {
        let dir = temp_dir("domain-override");
        fs::write(
            dir.join(DOMAINS_FILE),
            "version = 1\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("domains.user.toml"),
            "version = 1\n[[rules]]\npattern = \"example.com\"\naction = \"exclude\"\n",
        )
        .unwrap();
        let rules = load_domain_rules_from_dir(&dir).expect("loads merged rules");
        assert_eq!(rules.len(), 1, "overridden pattern must not duplicate");
        assert_eq!(rules[0].action, RuleAction::Exclude);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_patch_rejects_nul_bytes_in_input_yaml() {
        let dir = temp_dir("patch-nul");
        let domains = dir.join(DOMAINS_FILE);
        fs::write(
            &domains,
            "version = 1\n[[rules]]\npattern = \"discord.com\"\naction = \"allow\"\n",
        )
        .unwrap();
        let input = dir.join("in.yaml");
        let output = dir.join("out.yaml");
        fs::write(&input, b"rules:\n  - MATCH,PROXY\0\n").unwrap();
        let result = run_patch(
            &input.display().to_string(),
            &output.display().to_string(),
            Some(&domains.display().to_string()),
            true,
        );
        assert_eq!(result.code, ExitCode::Runtime);
        assert!(
            result.stdout.contains("NUL") || result.stderr.contains("NUL"),
            "stdout={}, stderr={}",
            result.stdout,
            result.stderr
        );
        assert!(!output.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_active_clash_verge_profile() {
        let dir = temp_dir("discover");
        let profiles = dir
            .join("io.github.clash-verge-rev.clash-verge-rev")
            .join("profiles");
        fs::create_dir_all(&profiles).unwrap();
        fs::write(profiles.join("profiles.yaml"), "current: uid123\n").unwrap();
        let active = profiles.join("uid123.yaml");
        fs::write(&active, "rules: []\n").unwrap();

        assert_eq!(discover_active_profile(&dir), Some(active));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_active_clash_verge_rev_parent_index_profile() {
        let dir = temp_dir("discover-parent");
        let app_dir = dir.join("io.github.clash-verge-rev.clash-verge-rev");
        let profiles = app_dir.join("profiles");
        fs::create_dir_all(&profiles).unwrap();
        fs::write(app_dir.join("profiles.yaml"), "current: rev456\n").unwrap();
        let active = profiles.join("rev456.yaml");
        fs::write(&active, "rules: []\n").unwrap();

        assert_eq!(discover_active_profile(&dir), Some(active));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_config_dir_finds_program_data_root_first() {
        let dir = temp_dir("cfg-root");
        let pd = dir.join("ProgramData");
        let data_root = pd.join("AdaptiveDPI");
        let nested = data_root.join("config");
        fs::create_dir_all(&nested).unwrap();
        fs::write(data_root.join(DOMAINS_FILE), "version = 1\nrules = []\n").unwrap();
        fs::write(nested.join(DOMAINS_FILE), "version = 1\nrules = []\n").unwrap();

        assert_eq!(
            resolve_config_dir_with(None, Some(&pd), None, None),
            Ok(data_root)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_indented_and_ads_current_uids() {
        assert!(parse_current_profile_uid("  current: uid123\n").is_none());
        assert!(parse_current_profile_uid("current: uid123:stream\n").is_none());
        assert!(parse_current_profile_uid("current: bad*name\n").is_none());
        assert!(parse_current_profile_uid("current: bad?name\n").is_none());
    }

    #[test]
    fn idempotent_repatch_preserves_backup_and_from_backup_restores_original() {
        let dir = temp_dir("backup");
        let cfg = dir.join("cfg");
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            cfg.join("domains.toml"),
            "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = []\n",
        )
        .unwrap();
        let profile = dir.join("active.yaml");
        let original = "rules:\n  - MATCH,PROXY\n";
        fs::write(&profile, original).unwrap();

        let first = run(
            &ClashAction::Patch {
                profile: Some(profile.display().to_string()),
                config_dir: Some(cfg.display().to_string()),
                services: None,
            },
            true,
        );
        assert_eq!(first.code, ExitCode::Ok);
        let first_json: serde_json::Value = serde_json::from_str(&first.stdout).unwrap();
        assert_eq!(first_json["changed"], json!(true));
        assert_eq!(first_json["backup_created"], json!(true));

        let second = run(
            &ClashAction::Patch {
                profile: Some(profile.display().to_string()),
                config_dir: Some(cfg.display().to_string()),
                services: None,
            },
            true,
        );
        assert_eq!(second.code, ExitCode::Ok);
        let second_json: serde_json::Value = serde_json::from_str(&second.stdout).unwrap();
        assert_eq!(second_json["changed"], json!(false));
        assert_eq!(second_json["backup_created"], json!(false));
        assert_eq!(fs::read_to_string(backup_path(&profile)).unwrap(), original);

        let restored = run(
            &ClashAction::Restore {
                profile: Some(profile.display().to_string()),
                from_backup: true,
            },
            true,
        );
        assert_eq!(restored.code, ExitCode::Ok);
        assert_eq!(fs::read_to_string(&profile).unwrap(), original);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_junction_reparse_point_profile_ancestor() {
        let dir = temp_dir("junction");
        let target = dir.join("target");
        let link = dir.join("link");
        fs::create_dir_all(&target).unwrap();
        let profile = target.join("active.yaml");
        fs::write(&profile, "rules: []\n").unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .expect("mklink /J");
        assert!(status.success());
        let through_link = link.join("active.yaml");
        assert!(validate_safe_path(&through_link).is_err());
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&dir);
    }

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

    #[test]
    fn file_patch_is_compatible_with_status_and_profile_patch() {
        let dir = temp_dir("compat");
        let cfg_dir = dir.join("config");
        fs::create_dir_all(&cfg_dir).unwrap();
        let domains_path = cfg_dir.join(DOMAINS_FILE);
        fs::write(&domains_path, SAMPLE_DOMAINS_TOML).unwrap();

        let input_path = dir.join("in.yaml");
        let output_path = dir.join("out.yaml");
        fs::write(&input_path, SAMPLE_CLASH_YAML).unwrap();

        let file_res = run_patch(
            input_path.to_str().unwrap(),
            output_path.to_str().unwrap(),
            Some(domains_path.to_str().unwrap()),
            true,
        );
        assert_eq!(file_res.code, ExitCode::Ok, "{}", file_res.stdout);
        let file_json: serde_json::Value = serde_json::from_str(&file_res.stdout).unwrap();
        let file_rules = file_json["rules_written"].as_u64().unwrap();
        assert!(file_rules > 0);

        let status_res = run(
            &ClashAction::Status {
                profile: Some(output_path.to_string_lossy().into_owned()),
            },
            true,
        );
        assert_eq!(status_res.code, ExitCode::Ok, "{}", status_res.stdout);
        let status_json: serde_json::Value = serde_json::from_str(&status_res.stdout).unwrap();
        assert_eq!(status_json["patched"], true);
        assert_eq!(status_json["malformed_markers"], false);
        assert_eq!(status_json["managed_rule_count"].as_u64(), Some(file_rules));

        let repatch_res = run(
            &ClashAction::Patch {
                profile: Some(output_path.to_string_lossy().into_owned()),
                config_dir: Some(cfg_dir.to_string_lossy().into_owned()),
                services: None,
            },
            true,
        );
        assert_eq!(repatch_res.code, ExitCode::Ok, "{}", repatch_res.stdout);
        let final_yaml = fs::read_to_string(&output_path).unwrap();
        assert_eq!(
            final_yaml
                .lines()
                .filter(|l| l.trim() == adpi_config::clash_verge::CLASH_BLOCK_BEGIN)
                .count(),
            1,
            "repatching with --profile must not create a duplicate managed block:\n{final_yaml}"
        );
        assert_eq!(
            final_yaml
                .lines()
                .filter(|l| l.trim() == adpi_config::clash_verge::CLASH_BLOCK_END)
                .count(),
            1
        );
        assert_eq!(
            final_yaml
                .lines()
                .filter(|l| l.trim() == adpi_config::clash_verge::CLASH_GROUP_BLOCK_BEGIN)
                .count(),
            1
        );
        assert_eq!(
            final_yaml
                .lines()
                .filter(|l| l.trim() == adpi_config::clash_verge::CLASH_GROUP_BLOCK_END)
                .count(),
            1
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn patch_with_explicit_youtube_and_profile_without_proxy_groups() {
        let dir = temp_dir("yt-and-nogroups");
        let cfg = dir.join("cfg");
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            cfg.join("domains.toml"),
            concat!(
                "version = 1\n",
                "[[rules]]\npattern = \"discord.com\"\naction = \"allow\"\nstrategy_candidates = []\n",
                "[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = []\n",
            ),
        )
        .unwrap();

        let profile_no_groups = dir.join("nogroups.yaml");
        fs::write(&profile_no_groups, "rules:\n  - MATCH,DIRECT\n").unwrap();
        let res = run(
            &ClashAction::Patch {
                profile: Some(profile_no_groups.display().to_string()),
                config_dir: Some(cfg.display().to_string()),
                services: Some(vec![ClashServiceGroup::Youtube]),
            },
            true,
        );
        assert_eq!(res.code, ExitCode::Ok);
        let json_out: serde_json::Value = serde_json::from_str(&res.stdout).unwrap();
        assert_eq!(json_out["has_adaptive_group"], json!(false));
        assert_eq!(json_out["target"], json!("DIRECT"));
        assert_eq!(json_out["services"], json!(["youtube"]));
        assert_eq!(json_out["managed_rule_count"], json!(1));

        let status = run(
            &ClashAction::Status {
                profile: Some(profile_no_groups.display().to_string()),
            },
            true,
        );
        assert_eq!(status.code, ExitCode::Ok);
        let st: serde_json::Value = serde_json::from_str(&status.stdout).unwrap();
        assert_eq!(st["has_proxy_groups_section"], json!(false));
        assert_eq!(st["has_adaptive_group"], json!(false));
        assert_eq!(st["active_services"], json!(["youtube"]));
        assert!(st["fallback_group"].is_null());

        let _ = fs::remove_dir_all(&dir);
    }
}
