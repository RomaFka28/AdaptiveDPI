//! `adpi-cli clash status|patch|restore` — safe Clash Verge `.yaml` integration.
//!
//! Only the marker-delimited AdaptiveDPI block inside top-level `rules:` is
//! touched. Secrets, proxies, proxy-groups and raw YAML lines are never logged
//! or printed.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use adpi_config::clash_verge::{
    collect_direct_rules, inspect_clash_profile, patch_clash_profile, restore_clash_profile,
    ClashProfileStatus,
};
use adpi_config::schema::MAX_CONFIG_FILE_BYTES;
use adpi_config::{
    parse_user_domains, read_user_domains, validate_local_config_path, DOMAINS_FILE,
};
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
    /// Insert or update the managed AdaptiveDPI `DIRECT` rules block.
    Patch {
        /// Explicit profile path override, or auto-discover when `None`.
        profile: Option<String>,
        /// Optional configuration directory containing `domains.toml`.
        config_dir: Option<String>,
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
    let mut from_backup = false;
    let mut i = 0;
    while i < flags.len() {
        match flags[i].as_str() {
            "--profile" if i + 1 < flags.len() => {
                if profile.is_some() {
                    return Err("duplicate --profile flag".to_owned());
                }
                profile = Some(flags[i + 1].clone());
                i += 2;
            }
            "--config-dir" if sub == "patch" && i + 1 < flags.len() => {
                if config_dir.is_some() {
                    return Err("duplicate --config-dir flag".to_owned());
                }
                config_dir = Some(flags[i + 1].clone());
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

/// Executes a parsed `adpi-cli clash ...` action.
#[must_use]
pub fn run(action: &ClashAction, json_output: bool) -> RunResult {
    let result = match action {
        ClashAction::Status { profile } => run_status(profile.as_deref(), json_output),
        ClashAction::Patch {
            profile,
            config_dir,
        } => run_patch(profile.as_deref(), config_dir.as_deref(), json_output),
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
    if json_output {
        Ok(json!({
            "profile": path.display().to_string(),
            "patched": status.patched,
            "managed_rule_count": status.managed_rule_count,
            "has_rules_section": status.has_rules_section,
            "malformed_markers": status.malformed_markers,
            "backup_exists": backup_path(&path).exists(),
        })
        .to_string())
    } else {
        Ok(format!(
            "profile: {}\npatched: {}\nmanaged_rules: {}\nhas_rules_section: {}\nmalformed_markers: {}\nbackup_exists: {}\n",
            path.display(),
            status.patched,
            status.managed_rule_count,
            status.has_rules_section,
            status.malformed_markers,
            backup_path(&path).exists(),
        ))
    }
}

fn run_patch(
    profile: Option<&str>,
    config_dir: Option<&str>,
    json_output: bool,
) -> Result<String, (&'static str, String)> {
    let path = resolve_profile_path(profile)?;
    let cfg_dir = resolve_config_dir(config_dir)?;
    let direct_rules = load_direct_rules_from_dir(&cfg_dir)?;
    let yaml = read_safe_profile(&path)?;
    let outcome = patch_clash_profile(&yaml, &direct_rules)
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
        })
        .to_string())
    } else {
        Ok(format!(
            "profile: {}\nchanged: {}\nmanaged_rules: {}\nbackup_created: {}\n",
            path.display(),
            outcome.changed,
            outcome.rule_count,
            backup_created,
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
#[must_use]
pub fn discover_active_profile(appdata: &Path) -> Option<PathBuf> {
    let candidates = [
        appdata
            .join("io.github.clash-verge-rev.clash-verge-rev")
            .join("profiles"),
        appdata.join("clash-verge").join("profiles"),
    ];
    for dir in candidates {
        let index = dir.join("profiles.yaml");
        let Ok(content) = read_safe_profile(&index) else {
            continue;
        };
        let Some(uid) = parse_current_profile_uid(&content) else {
            continue;
        };
        let profile = dir.join(format!("{uid}.yaml"));
        if profile.is_file() && validate_safe_path(&profile).is_ok() {
            return Some(profile);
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
    if let Some(raw) = explicit {
        let path = PathBuf::from(raw);
        validate_safe_path(&path)?;
        return Ok(path);
    }
    if let Some(program_data) = std::env::var_os("ProgramData") {
        let candidate = PathBuf::from(program_data)
            .join("AdaptiveDPI")
            .join("config");
        if candidate.join(DOMAINS_FILE).is_file() {
            return Ok(candidate);
        }
    }
    let cwd_cfg = PathBuf::from("config");
    if cwd_cfg.join(DOMAINS_FILE).is_file() {
        return Ok(cwd_cfg);
    }
    Err((
        "config_not_found",
        "domains.toml not found; pass --config-dir <path>".to_owned(),
    ))
}

fn load_direct_rules_from_dir(dir: &Path) -> Result<Vec<String>, (&'static str, String)> {
    let domains_path = dir.join(DOMAINS_FILE);
    let raw_bytes = read_safe_bytes_limited(&domains_path, MAX_CONFIG_FILE_BYTES)?;
    let raw = String::from_utf8(raw_bytes).map_err(|_| {
        (
            "config_invalid",
            "domains.toml is not valid UTF-8".to_owned(),
        )
    })?;
    let mut rules = parse_user_domains(&raw)
        .map_err(|e| ("config_invalid", e.to_string()))?
        .rules;
    if let Some(user_raw) = read_user_domains(dir).map_err(|e| ("config_invalid", e.to_string()))? {
        let user_rules =
            parse_user_domains(&user_raw).map_err(|e| ("config_invalid", e.to_string()))?;
        rules.extend(user_rules.rules);
    }
    Ok(collect_direct_rules(&rules))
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
            }
        );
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
            "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = []\n",
        )
        .unwrap();

        let profile = dir.join("active.yaml");
        let secret = "ULTRA_SECRET_TOKEN_XYZ";
        let original = format!("secret: \"{secret}\"\nrules:\n  - MATCH,PROXY\n");
        fs::write(&profile, &original).unwrap();

        let patched = run(
            &ClashAction::Patch {
                profile: Some(profile.display().to_string()),
                config_dir: Some(cfg.display().to_string()),
            },
            true,
        );
        assert_eq!(patched.code, ExitCode::Ok);
        assert!(!patched.stdout.contains(secret));
        assert!(backup_path(&profile).is_file());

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
}
