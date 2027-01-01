//! Admin-required `adpi-cli voice enable|disable` command.
//!
//! Updates `[voice]` and `[filter].udp` in `service.toml` while preserving
//! comments, formatting, and the `adpi-config` validation invariants:
//! - On `enable`: sets `voice.enabled = true`, `filter.udp = true`, and adds
//!   a default `[voice.fake]` (`ttl = 0`, `repeats = 6`) if absent. Requires
//!   IPv4-only capture (`ipv4 = true, ipv6 = false`).
//! - On `disable`: sets `voice.enabled = false`, and clears `filter.udp = false`
//!   only when `filter.quic` is `false`.
//! - Always validates the full [`ConfigBundle`] via [`validate_bundle`] before
//!   writing `service.toml` atomically.

#[cfg(windows)]
use std::fs::{self, OpenOptions};
#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use adpi_config::{
    read_user_domains, validate_local_config_path, DirectoryLock, DOMAINS_FILE, SERVICE_FILE,
    STRATEGIES_FILE,
};
use adpi_config::{validate_bundle, ConfigBundle};

#[cfg(not(windows))]
use super::platform_unavailable;
use super::RunResult;
#[cfg(windows)]
use super::{failure, ExitCode};

#[cfg(windows)]
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Result of patching `service.toml` for `[voice]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoicePatchOutcome {
    /// Updated `service.toml` text, validated against the full bundle.
    pub service_toml: String,
    /// Resulting `voice.enabled` value.
    pub voice_enabled: bool,
    /// Resulting `filter.udp` value.
    pub filter_udp: bool,
    /// True when `[voice.fake]` had to be inserted with default values.
    pub inserted_default_fake: bool,
}

/// Runs `adpi-cli voice enable|disable`.
#[must_use]
pub fn run(enable: bool, json: bool) -> RunResult {
    #[cfg(windows)]
    {
        run_windows(enable, json)
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        platform_unavailable(json)
    }
}

#[cfg(windows)]
fn run_windows(enable: bool, json: bool) -> RunResult {
    use adpi_win::installer_windows::{
        system_program_data_directory, validate_local_filesystem_path,
    };
    use adpi_win::service_manager_windows::WindowsScm;
    use adpi_win::Scm;

    let elevated = WindowsScm::new().and_then(|scm| scm.is_elevated());
    if !matches!(elevated, Ok(true)) {
        return failure(
            json,
            "admin_required",
            "changing [voice] in service.toml requires administrator rights",
        );
    }

    let Some(program_data) = system_program_data_directory() else {
        return failure(
            json,
            "config_dir_missing",
            "ProgramData directory could not be resolved",
        );
    };
    let dir = program_data.join("AdaptiveDPI");
    if let Err(error) = validate_local_filesystem_path(&dir, "installed data root") {
        return failure(json, "invalid_config_dir", error.to_string());
    }

    let _lock = match DirectoryLock::acquire(&dir) {
        Ok(lock) => lock,
        Err(error) => {
            return failure(
                json,
                "config_locked",
                format!("failed to lock {}: {error}", dir.display()),
            );
        }
    };

    let read_file = |name: &str| -> Result<String, String> {
        let path = dir.join(name);
        validate_local_config_path(&path).map_err(|error| error.to_string())?;
        fs::read_to_string(&path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))
    };

    let service_toml = match read_file(SERVICE_FILE) {
        Ok(text) => text,
        Err(error) => return failure(json, "config_read_failed", error),
    };
    let domains_toml = match read_file(DOMAINS_FILE) {
        Ok(text) => text,
        Err(error) => return failure(json, "config_read_failed", error),
    };
    let strategies_toml = match read_file(STRATEGIES_FILE) {
        Ok(text) => text,
        Err(error) => return failure(json, "config_read_failed", error),
    };
    let user_domains = match read_user_domains(&dir) {
        Ok(text) => text,
        Err(error) => return failure(json, "config_read_failed", error.to_string()),
    };

    let outcome = match toggle_voice_in_bundle(
        &service_toml,
        &domains_toml,
        &strategies_toml,
        user_domains.as_deref(),
        enable,
    ) {
        Ok(outcome) => outcome,
        Err(error) => return failure(json, "voice_toggle_failed", error),
    };

    let service_path = dir.join(SERVICE_FILE);
    if outcome.service_toml != service_toml {
        if let Err(error) = write_atomic(&service_path, outcome.service_toml.as_bytes()) {
            return failure(
                json,
                "config_write_failed",
                format!("failed to write {}: {error}", service_path.display()),
            );
        }
    }

    if json {
        RunResult::ok(
            ExitCode::Ok,
            serde_json::json!({
                "voice": {
                    "enabled": outcome.voice_enabled,
                },
                "filter_udp": outcome.filter_udp,
                "inserted_default_fake": outcome.inserted_default_fake,
                "config_dir": dir.display().to_string(),
                "restart_required": outcome.service_toml != service_toml,
            })
            .to_string(),
        )
    } else {
        let state = if outcome.voice_enabled {
            "enabled"
        } else {
            "disabled"
        };
        let mut text = format!(
            "[voice] {state} (filter.udp = {}) in {}.\n",
            outcome.filter_udp,
            service_path.display()
        );
        if outcome.service_toml != service_toml {
            text.push_str("Restart the AdaptiveDPI service to apply the change.\n");
        }
        RunResult::ok(ExitCode::Ok, text)
    }
}

/// Updates `[voice]` and `[filter].udp` in `service_toml` and validates the full
/// configuration bundle via [`validate_bundle`].
pub fn toggle_voice_in_bundle(
    service_toml: &str,
    domains_toml: &str,
    strategies_toml: &str,
    user_domains_toml: Option<&str>,
    enable: bool,
) -> Result<VoicePatchOutcome, String> {
    let (bundle, _) = ConfigBundle::from_toml_sources(
        service_toml,
        domains_toml,
        strategies_toml,
        user_domains_toml,
    )
    .map_err(|error| format!("current configuration failed to parse: {error}"))?;

    let filter = &bundle.service.filter;
    let voice = &bundle.service.voice;

    if enable && (!filter.ipv4 || filter.ipv6) {
        return Err(
            "cannot enable [voice]: requires IPv4-only capture (ipv4 = true, ipv6 = false)"
                .to_owned(),
        );
    }

    let target_udp = if enable { true } else { filter.quic };
    let need_default_fake = enable && voice.fake.is_none();

    let patched = patch_service_toml_voice(service_toml, enable, target_udp, need_default_fake)?;

    let (next_bundle, _) =
        ConfigBundle::from_toml_sources(&patched, domains_toml, strategies_toml, user_domains_toml)
            .map_err(|error| format!("updated service.toml failed to parse: {error}"))?;
    validate_bundle(&next_bundle)
        .map_err(|error| format!("updated bundle failed validate_bundle: {error}"))?;

    Ok(VoicePatchOutcome {
        service_toml: patched,
        voice_enabled: next_bundle.service.voice.enabled,
        filter_udp: next_bundle.service.filter.udp,
        inserted_default_fake: need_default_fake,
    })
}

fn detect_line_ending(raw: &str) -> &'static str {
    if raw.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

enum TableHeader<'a> {
    Standard(&'a str),
    Array,
}

fn split_inline_comment(s: &str) -> (&str, &str) {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => {
                let code = s[..idx].trim_end();
                return (code, &s[code.len()..]);
            }
            _ => {}
        }
    }
    (s.trim_end(), "")
}

fn parse_table_header(trimmed: &str) -> Option<TableHeader<'_>> {
    let (code, _) = split_inline_comment(trimmed);
    if let Some(rest) = code.strip_prefix("[[") {
        if rest.ends_with("]]") {
            return Some(TableHeader::Array);
        }
        return None;
    }
    let rest = code.strip_prefix('[')?;
    let name = rest.strip_suffix(']')?.trim();
    if name.is_empty() {
        return None;
    }
    Some(TableHeader::Standard(name))
}

fn is_table_header(trimmed: &str) -> Option<&str> {
    match parse_table_header(trimmed) {
        Some(TableHeader::Standard(name)) => Some(name),
        Some(TableHeader::Array) | None => None,
    }
}

fn set_key_in_section(lines: &mut Vec<String>, section: &str, key: &str, value: &str) -> bool {
    let mut in_section = false;
    let mut section_end: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(header) = parse_table_header(trimmed) {
            if in_section {
                section_end = Some(idx);
                break;
            }
            if matches!(header, TableHeader::Standard(name) if name == section) {
                in_section = true;
            }
            continue;
        }
        if in_section && !trimmed.starts_with('#') {
            if let Some((lhs, rhs)) = line.split_once('=') {
                if lhs.trim() == key {
                    let (raw_value, trailing_comment) = split_inline_comment(rhs);
                    if raw_value.trim() != value {
                        let indent = &line[..line.len() - line.trim_start().len()];
                        lines[idx] = format!("{indent}{key} = {value}{trailing_comment}");
                    }
                    return true;
                }
            }
        }
    }

    if in_section {
        let insert_at = section_end.unwrap_or(lines.len());
        let mut at = insert_at;
        while at > 0 && lines[at - 1].trim().is_empty() {
            at -= 1;
        }
        lines.insert(at, format!("{key} = {value}"));
        return true;
    }

    false
}

fn patch_service_toml_voice(
    raw: &str,
    enable: bool,
    target_udp: bool,
    insert_default_fake: bool,
) -> Result<String, String> {
    let eol = detect_line_ending(raw);
    let had_trailing_newline = raw.ends_with('\n');
    let mut lines: Vec<String> = raw
        .lines()
        .map(|line| line.strip_suffix('\r').unwrap_or(line).to_owned())
        .collect();

    let udp_value = if target_udp { "true" } else { "false" };
    if !set_key_in_section(&mut lines, "filter", "udp", udp_value) {
        return Err("missing [filter] section in service.toml".to_owned());
    }

    let enabled_value = if enable { "true" } else { "false" };
    if !set_key_in_section(&mut lines, "voice", "enabled", enabled_value) {
        if lines.last().is_some_and(|l| !l.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push("[voice]".to_owned());
        lines.push(format!("enabled = {enabled_value}"));
    }

    if insert_default_fake {
        let has_fake_section = lines
            .iter()
            .any(|line| is_table_header(line.trim()) == Some("voice.fake"));
        if !has_fake_section {
            let mut insert_at = lines.len();
            let mut in_voice = false;
            for (idx, line) in lines.iter().enumerate() {
                if let Some(header) = parse_table_header(line.trim()) {
                    if in_voice {
                        insert_at = idx;
                        break;
                    }
                    if matches!(header, TableHeader::Standard("voice")) {
                        in_voice = true;
                    }
                }
            }
            let block = [
                String::new(),
                "[voice.fake]".to_owned(),
                "ttl = 0".to_owned(),
                "repeats = 6".to_owned(),
            ];
            if insert_at < lines.len() {
                for (offset, item) in block.iter().enumerate() {
                    lines.insert(insert_at + offset, item.clone());
                }
                lines.insert(insert_at + block.len(), String::new());
            } else {
                lines.extend(block);
            }
        }
    }

    let mut out = String::with_capacity(raw.len() + 64);
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push_str(eol);
        }
        out.push_str(line);
    }
    if had_trailing_newline {
        out.push_str(eol);
    }
    Ok(out)
}

#[cfg(windows)]
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("service.toml");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temp = dir.join(format!(".{name}.{}.{stamp}.{seq}.tmp", std::process::id()));

    let outcome = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        adpi_win::vpn::replace_file_atomic(&temp, path)
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temp);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse, CliCommand};

    const STRATEGIES_TOML: &str = include_str!("../../../../config/strategies.toml");
    const DOMAINS_TOML: &str = include_str!("../../../../config/domains.toml");

    fn base_service_toml(udp: bool, quic: bool, ipv4: bool, ipv6: bool, extra: &str) -> String {
        let quic_section = if quic {
            "\n[quic]\nenabled = true\n\n[quic.fake]\nfake_host = \"example.com\"\nttl = 4\nrepeats = 2\n"
        } else {
            ""
        };
        format!(
            "version = 1\n\n# filter comment\n[filter]\nipv4 = {ipv4}\nipv6 = {ipv6}\ntcp = true\nudp = {udp}\nquic = {quic}\nports = [80, 443]\n{quic_section}{extra}\n[queue]\ncapacity = 4096\nbatch_size = 64\nmax_wait_micros = 2000\n\n[limits]\nstart_mode = \"demand\"\nauto_switch = false\nmax_switches_per_domain_per_hour = 6\nmax_probes_per_domain_per_hour = 12\nmin_dwell_seconds = 60\nhandshake_budget_micros = 5000\n\n[limits.updates]\nmode = \"automatic\"\nsource = \"github_releases\"\n\n[breaker]\nfailures = 3\nwindow_seconds = 60\ncooldown_seconds = 60\n"
        )
    }

    #[test]
    fn parse_voice_enable_disable_and_rejects_invalid() {
        let enable = parse(["adpi-cli", "voice", "enable"]).expect("voice enable");
        assert_eq!(enable.command, CliCommand::Voice { enable: true });
        assert!(!enable.json);

        let disable = parse(["adpi-cli", "voice", "disable", "--json"]).expect("voice disable");
        assert_eq!(disable.command, CliCommand::Voice { enable: false });
        assert!(disable.json);

        assert!(parse(["adpi-cli", "voice"]).is_err());
        assert!(parse(["adpi-cli", "voice", "status"]).is_err());
        assert!(parse(["adpi-cli", "voice", "enable", "extra"]).is_err());
    }

    #[test]
    fn enable_adds_default_fake_and_sets_udp_true() {
        let svc = base_service_toml(false, false, true, false, "");
        let outcome = toggle_voice_in_bundle(&svc, DOMAINS_TOML, STRATEGIES_TOML, None, true)
            .expect("enable");
        assert!(outcome.voice_enabled);
        assert!(outcome.filter_udp);
        assert!(outcome.inserted_default_fake);
        assert!(outcome.service_toml.contains("# filter comment"));
        assert!(outcome.service_toml.contains("[voice]"));
        assert!(outcome.service_toml.contains("enabled = true"));
        assert!(outcome.service_toml.contains("[voice.fake]"));
        assert!(outcome.service_toml.contains("ttl = 0"));
        assert!(outcome.service_toml.contains("repeats = 6"));
    }

    #[test]
    fn enable_preserves_existing_voice_fake() {
        let extra = "\n[voice]\nenabled = false\nudplen_increment = 8\n\n[voice.fake]\nttl = 3\nrepeats = 4\n";
        let svc = base_service_toml(false, false, true, false, extra);
        let outcome = toggle_voice_in_bundle(&svc, DOMAINS_TOML, STRATEGIES_TOML, None, true)
            .expect("enable");
        assert!(outcome.voice_enabled);
        assert!(outcome.filter_udp);
        assert!(!outcome.inserted_default_fake);
        assert!(outcome.service_toml.contains("ttl = 3"));
        assert!(outcome.service_toml.contains("repeats = 4"));
        assert!(outcome.service_toml.contains("udplen_increment = 8"));
    }

    #[test]
    fn enable_rejects_ipv6_or_missing_ipv4() {
        let svc_ipv6 = base_service_toml(false, false, true, true, "");
        let err = toggle_voice_in_bundle(&svc_ipv6, DOMAINS_TOML, STRATEGIES_TOML, None, true)
            .expect_err("ipv6 must fail");
        assert!(err.contains("IPv4-only"));

        let svc_no_ipv4 = base_service_toml(false, false, false, false, "");
        let err = toggle_voice_in_bundle(&svc_no_ipv4, DOMAINS_TOML, STRATEGIES_TOML, None, true)
            .expect_err("ipv4=false must fail");
        assert!(err.contains("IPv4-only"));
    }

    #[test]
    fn disable_clears_udp_when_quic_is_disabled() {
        let extra = "\n[voice]\nenabled = true\n\n[voice.fake]\nttl = 0\nrepeats = 6\n";
        let svc = base_service_toml(true, false, true, false, extra);
        let outcome = toggle_voice_in_bundle(&svc, DOMAINS_TOML, STRATEGIES_TOML, None, false)
            .expect("disable");
        assert!(!outcome.voice_enabled);
        assert!(!outcome.filter_udp);
    }

    #[test]
    fn disable_keeps_udp_when_quic_is_enabled() {
        let extra = "\n[voice]\nenabled = true\n\n[voice.fake]\nttl = 0\nrepeats = 6\n";
        let svc = base_service_toml(true, true, true, false, extra);
        let outcome = toggle_voice_in_bundle(&svc, DOMAINS_TOML, STRATEGIES_TOML, None, false)
            .expect("disable");
        assert!(!outcome.voice_enabled);
        assert!(outcome.filter_udp);
    }

    #[test]
    fn round_trip_preserves_crlf_line_endings() {
        let svc = base_service_toml(false, false, true, false, "").replace('\n', "\r\n");
        let enabled = toggle_voice_in_bundle(&svc, DOMAINS_TOML, STRATEGIES_TOML, None, true)
            .expect("enable");
        assert!(enabled.service_toml.contains("\r\n"));
        assert!(!enabled.service_toml.replace("\r\n", "").contains('\n'));

        let disabled = toggle_voice_in_bundle(
            &enabled.service_toml,
            DOMAINS_TOML,
            STRATEGIES_TOML,
            None,
            false,
        )
        .expect("disable");
        assert!(!disabled.voice_enabled);
        assert!(!disabled.filter_udp);
        assert!(!disabled.service_toml.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn preserves_inline_comments_and_is_idempotent() {
        let svc = base_service_toml(
            false,
            false,
            true,
            false,
            "\n[voice]\nenabled = false  # voice note\n\n[voice.fake]\nttl = 0\nrepeats = 6\n",
        )
        .replace("[filter]", "[filter] # note")
        .replace("udp = false", "udp = false  # udp note");

        let enabled = toggle_voice_in_bundle(&svc, DOMAINS_TOML, STRATEGIES_TOML, None, true)
            .expect("enable");
        assert!(enabled.service_toml.contains("[filter] # note"));
        assert!(enabled.service_toml.contains("udp = true  # udp note"));
        assert!(enabled
            .service_toml
            .contains("enabled = true  # voice note"));
        assert_ne!(enabled.service_toml, svc);

        let enabled_again = toggle_voice_in_bundle(
            &enabled.service_toml,
            DOMAINS_TOML,
            STRATEGIES_TOML,
            None,
            true,
        )
        .expect("idempotent enable");
        assert_eq!(
            enabled_again.service_toml, enabled.service_toml,
            "idempotent enable must not alter file bytes (no spurious restart_required)"
        );
    }

    #[test]
    fn table_header_strips_comment_and_terminates_on_array_table() {
        assert_eq!(is_table_header("[filter] # note"), Some("filter"));
        assert_eq!(is_table_header("[[items]] # arr"), None);

        let mut lines = vec![
            "[filter] # note".to_owned(),
            "udp = false".to_owned(),
            "[[items]]".to_owned(),
            "udp = true".to_owned(),
        ];
        assert!(set_key_in_section(&mut lines, "filter", "udp", "true"));
        assert_eq!(lines[1], "udp = true");
        assert_eq!(lines[3], "udp = true");

        let mut lines_missing = vec![
            "[filter] # note".to_owned(),
            "[[items]] # arr".to_owned(),
            "udp = false".to_owned(),
        ];
        assert!(set_key_in_section(
            &mut lines_missing,
            "filter",
            "udp",
            "true"
        ));
        assert_eq!(lines_missing[1], "udp = true");
        assert_eq!(lines_missing[2], "[[items]] # arr");
        assert_eq!(lines_missing[3], "udp = false");
    }
}
