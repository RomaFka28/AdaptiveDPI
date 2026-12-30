//! Read-only Windows Event Log (`wevtapi.dll`) parser, environment audit, and
//! Win32/NTSTATUS error code decoder for `doctor`.
//!
//! All parsing and filtering helpers are pure and tested on every target.
//! On Windows, event reading loads `wevtapi.dll` strictly from `System32` via
//! `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` + `OnceLock`, closes
//! every `EVT_HANDLE` with an RAII drop guard, caps each query at 20 events,
//! and degrades gracefully when the Event Log service is unavailable or access
//! is denied.
//!
//! This module NEVER executes `adpi-service.exe` or mutates system state.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::doctor::CheckStatus;

/// Maximum number of events fetched per channel query.
pub const MAX_EVENT_LOG_RECORDS: usize = 20;

/// Maximum install path length (UTF-16 code units) before flagging a warning.
pub const MAX_SAFE_INSTALL_PATH_LEN: usize = 240;

/// Minimum `ZoneId` considered Mark of the Web (`3` = Internet, `4` = Restricted).
pub const MOTW_ZONE_ID_THRESHOLD: u32 = 3;

/// Installed binaries inspected for NTFS `:Zone.Identifier` Mark of the Web.
pub const INSTALLED_BINARIES: &[&str] = &[
    "adpi-service.exe",
    "adpi-cli.exe",
    "adpi-gui.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
];

/// Binaries placed under `install_root\service\` in the split installer layout
/// (falling back to `install_root\` for portable layout).
const SERVICE_SUBDIR_BINARIES: &[&str] = &["adpi-cli.exe", "adpi-gui.exe"];

/// SCM event IDs relevant to service startup failures and crashes.
pub const SCM_EVENT_IDS: &[u32] = &[7000, 7009, 7024, 7031, 7034];

/// Windows Defender Operational event IDs for threat detection / remediation.
pub const DEFENDER_EVENT_IDS: &[u32] = &[1116, 1117];

/// Decoded Win32 or NTSTATUS error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct DecodedError {
    /// Numeric error code.
    pub code: u32,
    /// Symbolic Windows constant name.
    pub name: &'static str,
    /// Short human-readable explanation.
    pub explanation: &'static str,
}

impl<'de> Deserialize<'de> for DecodedError {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire {
            code: u32,
        }
        let wire = Wire::deserialize(deserializer)?;
        decode_error_code(wire.code)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown error code: {}", wire.code)))
    }
}

impl fmt::Display for DecodedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.code >= 0x8000_0000 {
            write!(
                f,
                "0x{:08X} ({}): {}",
                self.code, self.name, self.explanation
            )
        } else {
            write!(f, "{} ({}): {}", self.code, self.name, self.explanation)
        }
    }
}

/// Decodes a known Win32 or NTSTATUS error code.
#[must_use]
pub const fn decode_error_code(code: u32) -> Option<DecodedError> {
    match code {
        1058 => Some(DecodedError {
            code: 1058,
            name: "ERROR_SERVICE_DISABLED",
            explanation: "service is disabled and cannot be started",
        }),
        1072 => Some(DecodedError {
            code: 1072,
            name: "ERROR_SERVICE_MARKED_FOR_DELETE",
            explanation:
                "service is marked for deletion; close handles or reboot before reinstalling",
        }),
        0xC000_0135 => Some(DecodedError {
            code: 0xC000_0135,
            name: "STATUS_DLL_NOT_FOUND",
            explanation: "a required DLL was not found",
        }),
        0xC000_0142 => Some(DecodedError {
            code: 0xC000_0142,
            name: "STATUS_DLL_INIT_FAILED",
            explanation: "a required DLL failed to initialize",
        }),
        0xC000_0005 => Some(DecodedError {
            code: 0xC000_0005,
            name: "STATUS_ACCESS_VIOLATION",
            explanation: "process terminated with an access violation",
        }),
        0xC000_00FD => Some(DecodedError {
            code: 0xC000_00FD,
            name: "STATUS_STACK_OVERFLOW",
            explanation: "process terminated with a stack overflow",
        }),
        _ => None,
    }
}

/// Parses a Win32/NTSTATUS error code from decimal, `0x` hex, or `%%` prefixed text.
#[must_use]
pub fn parse_error_code(raw: &str) -> Option<u32> {
    let trimmed = raw.trim().strip_prefix("%%").unwrap_or(raw.trim());
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

/// Parses and decodes a Win32/NTSTATUS error code string.
#[must_use]
pub fn decode_error_code_str(raw: &str) -> Option<DecodedError> {
    parse_error_code(raw).and_then(decode_error_code)
}

/// Issue detected in the installation directory path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PathIssue {
    /// Path exceeds [`MAX_SAFE_INSTALL_PATH_LEN`] UTF-16 code units.
    TooLong {
        /// Observed length in UTF-16 code units.
        len: usize,
        /// Safe threshold.
        max: usize,
    },
    /// Path contains non-ASCII characters.
    NonAscii,
    /// Path sits inside a OneDrive-synced folder.
    OneDrive,
    /// Path uses a UNC network share (`\\server\share` or `\\?\UNC\`).
    UncPath,
}

impl PathIssue {
    /// Returns a compact machine-readable label.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::TooLong { .. } => "path_too_long",
            Self::NonAscii => "path_non_ascii",
            Self::OneDrive => "path_in_onedrive",
            Self::UncPath => "path_is_unc",
        }
    }
}

impl fmt::Display for PathIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { len, max } => {
                write!(f, "install path length {len} exceeds {max} characters")
            }
            Self::NonAscii => f.write_str("install path contains non-ASCII characters"),
            Self::OneDrive => f.write_str("install path is inside a OneDrive directory"),
            Self::UncPath => f.write_str("install path is a UNC network path"),
        }
    }
}

/// Audits an installation directory path for known Windows deployment hazards.
#[must_use]
pub fn audit_install_path(path: &Path) -> Vec<PathIssue> {
    let raw = path.to_string_lossy();
    let mut issues = Vec::new();
    let len = raw.encode_utf16().count();
    if len > MAX_SAFE_INSTALL_PATH_LEN {
        issues.push(PathIssue::TooLong {
            len,
            max: MAX_SAFE_INSTALL_PATH_LEN,
        });
    }
    if !raw.is_ascii() {
        issues.push(PathIssue::NonAscii);
    }
    if is_unc_path(&raw) {
        issues.push(PathIssue::UncPath);
    }
    if has_onedrive_segment(&raw) {
        issues.push(PathIssue::OneDrive);
    }
    issues
}

fn is_unc_path(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with(r"\\?\unc\") || lower.starts_with("//?/unc/") {
        return true;
    }
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return false;
    }
    raw.starts_with(r"\\") || raw.starts_with("//")
}

fn has_onedrive_segment(raw: &str) -> bool {
    raw.split(['\\', '/']).any(|segment| {
        let lower = segment.trim().to_ascii_lowercase();
        lower == "onedrive" || lower.starts_with("onedrive - ")
    })
}

/// Parses the numeric `ZoneId` value from an NTFS `:Zone.Identifier` stream.
#[must_use]
pub fn parse_zone_identifier(contents: &str) -> Option<u32> {
    for line in contents.lines() {
        let line = line.trim();
        if let Some((key, value)) = line.split_once('=') {
            if key.trim().eq_ignore_ascii_case("ZoneId") {
                return value.trim().parse::<u32>().ok();
            }
        }
    }
    None
}

/// Maximum number of bytes read from an NTFS `:Zone.Identifier` stream.
const MAX_ZONE_IDENTIFIER_BYTES: u64 = 64 * 1024;

/// Resolves the path of an installed binary, preferring `install_root\service\`
/// for CLI/GUI binaries in the split installer layout with fallback to `install_root\`.
fn resolve_installed_binary(install_root: &Path, name: &str) -> std::path::PathBuf {
    if SERVICE_SUBDIR_BINARIES.contains(&name) {
        let in_service = install_root.join("service").join(name);
        if in_service.exists() {
            return in_service;
        }
    }
    install_root.join(name)
}

/// Checks installed binaries for Mark of the Web (`ZoneId >= 3`) read-only.
#[must_use]
pub fn check_zone_identifiers(install_root: &Path) -> Vec<String> {
    use std::io::Read;

    let mut flagged = Vec::new();
    for name in INSTALLED_BINARIES {
        let mut ads_path = resolve_installed_binary(install_root, name).into_os_string();
        ads_path.push(":Zone.Identifier");
        let Ok(file) = std::fs::File::open(Path::new(&ads_path)) else {
            continue;
        };
        let mut bytes = Vec::new();
        if file
            .take(MAX_ZONE_IDENTIFIER_BYTES)
            .read_to_end(&mut bytes)
            .is_ok()
        {
            let contents = String::from_utf8_lossy(&bytes);
            if let Some(zone_id) = parse_zone_identifier(&contents) {
                if zone_id >= MOTW_ZONE_ID_THRESHOLD {
                    flagged.push((*name).to_owned());
                }
            }
        }
    }
    flagged
}

/// Environment audit results for `DoctorReport`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentCheck {
    /// Problems detected in the installation path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_issues: Vec<PathIssue>,
    /// Installed binary filenames carrying Mark of the Web (`ZoneId >= 3`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub motw_files: Vec<String>,
}

impl EnvironmentCheck {
    /// Returns true if any environment issue was found.
    #[must_use]
    pub fn has_issues(&self) -> bool {
        !self.path_issues.is_empty() || !self.motw_files.is_empty()
    }

    /// Returns the check status for the environment audit.
    #[must_use]
    pub fn status(&self) -> CheckStatus {
        if self.has_issues() {
            CheckStatus::Error
        } else {
            CheckStatus::Ok
        }
    }

    /// Returns a compact human-readable summary without full user paths.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.motw_files.is_empty() {
            parts.push(format!(
                "Zone.Identifier (MotW) detected on: {}",
                self.motw_files.join(", ")
            ));
        }
        for issue in &self.path_issues {
            parts.push(issue.to_string());
        }
        if parts.is_empty() {
            "install path and binary zone markers look clean".to_owned()
        } else {
            parts.join("; ")
        }
    }
}

/// Parsed subset of a Windows Event Log XML document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedXmlEvent {
    /// Numeric EventID from `<System><EventID>`.
    pub event_id: u32,
    /// Raw `SystemTime` attribute from `<TimeCreated SystemTime='...'/>`.
    pub system_time: Option<String>,
    /// Provider `Name` attribute from `<Provider Name='...'/>`.
    pub provider: Option<String>,
    /// Named `<Data Name='...'>value</Data>` entries.
    pub data: BTreeMap<String, String>,
    /// Unnamed `<Data>value</Data>` entries in document order.
    pub unnamed_data: Vec<String>,
}

/// Decodes standard XML predefined entities in a single left-to-right pass.
#[must_use]
pub fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(stripped) = after.strip_prefix("amp;") {
            out.push('&');
            rest = stripped;
        } else if let Some(stripped) = after.strip_prefix("lt;") {
            out.push('<');
            rest = stripped;
        } else if let Some(stripped) = after.strip_prefix("gt;") {
            out.push('>');
            rest = stripped;
        } else if let Some(stripped) = after.strip_prefix("quot;") {
            out.push('"');
            rest = stripped;
        } else if let Some(stripped) = after.strip_prefix("apos;") {
            out.push('\'');
            rest = stripped;
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Extracts `<EventID>`, `SystemTime`, `Provider Name`, and `<EventData>` from
/// a Windows Event Log XML record without external XML dependencies.
#[must_use]
pub fn parse_event_xml(xml: &str) -> Option<ParsedXmlEvent> {
    let event_id_raw = extract_tag_text(xml, "EventID")?;
    let event_id = event_id_raw.trim().parse::<u32>().ok()?;
    let system_time = extract_tag_attr(xml, "TimeCreated", "SystemTime").map(decode_xml_entities);
    let provider = extract_tag_attr(xml, "Provider", "Name").map(decode_xml_entities);
    let (data, unnamed_data) = extract_event_data(xml);
    Some(ParsedXmlEvent {
        event_id,
        system_time,
        provider,
        data,
        unnamed_data,
    })
}

fn extract_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let mut search = xml;
    while let Some(pos) = search.find(&needle) {
        let after_name = &search[pos + needle.len()..];
        let boundary = after_name.chars().next()?;
        if !matches!(boundary, '>' | ' ' | '\t' | '\r' | '\n') {
            search = after_name;
            continue;
        }
        let open_end = after_name.find('>')?;
        if open_end > 0 && after_name.as_bytes()[open_end - 1] == b'/' {
            return None;
        }
        let content_start = &after_name[open_end + 1..];
        let close = format!("</{tag}>");
        let close_pos = content_start.find(&close)?;
        return Some(&content_start[..close_pos]);
    }
    None
}

fn extract_tag_attr<'a>(xml: &'a str, tag: &str, attr: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let mut search = xml;
    while let Some(pos) = search.find(&needle) {
        let after_name = &search[pos + needle.len()..];
        let boundary = after_name.chars().next()?;
        if !matches!(boundary, '>' | ' ' | '\t' | '\r' | '\n' | '/') {
            search = after_name;
            continue;
        }
        let tag_end = after_name.find('>')?;
        let attrs = &after_name[..tag_end];
        if let Some(value) = extract_attr_value(attrs, attr) {
            return Some(value);
        }
        search = &after_name[tag_end + 1..];
    }
    None
}

fn extract_attr_value<'a>(attrs: &'a str, attr: &str) -> Option<&'a str> {
    let mut rest = attrs;
    while let Some(pos) = rest.find(attr) {
        let before_ok = pos == 0 || rest.as_bytes()[pos - 1].is_ascii_whitespace();
        let after = &rest[pos + attr.len()..];
        let after_ok = after
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'=');
        if !before_ok || !after_ok {
            rest = after;
            continue;
        }
        let Some(after_eq) = after.trim_start().strip_prefix('=') else {
            rest = after;
            continue;
        };
        let after_eq = after_eq.trim_start();
        let Some(quote) = after_eq.chars().next() else {
            rest = after;
            continue;
        };
        if quote != '\'' && quote != '"' {
            rest = after;
            continue;
        }
        let value_start = &after_eq[quote.len_utf8()..];
        let Some(end) = value_start.find(quote) else {
            rest = after;
            continue;
        };
        return Some(&value_start[..end]);
    }
    None
}

fn extract_event_data(xml: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut named = BTreeMap::new();
    let mut unnamed = Vec::new();
    let Some(start) = xml.find("<EventData") else {
        return (named, unnamed);
    };
    let after_open = &xml[start..];
    let Some(open_end) = after_open.find('>') else {
        return (named, unnamed);
    };
    if open_end > 0 && after_open.as_bytes()[open_end - 1] == b'/' {
        return (named, unnamed);
    }
    let body_start = &after_open[open_end + 1..];
    let Some(end) = body_start.find("</EventData>") else {
        return (named, unnamed);
    };
    let mut cursor = &body_start[..end];
    while let Some(pos) = cursor.find("<Data") {
        let after_data = &cursor[pos + 5..];
        let Some(boundary) = after_data.chars().next() else {
            break;
        };
        if !matches!(boundary, '>' | ' ' | '\t' | '\r' | '\n' | '/') {
            cursor = after_data;
            continue;
        }
        let Some(tag_end) = after_data.find('>') else {
            break;
        };
        let attrs = &after_data[..tag_end];
        let name = extract_attr_value(attrs, "Name").map(decode_xml_entities);
        let value = if attrs.trim_end().ends_with('/') {
            cursor = &after_data[tag_end + 1..];
            String::new()
        } else {
            let content_start = &after_data[tag_end + 1..];
            let Some(close_pos) = content_start.find("</Data>") else {
                break;
            };
            let decoded = decode_xml_entities(&content_start[..close_pos]);
            cursor = &content_start[close_pos + 7..];
            decoded
        };
        if let Some(key) = name {
            named.insert(key, value);
        } else {
            unnamed.push(value);
        }
    }
    (named, unnamed)
}

/// Filtered Service Control Manager event record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScmEventRecord {
    /// SCM EventID (`7000`, `7009`, `7024`, `7031`, or `7034`).
    pub event_id: u32,
    /// Event timestamp from `TimeCreated/@SystemTime`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_time: Option<String>,
    /// Service name from `param1`.
    pub service_name: String,
    /// Raw code string from `param2`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_code: Option<String>,
    /// Decoded error code when `param2` maps to a known Win32/NTSTATUS constant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_error: Option<DecodedError>,
}

/// Filters SCM XML records for `service_name` (exact case-insensitive match)
/// and EventID in `{7000, 7009, 7024, 7031, 7034}`.
///
/// Windows SCM places the service name in `param2` for EventID `7009`
/// (with the timeout in `param1`), and in `param1` for `{7000, 7024, 7031,
/// 7034}`. Only `7000` and `7024` carry a Win32/NTSTATUS error code in
/// `param2`; `7009` carries a timeout and `7031`/`7034` carry a crash count.
#[must_use]
pub fn parse_scm_events(xml_records: &[String], service_name: &str) -> Vec<ScmEventRecord> {
    let mut records = Vec::new();
    for xml in xml_records {
        let Some(event) = parse_event_xml(xml) else {
            continue;
        };
        if !SCM_EVENT_IDS.contains(&event.event_id) {
            continue;
        }
        let (name_key, code_key, decode_code) = match event.event_id {
            7009 => ("param2", "param1", false),
            7000 | 7024 => ("param1", "param2", true),
            _ => ("param1", "param2", false),
        };
        let Some(svc_param) = event.data.get(name_key) else {
            continue;
        };
        if !svc_param.trim().eq_ignore_ascii_case(service_name) {
            continue;
        }
        let raw_code = event.data.get(code_key).map(|v| v.trim().to_owned());
        let decoded_error = if decode_code {
            raw_code.as_deref().and_then(decode_error_code_str)
        } else {
            None
        };
        records.push(ScmEventRecord {
            event_id: event.event_id,
            system_time: event.system_time,
            service_name: svc_param.trim().to_owned(),
            raw_code,
            decoded_error,
        });
    }
    records
}

/// Filtered Windows Defender Operational event record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderEventRecord {
    /// Defender EventID (`1116` or `1117`).
    pub event_id: u32,
    /// Event timestamp from `TimeCreated/@SystemTime`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_time: Option<String>,
    /// Threat name reported by Defender, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_name: Option<String>,
    /// Matched path field reported by Defender, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_path: Option<String>,
}

/// Filters Defender XML records for EventID in `{1116, 1117}` whose event data
/// references a path inside `install_root` (case-insensitive).
#[must_use]
pub fn parse_defender_events(
    xml_records: &[String],
    install_root: &Path,
) -> Vec<DefenderEventRecord> {
    let root_norm = normalize_win_path(&install_root.to_string_lossy());
    if root_norm.is_empty() {
        return Vec::new();
    }
    let mut records = Vec::new();
    for xml in xml_records {
        let Some(event) = parse_event_xml(xml) else {
            continue;
        };
        if !DEFENDER_EVENT_IDS.contains(&event.event_id) {
            continue;
        }
        let matched_path = event
            .data
            .values()
            .chain(event.unnamed_data.iter())
            .find(|value| path_value_matches_root(value, &root_norm))
            .cloned();
        if let Some(matched) = matched_path {
            let threat_name = event.data.get("Threat Name").cloned();
            records.push(DefenderEventRecord {
                event_id: event.event_id,
                system_time: event.system_time,
                threat_name,
                matched_path: Some(matched),
            });
        }
    }
    records
}

fn normalize_win_path(raw: &str) -> String {
    raw.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_trivial_root(root_norm: &str) -> bool {
    root_norm.is_empty()
        || root_norm == "."
        || root_norm == ".."
        || (root_norm.len() == 2 && root_norm.ends_with(':'))
}

fn path_value_matches_root(value: &str, root_norm: &str) -> bool {
    if is_trivial_root(root_norm) {
        return false;
    }
    let normalized = value.replace('/', "\\").to_ascii_lowercase();
    let mut start = 0;
    while let Some(offset) = normalized[start..].find(root_norm) {
        let idx = start + offset;
        let end = idx + root_norm.len();
        let prev = normalized[..idx].chars().next_back();
        let prev_ok = matches!(
            prev,
            None | Some('\\' | ':' | '_' | ' ' | '\t' | '\r' | '\n' | '"' | '\'' | '(' | ';')
        );
        let next = normalized[end..].chars().next();
        let next_ok = matches!(
            next,
            None | Some('\\' | ';' | ')' | '"' | '\'' | ' ' | '\t' | '\r' | '\n')
        );
        if prev_ok && next_ok {
            return true;
        }
        let step = normalized[idx..].chars().next().map_or(1, char::len_utf8);
        start = idx + step;
    }
    false
}

/// Read-only Event Log summary attached to `DoctorReport`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLogReport {
    /// True if at least one channel could be queried.
    pub available: bool,
    /// Filtered SCM failure/crash events for `AdaptiveDPI`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scm_events: Vec<ScmEventRecord>,
    /// Filtered Defender 1116/1117 events referencing the install root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defender_events: Vec<DefenderEventRecord>,
    /// Optional non-fatal note (for example, access denied on non-admin read).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl EventLogReport {
    /// Returns the check status for Event Log findings.
    ///
    /// Unavailable Event Log on non-admin read stays [`CheckStatus::Ok`] so it
    /// never turns a healthy machine into `Degraded` or `Failed`.
    #[must_use]
    pub fn status(&self) -> CheckStatus {
        if !self.defender_events.is_empty() {
            CheckStatus::Error
        } else if !self.scm_events.is_empty() {
            CheckStatus::Warning
        } else {
            CheckStatus::Ok
        }
    }

    /// Returns a compact human-readable summary.
    #[must_use]
    pub fn summary(&self) -> String {
        if !self.defender_events.is_empty() {
            let ids: Vec<String> = self
                .defender_events
                .iter()
                .map(|event| event.event_id.to_string())
                .collect();
            return format!(
                "Windows Defender events referencing install root: {}",
                ids.join(", ")
            );
        }
        if !self.scm_events.is_empty() {
            let ids: Vec<String> = self
                .scm_events
                .iter()
                .map(|event| event.event_id.to_string())
                .collect();
            return format!("SCM events for service: {}", ids.join(", "));
        }
        if let Some(note) = &self.note {
            return note.clone();
        }
        "no matching SCM or Defender events".to_owned()
    }
}

/// Queries the Windows Event Log read-only for SCM and Defender events.
///
/// On non-Windows targets or when `wevtapi.dll` is unavailable / access denied,
/// returns an `EventLogReport` with `available: false` and no error status.
#[must_use]
pub fn query_event_log(service_name: &str, install_root: &Path) -> EventLogReport {
    #[cfg(windows)]
    {
        windows_eventlog::query(service_name, install_root)
    }
    #[cfg(not(windows))]
    {
        let _ = (service_name, install_root);
        EventLogReport {
            available: false,
            scm_events: Vec::new(),
            defender_events: Vec::new(),
            note: Some("Windows Event Log is not available on this platform".to_owned()),
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_eventlog {
    use std::path::Path;
    use std::ptr;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    use super::{parse_defender_events, parse_scm_events, EventLogReport, MAX_EVENT_LOG_RECORDS};

    const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
    const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
    const EVT_RENDER_EVENT_XML: u32 = 1;
    const ERROR_NO_MORE_ITEMS: u32 = 259;
    const MAX_RENDER_BYTES: usize = 256 * 1024;

    /// Lookback window for SCM failure events (5 minutes) so stale history
    /// never masks live service state.
    const SCM_XPATH: &str =
        "*[System[Provider[@Name='Service Control Manager'] and (EventID=7000 or EventID=7009 or EventID=7024 or EventID=7031 or EventID=7034) and TimeCreated[timediff(@SystemTime) <= 300000]]]";
    const DEFENDER_XPATH: &str =
        "*[System[(EventID=1116 or EventID=1117) and TimeCreated[timediff(@SystemTime) <= 60000]]]";

    type EvtQueryFn = unsafe extern "system" fn(
        session: isize,
        path: *const u16,
        query: *const u16,
        flags: u32,
    ) -> isize;
    type EvtNextFn = unsafe extern "system" fn(
        result_set: isize,
        events_size: u32,
        events: *mut isize,
        timeout: u32,
        flags: u32,
        returned: *mut u32,
    ) -> i32;
    type EvtRenderFn = unsafe extern "system" fn(
        context: isize,
        fragment: isize,
        flags: u32,
        buffer_size: u32,
        buffer: *mut u16,
        buffer_used: *mut u32,
        property_count: *mut u32,
    ) -> i32;
    type EvtCloseFn = unsafe extern "system" fn(object: isize) -> i32;

    #[derive(Clone, Copy)]
    struct WevtApi {
        evt_query: EvtQueryFn,
        evt_next: EvtNextFn,
        evt_render: EvtRenderFn,
        evt_close: EvtCloseFn,
    }

    struct EvtHandle {
        raw: isize,
        close: EvtCloseFn,
    }

    impl EvtHandle {
        fn new(raw: isize, close: EvtCloseFn) -> Option<Self> {
            (raw != 0).then_some(Self { raw, close })
        }
    }

    impl Drop for EvtHandle {
        fn drop(&mut self) {
            if self.raw != 0 {
                // SAFETY: `self.raw` was returned by `EvtQuery`/`EvtNext` and
                // is closed once on drop.
                unsafe {
                    (self.close)(self.raw);
                }
            }
        }
    }

    fn load_wevtapi() -> Option<WevtApi> {
        static API: OnceLock<Option<WevtApi>> = OnceLock::new();
        *API.get_or_init(|| {
            let name = wide("wevtapi.dll");
            // SAFETY: `name` is NUL-terminated and `LOAD_LIBRARY_SEARCH_SYSTEM32`
            // restricts loading strictly to System32 to prevent DLL hijacking.
            let module = unsafe {
                LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if module.is_null() {
                return None;
            }
            // SAFETY: `module` is valid and export names are NUL-terminated ASCII.
            let q = unsafe { GetProcAddress(module, c"EvtQuery".as_ptr().cast()) };
            let n = unsafe { GetProcAddress(module, c"EvtNext".as_ptr().cast()) };
            let r = unsafe { GetProcAddress(module, c"EvtRender".as_ptr().cast()) };
            let c = unsafe { GetProcAddress(module, c"EvtClose".as_ptr().cast()) };
            let (Some(q), Some(n), Some(r), Some(c)) = (q, n, r, c) else {
                // SAFETY: `module` was returned by `LoadLibraryExW` and is not retained.
                unsafe {
                    FreeLibrary(module);
                }
                return None;
            };
            // SAFETY: Signatures match the documented Win32 `wevtapi.dll` exports
            // and `module` remains loaded for the lifetime of the process.
            unsafe {
                Some(WevtApi {
                    evt_query: std::mem::transmute::<unsafe extern "system" fn() -> isize, EvtQueryFn>(q),
                    evt_next: std::mem::transmute::<unsafe extern "system" fn() -> isize, EvtNextFn>(n),
                    evt_render: std::mem::transmute::<unsafe extern "system" fn() -> isize, EvtRenderFn>(r),
                    evt_close: std::mem::transmute::<unsafe extern "system" fn() -> isize, EvtCloseFn>(c),
                })
            }
        })
    }

    pub(super) fn query(service_name: &str, install_root: &Path) -> EventLogReport {
        let Some(api) = load_wevtapi() else {
            return EventLogReport {
                available: false,
                scm_events: Vec::new(),
                defender_events: Vec::new(),
                note: Some("wevtapi.dll unavailable".to_owned()),
            };
        };

        let mut any_ok = false;
        let scm_xml = query_channel_xml(api, "System", SCM_XPATH);
        let scm_events = match scm_xml {
            Ok(records) => {
                any_ok = true;
                parse_scm_events(&records, service_name)
            }
            Err(_) => Vec::new(),
        };
        let defender_xml = query_channel_xml(
            api,
            "Microsoft-Windows-Windows Defender/Operational",
            DEFENDER_XPATH,
        );
        let defender_events = match defender_xml {
            Ok(records) => {
                any_ok = true;
                parse_defender_events(&records, install_root)
            }
            Err(_) => Vec::new(),
        };
        let note = (!any_ok).then(|| "event log unavailable or access denied".to_owned());
        EventLogReport {
            available: any_ok,
            scm_events,
            defender_events,
            note,
        }
    }

    fn query_channel_xml(api: WevtApi, channel: &str, xpath: &str) -> Result<Vec<String>, u32> {
        let channel_w = wide(channel);
        let xpath_w = wide(xpath);
        // SAFETY: strings are NUL-terminated and live through the call.
        let raw_query = unsafe {
            (api.evt_query)(
                0,
                channel_w.as_ptr(),
                xpath_w.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
            )
        };
        let Some(query_handle) = EvtHandle::new(raw_query, api.evt_close) else {
            // SAFETY: `GetLastError` is valid immediately after a failed Win32 call.
            return Err(unsafe { GetLastError() });
        };

        let mut handles = [0_isize; MAX_EVENT_LOG_RECORDS];
        let mut returned = 0_u32;
        // SAFETY: `handles` has capacity `MAX_EVENT_LOG_RECORDS` and `returned` is writable.
        let ok = unsafe {
            (api.evt_next)(
                query_handle.raw,
                MAX_EVENT_LOG_RECORDS as u32,
                handles.as_mut_ptr(),
                0,
                0,
                &mut returned,
            )
        };
        if ok == 0 && returned == 0 {
            // SAFETY: `GetLastError` is valid immediately after `EvtNext`.
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS {
                return Ok(Vec::new());
            }
            return Err(err);
        }
        let count = (returned as usize).min(MAX_EVENT_LOG_RECORDS);
        let mut xml_records = Vec::with_capacity(count);
        for &raw_event in &handles[..count] {
            let Some(event_handle) = EvtHandle::new(raw_event, api.evt_close) else {
                continue;
            };
            if let Some(xml) = render_event_xml(api, event_handle.raw) {
                xml_records.push(xml);
            }
        }
        Ok(xml_records)
    }

    fn render_event_xml(api: WevtApi, event: isize) -> Option<String> {
        let mut used = 0_u32;
        let mut prop_count = 0_u32;
        // SAFETY: passing null buffer with size 0 queries required byte length.
        let _ = unsafe {
            (api.evt_render)(
                0,
                event,
                EVT_RENDER_EVENT_XML,
                0,
                ptr::null_mut(),
                &mut used,
                &mut prop_count,
            )
        };
        // SAFETY: `GetLastError` is valid immediately after `EvtRender`.
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER || used == 0 || (used as usize) > MAX_RENDER_BYTES {
            return None;
        }
        let units = (used as usize).div_ceil(2);
        let mut buffer = vec![0_u16; units];
        // SAFETY: `buffer` holds at least `used` bytes.
        let ok = unsafe {
            (api.evt_render)(
                0,
                event,
                EVT_RENDER_EVENT_XML,
                (buffer.len() * 2) as u32,
                buffer.as_mut_ptr(),
                &mut used,
                &mut prop_count,
            )
        };
        if ok == 0 {
            return None;
        }
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        Some(String::from_utf16_lossy(&buffer[..end]))
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn xml_entity_decoding_is_single_pass() {
        assert_eq!(
            decode_xml_entities("a &amp; b &lt;c&gt; &quot;d&quot; &apos;e&apos;"),
            "a & b <c> \"d\" 'e'"
        );
        // Must not double-decode &amp;lt; into <.
        assert_eq!(decode_xml_entities("&amp;lt;"), "&lt;");
    }

    #[test]
    fn parse_event_xml_handles_valid_and_malformed_inputs() {
        let xml = r#"<Event><System><Provider Name='Service Control Manager'/><EventID Qualifiers='16384'>7000</EventID><TimeCreated SystemTime='2026-12-27T01:02:03.000Z'/></System><EventData><Data Name='param1'>AdaptiveDPI</Data><Data Name='param2'>%%1058</Data><Data Name='note'>A &amp; B</Data></EventData></Event>"#;
        let parsed = parse_event_xml(xml).expect("valid XML must parse");
        assert_eq!(parsed.event_id, 7000);
        assert_eq!(
            parsed.system_time.as_deref(),
            Some("2026-12-27T01:02:03.000Z")
        );
        assert_eq!(parsed.provider.as_deref(), Some("Service Control Manager"));
        assert_eq!(
            parsed.data.get("param1").map(String::as_str),
            Some("AdaptiveDPI")
        );
        assert_eq!(
            parsed.data.get("param2").map(String::as_str),
            Some("%%1058")
        );
        assert_eq!(parsed.data.get("note").map(String::as_str), Some("A & B"));

        assert_eq!(parse_event_xml(""), None);
        assert_eq!(parse_event_xml("<Event><System></System></Event>"), None);
        assert_eq!(parse_event_xml("<Event><EventID>not-a-num</EventID>"), None);
    }

    #[test]
    fn parse_scm_events_filters_service_name_and_event_ids() {
        let make = |id: u32, p1: &str, p2: &str| {
            format!(
                r#"<Event><System><Provider Name='Service Control Manager'/><EventID>{id}</EventID><TimeCreated SystemTime='2026-12-27T00:00:00Z'/></System><EventData><Data Name='param1'>{p1}</Data><Data Name='param2'>{p2}</Data></EventData></Event>"#
            )
        };
        let records = vec![
            make(7000, "AdaptiveDPI", "1058"),
            // Real Windows SCM EventID 7009 puts timeout ms in param1 and service name in param2.
            make(7009, "30000", "adaptivedpi"),
            make(7024, "AdaptiveDPI", "1072"),
            // 7031/7034 carry crash counts in param2, not Win32/NTSTATUS error codes.
            make(7031, "AdaptiveDPI", "1"),
            make(7034, "AdaptiveDPI", "1058"),
            make(7000, "OtherService", "1058"),
            make(7036, "AdaptiveDPI", "running"),
        ];
        let parsed = parse_scm_events(&records, "AdaptiveDPI");
        assert_eq!(parsed.len(), 5);
        assert_eq!(parsed[0].event_id, 7000);
        assert_eq!(
            parsed[0].decoded_error.map(|e| e.name),
            Some("ERROR_SERVICE_DISABLED")
        );
        assert_eq!(parsed[1].event_id, 7009);
        assert_eq!(parsed[1].service_name, "adaptivedpi");
        assert_eq!(parsed[1].raw_code.as_deref(), Some("30000"));
        assert_eq!(parsed[1].decoded_error, None);
        assert_eq!(parsed[2].event_id, 7024);
        assert_eq!(
            parsed[2].decoded_error.map(|e| e.name),
            Some("ERROR_SERVICE_MARKED_FOR_DELETE")
        );
        assert_eq!(parsed[3].event_id, 7031);
        assert_eq!(parsed[3].decoded_error, None);
        assert_eq!(parsed[4].event_id, 7034);
        assert_eq!(parsed[4].decoded_error, None);
    }

    #[test]
    fn parse_defender_events_matches_install_root_case_insensitively() {
        let root = PathBuf::from(r"C:\Program Files\AdaptiveDPI");
        let records = vec![
            r#"<Event><System><EventID>1116</EventID><TimeCreated SystemTime='2026-12-27T00:00:00Z'/></System><EventData><Data Name='Threat Name'>Trojan:Win32/Test</Data><Data Name='Path'>file:_c:\program files\adaptivedpi\WinDivert64.sys</Data></EventData></Event>"#.to_owned(),
            r#"<Event><System><EventID>1117</EventID></System><EventData><Data Name='Path'>C:\PROGRAM FILES\ADAPTIVEDPI\adpi-service.exe</Data></EventData></Event>"#.to_owned(),
            // Sibling directory must not match.
            r#"<Event><System><EventID>1116</EventID></System><EventData><Data Name='Path'>C:\Program Files\AdaptiveDPI2\other.exe</Data></EventData></Event>"#.to_owned(),
            // Unrelated event ID must not match.
            r#"<Event><System><EventID>1000</EventID></System><EventData><Data Name='Path'>C:\Program Files\AdaptiveDPI\adpi-service.exe</Data></EventData></Event>"#.to_owned(),
        ];
        let parsed = parse_defender_events(&records, &root);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].event_id, 1116);
        assert_eq!(parsed[0].threat_name.as_deref(), Some("Trojan:Win32/Test"));
        assert_eq!(parsed[1].event_id, 1117);

        // Leading-boundary and non-ASCII safety tests.
        let short_root = PathBuf::from(r"AdaptiveDPI");
        assert!(parse_defender_events(
            &[r#"<Event><System><EventID>1116</EventID></System><EventData><Data Name='Path'>C:\MyAdaptiveDPI\other.exe</Data></EventData></Event>"#.to_owned()],
            &short_root,
        )
        .is_empty());
        assert!(parse_defender_events(
            &[r#"<Event><System><EventID>1116</EventID></System><EventData><Data Name='Path'>бAdaptiveDPI\other.exe</Data></EventData></Event>"#.to_owned()],
            &short_root,
        )
        .is_empty());
        assert!(parse_defender_events(
            &[r#"<Event><System><EventID>1116</EventID></System><EventData><Data Name='Path'>C:\AdaptiveDPI\a.exe</Data></EventData></Event>"#.to_owned()],
            Path::new("."),
        )
        .is_empty());
    }

    #[test]
    fn audit_install_path_detects_all_hazards_and_accepts_clean_path() {
        assert!(audit_install_path(Path::new(r"C:\Program Files\AdaptiveDPI")).is_empty());

        let long = format!(r"C:\{}", "a".repeat(245));
        let long_issues = audit_install_path(Path::new(&long));
        assert!(matches!(
            long_issues.as_slice(),
            [PathIssue::TooLong { .. }]
        ));

        let non_ascii = audit_install_path(Path::new(r"C:\Программы\AdaptiveDPI"));
        assert!(non_ascii.contains(&PathIssue::NonAscii));

        let onedrive = audit_install_path(Path::new(r"C:\Users\Alex\OneDrive\AdaptiveDPI"));
        assert!(onedrive.contains(&PathIssue::OneDrive));

        let unc = audit_install_path(Path::new(r"\\server\share\AdaptiveDPI"));
        assert!(unc.contains(&PathIssue::UncPath));

        let unc_ext = audit_install_path(Path::new(r"\\?\UNC\server\share\AdaptiveDPI"));
        assert!(unc_ext.contains(&PathIssue::UncPath));
    }

    #[test]
    fn parse_zone_identifier_extracts_zone_id() {
        assert_eq!(
            parse_zone_identifier("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com\r\n"),
            Some(3)
        );
        assert_eq!(parse_zone_identifier("zoneid = 4"), Some(4));
        assert_eq!(parse_zone_identifier("[ZoneTransfer]\nNoZone=1\n"), None);
    }

    #[test]
    fn decode_error_code_covers_all_required_codes() {
        let expected = [
            (1058, "ERROR_SERVICE_DISABLED"),
            (1072, "ERROR_SERVICE_MARKED_FOR_DELETE"),
            (0xC000_0135, "STATUS_DLL_NOT_FOUND"),
            (0xC000_0142, "STATUS_DLL_INIT_FAILED"),
            (0xC000_0005, "STATUS_ACCESS_VIOLATION"),
            (0xC000_00FD, "STATUS_STACK_OVERFLOW"),
        ];
        for (code, name) in expected {
            let decoded = decode_error_code(code).expect("code must decode");
            assert_eq!(decoded.name, name);
        }
        assert_eq!(parse_error_code("%%1058"), Some(1058));
        assert_eq!(parse_error_code("0xC0000135"), Some(0xC000_0135));
        assert_eq!(parse_error_code("3221225781"), Some(0xC000_0135));
        assert_eq!(decode_error_code(42), None);
    }

    #[test]
    fn unavailable_event_log_stays_ok() {
        let report = EventLogReport {
            available: false,
            scm_events: Vec::new(),
            defender_events: Vec::new(),
            note: Some("event log unavailable or access denied".to_owned()),
        };
        assert_eq!(report.status(), CheckStatus::Ok);
    }

    #[test]
    fn resolve_installed_binary_prefers_service_subdir_with_portable_fallback() {
        let base = std::env::temp_dir().join(format!("adpi-doctor-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // Split layout: cli/gui live under install_root/service, service/driver stay at install_root.
        let split_root = base.join("split");
        let service_dir = split_root.join("service");
        std::fs::create_dir_all(&service_dir).expect("create split dir");
        std::fs::write(service_dir.join("adpi-cli.exe"), b"").expect("write cli in service");
        std::fs::write(service_dir.join("adpi-gui.exe"), b"").expect("write gui in service");

        assert_eq!(
            resolve_installed_binary(&split_root, "adpi-cli.exe"),
            service_dir.join("adpi-cli.exe")
        );
        assert_eq!(
            resolve_installed_binary(&split_root, "adpi-gui.exe"),
            service_dir.join("adpi-gui.exe")
        );
        assert_eq!(
            resolve_installed_binary(&split_root, "adpi-service.exe"),
            split_root.join("adpi-service.exe")
        );
        assert_eq!(
            resolve_installed_binary(&split_root, "WinDivert.dll"),
            split_root.join("WinDivert.dll")
        );
        assert_eq!(
            resolve_installed_binary(&split_root, "WinDivert64.sys"),
            split_root.join("WinDivert64.sys")
        );

        // Portable layout: cli/gui are not in service/, so fallback to install_root.
        let portable_root = base.join("portable");
        std::fs::create_dir_all(&portable_root).expect("create portable dir");
        assert_eq!(
            resolve_installed_binary(&portable_root, "adpi-cli.exe"),
            portable_root.join("adpi-cli.exe")
        );
        assert_eq!(
            resolve_installed_binary(&portable_root, "adpi-gui.exe"),
            portable_root.join("adpi-gui.exe")
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
