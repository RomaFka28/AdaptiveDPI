//! Read-only doctor: сбор отчёта, текстовый/JSON вывод и exit code.
//!
//! Модуль не меняет систему и не обращается к сети: наблюдения приходят из
//! `DoctorProbes`. JSON-отчёт службы разбирается тем же типом
//! [`DoctorReport`] через [`from_ipc_value`], поэтому вердикт и exit code
//! считаются одинаково для локального и IPC-пути.

use adpi_win::doctor::{DoctorProbes, DoctorReport, DoctorVerdict, DNS_FALLBACK_NO_SOURCE};
use serde_json::Value;

use super::ExitCode;

/// Рендерит отчёт в стабильный текстовый формат для оператора.
#[must_use]
pub fn render_text(report: &DoctorReport) -> String {
    let mut text = String::from("AdaptiveDPI doctor\n");
    for (label, status, summary) in [
        ("service", report.service.status(), report.service.summary()),
        ("driver", report.driver.status(), report.driver.summary()),
        ("config", report.config.status(), report.config.summary()),
        (
            "conflicts",
            report.conflicts.status(),
            report.conflicts.summary(),
        ),
        (
            "fail-open",
            report.fail_open.status(),
            report.fail_open.summary(),
        ),
    ] {
        text.push_str(&format!("{label}: {status} ({summary})\n"));
    }
    if let Some(bfe) = report.bfe {
        text.push_str(&format!(
            "bfe: {} ({})\n",
            report.bfe_status(),
            bfe.summary()
        ));
    }
    if let Some(mode) = report.service_start_mode {
        text.push_str(&format!(
            "service start mode: {} ({})\n",
            report.service_start_status(),
            mode.label()
        ));
    }
    let dns_fallback = match report.dns_fallback.as_deref() {
        Some(DNS_FALLBACK_NO_SOURCE) => "no observation source",
        _ => "unknown",
    };
    text.push_str(&format!("dns fallback: {dns_fallback}\n"));
    if let Some(selection) = &report.selection {
        text.push_str(&format!(
            "selection: auto_switch={}\n",
            selection.auto_switch
        ));
        for domain in &selection.domains {
            text.push_str(&format!(
                "  {}: strategy={} last_switch_reason={} switches={}\n",
                domain.domain,
                domain.active_strategy.as_deref().unwrap_or("direct"),
                domain.last_switch_reason.as_deref().unwrap_or("none"),
                domain.switches,
            ));
        }
    }
    if let Some(env) = &report.environment {
        text.push_str(&format!(
            "environment: {} ({})\n",
            env.status(),
            env.summary()
        ));
    }
    if let Some(event_log) = &report.event_log {
        text.push_str(&format!(
            "event-log: {} ({})\n",
            report.event_log_status(),
            event_log.summary()
        ));
    }
    if let Some(ts) = &report.tcp_timestamps {
        text.push_str(&format!(
            "tcp-timestamps: {} ({})\n",
            ts.status(),
            ts.summary()
        ));
        if let Some(hint) = &ts.hint {
            text.push_str(&format!("tcp-timestamps hint: {hint}\n"));
        }
    }
    let verdict = report.verdict();
    let cause = report
        .primary_cause
        .unwrap_or_else(|| report.classify_cause());
    if verdict != DoctorVerdict::Healthy {
        text.push_str(&format!(
            "primary cause: {} ({})\n",
            cause.label(),
            cause.summary()
        ));
        text.push_str("hint: run 'adpi doctor --issue' for a redacted GitHub issue report\n");
    }
    text.push_str(&format!("verdict: {verdict}\n"));
    text
}

/// Redacts Windows/Unix user profile directory names from diagnostic text.
#[must_use]
pub fn redact_user_paths(input: &str) -> String {
    let out = redact_windows_drive_users(input);
    redact_prefix_segment(&out, "/home/", "~")
}

fn redact_windows_drive_users(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let remaining = &input[i..];
        let is_drive_users = bytes.len() - i >= 9
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && matches!(bytes[i + 2], b'\\' | b'/')
            && bytes[i + 3..i + 8].eq_ignore_ascii_case(b"users")
            && matches!(bytes[i + 8], b'\\' | b'/');
        if is_drive_users {
            let after_prefix = &input[i + 9..];
            let seg_end = after_prefix
                .find(['\\', '/', ' ', '\t', '\r', '\n', '"', '\'', ';', ')'])
                .unwrap_or(after_prefix.len());
            if seg_end > 0 {
                out.push_str("%USERPROFILE%");
                i += 9 + seg_end;
                continue;
            }
        }
        let ch = remaining.chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_prefix_segment(input: &str, prefix: &str, replacement: &str) -> String {
    let lower_prefix = prefix.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let lower_rest = rest.to_ascii_lowercase();
        let Some(pos) = lower_rest.find(&lower_prefix) else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..pos]);
        let after_prefix = &rest[pos + prefix.len()..];
        let seg_end = after_prefix
            .find(['\\', '/', ' ', '\t', '\r', '\n', '"', '\'', ';', ')'])
            .unwrap_or(after_prefix.len());
        if seg_end > 0 {
            out.push_str(replacement);
            rest = &after_prefix[seg_end..];
        } else {
            out.push_str(&rest[pos..pos + prefix.len()]);
            rest = after_prefix;
        }
    }
    out
}

/// Renders a compact, redacted Markdown summary safe for GitHub Issues.
///
/// Omits user names/profiles, IPs, raw XML, secrets, and user domain names.
#[must_use]
pub fn render_issue_report(report: &DoctorReport) -> String {
    let cause = report
        .primary_cause
        .unwrap_or_else(|| report.classify_cause());
    let mut md = String::from("## AdaptiveDPI Doctor Report\n\n```text\n");
    md.push_str(&format!("verdict: {}\n", report.verdict()));
    md.push_str(&format!(
        "primary_cause: {} ({})\n",
        cause.label(),
        cause.summary()
    ));
    md.push_str(&format!("service: {}\n", report.service.status()));
    if let Some(mode) = report.service_start_mode {
        md.push_str(&format!(
            "service_start_mode: {} ({})\n",
            report.service_start_status(),
            mode.label()
        ));
    }
    md.push_str(&format!("driver: {}\n", report.driver.status()));
    md.push_str(&format!("config: {}\n", report.config.status()));
    md.push_str(&format!("conflicts: {}\n", report.conflicts.status()));
    if let Some(bfe) = report.bfe {
        md.push_str(&format!(
            "bfe: {} ({})\n",
            report.bfe_status(),
            bfe.summary()
        ));
    }
    md.push_str(&format!("fail_open: {}\n", report.fail_open.status()));
    if let Some(env) = &report.environment {
        if !env.motw_files.is_empty() {
            md.push_str(&format!("motw_files: {}\n", env.motw_files.join(", ")));
        }
        if !env.path_issues.is_empty() {
            let labels: Vec<&str> = env.path_issues.iter().map(|i| i.label()).collect();
            md.push_str(&format!("path_issues: {}\n", labels.join(", ")));
        }
    }
    if let Some(event_log) = &report.event_log {
        md.push_str(&format!("event_log_available: {}\n", event_log.available));
        if !event_log.scm_events.is_empty() {
            let summary: Vec<String> = event_log
                .scm_events
                .iter()
                .map(|event| match event.decoded_error {
                    Some(decoded) => format!("{}({})", event.event_id, decoded.name),
                    None => event.event_id.to_string(),
                })
                .collect();
            md.push_str(&format!("scm_events: {}\n", summary.join(", ")));
        }
        if !event_log.defender_events.is_empty() {
            let ids: Vec<String> = event_log
                .defender_events
                .iter()
                .map(|event| event.event_id.to_string())
                .collect();
            md.push_str(&format!("defender_events: {}\n", ids.join(", ")));
        }
    }
    if let Some(ts) = &report.tcp_timestamps {
        let value = ts
            .registry_value
            .map_or_else(|| "absent".to_owned(), |v| v.to_string());
        md.push_str(&format!(
            "tcp_timestamps: status={} enabled={} readable={} value={} strategies=[{}]\n",
            ts.status(),
            ts.timestamps_enabled,
            ts.readable,
            value,
            ts.active_ts_strategies.join(", ")
        ));
    }
    if let Some(selection) = &report.selection {
        md.push_str(&format!(
            "selection: auto_switch={} tracked_domains={}\n",
            selection.auto_switch,
            selection.domains.len()
        ));
    }
    md.push_str("```\n");
    adpi_model::redact::sanitize_public_report(&redact_user_paths(&md))
}

/// Renders an IPC doctor report as a redacted GitHub Issue Markdown block.
///
/// # Errors
///
/// Returned when `value` does not match the [`DoctorReport`] schema.
pub fn run_ipc_issue(value: Value) -> Result<(ExitCode, String), serde_json::Error> {
    let report = from_ipc_value(value)?;
    Ok((exit_code(&report), render_issue_report(&report)))
}

/// Runs local doctor probes and renders a redacted GitHub Issue Markdown block.
#[must_use]
pub fn run_issue(probes: &dyn DoctorProbes) -> (ExitCode, String) {
    let report = adpi_win::doctor::run(probes);
    (exit_code(&report), render_issue_report(&report))
}

/// Сериализует отчёт в JSON и добавляет итоговый `verdict`.
///
/// # Errors
///
/// Ошибка сериализации serde_json.
pub fn render_json(report: &DoctorReport) -> Result<String, serde_json::Error> {
    let mut value = serde_json::to_value(report)?;
    if let Value::Object(map) = &mut value {
        map.insert("schema_version".to_owned(), Value::from(1_u32));
        map.insert(
            "verdict".to_owned(),
            Value::String(report.verdict().label().to_owned()),
        );
    }
    serde_json::to_string_pretty(&value)
}

/// Разбирает JSON-отчёт, полученный от CLI или сервиса.
///
/// # Errors
///
/// Ошибка разбора или несовпадение схемы.
pub fn parse_json(json: &str) -> Result<DoctorReport, serde_json::Error> {
    serde_json::from_str(json)
}

/// Разбирает успешный результат IPC-команды doctor в отчёт.
///
/// Схема ответа службы и локального отчёта одна и та же: Command::Doctor
/// обязан вернуть ровно сериализованный \`DoctorReport\`. Несовпадение схемы
/// возвращается вызывающему коду как ошибка разбора, а не как пустой отчёт.
///
/// # Errors
///
/// Значение не соответствует схеме [`DoctorReport`].
pub fn from_ipc_value(value: Value) -> Result<DoctorReport, serde_json::Error> {
    serde_json::from_value(value)
}

/// Разбирает JSON-ответ сервиса на Command::Doctor.
///
/// # Errors
///
/// Значение не соответствует схеме [`DoctorReport`].
pub fn parse_response(value: &Value) -> Result<DoctorReport, serde_json::Error> {
    from_ipc_value(value.clone())
}

/// Возвращает true, если вывод является отчётом doctor.
///
/// Это позволяет CLI печатать отчёт в stdout при любом вердикте и оставлять
/// в stderr только ошибки транспорта и схемы.
#[must_use]
pub fn is_report_output(text: &str, json: bool) -> bool {
    if json {
        serde_json::from_str::<DoctorReport>(text).is_ok()
    } else {
        text.starts_with("AdaptiveDPI doctor")
    }
}

/// Рендерит отчёт, полученный от службы по IPC, и вычисляет exit code.
///
/// # Errors
///
/// Ответ службы не соответствует схеме [`DoctorReport`].
pub fn run_ipc(value: Value, json: bool) -> Result<(ExitCode, String), serde_json::Error> {
    let report = from_ipc_value(value)?;
    let code = exit_code(&report);
    let output = if json {
        render_json(&report)?
    } else {
        render_text(&report)
    };
    Ok((code, output))
}

/// Возвращает exit code: 0 только для полностью здоровой системы, иначе 1.
#[must_use]
pub fn exit_code(report: &DoctorReport) -> ExitCode {
    if report.is_healthy() {
        ExitCode::Ok
    } else {
        ExitCode::Runtime
    }
}

/// Запускает doctor через переданные пробы и рендерит результат.
///
/// # Errors
///
/// Ошибка JSON-сериализации при `json = true`.
pub fn run(probes: &dyn DoctorProbes, json: bool) -> Result<(ExitCode, String), serde_json::Error> {
    let report = adpi_win::doctor::run(probes);
    let code = exit_code(&report);
    let output = if json {
        render_json(&report)?
    } else {
        render_text(&report)
    };
    Ok((code, output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use adpi_win::doctor::{
        ConfigCheck, ConflictReport, DriverCheck, EventLogReport, FailOpenCheck, ScmEventRecord,
        ServiceCheck,
    };

    #[test]
    fn render_text_reports_event_log_ok_when_running_with_only_scm_events() {
        let report = DoctorReport {
            dns_fallback: None,
            service: ServiceCheck::Running,
            service_start_mode: None,
            driver: DriverCheck::Ready { major: 2, minor: 2 },
            config: ConfigCheck::Valid,
            conflicts: ConflictReport::checked(),
            bfe: Some(ServiceCheck::Running),
            fail_open: FailOpenCheck::Ready {
                queue_capacity: 1024,
            },
            selection: None,
            environment: None,
            event_log: Some(EventLogReport {
                available: true,
                scm_events: vec![ScmEventRecord {
                    event_id: 7031,
                    system_time: None,
                    service_name: "AdaptiveDPI".to_owned(),
                    raw_code: Some("1".to_owned()),
                    decoded_error: None,
                }],
                defender_events: Vec::new(),
                note: None,
            }),
            tcp_timestamps: None,
            primary_cause: None,
        };

        assert_eq!(report.verdict(), DoctorVerdict::Healthy);
        let text = render_text(&report);
        assert!(text.contains("verdict: healthy"), "{text}");
        assert!(text.contains("event-log: ok ("), "{text}");
    }

    #[test]
    fn issue_report_redacts_secrets_paths_and_domains_and_json_has_schema_version() {
        use adpi_win::doctor::EnvironmentCheck;

        let report = DoctorReport {
            dns_fallback: None,
            service: ServiceCheck::Running,
            service_start_mode: None,
            driver: DriverCheck::Ready { major: 2, minor: 2 },
            config: ConfigCheck::Valid,
            conflicts: ConflictReport::checked(),
            bfe: Some(ServiceCheck::Running),
            fail_open: FailOpenCheck::Ready {
                queue_capacity: 1024,
            },
            selection: None,
            environment: Some(EnvironmentCheck {
                motw_files: vec![
                    r"C:\Users\Имя\Downloads\secret_token=abc123 youtube.com 203.0.113.10"
                        .to_owned(),
                ],
                path_issues: Vec::new(),
            }),
            event_log: None,
            tcp_timestamps: None,
            primary_cause: None,
        };

        let issue = render_issue_report(&report);
        for leak in ["Имя", "abc123", "youtube.com", "203.0.113.10"] {
            assert!(!issue.contains(leak), "leaked `{leak}` in:\n{issue}");
        }
        assert!(issue.contains("<DOMAIN-1>"), "{issue}");
        assert!(issue.contains("<IP-1>"), "{issue}");
        assert!(issue.contains("[REDACTED]"), "{issue}");

        let json_str = render_json(&report).expect("render json");
        let parsed: Value = serde_json::from_str(&json_str).expect("valid json");
        assert_eq!(parsed["schema_version"], 1);
    }
}
