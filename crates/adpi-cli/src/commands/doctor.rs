//! Read-only doctor: сбор отчёта, текстовый/JSON вывод и exit code.
//!
//! Модуль не меняет систему и не обращается к сети: наблюдения приходят из
//! `DoctorProbes`. JSON-отчёт службы разбирается тем же типом
//! [`DoctorReport`] через [`from_ipc_value`], поэтому вердикт и exit code
//! считаются одинаково для локального и IPC-пути.

use adpi_win::doctor::{DoctorProbes, DoctorReport, DNS_FALLBACK_NO_SOURCE};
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
    text.push_str(&format!("verdict: {}\n", report.verdict()));
    text
}

/// Сериализует отчёт в JSON и добавляет итоговый `verdict`.
///
/// # Errors
///
/// Ошибка сериализации serde_json.
pub fn render_json(report: &DoctorReport) -> Result<String, serde_json::Error> {
    let mut value = serde_json::to_value(report)?;
    if let Value::Object(map) = &mut value {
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
