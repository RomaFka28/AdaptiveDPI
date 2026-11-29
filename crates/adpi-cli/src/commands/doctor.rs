//! Read-only doctor: сбор отчёта, текстовый/JSON вывод и exit code.
//!
//! Модуль не меняет систему и не обращается к сети: наблюдения приходят из
//! `DoctorProbes`. JSON-отчёт можно передать по IPC и разобрать обратно
//! через [`parse_json`].

use adpi_win::doctor::{DoctorProbes, DoctorReport};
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

/// Разбирает JSON-ответ сервиса на Command::Doctor.
///
/// Контракт потребителя: значение обязано быть сериализованным
/// [`DoctorReport`] с полями service, driver, config, conflicts и fail_open.
/// Форму ответа производит ServiceApp::doctor (владелец — Task 13);
/// CLI не должен принимать другую форму за диагноз.
///
/// # Errors
///
/// Ошибка разбора или несовпадение схемы.
pub fn parse_response(value: &Value) -> Result<DoctorReport, serde_json::Error> {
    serde_json::from_value(value.clone())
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
