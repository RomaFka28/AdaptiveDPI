use serde_json::{json, Value};

use super::apply::{check_apply_blocked_reason, has_applicable_winners, ApplySummary};
use super::probe::{
    classify_paired_outcome, CalibrationCompleteness, ControlCheck, PairedOutcome, Stage2Verdict,
    TargetCalibration,
};
use super::{CalibrateService, OutputFormat};

const CALIBRATE_SCHEMA_VERSION: u32 = 1;

/// Полный отчёт калибровки.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CalibrationReport {
    pub(crate) control: ControlCheck,
    pub(crate) enabled_strategies: Vec<String>,
    pub(crate) targets: Vec<TargetCalibration>,
    pub(crate) apply: ApplySummary,
}

/// Формирует краткую честную сводку (tally) по всем целям калибровки.
#[must_use]
pub(crate) fn describe_tally(targets: &[TargetCalibration]) -> String {
    if targets.is_empty() {
        return "цели не проверялись".to_owned();
    }
    let mut full = 0_usize;
    let mut direct = 0_usize;
    let mut partial = 0_usize;
    let mut failed = 0_usize;
    let mut details = Vec::new();

    for target in targets {
        let label = match target.service {
            Some(svc) => svc.label_ru(),
            None => target.resolution.domain.as_str(),
        };
        match target.completeness {
            CalibrationCompleteness::Full => full += 1,
            CalibrationCompleteness::Direct => direct += 1,
            CalibrationCompleteness::Partial => {
                partial += 1;
                let failed_probes: Vec<&str> = target
                    .deep_probes
                    .iter()
                    .filter(|p| !p.ok)
                    .map(|p| p.name)
                    .collect();
                if failed_probes.is_empty() {
                    details.push(format!("{label}: частичная"));
                } else {
                    details.push(format!(
                        "{label}: частичная (не пройдены: {})",
                        failed_probes.join(", ")
                    ));
                }
            }
            CalibrationCompleteness::Failed => {
                failed += 1;
                details.push(format!("{label}: ошибка ({})", target.note));
            }
        }
    }

    let summary = format!(
        "пройдено={full}, напрямую={direct}, частично={partial}, ошибок={failed} из {}",
        targets.len()
    );
    if details.is_empty() {
        summary
    } else {
        format!("{summary} [{}]", details.join("; "))
    }
}

// Только определённый результат чтения тела даёт прикладную проверку.
fn application_counts(target: &TargetCalibration) -> (u32, u32) {
    let mut successes = 0;
    let mut checks = 0;
    for trial in &target.strategy_trials {
        match trial.stage2_verdict {
            Some(Stage2Verdict::Pass { .. }) => successes += 1,
            Some(Stage2Verdict::Fail { .. }) => {}
            Some(Stage2Verdict::ReadLimitReached { .. } | Stage2Verdict::Inconclusive { .. })
            | None => continue,
        }
        checks += 1;
    }
    (successes, checks)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ComparisonSummary {
    pub(crate) improved: usize,
    pub(crate) kept_ok: usize,
    pub(crate) regressed: usize,
    pub(crate) still_failed: usize,
    pub(crate) direct_ok: usize,
    pub(crate) skipped: usize,
    pub(crate) apply_blocked_reason: Option<String>,
}

#[must_use]
pub(crate) fn compute_comparison_summary(
    control_ok: bool,
    targets: &[TargetCalibration],
) -> ComparisonSummary {
    let mut summary = ComparisonSummary::default();
    for target in targets {
        match classify_paired_outcome(target) {
            PairedOutcome::Improved => summary.improved += 1,
            PairedOutcome::KeptOk => summary.kept_ok += 1,
            PairedOutcome::Regressed => summary.regressed += 1,
            PairedOutcome::StillFailed => summary.still_failed += 1,
            PairedOutcome::DirectOk => summary.direct_ok += 1,
            PairedOutcome::Skipped => summary.skipped += 1,
        }
    }
    summary.apply_blocked_reason = check_apply_blocked_reason(control_ok, targets, false);
    summary
}

/// Рендерит итоговый отчёт калибровки (русская таблица или JSON).
#[must_use]
pub(crate) fn render_report(report: &CalibrationReport, format: OutputFormat) -> String {
    if format == OutputFormat::Json {
        return render_json(report);
    }

    let mut out = String::new();
    out.push_str("Автокалибровка стратегий AdaptiveDPI (calibrate)\n");
    let control_ms = report
        .control
        .latency_ms
        .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
    out.push_str(&format!(
        "Контрольный домен: {} — {} ({}, {control_ms})\n",
        report.control.domain,
        if report.control.ok {
            "ok"
        } else {
            "ошибка"
        },
        report
            .control
            .target_ip
            .map_or_else(|| "no-ip".to_owned(), |ip| ip.to_string()),
    ));
    out.push_str(&format!(
        "Активные TLS-кандидаты: {}\n\n",
        if report.enabled_strategies.is_empty() {
            "нет".to_owned()
        } else {
            report.enabled_strategies.join(", ")
        }
    ));

    for target in &report.targets {
        let service_label = target.service.map_or("домен", CalibrateService::label_ru);
        let ip_label = target
            .resolution
            .target_ip
            .map_or_else(|| "нет IPv4".to_owned(), |ip| ip.to_string());
        out.push_str(&format!(
            "Цель: {} ({service_label}, target={ip_label}, DNS={})\n",
            target.resolution.domain, target.resolution.dns_status
        ));

        let (successes, checks) = application_counts(target);
        if checks == 0 {
            out.push_str("  Прикладные проверки: нет данных (not_checked)\n");
        } else {
            out.push_str(&format!("  Прикладные проверки: {successes}/{checks}\n"));
        }
        if let Some(direct) = &target.direct_trial {
            let direct_med = direct
                .median_latency_ms()
                .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
            out.push_str(&format!(
                "  Baseline direct: {}/{} (медиана {direct_med})\n",
                direct.initial_successes, direct.initial_attempts
            ));
        }

        if !target.strategy_trials.is_empty() {
            out.push_str(&format!(
                "  {:<20} {:<10} {:<12} {:<8} {:<12} {}\n",
                "Стратегия", "Первичн.", "Перепров.", "Итог", "Медиана", "Статус"
            ));
            out.push_str(&format!("  {}\n", "-".repeat(78)));
            for trial in &target.strategy_trials {
                let recheck_cell = if trial.recheck_attempts == 0 {
                    "-".to_owned()
                } else {
                    format!("{}/{}", trial.recheck_successes, trial.recheck_attempts)
                };
                let median_cell = trial
                    .median_latency_ms()
                    .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
                let status_cell = if target.winner.as_deref() == Some(trial.strategy.as_str()) {
                    "кандидат (TLS)"
                } else if matches!(
                    trial.stage2_verdict,
                    Some(Stage2Verdict::ReadLimitReached { .. })
                ) {
                    "Stage 2 лимит чтения"
                } else if matches!(trial.stage2_verdict, Some(Stage2Verdict::Fail { .. })) {
                    "Stage 2 отказ"
                } else if trial.total_successes() > 0 {
                    "TLS наблюдался"
                } else {
                    "ошибка"
                };
                out.push_str(&format!(
                    "  {:<20} {:<10} {:<12} {:<8} {:<12} {}\n",
                    trial.strategy,
                    format!("{}/{}", trial.initial_successes, trial.initial_attempts),
                    recheck_cell,
                    format!("{}/{}", trial.total_successes(), trial.total_attempts()),
                    median_cell,
                    status_cell,
                ));
            }
        }
        if target.stage2_schannel_inconclusive {
            out.push_str(
                "  Предупреждение: stage2_schannel_inconclusive — WinHTTP/SChannel завершился до начала тела ответа на всех кандидатах; сохранено наблюдение Stage 1.\n",
            );
        }
        if !target.deep_probes.is_empty() {
            out.push_str("  Глубокие проверки:\n");
            for probe in &target.deep_probes {
                let mark = if probe.ok { "ok" } else { "ошибка" };
                out.push_str(&format!(
                    "    - {} ({}): {} — {}\n",
                    probe.name, probe.host, mark, probe.detail
                ));
            }
        }
        out.push_str(&format!("  Полнота: {}\n", target.completeness.label_ru()));
        out.push_str(&format!("  Вывод: {}\n\n", target.note));
    }

    let comparison = compute_comparison_summary(report.control.ok, &report.targets);
    out.push_str(&format!(
        "Сравнение с текущей конфигурацией: improved={}, kept_ok={}, regressed={}, still_failed={}, direct_ok={}, skipped={}\n",
        comparison.improved,
        comparison.kept_ok,
        comparison.regressed,
        comparison.still_failed,
        comparison.direct_ok,
        comparison.skipped,
    ));
    if let Some(reason) = &comparison.apply_blocked_reason {
        out.push_str(&format!("Блокировка автоприменения: {reason}\n"));
    }
    out.push_str(&format!("Итог: {}\n", describe_tally(&report.targets)));
    append_apply_summary(&mut out, &report.apply);

    out
}

pub(super) fn append_apply_summary(out: &mut String, apply: &ApplySummary) {
    if !apply.requested {
        return;
    }
    out.push_str("Применение (--apply):\n");
    if let Some(dir) = &apply.config_dir {
        out.push_str(&format!("  Каталог: {dir}\n"));
    }
    let status = if apply.saved {
        match apply.state {
            Some("active") => "правила доменов сохранены и действуют",
            Some("requires_restart") => {
                "правила доменов сохранены, для полного применения требуется перезапуск службы"
            }
            Some("failed") => "правила доменов сохранены, при применении произошла ошибка",
            _ => "правила доменов сохранены, ожидается подтверждение применения",
        }
    } else if apply.error.is_some() {
        "применение не подтверждено"
    } else {
        "domains.toml не изменён"
    };
    out.push_str(&format!("  Статус: {status}\n"));
    if !apply.updated_patterns.is_empty() {
        out.push_str(&format!(
            "  Обновлены правила: {}\n",
            apply.updated_patterns.join(", ")
        ));
    }
    if !apply.added_patterns.is_empty() {
        out.push_str(&format!(
            "  Добавлены правила: {}\n",
            apply.added_patterns.join(", ")
        ));
    }
    for note in &apply.notes {
        out.push_str(&format!("  Примечание: {note}\n"));
    }
    if let Some(reason) = &apply.apply_blocked_reason {
        out.push_str(&format!("  Причина блокировки: {reason}\n"));
    }
    if let Some(err) = &apply.error {
        out.push_str(&format!("  Ошибка: {err}\n"));
    }
}

pub(super) fn apply_json(apply: &ApplySummary) -> Value {
    json!({
        "requested": apply.requested,
        "saved": apply.saved,
        "applied": apply.applied,
        "effective": apply.state == Some("active"),
        "restart_required": apply.restart_required,
        "state": apply.state,
        "new_version": apply.new_version,
        "config_dir": apply.config_dir,
        "updated_patterns": apply.updated_patterns,
        "added_patterns": apply.added_patterns,
        "notes": apply.notes,
        "apply_blocked_reason": apply.apply_blocked_reason,
        "error": apply.error,
    })
}

fn render_json(report: &CalibrationReport) -> String {
    let targets: Vec<Value> = report
        .targets
        .iter()
        .map(|target| {
            let (successes, checks) = application_counts(target);
            let rate = (checks > 0).then(|| f64::from(successes) / f64::from(checks));
            let trials: Vec<Value> = target
                .strategy_trials
                .iter()
                .map(|trial| {
                    let stage2 = trial.stage2_verdict.as_ref().map(|verdict| match verdict {
                        Stage2Verdict::Pass {
                            bytes_read,
                            content_length,
                        } => json!({
                            "status": "pass",
                            "bytes_read": bytes_read,
                            "content_length": content_length,
                        }),
                        Stage2Verdict::ReadLimitReached {
                            bytes_read,
                            content_length,
                            cap_bytes,
                        } => json!({
                            "status": "local_read_limit",
                            "bytes_read": bytes_read,
                            "cap_bytes": cap_bytes,
                            "content_length": content_length,
                        }),
                        Stage2Verdict::Fail {
                            bytes_read,
                            content_length,
                            reason,
                        } => json!({
                            "status": "fail",
                            "bytes_read": bytes_read,
                            "content_length": content_length,
                            "reason": reason,
                        }),
                        Stage2Verdict::Inconclusive { reason } => json!({
                            "status": "inconclusive",
                            "reason": reason,
                        }),
                    });
                    json!({
                        "strategy": trial.strategy,
                        "baseline_trial": trial.baseline_trial,
                        "initial_successes": trial.initial_successes,
                        "initial_attempts": trial.initial_attempts,
                        "recheck_successes": trial.recheck_successes,
                        "recheck_attempts": trial.recheck_attempts,
                        "total_successes": trial.total_successes(),
                        "total_attempts": trial.total_attempts(),
                        "median_latency_ms": trial.median_latency_ms(),
                        "latencies_ms": trial.latencies_ms,
                        "errors": trial.errors,
                        "stage2": stage2,
                    })
                })
                .collect();
            let deep_probes: Vec<Value> = target
                .deep_probes
                .iter()
                .map(|probe| {
                    json!({
                        "name": probe.name,
                        "host": probe.host,
                        "ok": probe.ok,
                        "required": probe.required,
                        "status": probe.status,
                        "bytes_read": probe.bytes_read,
                        "detail": probe.detail,
                    })
                })
                .collect();
            json!({
                "service": target.service.map(CalibrateService::as_str),
                "domain": target.resolution.domain,
                "dns_status": target.resolution.dns_status,
                "system_addresses": target.resolution.system_addresses,
                "doh_addresses": target.resolution.doh_addresses,
                "target_ip": target.resolution.target_ip.map(|ip| ip.to_string()),
                "direct_accessible": target.direct_accessible,
                "application_verified": !target.deep_probes.is_empty()
                    && target.completeness == CalibrationCompleteness::Full
                    && !target.stage2_schannel_inconclusive
                    && has_applicable_winners(std::slice::from_ref(target)),
                "application_status": if checks == 0 { "not_checked" } else { "checked" },
                "application_successes": successes,
                "application_checks": checks,
                "application_success_rate": rate,
                "completeness": target.completeness.as_str(),
                "deep_probes": deep_probes,
                "direct": target.direct_trial.as_ref().map(|trial| json!({
                    "successes": trial.initial_successes,
                    "attempts": trial.initial_attempts,
                    "median_latency_ms": trial.median_latency_ms(),
                })),
                "stage2_url": target.stage2_url,
                "stage2_schannel_inconclusive": target.stage2_schannel_inconclusive,
                "winner": target.winner,
                "winner_median_ms": target.winner_median_ms,
                "current_configured": target.current_configured,
                "paired_outcome": classify_paired_outcome(target).as_str(),
                "note": target.note,
                "trials": trials,
            })
        })
        .collect();

    let comparison = compute_comparison_summary(report.control.ok, &report.targets);
    json!({
        "schema_version": CALIBRATE_SCHEMA_VERSION,
        "control": {
            "domain": report.control.domain,
            "ok": report.control.ok,
            "target_ip": report.control.target_ip.map(|ip| ip.to_string()),
            "latency_ms": report.control.latency_ms,
            "detail": report.control.detail,
        },
        "enabled_strategies": report.enabled_strategies,
        "tally": describe_tally(&report.targets),
        "comparison": {
            "improved": comparison.improved,
            "kept_ok": comparison.kept_ok,
            "regressed": comparison.regressed,
            "still_failed": comparison.still_failed,
            "direct_ok": comparison.direct_ok,
            "skipped": comparison.skipped,
            "apply_blocked_reason": comparison.apply_blocked_reason,
        },
        "targets": targets,
        "apply": apply_json(&report.apply),
    })
    .to_string()
}
