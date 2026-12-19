use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use adpi_win::doh::{self, HttpsBodyProbeOutcome};

use super::super::{dns_verdict, system_is_sinkhole};
use super::{CalibrateIpc, CalibrateService, CliFailure, OverrideGuard};

pub(super) const CONTROL_DOMAIN: &str = "example.com";
const DOH_TIMEOUT: Duration = Duration::from_secs(5);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
const STAGE2_TIMEOUT: Duration = Duration::from_secs(6);
pub(crate) const STAGE2_MAX_BODY_BYTES: usize = 24 * 1024;
pub(crate) const STAGE2_MIN_BODY_BYTES: usize = 20 * 1024;
const ATTEMPTS_PER_PHASE: usize = 2;
const TOP_RECHECK_COUNT: usize = 2;
const TEST_OVERRIDE_TTL_SECS: u64 = 12;
const HTTPS_PORT: u16 = 443;
const SERVER_HELLO_MIN_LEN: usize = 9;
const SERVER_HELLO_READ_BUF: usize = 512;

const PREFERRED_STRATEGY_ORDER: [&str; 7] = [
    "tls_multidisorder",
    "tls_fake_sni",
    "tls_fake_badsum",
    "tls_fake_md5",
    "tls_split_wssize",
    "tls_split",
    "tls_fake_autottl",
];

/// Результат одной попытки TCP+TLS подключения.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TlsAttemptOutcome {
    /// Сервер ответил корректным TLS ServerHello.
    Success { latency_ms: u64 },
    /// Попытка не удалась (таймаут, RST, закрытие соединения или TLS alert).
    Failed {
        latency_ms: Option<u64>,
        reason: String,
    },
}

/// Результат разрешения цели через системный DNS и DoH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetResolution {
    pub(crate) domain: String,
    pub(crate) dns_status: &'static str,
    pub(crate) system_addresses: Vec<String>,
    pub(crate) system_sinkhole: bool,
    pub(crate) system_error: Option<String>,
    pub(crate) doh_addresses: Vec<String>,
    pub(crate) doh_error: Option<String>,
    pub(crate) target_ip: Option<Ipv4Addr>,
}

/// Вердикт Stage 2 проверки TSPU 16KB-блока поверх WinHTTP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stage2Verdict {
    /// Чистый HTTP-ответ (EOF даже <16 КБ) или чтение >=20 КБ / Content-Length / потолок 24 КБ.
    Pass {
        bytes_read: usize,
        content_length: Option<u64>,
        reached_cap: bool,
    },
    /// TCP RST / обрыв / таймаут чтения посреди тела до достижения Content-Length (или 20 КБ).
    Fail {
        bytes_read: usize,
        content_length: Option<u64>,
        reason: String,
    },
    /// WinHTTP/SChannel завершился до начала тела ответа (не является доказательством отказа).
    Inconclusive { reason: String },
}

/// Разбирает `https://host[/path]` на `(host, path)`.
#[must_use]
pub(crate) fn parse_https_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, path))
}

/// Классифицирует исход WinHTTP-чтения тела по строгому критерию Stage 2.
#[must_use]
pub(crate) fn classify_stage2_outcome(outcome: &HttpsBodyProbeOutcome) -> Stage2Verdict {
    match outcome {
        HttpsBodyProbeOutcome::Completed {
            status,
            bytes_read,
            content_length,
            reached_cap,
        } => {
            let is_valid_2xx = (200..300).contains(status) && *status != 204 && *bytes_read > 0;
            let is_large_error_body = *status >= 400 && *bytes_read >= STAGE2_MIN_BODY_BYTES;
            if is_valid_2xx || is_large_error_body {
                Stage2Verdict::Pass {
                    bytes_read: *bytes_read,
                    content_length: *content_length,
                    reached_cap: *reached_cap,
                }
            } else {
                Stage2Verdict::Inconclusive {
                    reason: format!(
                        "неинформативный HTTP-ответ для Stage 2: status={status}, bytes_read={bytes_read}"
                    ),
                }
            }
        }
        HttpsBodyProbeOutcome::PreBodyError { reason } => Stage2Verdict::Inconclusive {
            reason: reason.clone(),
        },
        HttpsBodyProbeOutcome::MidBodyError {
            status,
            bytes_read,
            content_length,
            reason,
        }
        | HttpsBodyProbeOutcome::MidBodyTimeout {
            status,
            bytes_read,
            content_length,
            reason,
        } => {
            if !(200..300).contains(status) {
                return Stage2Verdict::Inconclusive {
                    reason: format!("обрыв тела на не-2xx ответе (status={status}): {reason}"),
                };
            }
            let threshold = content_length.map_or(STAGE2_MIN_BODY_BYTES as u64, |len| {
                len.min(STAGE2_MIN_BODY_BYTES as u64)
            });
            if (*bytes_read as u64) >= threshold {
                Stage2Verdict::Pass {
                    bytes_read: *bytes_read,
                    content_length: *content_length,
                    reached_cap: false,
                }
            } else {
                Stage2Verdict::Fail {
                    bytes_read: *bytes_read,
                    content_length: *content_length,
                    reason: reason.clone(),
                }
            }
        }
    }
}

/// Результат испытаний одной стратегии на целевом домене.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StrategyTrial {
    pub(crate) strategy: String,
    pub(crate) order_index: usize,
    pub(crate) initial_successes: usize,
    pub(crate) initial_attempts: usize,
    pub(crate) recheck_successes: usize,
    pub(crate) recheck_attempts: usize,
    pub(crate) latencies_ms: Vec<u64>,
    pub(crate) errors: Vec<String>,
    pub(crate) stage2_verdict: Option<Stage2Verdict>,
}

impl StrategyTrial {
    #[must_use]
    pub(crate) fn total_successes(&self) -> usize {
        self.initial_successes + self.recheck_successes
    }

    #[must_use]
    pub(crate) fn total_attempts(&self) -> usize {
        self.initial_attempts + self.recheck_attempts
    }

    #[must_use]
    pub(crate) fn median_latency_ms(&self) -> Option<u64> {
        median_u64(&self.latencies_ms)
    }

    fn tier(&self) -> u8 {
        if self.recheck_attempts > 0
            && self.initial_successes == self.initial_attempts
            && self.recheck_successes == self.recheck_attempts
        {
            0
        } else if self.recheck_attempts > 0 && self.recheck_successes > 0 {
            1
        } else if self.recheck_attempts == 0 && self.initial_successes > 0 {
            2
        } else {
            3
        }
    }
}

/// Итог калибровки одной цели (сервиса или домена).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetCalibration {
    pub(crate) service: Option<CalibrateService>,
    pub(crate) resolution: TargetResolution,
    pub(crate) direct_trial: Option<StrategyTrial>,
    pub(crate) direct_accessible: bool,
    pub(crate) strategy_trials: Vec<StrategyTrial>,
    pub(crate) stage2_url: Option<String>,
    pub(crate) stage2_schannel_inconclusive: bool,
    pub(crate) winner: Option<String>,
    pub(crate) winner_median_ms: Option<u64>,
    pub(crate) note: String,
}

/// Результат проверки контрольного домена (`example.com`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ControlCheck {
    pub(crate) domain: String,
    pub(crate) ok: bool,
    pub(crate) target_ip: Option<Ipv4Addr>,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) detail: String,
}

/// Порт сетевого DNS/DoH-разрешения и TCP+TLS проб.
pub(crate) trait CalibrateProber {
    /// Разрешает цель через системный DNS и DoH, выбирая IPv4 для пробы.
    fn resolve_target(&mut self, domain: &str) -> TargetResolution;
    /// Выполняет одну свежую TCP+TLS попытку к `ip:443` с SNI `domain`.
    fn probe_tls(&mut self, domain: &str, ip: Ipv4Addr, timeout: Duration) -> TlsAttemptOutcome;
    /// Выполняет ограниченную HTTPS GET-пробу тела ответа (Stage 2) через WinHTTP.
    fn probe_stage2(
        &mut self,
        host: &str,
        path: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> HttpsBodyProbeOutcome;
}

pub(super) struct SystemProber;

impl CalibrateProber for SystemProber {
    fn resolve_target(&mut self, domain: &str) -> TargetResolution {
        resolve_target_dns_and_doh(domain)
    }

    fn probe_tls(&mut self, domain: &str, ip: Ipv4Addr, timeout: Duration) -> TlsAttemptOutcome {
        probe_tls_direct(domain, ip, timeout)
    }

    fn probe_stage2(
        &mut self,
        host: &str,
        path: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> HttpsBodyProbeOutcome {
        doh::probe_https_body(host, path, timeout, max_bytes)
    }
}

/// Упорядочивает активные TLS-стратегии в каноническом порядке калибровки.
#[must_use]
pub(crate) fn order_candidate_strategies(enabled: &[String]) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut seen = BTreeSet::new();

    for preferred in PREFERRED_STRATEGY_ORDER {
        if enabled.iter().any(|item| item == preferred) && seen.insert(preferred.to_owned()) {
            ordered.push(preferred.to_owned());
        }
    }

    for item in enabled {
        if item != "direct" && item.starts_with("tls_") && seen.insert(item.clone()) {
            ordered.push(item.clone());
        }
    }

    ordered
}

pub(super) fn check_control_domain(prober: &mut dyn CalibrateProber) -> ControlCheck {
    let resolution = prober.resolve_target(CONTROL_DOMAIN);
    let Some(ip) = resolution.target_ip else {
        let detail = resolution
            .doh_error
            .or(resolution.system_error)
            .unwrap_or_else(|| format!("DNS={}", resolution.dns_status));
        return ControlCheck {
            domain: CONTROL_DOMAIN.to_owned(),
            ok: false,
            target_ip: None,
            latency_ms: None,
            detail,
        };
    };

    let mut last_error = String::new();
    for _ in 0..ATTEMPTS_PER_PHASE {
        match prober.probe_tls(CONTROL_DOMAIN, ip, ATTEMPT_TIMEOUT) {
            TlsAttemptOutcome::Success { latency_ms } => {
                return ControlCheck {
                    domain: CONTROL_DOMAIN.to_owned(),
                    ok: true,
                    target_ip: Some(ip),
                    latency_ms: Some(latency_ms),
                    detail: "ok".to_owned(),
                };
            }
            TlsAttemptOutcome::Failed { reason, .. } => {
                last_error = reason;
            }
        }
    }

    ControlCheck {
        domain: CONTROL_DOMAIN.to_owned(),
        ok: false,
        target_ip: Some(ip),
        latency_ms: None,
        detail: if last_error.is_empty() {
            "TLS/TCP probe failed".to_owned()
        } else {
            last_error
        },
    }
}

pub(super) fn calibrate_one_domain(
    service: Option<CalibrateService>,
    domain: &str,
    stage2_url: Option<&str>,
    candidates: &[String],
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<TargetCalibration, CliFailure> {
    let resolution = prober.resolve_target(domain);
    let Some(target_ip) = resolution.target_ip else {
        let note = if resolution.dns_status == "doh_nxdomain" {
            "домен не существует по DoH (NXDOMAIN)".to_owned()
        } else {
            "не удалось получить IPv4-адрес для подключения".to_owned()
        };
        return Ok(TargetCalibration {
            service,
            resolution,
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: Vec::new(),
            stage2_url: stage2_url.map(ToOwned::to_owned),
            stage2_schannel_inconclusive: false,
            winner: None,
            winner_median_ms: None,
            note,
        });
    };

    // 1. Baseline "direct" (2 попытки под OverrideGuard).
    let direct_trial = run_strategy_phase(
        domain,
        target_ip,
        "direct",
        0,
        ATTEMPTS_PER_PHASE,
        ipc,
        prober,
    )?;

    if direct_trial.initial_successes == direct_trial.initial_attempts {
        let median = direct_trial.median_latency_ms();
        return Ok(TargetCalibration {
            service,
            resolution,
            direct_trial: Some(direct_trial),
            direct_accessible: true,
            strategy_trials: Vec::new(),
            stage2_url: stage2_url.map(ToOwned::to_owned),
            stage2_schannel_inconclusive: false,
            winner: Some("direct".to_owned()),
            winner_median_ms: median,
            note: "доступен напрямую без обхода (direct 2/2)".to_owned(),
        });
    }

    if candidates.is_empty() {
        return Ok(TargetCalibration {
            service,
            resolution,
            direct_trial: Some(direct_trial),
            direct_accessible: false,
            strategy_trials: Vec::new(),
            stage2_url: stage2_url.map(ToOwned::to_owned),
            stage2_schannel_inconclusive: false,
            winner: None,
            winner_median_ms: None,
            note: "нет активных TLS-стратегий для перебора".to_owned(),
        });
    }

    // 2. Первичный перебор всех активных стратегий (2 попытки на каждую).
    let mut trials = Vec::with_capacity(candidates.len());
    for (order_index, strategy) in candidates.iter().enumerate() {
        let trial = run_strategy_phase(
            domain,
            target_ip,
            strategy,
            order_index,
            ATTEMPTS_PER_PHASE,
            ipc,
            prober,
        )?;
        trials.push(trial);
    }

    // 3. Повторная перепроверка топ-2 лидеров (2/2 попытки) для отсечения случайных флуктуаций.
    let mut recheck_indices: Vec<usize> = trials
        .iter()
        .enumerate()
        .filter(|(_, trial)| trial.initial_successes > 0)
        .map(|(index, _)| index)
        .collect();
    recheck_indices.sort_by_key(|&idx| {
        let trial = &trials[idx];
        (
            Reverse(trial.initial_successes),
            trial.median_latency_ms().unwrap_or(u64::MAX),
            trial.order_index,
        )
    });
    recheck_indices.truncate(TOP_RECHECK_COUNT);

    for idx in recheck_indices {
        let strategy = trials[idx].strategy.clone();
        let recheck = run_recheck_phase(
            domain,
            target_ip,
            &strategy,
            ATTEMPTS_PER_PHASE,
            ipc,
            prober,
        )?;
        trials[idx].recheck_successes = recheck.0;
        trials[idx].recheck_attempts = ATTEMPTS_PER_PHASE;
        trials[idx].latencies_ms.extend(recheck.1);
        trials[idx].errors.extend(recheck.2);
    }

    // 4. Финальное ранжирование Stage 1 по надёжности (первичный + перепроверка) и медианной задержке.
    rank_trials(&mut trials);

    let stage1_winner_idx = trials
        .iter()
        .position(|trial| trial.recheck_attempts > 0 && trial.recheck_successes > 0);

    // 5. Stage 2 проверка TSPU 16KB-блока на топ-кандидатах, если задан проверенный HTTPS URL.
    let stage2_target = stage2_url.and_then(parse_https_url);
    let mut stage2_tested_indices = Vec::new();
    if let Some((stage2_host, stage2_path)) = stage2_target {
        let candidates_for_stage2: Vec<usize> = trials
            .iter()
            .enumerate()
            .filter(|(_, trial)| trial.recheck_attempts > 0 && trial.recheck_successes > 0)
            .map(|(idx, _)| idx)
            .collect();
        for idx in candidates_for_stage2 {
            let strategy = trials[idx].strategy.clone();
            let verdict = run_stage2_phase(stage2_host, stage2_path, &strategy, ipc, prober)?;
            trials[idx].stage2_verdict = Some(verdict);
            stage2_tested_indices.push(idx);
        }
    }

    let mut stage2_schannel_inconclusive = false;
    let (winner, winner_median_ms, note) = if stage2_tested_indices.is_empty() {
        match stage1_winner_idx.map(|idx| &trials[idx]) {
            Some(best) => (
                Some(best.strategy.clone()),
                best.median_latency_ms(),
                format!(
                    "победитель {} ({}/{} удачно)",
                    best.strategy,
                    best.total_successes(),
                    best.total_attempts()
                ),
            ),
            None => (
                None,
                None,
                "рабочая стратегия не найдена (0 стабильных проходов) — не изменяйте domains.toml"
                    .to_owned(),
            ),
        }
    } else if let Some(&best_idx) = stage2_tested_indices
        .iter()
        .find(|&&idx| matches!(trials[idx].stage2_verdict, Some(Stage2Verdict::Pass { .. })))
    {
        let best = &trials[best_idx];
        (
            Some(best.strategy.clone()),
            best.median_latency_ms(),
            format!(
                "победитель {} ({}/{} удачно, Stage 2 ok)",
                best.strategy,
                best.total_successes(),
                best.total_attempts()
            ),
        )
    } else if stage2_tested_indices.iter().all(|&idx| {
        matches!(
            trials[idx].stage2_verdict,
            Some(Stage2Verdict::Inconclusive { .. })
        )
    }) {
        stage2_schannel_inconclusive = true;
        match stage1_winner_idx.map(|idx| &trials[idx]) {
            Some(best) => (
                Some(best.strategy.clone()),
                best.median_latency_ms(),
                format!(
                    "победитель {} ({}/{} удачно; stage2_schannel_inconclusive)",
                    best.strategy,
                    best.total_successes(),
                    best.total_attempts()
                ),
            ),
            None => (
                None,
                None,
                "рабочая стратегия не найдена (0 стабильных проходов) — не изменяйте domains.toml"
                    .to_owned(),
            ),
        }
    } else {
        let has_inconclusive = stage2_tested_indices.iter().any(|&idx| {
            matches!(
                trials[idx].stage2_verdict,
                Some(Stage2Verdict::Inconclusive { .. })
            )
        });
        let note = if has_inconclusive {
            "кандидаты не прошли Stage 2 (часть отклонена по обрыву/таймауту тела, часть inconclusive) — не изменяйте domains.toml"
        } else {
            "кандидаты отклонены Stage 2 (обрыв/таймаут тела до Content-Length / 20 КБ) — не изменяйте domains.toml"
        };
        (None, None, note.to_owned())
    };

    Ok(TargetCalibration {
        service,
        resolution,
        direct_trial: Some(direct_trial),
        direct_accessible: false,
        strategy_trials: trials,
        stage2_url: stage2_url.map(ToOwned::to_owned),
        stage2_schannel_inconclusive,
        winner,
        winner_median_ms,
        note,
    })
}

fn run_stage2_phase(
    stage2_host: &str,
    stage2_path: &str,
    strategy: &str,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<Stage2Verdict, CliFailure> {
    // Carbon Minor 2: SetTestOverride обязан таргетировать точный хост Stage 2 URL.
    let _guard = OverrideGuard::activate(ipc, stage2_host, strategy, TEST_OVERRIDE_TTL_SECS)?;
    let outcome = prober.probe_stage2(
        stage2_host,
        stage2_path,
        STAGE2_TIMEOUT,
        STAGE2_MAX_BODY_BYTES,
    );
    Ok(classify_stage2_outcome(&outcome))
}

fn run_strategy_phase(
    domain: &str,
    target_ip: Ipv4Addr,
    strategy: &str,
    order_index: usize,
    attempts: usize,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<StrategyTrial, CliFailure> {
    let _guard = OverrideGuard::activate(ipc, domain, strategy, TEST_OVERRIDE_TTL_SECS)?;
    let mut successes = 0_usize;
    let mut latencies_ms = Vec::new();
    let mut errors = Vec::new();

    for _ in 0..attempts {
        match prober.probe_tls(domain, target_ip, ATTEMPT_TIMEOUT) {
            TlsAttemptOutcome::Success { latency_ms } => {
                successes += 1;
                latencies_ms.push(latency_ms);
            }
            TlsAttemptOutcome::Failed { reason, .. } => {
                errors.push(reason);
            }
        }
    }

    Ok(StrategyTrial {
        strategy: strategy.to_owned(),
        order_index,
        initial_successes: successes,
        initial_attempts: attempts,
        recheck_successes: 0,
        recheck_attempts: 0,
        latencies_ms,
        errors,
        stage2_verdict: None,
    })
}

fn run_recheck_phase(
    domain: &str,
    target_ip: Ipv4Addr,
    strategy: &str,
    attempts: usize,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<(usize, Vec<u64>, Vec<String>), CliFailure> {
    let _guard = OverrideGuard::activate(ipc, domain, strategy, TEST_OVERRIDE_TTL_SECS)?;
    let mut successes = 0_usize;
    let mut latencies_ms = Vec::new();
    let mut errors = Vec::new();

    for _ in 0..attempts {
        match prober.probe_tls(domain, target_ip, ATTEMPT_TIMEOUT) {
            TlsAttemptOutcome::Success { latency_ms } => {
                successes += 1;
                latencies_ms.push(latency_ms);
            }
            TlsAttemptOutcome::Failed { reason, .. } => {
                errors.push(reason);
            }
        }
    }

    Ok((successes, latencies_ms, errors))
}

/// Ранжирует испытания по успешности и медианной задержке.
pub(crate) fn rank_trials(trials: &mut [StrategyTrial]) {
    trials.sort_by(|left, right| {
        left.tier()
            .cmp(&right.tier())
            .then_with(|| {
                let left_score = left.total_successes() * right.total_attempts();
                let right_score = right.total_successes() * left.total_attempts();
                right_score.cmp(&left_score)
            })
            .then_with(|| right.recheck_successes.cmp(&left.recheck_successes))
            .then_with(|| {
                left.median_latency_ms()
                    .unwrap_or(u64::MAX)
                    .cmp(&right.median_latency_ms().unwrap_or(u64::MAX))
            })
            .then_with(|| left.order_index.cmp(&right.order_index))
    });
}

#[must_use]
fn median_u64(values: &[u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) / 2)
    }
}

/// Разрешает домен через системный DNS и DoH; при расхождении или sinkhole выбирает DoH IPv4.
fn resolve_target_dns_and_doh(domain: &str) -> TargetResolution {
    let system_raw = (domain, 0u16)
        .to_socket_addrs()
        .map(|addresses| {
            let mut values: Vec<String> = addresses.map(|addr| addr.ip().to_string()).collect();
            values.sort();
            values.dedup();
            values
        })
        .map_err(|error| error.to_string());
    let system_had_ipv6 = system_raw.as_ref().ok().is_some_and(|values| {
        values
            .iter()
            .any(|value| value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()))
    });
    let system_ipv4 = system_raw.map(|values| {
        values
            .into_iter()
            .filter(|value| value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()))
            .collect::<Vec<_>>()
    });
    let ipv6_only = system_had_ipv6 && system_ipv4.as_ref().is_ok_and(Vec::is_empty);
    let system_sinkhole = system_ipv4
        .as_ref()
        .is_ok_and(|values| system_is_sinkhole(values));

    let doh_answer = doh::query_a(domain, DOH_TIMEOUT);
    let system_addresses = system_ipv4.clone().unwrap_or_default();
    let mut doh_addresses: Vec<String> = doh_answer
        .as_ref()
        .map(|answer| answer.addresses.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    doh_addresses.sort();
    doh_addresses.dedup();

    let verdict_system = if system_sinkhole {
        Ok(Vec::new())
    } else {
        system_ipv4.clone()
    };
    let dns_status = dns_verdict(&verdict_system, ipv6_only, &doh_answer);

    // Приоритет DoH IPv4 при любом успешном DoH-ответе гарантирует, что при
    // DNS-подмене или расхождении (mismatch) пробы идут к настоящему серверу, а
    // не к заглушке провайдера.
    let target_ip = if dns_status == "doh_nxdomain" {
        None
    } else if let Some(doh_ip) = doh_answer
        .as_ref()
        .ok()
        .and_then(|answer| answer.addresses.first().copied())
    {
        Some(doh_ip)
    } else if !system_sinkhole {
        system_addresses
            .iter()
            .find_map(|addr| addr.parse::<Ipv4Addr>().ok())
    } else {
        None
    };

    TargetResolution {
        domain: domain.to_owned(),
        dns_status,
        system_addresses,
        system_sinkhole,
        system_error: system_ipv4.err(),
        doh_addresses,
        doh_error: doh_answer.err().map(|error| error.to_string()),
        target_ip,
    }
}

/// Строит минимальный валидный TLS 1.2 ClientHello с расширением `server_name`.
#[must_use]
pub(crate) fn build_tls_client_hello(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let name_len = u16::try_from(name.len()).unwrap_or(u16::MAX);
    let sni_list_len = 1_u16.saturating_add(2).saturating_add(name_len);
    let sni_ext_len = 2_u16.saturating_add(sni_list_len);

    let mut extensions = Vec::new();
    // 0x0000: server_name
    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(&sni_ext_len.to_be_bytes());
    extensions.extend_from_slice(&sni_list_len.to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&name_len.to_be_bytes());
    extensions.extend_from_slice(name);

    // 0x000b: ec_point_formats (uncompressed)
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // 0x000a: supported_groups (x25519, secp256r1)
    extensions.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 0x000d: signature_algorithms
    extensions.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01,
    ]);

    let mut body = Vec::new();
    // TLS 1.2 legacy version
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte client random
    body.extend_from_slice(&[
        0x61, 0x64, 0x70, 0x69, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
        0x1b, 0x1c,
    ]);
    // Session ID length = 0
    body.push(0x00);
    // Cipher suites (6 suites = 12 bytes)
    body.extend_from_slice(&[
        0x00, 0x0c, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x13, 0x00, 0x9c,
    ]);
    // Compression methods (null)
    body.extend_from_slice(&[0x01, 0x00]);
    let ext_len = u16::try_from(extensions.len()).unwrap_or(u16::MAX);
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    let hs_len = u32::try_from(body.len()).unwrap_or(0);
    handshake.extend_from_slice(&hs_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    let rec_len = u16::try_from(handshake.len()).unwrap_or(u16::MAX);
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[must_use]
fn looks_like_server_hello(payload: &[u8]) -> bool {
    if payload.len() < SERVER_HELLO_MIN_LEN {
        return false;
    }
    if payload[0] != 0x16 || payload[1] != 0x03 {
        return false;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]);
    record_len >= 4 && payload[5] == 0x02
}

fn probe_tls_direct(domain: &str, ip: Ipv4Addr, timeout: Duration) -> TlsAttemptOutcome {
    let started = Instant::now();
    let addr = SocketAddr::from((ip, HTTPS_PORT));
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => stream,
        Err(error) => {
            return TlsAttemptOutcome::Failed {
                latency_ms: Some(started.elapsed().as_millis() as u64),
                reason: format!("tcp connect failed: {error}"),
            };
        }
    };

    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return TlsAttemptOutcome::Failed {
            latency_ms: Some(started.elapsed().as_millis() as u64),
            reason: "timeout after tcp connect".to_owned(),
        };
    }

    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(remaining));
    let _ = stream.set_read_timeout(Some(remaining));

    let client_hello = build_tls_client_hello(domain);
    if let Err(error) = stream
        .write_all(&client_hello)
        .and_then(|()| stream.flush())
    {
        return TlsAttemptOutcome::Failed {
            latency_ms: Some(started.elapsed().as_millis() as u64),
            reason: format!("tls ClientHello write failed: {error}"),
        };
    }

    let mut buffer = [0_u8; SERVER_HELLO_READ_BUF];
    let mut filled = 0_usize;
    while filled < SERVER_HELLO_MIN_LEN {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return TlsAttemptOutcome::Failed {
                latency_ms: Some(started.elapsed().as_millis() as u64),
                reason: "tls ServerHello timeout".to_owned(),
            };
        }
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => {
                return TlsAttemptOutcome::Failed {
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    reason: "connection closed before ServerHello".to_owned(),
                };
            }
            Ok(read) => {
                filled += read;
                if buffer[0] == 0x15 && filled >= 7 {
                    return TlsAttemptOutcome::Failed {
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                        reason: format!("tls alert ({},{})", buffer[5], buffer[6]),
                    };
                }
            }
            Err(error) => {
                return TlsAttemptOutcome::Failed {
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    reason: format!("tls ServerHello read failed: {error}"),
                };
            }
        }
    }

    let latency_ms = started.elapsed().as_millis() as u64;
    if looks_like_server_hello(&buffer[..filled]) {
        TlsAttemptOutcome::Success { latency_ms }
    } else {
        TlsAttemptOutcome::Failed {
            latency_ms: Some(latency_ms),
            reason: "unexpected non-ServerHello TLS response".to_owned(),
        }
    }
}
