//! Активная автокалибровка стратегий обхода DPI (`adpi calibrate`) и безопасное `--apply`.
//!
//! Модуль выполняет управляемый перебор активных стратегий через временный
//! `Command::SetTestOverride` под RAII-гардом [`OverrideGuard`], проверяет
//! достижимость через DoH IPv4 (чтобы обходить DNS-подмену/заглушки провайдера),
//! перепроверяет топ-2 кандидатов и при `--apply` точечно обновляет
//! источников правил с валидацией бандла, атомарной записью и откатом при ошибке IPC.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use adpi_config::{
    canonical_rule_pattern, parse_user_domains, read_user_domains, validate_bundle,
    validate_local_config_path, ConfigBundle, ConfigError, DirectoryLock, ACTIVE_FILE_NAME,
    DOMAINS_FILE, DOMAINS_USER_FILE, SERVICE_FILE, STRATEGIES_FILE,
};
use adpi_ipc::proto::MAX_TEST_OVERRIDE_TTL_SECS;
use adpi_ipc::{Command, ConfigCommand, IpcTransport, Request, PROTOCOL_VERSION};
use adpi_win::doh;
use serde_json::{json, Value};

use super::diagnose::OutputFormat;
use super::{
    canonical_config_path, dns_verdict, exchange, system_is_sinkhole, wire_path, CliFailure,
    ExitCode, RunResult,
};

const CONTROL_DOMAIN: &str = "example.com";
const DOH_TIMEOUT: Duration = Duration::from_secs(5);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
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

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Целевой сервис для автокалибровки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalibrateService {
    /// Все ключевые сервисы (`youtube`, `discord`, `roblox`, `x`).
    All,
    /// YouTube и связанные CDN-домены.
    YouTube,
    /// Discord.
    Discord,
    /// Roblox.
    Roblox,
    /// X (Twitter).
    X,
}

impl CalibrateService {
    /// Разбирает имя сервиса из аргумента `--service`.
    pub(crate) fn parse_arg(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "youtube" => Some(Self::YouTube),
            "discord" => Some(Self::Discord),
            "roblox" => Some(Self::Roblox),
            "x" => Some(Self::X),
            _ => None,
        }
    }

    /// Каноническое строковое имя сервиса.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::YouTube => "youtube",
            Self::Discord => "discord",
            Self::Roblox => "roblox",
            Self::X => "x",
        }
    }

    /// Русское название сервиса для отчёта.
    #[must_use]
    pub(crate) const fn label_ru(self) -> &'static str {
        match self {
            Self::All => "все сервисы",
            Self::YouTube => "YouTube",
            Self::Discord => "Discord",
            Self::Roblox => "Roblox",
            Self::X => "X",
        }
    }

    /// Раскрывает `All` в список конкретных сервисов.
    #[must_use]
    pub(crate) fn targets(self) -> &'static [Self] {
        match self {
            Self::All => &[Self::YouTube, Self::Discord, Self::Roblox, Self::X],
            Self::YouTube => &[Self::YouTube],
            Self::Discord => &[Self::Discord],
            Self::Roblox => &[Self::Roblox],
            Self::X => &[Self::X],
        }
    }

    /// Контрольный домен сервиса для активной пробы.
    #[must_use]
    pub(crate) const fn probe_domain(self) -> &'static str {
        match self {
            Self::All | Self::YouTube => "youtube.com",
            Self::Discord => "discord.com",
            Self::Roblox => "roblox.com",
            Self::X => "x.com",
        }
    }

    /// Возвращает true, если правило из `domains.toml` относится к этому сервису.
    #[must_use]
    pub(crate) fn matches_rule_pattern(self, pattern: &str) -> bool {
        let normalized = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        let host = normalized.strip_prefix("*.").unwrap_or(&normalized);
        match self {
            Self::All => Self::All
                .targets()
                .iter()
                .any(|service| service.matches_rule_pattern(pattern)),
            Self::YouTube => matches_domain_suffix(
                host,
                &[
                    "youtube.com",
                    "googlevideo.com",
                    "ytimg.com",
                    "ggpht.com",
                    "yt3.googleusercontent.com",
                ],
            ),
            Self::Discord => matches_domain_suffix(
                host,
                &[
                    "discord.com",
                    "discord.gg",
                    "discordapp.com",
                    "discordapp.net",
                    "discord.media",
                ],
            ),
            Self::Roblox => matches_domain_suffix(
                host,
                &[
                    "roblox.com",
                    "rbxcdn.com",
                    "rbx.com",
                    "roblox-api.arkoselabs.com",
                ],
            ),
            Self::X => matches_domain_suffix(host, &["x.com", "t.co", "twimg.com"]),
        }
    }
}

fn matches_domain_suffix(host: &str, suffixes: &[&str]) -> bool {
    suffixes
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

/// Цель калибровки: профиль сервиса или точный домен.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalibrateTarget {
    /// Калибровка одного или всех ключевых сервисов.
    Service(CalibrateService),
    /// Калибровка точного домена.
    Domain(String),
}

/// Режим применения результатов к `domains.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApplyMode {
    /// Только диагностика и рекомендация без изменения конфигурации.
    DryRun,
    /// Обновить `domains.toml` и применить конфигурацию по IPC.
    Apply,
    /// Показать отчёт и запросить подтверждение пользователя перед применением.
    Ask,
}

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
    pub(crate) winner: Option<String>,
    pub(crate) winner_median_ms: Option<u64>,
    pub(crate) note: String,
}

/// Сводка применения конфигурации при `--apply`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApplySummary {
    pub(crate) requested: bool,
    pub(crate) applied: bool,
    pub(crate) config_dir: Option<String>,
    pub(crate) updated_patterns: Vec<String>,
    pub(crate) added_patterns: Vec<String>,
    pub(crate) notes: Vec<String>,
    pub(crate) error: Option<String>,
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

/// Полный отчёт калибровки.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CalibrationReport {
    pub(crate) control: ControlCheck,
    pub(crate) enabled_strategies: Vec<String>,
    pub(crate) targets: Vec<TargetCalibration>,
    pub(crate) apply: ApplySummary,
}

/// Порт IPC-взаимодействия со службой AdaptiveDPI.
pub(crate) trait CalibrateIpc {
    /// Запрашивает текущий `Command::Status`.
    fn status(&mut self) -> Result<Value, CliFailure>;
    /// Временно включает тестовую стратегию для домена.
    fn set_test_override(
        &mut self,
        domain: &str,
        strategy: &str,
        ttl_secs: u64,
    ) -> Result<(), CliFailure>;
    /// Сбрасывает активный тестовый override.
    fn clear_test_override(&mut self) -> Result<(), CliFailure>;
    /// Применяет конфигурацию из каталога через `ConfigCommand::Apply`.
    fn apply_config(&mut self, config_dir: &Path) -> Result<Value, CliFailure>;
}

/// Порт сетевого DNS/DoH-разрешения и TCP+TLS проб.
pub(crate) trait CalibrateProber {
    /// Разрешает цель через системный DNS и DoH, выбирая IPv4 для пробы.
    fn resolve_target(&mut self, domain: &str) -> TargetResolution;
    /// Выполняет одну свежую TCP+TLS попытку к `ip:443` с SNI `domain`.
    fn probe_tls(&mut self, domain: &str, ip: Ipv4Addr, timeout: Duration) -> TlsAttemptOutcome;
}

/// RAII-гард тестового override: гарантирует отправку `ClearTestOverride` в `Drop`.
pub(crate) struct OverrideGuard<'a, I: CalibrateIpc + ?Sized> {
    ipc: &'a mut I,
    active: bool,
}

impl<'a, I: CalibrateIpc + ?Sized> OverrideGuard<'a, I> {
    /// Активирует override для `domain` и возвращает гард, снимающий его при уничтожении.
    pub(crate) fn activate(
        ipc: &'a mut I,
        domain: &str,
        strategy: &str,
        ttl_secs: u64,
    ) -> Result<Self, CliFailure> {
        let clamped_ttl = ttl_secs.clamp(1, MAX_TEST_OVERRIDE_TTL_SECS);
        ipc.set_test_override(domain, strategy, clamped_ttl)?;
        Ok(Self { ipc, active: true })
    }
}

impl<I: CalibrateIpc + ?Sized> Drop for OverrideGuard<'_, I> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.ipc.clear_test_override();
            self.active = false;
        }
    }
}

struct TransportIpc<'a> {
    transport: &'a mut dyn IpcTransport,
    budget: Duration,
    next_request_id: u64,
}

impl<'a> TransportIpc<'a> {
    fn new(transport: &'a mut dyn IpcTransport, budget: Duration) -> Self {
        Self {
            transport,
            budget,
            next_request_id: 1,
        }
    }

    fn send_command(&mut self, command: Command) -> Result<Value, CliFailure> {
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: self.next_request_id,
            command,
        };
        self.next_request_id = self.next_request_id.saturating_add(1);
        let deadline = Instant::now() + self.budget;
        exchange(&request, self.transport, deadline, self.budget).map_err(translate_ipc_failure)
    }
}

impl CalibrateIpc for TransportIpc<'_> {
    fn status(&mut self) -> Result<Value, CliFailure> {
        self.send_command(Command::Status)
    }

    fn set_test_override(
        &mut self,
        domain: &str,
        strategy: &str,
        ttl_secs: u64,
    ) -> Result<(), CliFailure> {
        self.send_command(Command::SetTestOverride {
            domain: domain.to_owned(),
            strategy: strategy.to_owned(),
            ttl_secs,
        })
        .map(|_| ())
    }

    fn clear_test_override(&mut self) -> Result<(), CliFailure> {
        self.send_command(Command::ClearTestOverride).map(|_| ())
    }

    fn apply_config(&mut self, config_dir: &Path) -> Result<Value, CliFailure> {
        let canonical =
            canonical_config_path(config_dir.to_str().ok_or_else(|| {
                CliFailure::new(ExitCode::Usage, "usage", "non-UTF-8 config dir")
            })?)
            .map_err(|error| CliFailure::new(ExitCode::Usage, "usage", error.to_string()))?;
        let wire = wire_path(&canonical)
            .map_err(|error| CliFailure::new(ExitCode::Usage, "usage", error.to_string()))?;
        self.send_command(Command::Config(ConfigCommand::Apply(wire)))
    }
}

fn translate_ipc_failure(failure: CliFailure) -> CliFailure {
    let code = failure.payload.code.as_str();
    let message = match code {
        "transport_closed" => {
            "IPC-канал службы AdaptiveDPI недоступен (запустите службу от имени администратора: adpi start)"
                .to_owned()
        }
        "access_denied" => {
            "недостаточно прав: калибровка и применение конфигурации требуют запуска от имени администратора"
                .to_owned()
        }
        "service_paused" => {
            "служба находится на паузе; выполните 'adpi resume' перед калибровкой".to_owned()
        }
        "test_override_unavailable" => {
            "тестовый override недоступен: пакетный конвейер не подключён (проверьте WinDivert и 'adpi doctor')"
                .to_owned()
        }
        _ => failure.payload.message,
    };
    CliFailure::new(failure.code, code, message)
}

struct SystemProber;

impl CalibrateProber for SystemProber {
    fn resolve_target(&mut self, domain: &str) -> TargetResolution {
        resolve_target_dns_and_doh(domain)
    }

    fn probe_tls(&mut self, domain: &str, ip: Ipv4Addr, timeout: Duration) -> TlsAttemptOutcome {
        probe_tls_direct(domain, ip, timeout)
    }
}

/// Запускает `adpi calibrate` на реальном IPC-транспорте и системных сетевых пробах.
pub(crate) fn run(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    format: OutputFormat,
    transport: &mut dyn IpcTransport,
    budget: Duration,
) -> RunResult {
    let mut ipc = TransportIpc::new(transport, budget);
    let mut prober = SystemProber;
    let data_root = default_data_root();
    if apply_mode == ApplyMode::Ask {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut writer = std::io::stdout();
        return run_with_interactive_deps(
            target,
            apply_mode,
            format,
            data_root.as_deref(),
            &mut ipc,
            &mut prober,
            &mut reader,
            &mut writer,
        );
    }
    run_with_deps(
        target,
        apply_mode,
        format,
        data_root.as_deref(),
        &mut ipc,
        &mut prober,
    )
}

/// Возвращает каталог данных установщика (`%ProgramData%\AdaptiveDPI`).
#[must_use]
pub(crate) fn default_data_root() -> Option<PathBuf> {
    std::env::var_os("ProgramData")
        .filter(|value| !value.is_empty())
        .map(|root| PathBuf::from(root).join("AdaptiveDPI"))
}

/// Выполняет полный цикл калибровки через внедрённые порты (для unit-тестов и production).
pub(crate) fn run_with_deps(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    format: OutputFormat,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> RunResult {
    if apply_mode == ApplyMode::Ask {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut writer = std::io::stdout();
        return run_with_interactive_deps(
            target,
            apply_mode,
            format,
            data_root,
            ipc,
            prober,
            &mut reader,
            &mut writer,
        );
    }
    let mut empty = std::io::empty();
    let mut sink = std::io::sink();
    run_with_interactive_deps(
        target, apply_mode, format, data_root, ipc, prober, &mut empty, &mut sink,
    )
}

/// Выполняет полный цикл калибровки с инъектируемыми интерактивными потоками ввода-вывода.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_interactive_deps(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    format: OutputFormat,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> RunResult {
    if apply_mode == ApplyMode::Ask && format == OutputFormat::Json {
        return RunResult::failed(
            ExitCode::Usage,
            super::error_output(true, "usage", "--ask-apply cannot be combined with --json"),
        );
    }

    let status_json = match ipc.status() {
        Ok(value) => value,
        Err(failure) => {
            return RunResult::failed(failure.code, failure.render(format == OutputFormat::Json))
        }
    };
    let baseline_store_version = status_json
        .get("config")
        .and_then(|config| config.get("version"))
        .and_then(Value::as_u64);

    if let Err(failure) = ensure_service_ready_for_calibration(&status_json) {
        return RunResult::failed(failure.code, failure.render(format == OutputFormat::Json));
    }

    let enabled_strategies = match extract_enabled_strategies(&status_json, data_root) {
        Ok(list) => list,
        Err(failure) => {
            return RunResult::failed(failure.code, failure.render(format == OutputFormat::Json))
        }
    };
    let candidate_strategies = order_candidate_strategies(&enabled_strategies);

    let control = check_control_domain(prober);
    if !control.ok {
        let message = format!(
            "контрольный домен {CONTROL_DOMAIN} недоступен ({}) — возможна общая проблема с сетью или DNS; калибровка прервана",
            control.detail
        );
        return RunResult::failed(
            ExitCode::Runtime,
            super::error_output(
                format == OutputFormat::Json,
                "control_unreachable",
                &message,
            ),
        );
    }

    let mut target_results = Vec::new();
    match target {
        CalibrateTarget::Service(service) => {
            for svc in service.targets() {
                match calibrate_one_domain(
                    Some(*svc),
                    svc.probe_domain(),
                    &candidate_strategies,
                    ipc,
                    prober,
                ) {
                    Ok(item) => target_results.push(item),
                    Err(failure) => {
                        return RunResult::failed(
                            failure.code,
                            failure.render(format == OutputFormat::Json),
                        )
                    }
                }
            }
        }
        CalibrateTarget::Domain(domain) => {
            match calibrate_one_domain(None, domain, &candidate_strategies, ipc, prober) {
                Ok(item) => target_results.push(item),
                Err(failure) => {
                    return RunResult::failed(
                        failure.code,
                        failure.render(format == OutputFormat::Json),
                    )
                }
            }
        }
    }

    if apply_mode == ApplyMode::Ask {
        let preview_report = CalibrationReport {
            control,
            enabled_strategies: candidate_strategies,
            targets: target_results,
            apply: ApplySummary {
                requested: false,
                applied: false,
                config_dir: None,
                updated_patterns: Vec::new(),
                added_patterns: Vec::new(),
                notes: Vec::new(),
                error: None,
            },
        };
        let rendered = render_report(&preview_report, OutputFormat::Text);
        if let Err(error) = write_and_flush(writer, &rendered) {
            return RunResult::failed(
                ExitCode::Runtime,
                super::error_output(false, "interactive_io_failed", &error.to_string()),
            );
        }
        if !has_applicable_winners(&preview_report.targets) {
            if let Err(error) = write_and_flush(
                writer,
                "Нет новых стратегий для применения — domains.toml не изменён.\n",
            ) {
                return RunResult::failed(
                    ExitCode::Runtime,
                    super::error_output(false, "interactive_io_failed", &error.to_string()),
                );
            }
            return RunResult::ok(ExitCode::Ok, String::new());
        }
        if let Err(error) = write_and_flush(writer, "Применить найденные стратегии? [y/N]: ")
        {
            return RunResult::failed(
                ExitCode::Runtime,
                super::error_output(false, "interactive_io_failed", &error.to_string()),
            );
        }
        let mut answer = String::new();
        if let Err(error) = reader.read_line(&mut answer) {
            return RunResult::failed(
                ExitCode::Runtime,
                super::error_output(false, "interactive_io_failed", &error.to_string()),
            );
        }
        if !is_apply_confirmed(&answer) {
            if let Err(error) = write_and_flush(writer, "Изменения не применены.\n")
            {
                return RunResult::failed(
                    ExitCode::Runtime,
                    super::error_output(false, "interactive_io_failed", &error.to_string()),
                );
            }
            return RunResult::ok(ExitCode::Ok, String::new());
        }

        let apply = apply_calibration_results(
            target,
            &preview_report.targets,
            data_root,
            ipc,
            baseline_store_version,
        );
        let mut summary_text = String::new();
        append_apply_summary(&mut summary_text, &apply);
        if let Err(error) = write_and_flush(writer, &summary_text) {
            return RunResult::failed(
                ExitCode::Runtime,
                super::error_output(false, "interactive_io_failed", &error.to_string()),
            );
        }
        if let Some(err) = apply.error {
            return RunResult {
                code: ExitCode::Runtime,
                stdout: String::new(),
                stderr: super::error_output(false, "apply_failed", &err),
            };
        }
        return RunResult::ok(ExitCode::Ok, String::new());
    }

    let apply = match apply_mode {
        ApplyMode::DryRun => ApplySummary {
            requested: false,
            applied: false,
            config_dir: None,
            updated_patterns: Vec::new(),
            added_patterns: Vec::new(),
            notes: Vec::new(),
            error: None,
        },
        ApplyMode::Apply => apply_calibration_results(
            target,
            &target_results,
            data_root,
            ipc,
            baseline_store_version,
        ),
        ApplyMode::Ask => unreachable!("ApplyMode::Ask handled above"),
    };

    let apply_error = apply.error.clone();
    let report = CalibrationReport {
        control,
        enabled_strategies: candidate_strategies,
        targets: target_results,
        apply,
    };

    let rendered = render_report(&report, format);
    if let Some(err) = apply_error {
        return RunResult {
            code: ExitCode::Runtime,
            stdout: rendered,
            stderr: super::error_output(format == OutputFormat::Json, "apply_failed", &err),
        };
    }

    RunResult::ok(ExitCode::Ok, rendered)
}

fn write_and_flush(writer: &mut dyn Write, text: &str) -> std::io::Result<()> {
    writer.write_all(text.as_bytes())?;
    writer.flush()
}

#[must_use]
fn has_applicable_winners(results: &[TargetCalibration]) -> bool {
    results
        .iter()
        .any(|item| !item.direct_accessible && item.winner.is_some())
}

#[must_use]
fn is_apply_confirmed(input: &str) -> bool {
    matches!(
        input.trim().to_lowercase().as_str(),
        "y" | "yes" | "д" | "да"
    )
}

fn ensure_service_ready_for_calibration(status_json: &Value) -> Result<(), CliFailure> {
    if status_json.get("paused").and_then(Value::as_bool) == Some(true)
        || status_json.get("state").and_then(Value::as_str) == Some("paused")
    {
        return Err(CliFailure::new(
            ExitCode::Runtime,
            "service_paused",
            "служба находится на паузе; выполните 'adpi resume' перед калибровкой",
        ));
    }
    if status_json.get("fatal").and_then(Value::as_bool) == Some(true) {
        return Err(CliFailure::new(
            ExitCode::Runtime,
            "test_override_unavailable",
            "пакетный конвейер службы в состоянии fatal; проверьте 'adpi doctor'",
        ));
    }
    if let Some(pipeline) = status_json.get("pipeline").and_then(Value::as_str) {
        if pipeline != "attached" {
            return Err(CliFailure::new(
                ExitCode::Runtime,
                "test_override_unavailable",
                format!(
                    "калибровка требует активного пакетного конвейера (сейчас pipeline={pipeline}; проверьте WinDivert и 'adpi doctor')"
                ),
            ));
        }
    }
    Ok(())
}

/// Читает активные стратегии из `status_json.enabled_strategies`, а при отсутствии поля —
/// из локального `strategies.toml` в `data_root`.
pub(crate) fn extract_enabled_strategies(
    status_json: &Value,
    data_root: Option<&Path>,
) -> Result<Vec<String>, CliFailure> {
    if let Some(items) = status_json
        .get("enabled_strategies")
        .and_then(Value::as_array)
    {
        let strategies: Vec<String> = items
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect();
        return Ok(strategies);
    }

    let Some(dir) = data_root else {
        return Err(CliFailure::new(
            ExitCode::Runtime,
            "strategies_unavailable",
            "ответ status не содержит enabled_strategies, а каталог %ProgramData%\\AdaptiveDPI недоступен",
        ));
    };
    let bundle = ConfigBundle::load(dir).map_err(|error| {
        CliFailure::new(
            ExitCode::Runtime,
            "strategies_unavailable",
            format!(
                "ответ status не содержит enabled_strategies, а локальный каталог {} не удалось прочитать: {error}",
                dir.display()
            ),
        )
    })?;
    Ok(bundle
        .strategies
        .into_iter()
        .filter(|strategy| strategy.enabled)
        .map(|strategy| strategy.id.as_str().to_owned())
        .collect())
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

fn check_control_domain(prober: &mut dyn CalibrateProber) -> ControlCheck {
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

fn calibrate_one_domain(
    service: Option<CalibrateService>,
    domain: &str,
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

    // 4. Финальное ранжирование по надёжности (первичный + перепроверка) и медианной задержке.
    rank_trials(&mut trials);

    let winner_trial = trials
        .iter()
        .find(|trial| trial.recheck_attempts > 0 && trial.recheck_successes > 0);

    let (winner, winner_median_ms, note) = match winner_trial {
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
    };

    Ok(TargetCalibration {
        service,
        resolution,
        direct_trial: Some(direct_trial),
        direct_accessible: false,
        strategy_trials: trials,
        winner,
        winner_median_ms,
        note,
    })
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

/// Определяет, можно ли перезаписывать `strategy_candidates` правила в групповом режиме.
///
/// Не перетираем правила без TLS-стратегий (например HTTP-only или voice) и
/// специализированные правила с единственным кастомным `"tls_split"`.
#[must_use]
fn eligible_for_group_update(candidates: &[String]) -> bool {
    let has_tls = candidates.iter().any(|item| item.starts_with("tls_"));
    if !has_tls {
        return false;
    }
    !(candidates.len() == 1 && candidates[0] == "tls_split")
}

/// Ставит `winner` на индекс `#0`, сохраняя остальные существующие кандидаты без дубликатов.
#[must_use]
fn reorder_candidates(winner: &str, existing: &[String]) -> Vec<String> {
    let mut result = Vec::with_capacity(existing.len() + 1);
    result.push(winner.to_owned());
    for item in existing {
        if item != winner && !result.iter().any(|seen| seen == item) {
            result.push(item.clone());
        }
    }
    result
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CandidateItemMeta {
    value: String,
    preceding_comments: Vec<String>,
    inline_comment: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ArrayCommentsMeta {
    opening_comment: Option<String>,
    leading_comments: Vec<String>,
    items: Vec<CandidateItemMeta>,
    trailing_comments: Vec<String>,
    item_indent: String,
}

#[derive(Clone, Debug)]
struct CandidatesSpan {
    bracket_start: usize,
    bracket_end: usize,
    existing: Vec<String>,
    is_multiline: bool,
    indent: String,
    meta: ArrayCommentsMeta,
}

#[derive(Clone, Debug)]
struct RuleSpan {
    pattern: Option<String>,
    action: Option<String>,
    candidates: Option<CandidatesSpan>,
}

struct PatchEdit {
    start: usize,
    end_inclusive: usize,
    replacement: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DomainsPatchOutcome {
    pub(crate) content: String,
    pub(crate) updated_patterns: Vec<String>,
    pub(crate) added_patterns: Vec<String>,
    pub(crate) notes: Vec<String>,
}

/// Точечно обновляет `strategy_candidates` в `domains.toml`, сохраняя комментарии,
/// пустые строки, порядок секций и стиль (однострочный или многострочный) массивов.
#[cfg(test)]
pub(crate) fn patch_domains_toml(
    original: &str,
    target: &CalibrateTarget,
    results: &[TargetCalibration],
) -> Result<DomainsPatchOutcome, String> {
    patch_domain_source(original, target, results, &BTreeSet::new(), true)
}

fn patch_domain_source(
    original: &str,
    target: &CalibrateTarget,
    results: &[TargetCalibration],
    shadowed: &BTreeSet<&str>,
    allow_addition: bool,
) -> Result<DomainsPatchOutcome, String> {
    let line_ending = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut rules = scan_rule_spans(original)?;
    for rule in &mut rules {
        if let Some(pattern) = &mut rule.pattern {
            *pattern = canonical_rule_pattern(pattern)?;
        }
    }
    rules.retain(|rule| {
        !rule
            .pattern
            .as_deref()
            .is_some_and(|pattern| shadowed.contains(pattern))
    });
    let mut edits: Vec<PatchEdit> = Vec::new();
    let mut updated_patterns = Vec::new();
    let mut added_patterns = Vec::new();
    let mut notes = Vec::new();
    let mut additions: Vec<String> = Vec::new();

    match target {
        CalibrateTarget::Service(_) => {
            for item in results {
                let Some(service) = item.service else {
                    continue;
                };
                if item.direct_accessible {
                    notes.push(format!(
                        "{}: доступен напрямую — правила не изменены",
                        service.label_ru()
                    ));
                    continue;
                }
                let Some(winner) = item.winner.as_deref() else {
                    notes.push(format!(
                        "{}: рабочая стратегия не найдена — правила не изменены",
                        service.label_ru()
                    ));
                    continue;
                };
                let mut matched_any = false;
                for rule in &rules {
                    let Some(pattern) = rule.pattern.as_deref() else {
                        continue;
                    };
                    if !service.matches_rule_pattern(pattern) {
                        continue;
                    }
                    if rule.action.as_deref() != Some("allow") {
                        continue;
                    }
                    let Some(span) = rule.candidates.as_ref() else {
                        continue;
                    };
                    if !eligible_for_group_update(&span.existing) {
                        notes.push(format!(
                            "правило {pattern} пропущено (специализированное или не-TLS)"
                        ));
                        continue;
                    }
                    matched_any = true;
                    let updated = reorder_candidates(winner, &span.existing);
                    if updated != span.existing {
                        let span_style = if span.is_multiline {
                            ArrayStyle::Multiline
                        } else {
                            ArrayStyle::Inline
                        };
                        edits.push(PatchEdit {
                            start: span.bracket_start,
                            end_inclusive: span.bracket_end,
                            replacement: format_candidates_array(
                                &updated,
                                span_style,
                                &span.indent,
                                line_ending,
                                Some(&span.meta),
                            ),
                        });
                        updated_patterns.push(pattern.to_owned());
                    }
                }
                if !matched_any {
                    notes.push(format!(
                        "{}: в domains.toml не найдено подходящих allow-правил",
                        service.label_ru()
                    ));
                }
            }
        }
        CalibrateTarget::Domain(domain) => {
            let Some(item) = results.first() else {
                return Ok(DomainsPatchOutcome {
                    content: original.to_owned(),
                    updated_patterns,
                    added_patterns,
                    notes,
                });
            };
            if item.direct_accessible {
                notes.push(format!(
                    "{domain}: доступен напрямую — domains.toml не изменён"
                ));
            } else if let Some(winner) = item.winner.as_deref() {
                let target_norm = canonical_rule_pattern(domain)?;
                let exact_rule = rules.iter().find(|rule| {
                    rule.pattern
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(&target_norm))
                });
                match exact_rule {
                    Some(rule) => {
                        if rule.action.as_deref() != Some("allow") {
                            notes.push(format!(
                                "{domain}: правило имеет action = \"{}\" — не изменено",
                                rule.action.as_deref().unwrap_or("unknown")
                            ));
                        } else if let Some(span) = rule.candidates.as_ref() {
                            let updated = reorder_candidates(winner, &span.existing);
                            let span_style = if span.is_multiline {
                                ArrayStyle::Multiline
                            } else {
                                ArrayStyle::Inline
                            };
                            if updated != span.existing {
                                edits.push(PatchEdit {
                                    start: span.bracket_start,
                                    end_inclusive: span.bracket_end,
                                    replacement: format_candidates_array(
                                        &updated,
                                        span_style,
                                        &span.indent,
                                        line_ending,
                                        Some(&span.meta),
                                    ),
                                });
                                updated_patterns.push(target_norm);
                            } else {
                                notes.push(format!(
                                    "{domain}: стратегия {winner} уже стоит первой (#0)"
                                ));
                            }
                        } else {
                            notes.push(format!(
                                "{domain}: правило не содержит strategy_candidates — не изменено"
                            ));
                        }
                    }
                    None if allow_addition => {
                        let mut new_candidates = vec![winner.to_owned()];
                        for trial in &item.strategy_trials {
                            if trial.strategy != winner
                                && trial.recheck_attempts > 0
                                && trial.recheck_successes > 0
                                && !new_candidates.iter().any(|c| c == &trial.strategy)
                            {
                                new_candidates.push(trial.strategy.clone());
                            }
                        }
                        let formatted = format_candidates_array(
                            &new_candidates,
                            ArrayStyle::Inline,
                            "",
                            line_ending,
                            None,
                        );
                        additions.push(format!(
                            "[[rules]]{line_ending}pattern = \"{domain}\"{line_ending}action = \"allow\"{line_ending}strategy_candidates = {formatted}"
                        ));
                        added_patterns.push(target_norm);
                    }
                    None => {}
                }
            } else {
                notes.push(format!(
                    "{domain}: рабочая стратегия не найдена — domains.toml не изменён"
                ));
            }
        }
    }

    edits.sort_by_key(|edit| edit.start);
    let mut patched = String::with_capacity(original.len() + 128);
    let mut cursor = 0_usize;
    for edit in edits {
        if edit.start < cursor {
            return Err("overlapping strategy_candidates spans in domains.toml".to_owned());
        }
        patched.push_str(&original[cursor..edit.start]);
        patched.push_str(&edit.replacement);
        cursor = edit.end_inclusive + 1;
    }
    patched.push_str(&original[cursor..]);

    for block in additions {
        if !patched.is_empty() && !patched.ends_with('\n') {
            patched.push_str(line_ending);
        }
        if !patched.ends_with(&format!("{line_ending}{line_ending}")) && !patched.is_empty() {
            patched.push_str(line_ending);
        }
        patched.push_str(&block);
        patched.push_str(line_ending);
    }

    Ok(DomainsPatchOutcome {
        content: patched,
        updated_patterns,
        added_patterns,
        notes,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArrayStyle {
    Inline,
    Multiline,
}

fn format_candidates_array(
    items: &[String],
    style: ArrayStyle,
    indent: &str,
    line_ending: &str,
    meta: Option<&ArrayCommentsMeta>,
) -> String {
    if style == ArrayStyle::Inline {
        let joined = items
            .iter()
            .map(|item| format!("\"{}\"", escape_toml_basic(item)))
            .collect::<Vec<_>>()
            .join(", ");
        return format!("[{joined}]");
    }
    let fallback_indent = format!("{indent}  ");
    let item_indent = meta
        .map(|m| m.item_indent.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&fallback_indent);
    let mut out = String::from("[");
    if let Some(opening) = meta.and_then(|m| m.opening_comment.as_deref()) {
        out.push_str(opening);
    }
    out.push_str(line_ending);
    if let Some(meta) = meta {
        for line in &meta.leading_comments {
            out.push_str(line);
            out.push_str(line_ending);
        }
    }
    for item in items {
        let existing_meta = meta.and_then(|m| m.items.iter().find(|entry| entry.value == *item));
        if let Some(entry) = existing_meta {
            for comment_line in &entry.preceding_comments {
                out.push_str(comment_line);
                out.push_str(line_ending);
            }
        }
        out.push_str(item_indent);
        out.push('"');
        out.push_str(&escape_toml_basic(item));
        out.push_str("\",");
        if let Some(inline) = existing_meta.and_then(|entry| entry.inline_comment.as_deref()) {
            out.push_str(inline);
        }
        out.push_str(line_ending);
    }
    if let Some(meta) = meta {
        for line in &meta.trailing_comments {
            out.push_str(line);
            out.push_str(line_ending);
        }
    }
    out.push_str(indent);
    out.push(']');
    out
}

fn escape_toml_basic(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &byte) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_double = false;
            }
        } else if in_single {
            if byte == b'\'' {
                in_single = false;
            }
        } else {
            match byte {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string_literal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next()? {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(inner.to_owned());
    }
    None
}

fn scan_rule_spans(content: &str) -> Result<Vec<RuleSpan>, String> {
    let mut rules = Vec::new();
    let mut current: Option<RuleSpan> = None;
    let bytes = content.as_bytes();
    let mut offset = 0_usize;

    while offset < bytes.len() {
        let line_start = offset;
        let line_end = content[offset..]
            .find('\n')
            .map_or(bytes.len(), |rel| offset + rel);
        let raw_line = content[line_start..line_end].trim_end_matches('\r');
        let next_offset = if line_end < bytes.len() {
            line_end + 1
        } else {
            bytes.len()
        };

        let code = strip_line_comment(raw_line).trim();
        if code == "[[rules]]" {
            if let Some(done) = current.take() {
                rules.push(done);
            }
            current = Some(RuleSpan {
                pattern: None,
                action: None,
                candidates: None,
            });
            offset = next_offset;
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            if let Some(done) = current.take() {
                rules.push(done);
            }
            offset = next_offset;
            continue;
        }

        if let Some(rule) = current.as_mut() {
            if let Some((key_raw, val_raw)) = code.split_once('=') {
                let key = key_raw.trim();
                let val = val_raw.trim();
                match key {
                    "pattern" => {
                        rule.pattern = parse_toml_string_literal(val);
                    }
                    "action" => {
                        rule.action = parse_toml_string_literal(val);
                    }
                    "strategy_candidates" => {
                        let eq_pos = raw_line
                            .find('=')
                            .ok_or_else(|| "malformed strategy_candidates assignment".to_owned())?;
                        let rhs_code = strip_line_comment(&raw_line[eq_pos + 1..]);
                        let bracket_rel = rhs_code
                            .find('[')
                            .ok_or_else(|| "strategy_candidates must be a TOML array".to_owned())?;
                        let bracket_start = line_start + eq_pos + 1 + bracket_rel;
                        let (bracket_end, parsed_items) =
                            parse_toml_array_span(content, bracket_start)?;
                        let indent: String = raw_line
                            .chars()
                            .take_while(|ch| *ch == ' ' || *ch == '\t')
                            .collect();
                        let is_multiline = content[bracket_start..=bracket_end].contains('\n');
                        let span_style = if is_multiline {
                            ArrayStyle::Multiline
                        } else {
                            ArrayStyle::Inline
                        };
                        let meta = extract_array_comments_meta(
                            content,
                            bracket_start,
                            bracket_end,
                            &parsed_items,
                            &indent,
                            span_style,
                        );
                        let existing = parsed_items.into_iter().map(|item| item.value).collect();
                        rule.candidates = Some(CandidatesSpan {
                            bracket_start,
                            bracket_end,
                            existing,
                            is_multiline,
                            indent,
                            meta,
                        });
                        // Прыгаем на строку после закрывающей скобки `]`.
                        let after_bracket = bracket_end + 1;
                        offset = content[after_bracket..]
                            .find('\n')
                            .map_or(bytes.len(), |rel| after_bracket + rel + 1);
                        continue;
                    }
                    _ => {}
                }
            }
        }
        offset = next_offset;
    }

    if let Some(done) = current.take() {
        rules.push(done);
    }
    Ok(rules)
}

struct ParsedArrayItem {
    value: String,
    start: usize,
    end: usize,
}

fn extract_comment_or_blank_lines(slice: &str) -> Vec<String> {
    if slice.is_empty() {
        return Vec::new();
    }
    slice
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            trimmed.is_empty() || trimmed.starts_with('#')
        })
        .map(str::to_owned)
        .collect()
}

fn extract_array_comments_meta(
    content: &str,
    bracket_start: usize,
    bracket_end: usize,
    items: &[ParsedArrayItem],
    indent: &str,
    style: ArrayStyle,
) -> ArrayCommentsMeta {
    let default_indent = format!("{indent}  ");
    if style == ArrayStyle::Inline {
        return ArrayCommentsMeta {
            opening_comment: None,
            leading_comments: Vec::new(),
            items: items
                .iter()
                .map(|item| CandidateItemMeta {
                    value: item.value.clone(),
                    preceding_comments: Vec::new(),
                    inline_comment: None,
                })
                .collect(),
            trailing_comments: Vec::new(),
            item_indent: default_indent,
        };
    }

    let first_nl = content[bracket_start..=bracket_end]
        .find('\n')
        .map_or(bracket_end, |rel| bracket_start + rel);
    let last_nl = content[bracket_start..=bracket_end]
        .rfind('\n')
        .map_or(bracket_start, |rel| bracket_start + rel);
    let first_item_on_open_line = items.first().is_some_and(|first| first.start < first_nl);

    let opening_comment = if first_item_on_open_line {
        None
    } else {
        let after_open = content[bracket_start + 1..first_nl].trim_end_matches('\r');
        after_open.find('#').map(|_| after_open.to_owned())
    };

    let mut detected_indent = None;
    for item in items {
        let item_line_start = content[..item.start].rfind('\n').map_or(0, |pos| pos + 1);
        if item_line_start > bracket_start {
            let prefix = &content[item_line_start..item.start];
            if prefix.chars().all(|ch| ch == ' ' || ch == '\t') {
                detected_indent = Some(prefix.to_owned());
                break;
            }
        }
    }
    let item_indent = detected_indent.unwrap_or(default_indent);

    let leading_comments = if items.is_empty() {
        if first_nl < last_nl {
            extract_comment_or_blank_lines(&content[first_nl + 1..=last_nl])
        } else {
            Vec::new()
        }
    } else if !first_item_on_open_line {
        let first_item_line_start = content[..items[0].start]
            .rfind('\n')
            .map_or(0, |pos| pos + 1);
        if first_nl + 1 < first_item_line_start {
            extract_comment_or_blank_lines(&content[first_nl + 1..first_item_line_start])
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let mut item_metas = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let item_line_start = content[..item.start].rfind('\n').map_or(0, |pos| pos + 1);
        let item_line_end = content[item.end..]
            .find('\n')
            .map_or(content.len(), |rel| item.end + rel);
        let preceding_comments = if idx == 0 {
            Vec::new()
        } else {
            let prev_end = items[idx - 1].end;
            let prev_line_end = content[prev_end..]
                .find('\n')
                .map_or(content.len(), |rel| prev_end + rel);
            if prev_line_end < item_line_start {
                extract_comment_or_blank_lines(&content[prev_line_end + 1..item_line_start])
            } else {
                Vec::new()
            }
        };

        let line_limit = item_line_end.min(bracket_end);
        let next_same_line = items
            .get(idx + 1)
            .is_some_and(|next| next.start < line_limit);
        let inline_comment = if next_same_line {
            None
        } else {
            let tail = content[item.end..line_limit].trim_end_matches('\r');
            tail.find('#').map(|hash_rel| {
                let before_hash = &tail[..hash_rel];
                let ws_before_hash = match before_hash.find(',') {
                    Some(comma_rel) => &before_hash[comma_rel + 1..],
                    None => before_hash,
                };
                format!("{ws_before_hash}{}", &tail[hash_rel..])
            })
        };

        item_metas.push(CandidateItemMeta {
            value: item.value.clone(),
            preceding_comments,
            inline_comment,
        });
    }

    let trailing_comments = if let Some(last) = items.last() {
        let last_line_end = content[last.end..]
            .find('\n')
            .map_or(content.len(), |rel| last.end + rel);
        if last_line_end < last_nl {
            extract_comment_or_blank_lines(&content[last_line_end + 1..=last_nl])
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    ArrayCommentsMeta {
        opening_comment,
        leading_comments,
        items: item_metas,
        trailing_comments,
        item_indent,
    }
}

fn parse_toml_array_span(
    content: &str,
    bracket_start: usize,
) -> Result<(usize, Vec<ParsedArrayItem>), String> {
    let bytes = content.as_bytes();
    let mut idx = bracket_start;
    let mut depth = 0_usize;
    let mut in_comment = false;
    let mut items = Vec::new();

    while idx < bytes.len() {
        let byte = bytes[idx];
        if in_comment {
            if byte == b'\n' {
                in_comment = false;
            }
            idx += 1;
            continue;
        }
        match byte {
            b'#' => {
                in_comment = true;
                idx += 1;
            }
            b'[' => {
                depth += 1;
                idx += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok((idx, items));
                }
                idx += 1;
            }
            b'"' => {
                let start = idx;
                idx += 1;
                let mut escaped = false;
                let mut closed = false;
                while idx < bytes.len() {
                    let ch = bytes[idx];
                    idx += 1;
                    if escaped {
                        escaped = false;
                    } else if ch == b'\\' {
                        escaped = true;
                    } else if ch == b'"' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated string in strategy_candidates".to_owned());
                }
                if depth == 1 {
                    let parsed =
                        parse_toml_string_literal(&content[start..idx]).ok_or_else(|| {
                            "invalid string literal in strategy_candidates".to_owned()
                        })?;
                    items.push(ParsedArrayItem {
                        value: parsed,
                        start,
                        end: idx,
                    });
                }
            }
            b'\'' => {
                let start = idx;
                idx += 1;
                let mut closed = false;
                while idx < bytes.len() {
                    let ch = bytes[idx];
                    idx += 1;
                    if ch == b'\'' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated literal string in strategy_candidates".to_owned());
                }
                if depth == 1 {
                    let parsed =
                        parse_toml_string_literal(&content[start..idx]).ok_or_else(|| {
                            "invalid literal string in strategy_candidates".to_owned()
                        })?;
                    items.push(ParsedArrayItem {
                        value: parsed,
                        start,
                        end: idx,
                    });
                }
            }
            _ => {
                idx += 1;
            }
        }
    }

    Err("unclosed strategy_candidates array in domains.toml".to_owned())
}

enum CasRollbackOutcome {
    Restored,
    Conflict(String),
    Failed(String),
}

struct DomainSource<'a> {
    name: &'static str,
    original: &'a str,
    patched: &'a str,
}

impl DomainSource<'_> {
    fn changed(&self) -> bool {
        self.original != self.patched
    }
}

struct RollbackContext<'a> {
    dir: &'a Path,
    base: DomainSource<'a>,
    user: Option<DomainSource<'a>>,
    backups: &'a [PathBuf],
    baseline_active: &'a Option<Vec<u8>>,
    expected_bundle: &'a ConfigBundle,
    baseline_store_version: Option<u64>,
}

impl RollbackContext<'_> {
    fn sources(&self) -> impl Iterator<Item = &DomainSource<'_>> {
        std::iter::once(&self.base).chain(self.user.iter())
    }

    fn remove_backups(&self) {
        for backup in self.backups {
            let _ = fs::remove_file(backup);
        }
    }

    fn backup_paths(&self) -> String {
        self.backups
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn is_pre_persist_apply_error(code: &str) -> bool {
    matches!(
        code,
        "invalid_config"
            | "config_locked"
            | "config_unreadable"
            | "config_io_error"
            | "config_stale"
            | "stale_state"
            | "config_apply_unavailable"
            | "config_store_unavailable"
            | "config_path_required"
            | "service_paused"
            | "access_denied"
            | "permission_denied"
            | "unauthorized"
            | "invalid_request"
            | "unknown_command"
            | "version_mismatch"
    )
}

fn read_active_snapshot(dir: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let path = dir.join(ACTIVE_FILE_NAME);
    validate_local_config_path(&path).map_err(std::io::Error::other)?;
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn rollback_domains_if_unchanged(
    ctx: &RollbackContext<'_>,
    require_unchanged_active: bool,
) -> CasRollbackOutcome {
    let dir = ctx.dir;
    let lock = match DirectoryLock::acquire(dir) {
        Ok(lock) => lock,
        Err(ConfigError::Locked { .. }) => {
            return CasRollbackOutcome::Conflict(
                "каталог конфигурации заблокирован другим процессом во время отката".to_owned(),
            );
        }
        Err(error) => {
            return CasRollbackOutcome::Failed(format!(
                "не удалось захватить блокировку каталога конфигурации для отката: {error}"
            ));
        }
    };

    let active = match read_active_snapshot(dir) {
        Ok(active) => active,
        Err(error) => {
            return CasRollbackOutcome::Failed(format!(
                "не удалось перечитать active.toml: {error}"
            ))
        }
    };
    if &active != ctx.baseline_active
        && (require_unchanged_active || !is_calibration_snapshot(dir, ctx))
    {
        return CasRollbackOutcome::Conflict(
            "active.toml изменился после записи domains.toml".to_owned(),
        );
    }

    let base_path = dir.join(DOMAINS_FILE);
    let current_base = validate_local_config_path(&base_path)
        .map_err(std::io::Error::other)
        .and_then(|()| fs::read_to_string(&base_path));
    let current_user = read_user_domains(dir);
    match (current_base, current_user) {
        (Ok(base), Ok(user)) => {
            if base != ctx.base.patched
                || user.as_deref() != ctx.user.as_ref().map(|source| source.patched)
            {
                return CasRollbackOutcome::Conflict(
                    "domains.toml или domains.user.toml был изменён другим процессом после записи; чужие правки не перезаписаны".to_owned(),
                );
            }
        }
        (Err(error), _) => {
            return CasRollbackOutcome::Failed(format!(
                "не удалось перечитать domains.toml: {error}"
            ))
        }
        (_, Err(error)) => {
            return CasRollbackOutcome::Failed(format!(
                "не удалось перечитать domains.user.toml: {error}"
            ))
        }
    }
    let restored = replace_domain_sources(dir, ctx.sources(), true);
    drop(lock);
    match restored {
        Ok(()) => CasRollbackOutcome::Restored,
        Err(error) => CasRollbackOutcome::Failed(error),
    }
}

fn is_calibration_snapshot(dir: &Path, ctx: &RollbackContext<'_>) -> bool {
    use adpi_config::ConfigVersionProvider as _;
    use adpi_config::{ConfigStore, FileConfigStore, SystemClock};
    FileConfigStore::open(dir, std::sync::Arc::new(SystemClock::new())).is_ok_and(|store| {
        ctx.baseline_store_version
            .and_then(|version| version.checked_add(1))
            == Some(store.current_version().get())
            && store.current().as_ref() == ctx.expected_bundle
    })
}

fn format_cas_failure_detail(
    prefix: &str,
    outcome: CasRollbackOutcome,
    ctx: &RollbackContext<'_>,
) -> String {
    match outcome {
        CasRollbackOutcome::Restored => {
            ctx.remove_backups();
            format!("{prefix}; файлы правил откачены к резервной копии")
        }
        CasRollbackOutcome::Conflict(reason) => format!(
            "{prefix}; откат файлов правил отменён из-за конфликта ({reason}); резервная копия сохранена в {}",
            ctx.backup_paths()
        ),
        CasRollbackOutcome::Failed(reason) => format!(
            "{prefix}; откат файлов правил не удался ({reason}); резервная копия сохранена в {}",
            ctx.backup_paths()
        ),
    }
}

fn handle_apply_failure(
    failure: &CliFailure,
    ctx: &RollbackContext<'_>,
    ipc: &mut dyn CalibrateIpc,
    baseline_store_version: Option<u64>,
) -> String {
    let code = failure.payload.code.as_str();
    let base = format!(
        "ConfigCommand::Apply завершился ошибкой ({})",
        failure.payload.message
    );

    if is_pre_persist_apply_error(code) {
        let outcome = rollback_domains_if_unchanged(ctx, true);
        return format_cas_failure_detail(&base, outcome, ctx);
    }

    if code == "policy_apply_failed" {
        return match rollback_domains_if_unchanged(ctx, false) {
            CasRollbackOutcome::Restored => match ipc.apply_config(ctx.dir) {
                Ok(_) => {
                    ctx.remove_backups();
                    format!(
                        "{base}; файлы правил и active.toml синхронизированы обратно к исходной конфигурации"
                    )
                }
                Err(comp_err) if comp_err.payload.code == "policy_apply_failed" => {
                    ctx.remove_backups();
                    format!(
                        "{base}; файлы правил и active.toml возвращены к исходной конфигурации, но повторный ConfigCommand::Apply также вернул policy_apply_failed ({}) — проверьте состояние runtime policy или перезапустите службу",
                        comp_err.payload.message
                    )
                }
                Err(comp_err) => format!(
                    "{base}; файлы правил откачены к исходной конфигурации, но компенсирующий ConfigCommand::Apply завершился ошибкой ({}: {}) — возможно расхождение между файлами правил и active.toml; резервная копия сохранена в {}",
                    comp_err.payload.code,
                    comp_err.payload.message,
                    ctx.backup_paths()
                ),
            },
            CasRollbackOutcome::Conflict(reason) => format!(
                "{base}; active.toml уже продвинулся, но откат файлов правил отменён из-за конфликта ({reason}) — возможно расхождение между файлами правил и active.toml; резервная копия сохранена в {}",
                ctx.backup_paths()
            ),
            CasRollbackOutcome::Failed(reason) => format!(
                "{base}; active.toml уже продвинулся, но откат файлов правил не удался ({reason}) — возможно расхождение между файлами правил и active.toml; резервная копия сохранена в {}",
                ctx.backup_paths()
            ),
        };
    }

    let status_result = ipc.status();
    let after_store_version = status_result.as_ref().ok().and_then(|status| {
        status
            .get("config")
            .and_then(|config| config.get("version"))
            .and_then(Value::as_u64)
    });

    if let (Some(baseline), Some(after)) = (baseline_store_version, after_store_version) {
        if after == baseline {
            let outcome = rollback_domains_if_unchanged(ctx, true);
            return format_cas_failure_detail(
                &format!("{base} (версия store {baseline} не изменилась)"),
                outcome,
                ctx,
            );
        }
        return format!(
            "{base}; исход применения неопределён — версия store изменилась с {baseline} на {after}, поэтому файлы правил не перезаписаны; резервная копия сохранена в {}; проверьте состояние через 'adpi-cli status' и при необходимости выполните 'adpi-cli config apply'",
            ctx.backup_paths()
        );
    }

    let reason = match status_result {
        Err(status_err) => format!(
            "не удалось запросить статус службы ({})",
            status_err.payload.message
        ),
        Ok(_) if baseline_store_version.is_none() => {
            "базовая версия store до применения неизвестна".to_owned()
        }
        Ok(_) => "в ответе status отсутствует версия config.version".to_owned(),
    };
    format!(
        "{base}; исход применения неопределён ({reason}), поэтому файлы правил не перезаписаны; резервная копия сохранена в {}; проверьте состояние через 'adpi-cli status' и при необходимости выполните 'adpi-cli config apply'",
        ctx.backup_paths()
    )
}

fn apply_calibration_results(
    target: &CalibrateTarget,
    results: &[TargetCalibration],
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    baseline_store_version: Option<u64>,
) -> ApplySummary {
    if !has_applicable_winners(results) {
        let notes = results
            .iter()
            .map(|item| {
                let label = match item.service {
                    Some(service) => service.label_ru(),
                    None => item.resolution.domain.as_str(),
                };
                if item.direct_accessible {
                    format!("{label}: доступен напрямую — domains.toml не изменён")
                } else {
                    format!("{label}: рабочая стратегия не найдена — domains.toml не изменён")
                }
            })
            .collect();
        return ApplySummary {
            requested: true,
            applied: false,
            config_dir: data_root.map(|dir| dir.display().to_string()),
            updated_patterns: Vec::new(),
            added_patterns: Vec::new(),
            notes,
            error: None,
        };
    }

    let Some(dir) = data_root else {
        return ApplySummary {
            requested: true,
            applied: false,
            config_dir: None,
            updated_patterns: Vec::new(),
            added_patterns: Vec::new(),
            notes: Vec::new(),
            error: Some(
                "переменная окружения ProgramData не задана — невозможно найти domains.toml"
                    .to_owned(),
            ),
        };
    };

    let dir_display = dir.display().to_string();
    let dir_lock = match DirectoryLock::acquire(dir) {
        Ok(lock) => lock,
        Err(error) => {
            let detail = match error {
                ConfigError::Locked { .. } => format!(
                    "каталог конфигурации {} заблокирован другим процессом ({error}); повторите попытку позже",
                    dir.display()
                ),
                other => format!(
                    "не удалось захватить блокировку каталога конфигурации {}: {other}",
                    dir.display()
                ),
            };
            return ApplySummary {
                requested: true,
                applied: false,
                config_dir: Some(dir_display),
                updated_patterns: Vec::new(),
                added_patterns: Vec::new(),
                notes: Vec::new(),
                error: Some(detail),
            };
        }
    };

    let failed = |error| ApplySummary {
        requested: true,
        applied: false,
        config_dir: Some(dir_display.clone()),
        updated_patterns: Vec::new(),
        added_patterns: Vec::new(),
        notes: Vec::new(),
        error: Some(error),
    };
    let read = |name| -> Result<String, String> {
        let path = dir.join(name);
        validate_local_config_path(&path).map_err(|error| error.to_string())?;
        fs::read_to_string(&path)
            .map_err(|error| format!("не удалось прочитать {}: {error}", path.display()))
    };
    let old_domains = match read(DOMAINS_FILE) {
        Ok(text) => text,
        Err(error) => return failed(error),
    };
    let user_domains = match read_user_domains(dir) {
        Ok(text) => text,
        Err(error) => return failed(error.to_string()),
    };
    let user_rules = match user_domains.as_deref().map(parse_user_domains).transpose() {
        Ok(rules) => rules,
        Err(error) => return failed(error.to_string()),
    };
    let shadowed: BTreeSet<_> = user_rules
        .iter()
        .flat_map(|file| &file.rules)
        .map(|rule| rule.pattern.as_str())
        .collect();
    let user_owns_exact = match target {
        CalibrateTarget::Domain(domain) => {
            canonical_rule_pattern(domain).is_ok_and(|pattern| shadowed.contains(pattern.as_str()))
        }
        _ => false,
    };
    let mut base_patch =
        match patch_domain_source(&old_domains, target, results, &shadowed, !user_owns_exact) {
            Ok(outcome) => outcome,
            Err(error) => return failed(format!("ошибка разбора domains.toml: {error}")),
        };
    let add_to_user = user_domains.is_some() && !base_patch.added_patterns.is_empty();
    if add_to_user {
        base_patch.content.clone_from(&old_domains);
        base_patch.added_patterns.clear();
    }
    let user_patch = match user_domains
        .as_deref()
        .map(|text| patch_domain_source(text, target, results, &BTreeSet::new(), add_to_user))
        .transpose()
    {
        Ok(outcome) => outcome,
        Err(error) => return failed(format!("ошибка разбора domains.user.toml: {error}")),
    };
    let base = DomainSource {
        name: DOMAINS_FILE,
        original: &old_domains,
        patched: &base_patch.content,
    };
    let user = user_domains
        .as_deref()
        .zip(user_patch.as_ref())
        .map(|(original, patch)| DomainSource {
            name: DOMAINS_USER_FILE,
            original,
            patched: &patch.content,
        });
    let changes = || {
        std::iter::once(&base)
            .chain(user.iter())
            .filter(|source| source.changed())
    };
    if let Some(patch) = &user_patch {
        base_patch
            .updated_patterns
            .extend(patch.updated_patterns.iter().cloned());
        base_patch
            .added_patterns
            .extend(patch.added_patterns.iter().cloned());
        if !patch.updated_patterns.is_empty() || base_patch.updated_patterns.is_empty() {
            base_patch.notes.extend(patch.notes.iter().cloned());
        }
    }
    if changes().next().is_none() {
        return ApplySummary {
            requested: true,
            applied: false,
            config_dir: Some(dir_display),
            updated_patterns: base_patch.updated_patterns,
            added_patterns: base_patch.added_patterns,
            notes: base_patch.notes,
            error: None,
        };
    }

    let service_toml = match read(SERVICE_FILE) {
        Ok(text) => text,
        Err(error) => return failed(error),
    };
    let strategies_toml = match read(STRATEGIES_FILE) {
        Ok(text) => text,
        Err(error) => return failed(error),
    };
    let (bundle, _) = match ConfigBundle::from_toml_sources(
        &service_toml,
        base.patched,
        &strategies_toml,
        user.as_ref().map(|source| source.patched),
    ) {
        Ok(bundle) => bundle,
        Err(error) => {
            return failed(format!(
                "новые правила не прошли разбор ConfigBundle: {error}"
            ))
        }
    };
    if let Err(error) = validate_bundle(&bundle) {
        return failed(format!(
            "новый бандл не прошёл validate_bundle (изменения отменены): {error}"
        ));
    }

    let baseline_active = match read_active_snapshot(dir) {
        Ok(active) => active,
        Err(error) => return failed(format!("не удалось прочитать active.toml: {error}")),
    };
    let mut backups = Vec::new();
    for source in changes() {
        match write_unique_temp_file(dir, source.name, source.original.as_bytes()) {
            Ok(path) => backups.push(path),
            Err(error) => {
                for backup in &backups {
                    let _ = fs::remove_file(backup);
                }
                return failed(format!(
                    "не удалось создать резервную копию {}: {error}",
                    source.name
                ));
            }
        }
    }
    let ctx = RollbackContext {
        dir,
        base,
        user,
        backups: &backups,
        baseline_active: &baseline_active,
        expected_bundle: &bundle,
        baseline_store_version,
    };
    if let Err(error) = replace_domain_sources(dir, ctx.sources(), false) {
        return failed(format!(
            "{error}; резервные копии сохранены в {}",
            ctx.backup_paths()
        ));
    }

    // Освобождаем lock каталога до IPC-вызова, чтобы FileConfigStore::apply в службе не получил Locked.
    drop(dir_lock);

    match ipc.apply_config(dir) {
        Ok(response) => {
            ctx.remove_backups();
            let applied = response
                .get("applied")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut notes = base_patch.notes;
            if !applied {
                notes.push(
                    "изменения сохранены в конфигурации, но не применены к активному пакетному конвейеру (applied = false)"
                        .to_owned(),
                );
            }
            ApplySummary {
                requested: true,
                applied,
                config_dir: Some(dir_display),
                updated_patterns: base_patch.updated_patterns,
                added_patterns: base_patch.added_patterns,
                notes,
                error: None,
            }
        }
        Err(failure) => {
            let err_msg = handle_apply_failure(&failure, &ctx, ipc, baseline_store_version);
            ApplySummary {
                requested: true,
                applied: false,
                config_dir: Some(dir_display),
                updated_patterns: Vec::new(),
                added_patterns: Vec::new(),
                notes: base_patch.notes,
                error: Some(err_msg),
            }
        }
    }
}

fn next_temp_path(dir: &Path, name: &str) -> PathBuf {
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    dir.join(format!(".{name}.{pid}.{seq}.tmp"))
}

fn write_unique_temp_file(dir: &Path, name: &str, content: &[u8]) -> std::io::Result<PathBuf> {
    for _ in 0..32 {
        let candidate = next_temp_path(dir, name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                if let Err(error) = file.write_all(content).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    return Err(error);
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "cannot allocate unique temporary file",
    ))
}

fn replace_domain_sources<'a>(
    dir: &Path,
    sources: impl Iterator<Item = &'a DomainSource<'a>>,
    rollback: bool,
) -> Result<(), String> {
    let mut pending = Vec::new();
    for source in sources.filter(|source| source.changed()) {
        let content = if rollback {
            source.original
        } else {
            source.patched
        };
        match write_unique_temp_file(dir, source.name, content.as_bytes()) {
            Ok(temp) => pending.push((source, temp)),
            Err(error) => {
                for (_, temp) in pending {
                    let _ = fs::remove_file(temp);
                }
                return Err(format!("не удалось подготовить {}: {error}", source.name));
            }
        }
    }
    for (index, (source, temp)) in pending.iter().enumerate() {
        if let Err(error) = fs::rename(temp, dir.join(source.name)) {
            let mut detail = format!("не удалось атомарно записать {}: {error}", source.name);
            for (applied, _) in pending[..index].iter().rev() {
                let content = if rollback {
                    applied.patched
                } else {
                    applied.original
                };
                let result = write_unique_temp_file(dir, applied.name, content.as_bytes())
                    .and_then(|temp| {
                        let result = fs::rename(&temp, dir.join(applied.name));
                        if result.is_err() {
                            let _ = fs::remove_file(temp);
                        }
                        result
                    });
                if let Err(error) = result {
                    detail.push_str(&format!(
                        "; не удалось восстановить {}: {error}",
                        applied.name
                    ));
                }
            }
            for (_, temp) in &pending[index..] {
                let _ = fs::remove_file(temp);
            }
            return Err(detail);
        }
    }
    Ok(())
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
                    "победитель"
                } else if trial.total_successes() > 0 {
                    "прошла"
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
        out.push_str(&format!("  Вывод: {}\n\n", target.note));
    }

    append_apply_summary(&mut out, &report.apply);

    out
}

fn append_apply_summary(out: &mut String, apply: &ApplySummary) {
    if !apply.requested {
        return;
    }
    out.push_str("Применение (--apply):\n");
    if let Some(dir) = &apply.config_dir {
        out.push_str(&format!("  Каталог: {dir}\n"));
    }
    let status = if apply.applied {
        "правила доменов обновлены и применены через ConfigCommand::Apply"
    } else if apply.error.is_some() {
        "применение не подтверждено"
    } else if !apply.updated_patterns.is_empty() || !apply.added_patterns.is_empty() {
        "правила доменов сохранены (не применены к активному конвейеру)"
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
    if let Some(err) = &apply.error {
        out.push_str(&format!("  Ошибка: {err}\n"));
    }
}

fn render_json(report: &CalibrationReport) -> String {
    let targets: Vec<Value> = report
        .targets
        .iter()
        .map(|target| {
            let trials: Vec<Value> = target
                .strategy_trials
                .iter()
                .map(|trial| {
                    json!({
                        "strategy": trial.strategy,
                        "initial_successes": trial.initial_successes,
                        "initial_attempts": trial.initial_attempts,
                        "recheck_successes": trial.recheck_successes,
                        "recheck_attempts": trial.recheck_attempts,
                        "total_successes": trial.total_successes(),
                        "total_attempts": trial.total_attempts(),
                        "median_latency_ms": trial.median_latency_ms(),
                        "latencies_ms": trial.latencies_ms,
                        "errors": trial.errors,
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
                "direct": target.direct_trial.as_ref().map(|trial| json!({
                    "successes": trial.initial_successes,
                    "attempts": trial.initial_attempts,
                    "median_latency_ms": trial.median_latency_ms(),
                })),
                "winner": target.winner,
                "winner_median_ms": target.winner_median_ms,
                "note": target.note,
                "trials": trials,
            })
        })
        .collect();

    json!({
        "control": {
            "domain": report.control.domain,
            "ok": report.control.ok,
            "target_ip": report.control.target_ip.map(|ip| ip.to_string()),
            "latency_ms": report.control.latency_ms,
            "detail": report.control.detail,
        },
        "enabled_strategies": report.enabled_strategies,
        "targets": targets,
        "apply": {
            "requested": report.apply.requested,
            "applied": report.apply.applied,
            "config_dir": report.apply.config_dir,
            "updated_patterns": report.apply.updated_patterns,
            "added_patterns": report.apply.added_patterns,
            "notes": report.apply.notes,
            "error": report.apply.error,
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    const SAMPLE_SERVICE_TOML: &str = r#"version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = false
quic = false
ports = [80, 443]

[queue]
capacity = 1024
batch_size = 32
max_wait_micros = 2000

[limits]
start_mode = "demand"
auto_switch = false
max_switches_per_domain_per_hour = 6
max_probes_per_domain_per_hour = 12
min_dwell_seconds = 60
handshake_budget_micros = 5000
max_data_packets = 0

[limits.updates]
mode = "automatic"
source = "github_releases"

[breaker]
failures = 3
window_seconds = 60
cooldown_seconds = 60
"#;

    const SAMPLE_STRATEGIES_TOML: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10
[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = false

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10
[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20
[strategies.parameters]
fake_host = "www.google.com"
ttl = 8
repeats = 2
seq_offset = 1000
split_offset = 1

[[strategies]]
id = "http_host_split"
enabled = true
risk = "low"
cost = 15
[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_fake_badsum"
enabled = true
risk = "medium"
cost = 25
[[strategies.steps]]
kind = "fake"
fake_host = "www.google.com"
ttl = 8
repeats = 2
seq_offset = 1000
badsum = true
[[strategies.steps]]
kind = "split"
split_positions = ["sni", "midsld"]
"#;

    enum MockApplyAction {
        None,
        HoldDirectoryLock,
        OverwriteDomains(String),
        PersistActiveSnapshot,
    }

    struct MockIpc {
        status_payload: Value,
        status_outcomes: VecDeque<Result<Value, CliFailure>>,
        status_action: Option<Box<dyn FnOnce()>>,
        events: Vec<String>,
        active_override: Option<String>,
        fail_set_override: bool,
        apply_error: Option<CliFailure>,
        apply_outcomes: VecDeque<Result<Value, CliFailure>>,
        apply_actions: VecDeque<MockApplyAction>,
        apply_calls: usize,
        applied_domains_snapshots: Vec<String>,
        held_lock: Option<DirectoryLock>,
    }

    impl MockIpc {
        fn new(enabled_strategies: Option<Vec<&str>>) -> Self {
            let mut status = json!({
                "service": "AdaptiveDPI",
                "state": "running",
                "paused": false,
                "pipeline": "attached",
                "fatal": false,
            });
            if let Some(strategies) = enabled_strategies {
                status["enabled_strategies"] = json!(strategies);
            }
            Self {
                status_payload: status,
                status_outcomes: VecDeque::new(),
                status_action: None,
                events: Vec::new(),
                active_override: None,
                fail_set_override: false,
                apply_error: None,
                apply_outcomes: VecDeque::new(),
                apply_actions: VecDeque::new(),
                apply_calls: 0,
                applied_domains_snapshots: Vec::new(),
                held_lock: None,
            }
        }
    }

    impl CalibrateIpc for MockIpc {
        fn status(&mut self) -> Result<Value, CliFailure> {
            self.events.push("status".to_owned());
            if let Some(action) = self.status_action.take() {
                action();
            }
            if let Some(outcome) = self.status_outcomes.pop_front() {
                return outcome;
            }
            Ok(self.status_payload.clone())
        }

        fn set_test_override(
            &mut self,
            domain: &str,
            strategy: &str,
            ttl_secs: u64,
        ) -> Result<(), CliFailure> {
            self.events
                .push(format!("set:{domain}:{strategy}:{ttl_secs}"));
            if self.fail_set_override {
                return Err(CliFailure::new(
                    ExitCode::Runtime,
                    "access_denied",
                    "access denied",
                ));
            }
            self.active_override = Some(strategy.to_owned());
            Ok(())
        }

        fn clear_test_override(&mut self) -> Result<(), CliFailure> {
            self.events.push("clear".to_owned());
            self.active_override = None;
            Ok(())
        }

        fn apply_config(&mut self, config_dir: &Path) -> Result<Value, CliFailure> {
            self.apply_calls += 1;
            self.events.push(format!("apply:{}", config_dir.display()));
            if let Ok(domains) = fs::read_to_string(config_dir.join(DOMAINS_FILE)) {
                self.applied_domains_snapshots.push(domains);
            }
            match self
                .apply_actions
                .pop_front()
                .unwrap_or(MockApplyAction::None)
            {
                MockApplyAction::None => {}
                MockApplyAction::HoldDirectoryLock => {
                    let lock = DirectoryLock::acquire(config_dir).expect(
                        "apply_calibration_results must release DirectoryLock before ipc.apply_config",
                    );
                    self.held_lock = Some(lock);
                }
                MockApplyAction::PersistActiveSnapshot => {
                    persist_concurrent_snapshot(config_dir);
                }
                MockApplyAction::OverwriteDomains(content) => {
                    fs::write(config_dir.join(DOMAINS_FILE), content)
                        .expect("simulate concurrent domains.toml edit");
                }
            }
            if let Some(outcome) = self.apply_outcomes.pop_front() {
                return outcome;
            }
            if let Some(err) = &self.apply_error {
                return Err(CliFailure::new(
                    err.code,
                    &err.payload.code,
                    err.payload.message.clone(),
                ));
            }
            Ok(json!({ "applied": true }))
        }
    }

    struct MockProber {
        resolutions: BTreeMap<String, TargetResolution>,
        outcomes: BTreeMap<String, VecDeque<TlsAttemptOutcome>>,
        default_ip: Ipv4Addr,
    }

    impl MockProber {
        fn new() -> Self {
            Self {
                resolutions: BTreeMap::new(),
                outcomes: BTreeMap::new(),
                default_ip: Ipv4Addr::new(93, 184, 216, 34),
            }
        }

        fn with_control_ok(mut self) -> Self {
            self.resolutions.insert(
                CONTROL_DOMAIN.to_owned(),
                TargetResolution {
                    domain: CONTROL_DOMAIN.to_owned(),
                    dns_status: "match",
                    system_addresses: vec!["93.184.216.34".to_owned()],
                    system_sinkhole: false,
                    system_error: None,
                    doh_addresses: vec!["93.184.216.34".to_owned()],
                    doh_error: None,
                    target_ip: Some(self.default_ip),
                },
            );
            self.outcomes.insert(
                format!("{CONTROL_DOMAIN}:direct"),
                VecDeque::from([TlsAttemptOutcome::Success { latency_ms: 25 }]),
            );
            self
        }

        fn set_domain_ip(&mut self, domain: &str, ip: Ipv4Addr) {
            self.resolutions.insert(
                domain.to_owned(),
                TargetResolution {
                    domain: domain.to_owned(),
                    dns_status: "match",
                    system_addresses: vec![ip.to_string()],
                    system_sinkhole: false,
                    system_error: None,
                    doh_addresses: vec![ip.to_string()],
                    doh_error: None,
                    target_ip: Some(ip),
                },
            );
        }

        fn push_outcomes(&mut self, key: &str, list: Vec<TlsAttemptOutcome>) {
            self.outcomes
                .entry(key.to_owned())
                .or_default()
                .extend(list);
        }
    }

    // В run_with_deps `ipc` заимствован внутри OverrideGuard, поэтому
    // пробы используют собственную очередь исходов по домену.
    impl CalibrateProber for MockProber {
        fn resolve_target(&mut self, domain: &str) -> TargetResolution {
            self.resolutions
                .get(domain)
                .cloned()
                .unwrap_or_else(|| TargetResolution {
                    domain: domain.to_owned(),
                    dns_status: "match",
                    system_addresses: vec![self.default_ip.to_string()],
                    system_sinkhole: false,
                    system_error: None,
                    doh_addresses: vec![self.default_ip.to_string()],
                    doh_error: None,
                    target_ip: Some(self.default_ip),
                })
        }

        fn probe_tls(
            &mut self,
            domain: &str,
            _ip: Ipv4Addr,
            _timeout: Duration,
        ) -> TlsAttemptOutcome {
            if let Some(queue) = self.outcomes.get_mut(&format!("{domain}:direct")) {
                if let Some(outcome) = queue.pop_front() {
                    return outcome;
                }
            }
            if let Some(queue) = self.outcomes.get_mut(domain) {
                if let Some(outcome) = queue.pop_front() {
                    return outcome;
                }
            }
            TlsAttemptOutcome::Failed {
                latency_ms: Some(100),
                reason: "mock timeout".to_owned(),
            }
        }
    }

    fn temp_config_dir(tag: &str) -> PathBuf {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "adpi-cli-calibrate-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn candidate_order_follows_priority_and_includes_autottl_when_enabled() {
        let enabled = vec![
            "tls_split".to_owned(),
            "http_host_split".to_owned(),
            "tls_fake_autottl".to_owned(),
            "tls_fake_sni".to_owned(),
            "tls_multidisorder".to_owned(),
            "tls_custom_extra".to_owned(),
        ];
        assert_eq!(
            order_candidate_strategies(&enabled),
            vec![
                "tls_multidisorder",
                "tls_fake_sni",
                "tls_split",
                "tls_fake_autottl",
                "tls_custom_extra",
            ]
        );
    }

    #[test]
    fn override_guard_sends_clear_on_drop_and_early_error() {
        let mut ipc = MockIpc::new(Some(vec!["tls_fake_sni"]));
        {
            let _guard =
                OverrideGuard::activate(&mut ipc, "youtube.com", "tls_fake_sni", 12).expect("set");
        }
        assert_eq!(ipc.active_override, None);
        assert_eq!(ipc.events, vec!["set:youtube.com:tls_fake_sni:12", "clear"]);

        let mut ipc_err = MockIpc::new(Some(vec!["tls_fake_sni"]));
        fn fallible_phase(ipc: &mut MockIpc) -> Result<(), &'static str> {
            let _guard =
                OverrideGuard::activate(ipc, "discord.com", "tls_fake_sni", 25).expect("activate");
            Err("simulated probe error")
        }
        assert_eq!(fallible_phase(&mut ipc_err), Err("simulated probe error"));
        assert_eq!(ipc_err.active_override, None);
        assert_eq!(
            ipc_err.events,
            vec!["set:discord.com:tls_fake_sni:15", "clear"]
        );

        let mut ipc_fail_set = MockIpc::new(Some(vec!["tls_fake_sni"]));
        ipc_fail_set.fail_set_override = true;
        assert!(OverrideGuard::activate(&mut ipc_fail_set, "x.com", "tls_fake_sni", 10).is_err());
        assert_eq!(ipc_fail_set.events, vec!["set:x.com:tls_fake_sni:10"]);
    }

    #[test]
    fn direct_baseline_2_of_2_marks_accessible_without_strategy_enumeration() {
        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        let mut prober = MockProber::new().with_control_ok();
        prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
        prober.push_outcomes(
            "youtube.com:direct",
            vec![
                TlsAttemptOutcome::Success { latency_ms: 30 },
                TlsAttemptOutcome::Success { latency_ms: 50 },
            ],
        );

        let result = run_with_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::Apply,
            OutputFormat::Json,
            None,
            &mut ipc,
            &mut prober,
        );
        assert_eq!(result.code, ExitCode::Ok);
        let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
        assert_eq!(doc["targets"][0]["direct_accessible"], true);
        assert_eq!(doc["targets"][0]["winner"], "direct");
        assert_eq!(doc["targets"][0]["trials"].as_array().unwrap().len(), 0);
        assert_eq!(doc["apply"]["requested"], true);
        assert_eq!(doc["apply"]["applied"], false);
        assert!(doc["apply"]["error"].is_null());
        // Baseline tested direct under SetTestOverride + ClearTestOverride, no extra overrides.
        assert_eq!(
            ipc.events,
            vec!["status", "set:youtube.com:direct:12", "clear"]
        );
        assert_eq!(ipc.apply_calls, 0);
    }

    #[test]
    fn ranking_rechecks_top_2_and_picks_reliable_fastest_winner() {
        // Тестируем ранжирование через последовательность исходов:
        // direct (2 fail), затем tls_multidisorder (2 ok: 120, 140), tls_fake_sni (2 ok: 80, 100),
        // tls_fake_badsum (1 ok, 1 fail), затем перепроверка топ-2:
        // #1 по первичному (tls_fake_sni 2/2 90ms) -> 2 fail (флуктуация!),
        // #2 по первичному (tls_multidisorder 2/2 130ms) -> 2 ok (110, 130)!
        let mut ipc = MockIpc::new(Some(vec![
            "tls_multidisorder",
            "tls_fake_sni",
            "tls_fake_badsum",
        ]));
        let mut prober = MockProber::new().with_control_ok();
        prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
        prober.push_outcomes(
            "youtube.com:direct",
            vec![
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(4000),
                    reason: "timeout".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(4000),
                    reason: "timeout".to_owned(),
                },
            ],
        );
        prober.push_outcomes(
            "youtube.com",
            vec![
                // tls_multidisorder initial: 2/2 (120, 140 -> 130)
                TlsAttemptOutcome::Success { latency_ms: 120 },
                TlsAttemptOutcome::Success { latency_ms: 140 },
                // tls_fake_sni initial: 2/2 (80, 100 -> 90)
                TlsAttemptOutcome::Success { latency_ms: 80 },
                TlsAttemptOutcome::Success { latency_ms: 100 },
                // tls_fake_badsum initial: 1/2
                TlsAttemptOutcome::Success { latency_ms: 70 },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                // recheck #1: tls_fake_sni (was fastest 90ms) -> 0/2!
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                // recheck #2: tls_multidisorder -> 2/2 (110, 130)
                TlsAttemptOutcome::Success { latency_ms: 110 },
                TlsAttemptOutcome::Success { latency_ms: 130 },
            ],
        );

        let result = run_with_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::DryRun,
            OutputFormat::Json,
            None,
            &mut ipc,
            &mut prober,
        );
        assert_eq!(result.code, ExitCode::Ok);
        let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
        assert_eq!(doc["targets"][0]["winner"], "tls_multidisorder");
        assert_eq!(doc["targets"][0]["winner_median_ms"], 125);
        assert_eq!(
            doc["targets"][0]["trials"][0]["strategy"],
            "tls_multidisorder"
        );
        assert_eq!(doc["targets"][0]["trials"][0]["total_successes"], 4);
    }

    #[test]
    fn all_failed_strategies_recommend_no_change_and_apply_leaves_file_untouched() {
        let dir = temp_config_dir("all-failed");
        let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

        let mut ipc = MockIpc::new(None); // заодно проверяем fallback чтения из data_root!
        let mut prober = MockProber::new().with_control_ok();

        let result = run_with_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::Apply,
            OutputFormat::Text,
            Some(&dir),
            &mut ipc,
            &mut prober,
        );
        assert_eq!(result.code, ExitCode::Ok);
        assert!(result.stdout.contains("не изменяйте domains.toml"));
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            domains_original
        );
        assert_eq!(ipc.apply_calls, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn surgical_domains_patch_preserves_comments_single_and_multiline_and_skips_custom_tls_split() {
        let original = "\
# Главный комментарий файла
version = 1

# Комментарий перед YouTube
[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"] # inline note

[[rules]]
pattern = \"*.googlevideo.com\"
action = \"allow\"
strategy_candidates = [
  \"tls_fake_sni\",
  \"tls_multidisorder\",
]

# Специализированное правило с единственным tls_split должно сохраниться в групповом режиме
[[rules]]
pattern = \"*.c.youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_split\"]

# Исключение не трогается
[[rules]]
pattern = \"accounts.youtube.com\"
action = \"exclude\"

# Не-TLS правило для GitHub не трогается
[[rules]]
pattern = \"github.com\"
action = \"allow\"
strategy_candidates = [\"http_host_split\"]
";

        let target_res = TargetCalibration {
            service: Some(CalibrateService::YouTube),
            resolution: TargetResolution {
                domain: "youtube.com".to_owned(),
                dns_status: "match",
                system_addresses: vec!["142.250.74.14".to_owned()],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec!["142.250.74.14".to_owned()],
                doh_error: None,
                target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
            },
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: Vec::new(),
            winner: Some("tls_fake_badsum".to_owned()),
            winner_median_ms: Some(90),
            note: "ok".to_owned(),
        };

        let patched = patch_domains_toml(
            original,
            &CalibrateTarget::Service(CalibrateService::YouTube),
            &[target_res],
        )
        .expect("patch succeeds");

        assert!(patched.content.contains("# Главный комментарий файла"));
        assert!(patched.content.contains("# Комментарий перед YouTube"));
        assert!(patched.content.contains(
            "strategy_candidates = [\"tls_fake_badsum\", \"tls_fake_sni\", \"tls_multidisorder\"] # inline note"
        ));
        assert!(patched.content.contains(
            "strategy_candidates = [\n  \"tls_fake_badsum\",\n  \"tls_fake_sni\",\n  \"tls_multidisorder\",\n]"
        ));
        assert!(patched.content.contains("pattern = \"*.c.youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]"));
        assert!(patched.content.contains("pattern = \"github.com\"\naction = \"allow\"\nstrategy_candidates = [\"http_host_split\"]"));
        assert_eq!(
            patched.updated_patterns,
            vec!["youtube.com", "*.googlevideo.com"]
        );

        let bundle = ConfigBundle::from_toml_strs(
            SAMPLE_SERVICE_TOML,
            &patched.content,
            SAMPLE_STRATEGIES_TOML,
        )
        .expect("patched bundle parses");
        validate_bundle(&bundle).expect("patched bundle validates");
    }

    #[test]
    fn apply_rolls_back_domains_toml_on_ipc_failure_and_rejects_invalid_bundle() {
        let dir = temp_config_dir("rollback");
        let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();

        // 1. Ошибка валидации до записи на диск (несуществующая стратегия "tls_unknown_bad").
        let bad_target = TargetCalibration {
            service: None,
            resolution: TargetResolution {
                domain: "youtube.com".to_owned(),
                dns_status: "match",
                system_addresses: vec![],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec![],
                doh_error: None,
                target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
            },
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: Vec::new(),
            winner: Some("tls_unknown_bad".to_owned()),
            winner_median_ms: Some(50),
            note: "ok".to_owned(),
        };
        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder"]));
        let summary_bad = apply_calibration_results(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            &[bad_target],
            Some(&dir),
            &mut ipc,
            Some(1),
        );
        assert!(!summary_bad.applied);
        assert!(summary_bad.error.is_some());
        assert_eq!(ipc.apply_calls, 0);
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            original
        );

        // 2. Ошибка IPC ConfigCommand::Apply -> файл откатывается к оригиналу.
        let good_target = TargetCalibration {
            service: None,
            resolution: TargetResolution {
                domain: "youtube.com".to_owned(),
                dns_status: "match",
                system_addresses: vec![],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec![],
                doh_error: None,
                target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
            },
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: Vec::new(),
            winner: Some("tls_multidisorder".to_owned()),
            winner_median_ms: Some(80),
            note: "ok".to_owned(),
        };
        ipc.apply_error = Some(CliFailure::new(
            ExitCode::Runtime,
            "config_apply_unavailable",
            "simulated apply failure",
        ));
        let summary_err = apply_calibration_results(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            &[good_target],
            Some(&dir),
            &mut ipc,
            Some(1),
        );
        assert!(!summary_err.applied);
        assert!(summary_err.error.as_deref().unwrap().contains("откачен"));
        assert_eq!(ipc.apply_calls, 1);
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            original
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_hello_has_valid_tls_record_and_sni_extension() {
        let hello = build_tls_client_hello("youtube.com");
        assert_eq!(hello[0], 0x16);
        assert_eq!(&hello[1..3], &[0x03, 0x01]);
        let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(record_len + 5, hello.len());
        assert_eq!(hello[5], 0x01);
        assert!(hello.windows(11).any(|w| w == b"youtube.com"));
    }

    #[test]
    fn domain_mode_adds_new_allow_rule_when_missing_and_skips_exclude_rules() {
        let original = "\
version = 1

[[rules]]
pattern = \"blocked.example\"
action = \"exclude\"
";
        let target_new = TargetCalibration {
            service: None,
            resolution: TargetResolution {
                domain: "fresh.example".to_owned(),
                dns_status: "mismatch",
                system_addresses: vec!["10.0.0.1".to_owned()],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec!["93.184.216.34".to_owned()],
                doh_error: None,
                target_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
            },
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: vec![StrategyTrial {
                strategy: "tls_fake_sni".to_owned(),
                order_index: 0,
                initial_successes: 2,
                initial_attempts: 2,
                recheck_successes: 2,
                recheck_attempts: 2,
                latencies_ms: vec![45, 55],
                errors: Vec::new(),
            }],
            winner: Some("tls_fake_sni".to_owned()),
            winner_median_ms: Some(50),
            note: "ok".to_owned(),
        };

        let patched = patch_domains_toml(
            original,
            &CalibrateTarget::Domain("fresh.example".to_owned()),
            &[target_new],
        )
        .expect("patch new rule");
        assert_eq!(patched.added_patterns, vec!["fresh.example"]);
        assert!(patched.content.contains("pattern = \"fresh.example\""));
        assert!(patched
            .content
            .contains("strategy_candidates = [\"tls_fake_sni\"]"));
        let bundle = ConfigBundle::from_toml_strs(
            SAMPLE_SERVICE_TOML,
            &patched.content,
            SAMPLE_STRATEGIES_TOML,
        )
        .expect("bundle parses");
        validate_bundle(&bundle).expect("bundle validates");

        let target_excl = TargetCalibration {
            service: None,
            resolution: TargetResolution {
                domain: "blocked.example".to_owned(),
                dns_status: "match",
                system_addresses: vec![],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec![],
                doh_error: None,
                target_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
            },
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: Vec::new(),
            winner: Some("tls_fake_sni".to_owned()),
            winner_median_ms: Some(50),
            note: "ok".to_owned(),
        };
        let unchanged = patch_domains_toml(
            original,
            &CalibrateTarget::Domain("blocked.example".to_owned()),
            &[target_excl],
        )
        .expect("patch exclude skips");
        assert_eq!(unchanged.content, original);
        assert!(unchanged.notes[0].contains("exclude"));
    }

    #[test]
    fn aborts_when_control_domain_is_unreachable_or_service_is_paused() {
        let mut ipc = MockIpc::new(Some(vec!["tls_fake_sni"]));
        let mut prober = MockProber::new(); // control domain fails
        let control_fail = run_with_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::DryRun,
            OutputFormat::Json,
            None,
            &mut ipc,
            &mut prober,
        );
        assert_eq!(control_fail.code, ExitCode::Runtime);
        let doc: Value = serde_json::from_str(&control_fail.stderr).expect("json error");
        assert_eq!(doc["code"], "control_unreachable");

        ipc.status_payload["paused"] = json!(true);
        let paused_err = run_with_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::DryRun,
            OutputFormat::Json,
            None,
            &mut ipc,
            &mut prober,
        );
        assert_eq!(paused_err.code, ExitCode::Runtime);
        let doc: Value = serde_json::from_str(&paused_err.stderr).expect("json error");
        assert_eq!(doc["code"], "service_paused");
    }

    #[test]
    fn transport_ipc_sends_override_and_config_apply_wire_commands() {
        use adpi_ipc::transport::MemoryTransport;
        use adpi_ipc::{decode_frame, encode_frame, RecvFrame, Response};

        let (mut client, mut server) = MemoryTransport::pair();
        let handle = std::thread::spawn(move || {
            let mut commands = Vec::new();
            for _ in 0..4 {
                let RecvFrame::Frame(frame) = server
                    .recv_frame_until(Instant::now() + Duration::from_secs(2))
                    .unwrap()
                else {
                    panic!("expected frame");
                };
                let req =
                    Request::from_json(std::str::from_utf8(decode_frame(&frame).unwrap()).unwrap())
                        .unwrap();
                commands.push(req.command.clone());
                let resp = Response::success(req.request_id, json!({ "ok": true }));
                let encoded = encode_frame(resp.to_json().unwrap().as_bytes()).unwrap();
                server.send_frame(&encoded).unwrap();
            }
            commands
        });

        let dir = temp_config_dir("wire");
        {
            let mut ipc = TransportIpc::new(&mut client, Duration::from_secs(2));
            ipc.status().expect("status");
            ipc.set_test_override("youtube.com", "tls_fake_sni", 12)
                .expect("set override");
            ipc.clear_test_override().expect("clear override");
            ipc.apply_config(&dir).expect("apply config");
        }
        let seen = handle.join().unwrap();
        assert_eq!(seen[0], Command::Status);
        assert_eq!(
            seen[1],
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_fake_sni".to_owned(),
                ttl_secs: 12,
            }
        );
        assert_eq!(seen[2], Command::ClearTestOverride);
        assert!(matches!(seen[3], Command::Config(ConfigCommand::Apply(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ask_apply_confirms_with_y_and_cyrillic_da_without_recalibrating() {
        use std::io::Cursor;

        for answer in ["y\n", "Да\n"] {
            let dir = temp_config_dir("ask-confirm");
            let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]\n";
            fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
            fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
            fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

            let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
            let mut prober = MockProber::new().with_control_ok();
            prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
            prober.push_outcomes(
                "youtube.com:direct",
                vec![
                    TlsAttemptOutcome::Failed {
                        latency_ms: Some(1000),
                        reason: "timeout".to_owned(),
                    },
                    TlsAttemptOutcome::Failed {
                        latency_ms: Some(1000),
                        reason: "timeout".to_owned(),
                    },
                ],
            );
            prober.push_outcomes(
                "youtube.com",
                vec![
                    // tls_multidisorder initial: 0/2
                    TlsAttemptOutcome::Failed {
                        latency_ms: Some(500),
                        reason: "reset".to_owned(),
                    },
                    TlsAttemptOutcome::Failed {
                        latency_ms: Some(500),
                        reason: "reset".to_owned(),
                    },
                    // tls_fake_sni initial: 2/2
                    TlsAttemptOutcome::Success { latency_ms: 40 },
                    TlsAttemptOutcome::Success { latency_ms: 60 },
                    // tls_fake_sni recheck: 2/2
                    TlsAttemptOutcome::Success { latency_ms: 45 },
                    TlsAttemptOutcome::Success { latency_ms: 55 },
                ],
            );

            let mut reader = Cursor::new(answer.as_bytes());
            let mut writer = Vec::new();
            let result = run_with_interactive_deps(
                &CalibrateTarget::Domain("youtube.com".to_owned()),
                ApplyMode::Ask,
                OutputFormat::Text,
                Some(&dir),
                &mut ipc,
                &mut prober,
                &mut reader,
                &mut writer,
            );

            assert_eq!(result.code, ExitCode::Ok);
            assert!(result.stdout.is_empty(), "{}", result.stdout);
            assert!(result.stderr.is_empty(), "{}", result.stderr);
            assert_eq!(ipc.apply_calls, 1);

            let set_calls = ipc
                .events
                .iter()
                .filter(|ev| ev.starts_with("set:"))
                .count();
            assert_eq!(
                set_calls, 4,
                "calibration must run once (direct + 2 initial + 1 recheck): {:?}",
                ipc.events
            );
            assert!(
                ipc.events.last().is_some_and(|ev| ev.starts_with("apply:")),
                "{:?}",
                ipc.events
            );

            let out = String::from_utf8(writer).expect("utf-8 output");
            assert_eq!(
                out.matches("Автокалибровка стратегий AdaptiveDPI (calibrate)")
                    .count(),
                1,
                "table must not be duplicated: {out}"
            );
            assert!(out.contains("Применить найденные стратегии? [y/N]: "));
            assert!(out.contains("Обновлены правила: youtube.com"));
            assert!(
                out.contains("правила доменов обновлены и применены через ConfigCommand::Apply")
            );

            let updated_domains = fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap();
            assert!(updated_domains.contains("[\"tls_fake_sni\", \"tls_multidisorder\"]"));
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn ask_apply_declined_with_n_or_empty_leaves_domains_toml_untouched() {
        use std::io::Cursor;

        for answer in ["n\n", "\n", ""] {
            let dir = temp_config_dir("ask-decline");
            let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]\n";
            fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
            fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
            fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

            let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
            let mut prober = MockProber::new().with_control_ok();
            prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
            prober.push_outcomes(
                "youtube.com:direct",
                vec![
                    TlsAttemptOutcome::Failed {
                        latency_ms: Some(1000),
                        reason: "timeout".to_owned(),
                    },
                    TlsAttemptOutcome::Failed {
                        latency_ms: Some(1000),
                        reason: "timeout".to_owned(),
                    },
                ],
            );
            prober.push_outcomes(
                "youtube.com",
                vec![
                    TlsAttemptOutcome::Failed {
                        latency_ms: Some(500),
                        reason: "reset".to_owned(),
                    },
                    TlsAttemptOutcome::Failed {
                        latency_ms: Some(500),
                        reason: "reset".to_owned(),
                    },
                    TlsAttemptOutcome::Success { latency_ms: 40 },
                    TlsAttemptOutcome::Success { latency_ms: 60 },
                    TlsAttemptOutcome::Success { latency_ms: 45 },
                    TlsAttemptOutcome::Success { latency_ms: 55 },
                ],
            );

            let mut reader = Cursor::new(answer.as_bytes());
            let mut writer = Vec::new();
            let result = run_with_interactive_deps(
                &CalibrateTarget::Domain("youtube.com".to_owned()),
                ApplyMode::Ask,
                OutputFormat::Text,
                Some(&dir),
                &mut ipc,
                &mut prober,
                &mut reader,
                &mut writer,
            );

            assert_eq!(result.code, ExitCode::Ok);
            assert!(result.stdout.is_empty());
            assert_eq!(ipc.apply_calls, 0);
            assert_eq!(
                fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
                domains_original
            );
            let out = String::from_utf8(writer).expect("utf-8 output");
            assert!(out.contains("Применить найденные стратегии? [y/N]: "));
            assert!(out.contains("Изменения не применены.\n"));
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn ask_apply_skips_prompt_when_no_applicable_winners() {
        use std::io::Cursor;

        // 1. Все стратегии провалились.
        let dir = temp_config_dir("ask-no-winner");
        let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

        let mut ipc = MockIpc::new(Some(vec!["tls_fake_sni"]));
        let mut prober = MockProber::new().with_control_ok();
        let mut reader = Cursor::new(b"y\n".as_slice());
        let mut writer = Vec::new();
        let result = run_with_interactive_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::Ask,
            OutputFormat::Text,
            Some(&dir),
            &mut ipc,
            &mut prober,
            &mut reader,
            &mut writer,
        );
        assert_eq!(result.code, ExitCode::Ok);
        assert!(result.stdout.is_empty());
        assert_eq!(ipc.apply_calls, 0);
        let out = String::from_utf8(writer).expect("utf-8");
        assert!(out.contains("Нет новых стратегий для применения — domains.toml не изменён.\n"));
        assert!(!out.contains("Применить найденные стратегии? [y/N]: "));
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            domains_original
        );
        let _ = fs::remove_dir_all(&dir);

        // 2. Доступен напрямую (direct 2/2).
        let mut ipc_direct = MockIpc::new(Some(vec!["tls_fake_sni"]));
        let mut prober_direct = MockProber::new().with_control_ok();
        prober_direct.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
        prober_direct.push_outcomes(
            "youtube.com:direct",
            vec![
                TlsAttemptOutcome::Success { latency_ms: 20 },
                TlsAttemptOutcome::Success { latency_ms: 30 },
            ],
        );
        let mut reader_direct = Cursor::new(b"y\n".as_slice());
        let mut writer_direct = Vec::new();
        let res_direct = run_with_interactive_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::Ask,
            OutputFormat::Text,
            None,
            &mut ipc_direct,
            &mut prober_direct,
            &mut reader_direct,
            &mut writer_direct,
        );
        assert_eq!(res_direct.code, ExitCode::Ok);
        assert_eq!(ipc_direct.apply_calls, 0);
        let out_direct = String::from_utf8(writer_direct).expect("utf-8");
        assert!(
            out_direct.contains("Нет новых стратегий для применения — domains.toml не изменён.\n")
        );
        assert!(!out_direct.contains("Применить найденные стратегии? [y/N]: "));
    }

    #[test]
    fn ask_apply_returns_runtime_error_and_rolls_back_when_apply_config_fails() {
        use std::io::Cursor;

        let dir = temp_config_dir("ask-apply-fail");
        let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc.apply_error = Some(CliFailure::new(
            ExitCode::Runtime,
            "config_apply_unavailable",
            "simulated apply failure",
        ));
        let mut prober = MockProber::new().with_control_ok();
        prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
        prober.push_outcomes(
            "youtube.com:direct",
            vec![
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(1000),
                    reason: "timeout".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(1000),
                    reason: "timeout".to_owned(),
                },
            ],
        );
        prober.push_outcomes(
            "youtube.com",
            vec![
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                TlsAttemptOutcome::Success { latency_ms: 40 },
                TlsAttemptOutcome::Success { latency_ms: 60 },
                TlsAttemptOutcome::Success { latency_ms: 45 },
                TlsAttemptOutcome::Success { latency_ms: 55 },
            ],
        );

        let mut reader = Cursor::new(b"yes\n".as_slice());
        let mut writer = Vec::new();
        let result = run_with_interactive_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::Ask,
            OutputFormat::Text,
            Some(&dir),
            &mut ipc,
            &mut prober,
            &mut reader,
            &mut writer,
        );

        assert_eq!(result.code, ExitCode::Runtime);
        assert!(result.stdout.is_empty());
        assert!(!result.stderr.is_empty());
        assert!(
            result.stderr.contains("simulated apply failure"),
            "{}",
            result.stderr
        );
        assert!(
            result.stderr.contains("откачены к резервной копии"),
            "{}",
            result.stderr
        );
        let out = String::from_utf8(writer).expect("utf-8 output");
        assert!(out.contains("Ошибка:"), "{out}");
        assert!(out.contains("simulated apply failure"), "{out}");
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            domains_original
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn both_top_leaders_failing_recheck_yields_no_winner_even_with_third_initial_success() {
        let dir = temp_config_dir("top2-recheck-fail");
        let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\", \"tls_fake_badsum\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

        let mut ipc = MockIpc::new(Some(vec![
            "tls_multidisorder",
            "tls_fake_sni",
            "tls_fake_badsum",
        ]));
        let mut prober = MockProber::new().with_control_ok();
        prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
        prober.push_outcomes(
            "youtube.com:direct",
            vec![
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(4000),
                    reason: "timeout".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(4000),
                    reason: "timeout".to_owned(),
                },
            ],
        );
        prober.push_outcomes(
            "youtube.com",
            vec![
                // #1 tls_multidisorder initial: 2/2 (50, 60 -> 55ms)
                TlsAttemptOutcome::Success { latency_ms: 50 },
                TlsAttemptOutcome::Success { latency_ms: 60 },
                // #2 tls_fake_sni initial: 2/2 (80, 90 -> 85ms)
                TlsAttemptOutcome::Success { latency_ms: 80 },
                TlsAttemptOutcome::Success { latency_ms: 90 },
                // #3 tls_fake_badsum initial: 2/2 (200, 220 -> 210ms) -> не попадает в топ-2 перепроверки
                TlsAttemptOutcome::Success { latency_ms: 200 },
                TlsAttemptOutcome::Success { latency_ms: 220 },
                // recheck #1 (tls_multidisorder) -> 0/2
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                // recheck #2 (tls_fake_sni) -> 0/2
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
            ],
        );

        let result = run_with_deps(
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            ApplyMode::Apply,
            OutputFormat::Json,
            Some(&dir),
            &mut ipc,
            &mut prober,
        );
        assert_eq!(result.code, ExitCode::Ok);
        let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
        assert!(
            doc["targets"][0]["winner"].is_null(),
            "un-rechecked #3 must not win: {}",
            result.stdout
        );
        assert_eq!(doc["apply"]["applied"], false);
        assert_eq!(ipc.apply_calls, 0);
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            domains_original
        );
        // Не-перепроверенная с initial > 0 (tier 2) ранжируется выше проваливших перепроверку (tier 3).
        assert_eq!(
            doc["targets"][0]["trials"][0]["strategy"],
            "tls_fake_badsum"
        );
        assert_eq!(doc["targets"][0]["trials"][0]["recheck_attempts"], 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multiline_candidates_patch_preserves_inner_leading_preceding_inline_and_trailing_comments() {
        let original = "\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [
  # header comment
  \"tls_multidisorder\", # keep primary comment
  # keep secondary comment
  \"tls_fake_sni\", # promote me
  # trailing comment
]
";
        let target_res = TargetCalibration {
            service: None,
            resolution: TargetResolution {
                domain: "youtube.com".to_owned(),
                dns_status: "match",
                system_addresses: vec!["142.250.74.14".to_owned()],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec!["142.250.74.14".to_owned()],
                doh_error: None,
                target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
            },
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: Vec::new(),
            winner: Some("tls_fake_sni".to_owned()),
            winner_median_ms: Some(45),
            note: "ok".to_owned(),
        };

        let patched = patch_domains_toml(
            original,
            &CalibrateTarget::Domain("youtube.com".to_owned()),
            &[target_res],
        )
        .expect("patch succeeds");

        let expected = "\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [
  # header comment
  # keep secondary comment
  \"tls_fake_sni\", # promote me
  \"tls_multidisorder\", # keep primary comment
  # trailing comment
]
";
        assert_eq!(patched.content, expected);
        assert_eq!(patched.updated_patterns, vec!["youtube.com"]);

        let bundle = ConfigBundle::from_toml_strs(
            SAMPLE_SERVICE_TOML,
            &patched.content,
            SAMPLE_STRATEGIES_TOML,
        )
        .expect("patched bundle parses");
        validate_bundle(&bundle).expect("patched bundle validates");

        let malformed_comment_bracket = "\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = # [fake comment bracket]
[
  \"tls_fake_sni\",
]
";
        assert!(scan_rule_spans(malformed_comment_bracket).is_err());
    }

    fn list_domain_backups(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.starts_with(&format!(".{DOMAINS_FILE}.")) && name.ends_with(".tmp")
                    })
            })
            .collect()
    }

    fn sample_winning_target(domain: &str, winner: &str) -> TargetCalibration {
        TargetCalibration {
            service: None,
            resolution: TargetResolution {
                domain: domain.to_owned(),
                dns_status: "match",
                system_addresses: vec![],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec![],
                doh_error: None,
                target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
            },
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: Vec::new(),
            winner: Some(winner.to_owned()),
            winner_median_ms: Some(55),
            note: "ok".to_owned(),
        }
    }

    #[test]
    fn apply_acquires_directory_lock_and_refuses_when_locked() {
        let dir = temp_config_dir("dir-lock");
        let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();

        let target = CalibrateTarget::Domain("youtube.com".to_owned());
        let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

        let held_lock = DirectoryLock::acquire(&dir).expect("acquire lock");
        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        let locked_summary =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));
        assert!(!locked_summary.applied);
        assert_eq!(ipc.apply_calls, 0);
        assert!(
            locked_summary
                .error
                .as_deref()
                .is_some_and(|err| err.contains("заблокирован")),
            "{:?}",
            locked_summary.error
        );
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            original
        );
        assert!(list_domain_backups(&dir).is_empty());

        drop(held_lock);
        let ok_summary =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));
        assert!(ok_summary.applied, "{:?}", ok_summary.error);
        assert!(ok_summary.error.is_none());
        assert_eq!(ipc.apply_calls, 1);
        assert!(list_domain_backups(&dir).is_empty());
        assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
            .unwrap()
            .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn calibration_patches_user_override_and_guards_unchanged_base() {
        let dir = temp_config_dir("user-override-cas");
        let base = "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"exclude\"\n";
        let user = "version = 1\n[[rules]]\npattern = \"YOUTUBE.COM.\" # local rule\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        let user_path = dir.join(DOMAINS_USER_FILE);
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), base).unwrap();
        fs::write(&user_path, user).unwrap();

        let target = CalibrateTarget::Domain("youtube.com".to_owned());
        let results = [sample_winning_target("youtube.com", "tls_multidisorder")];
        let reject = || CliFailure::new(ExitCode::Runtime, "invalid_config", "simulated rejection");

        let mut ipc = MockIpc::new(None);
        ipc.apply_outcomes.push_back(Err(reject()));
        let summary = apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));
        assert_eq!(ipc.apply_calls, 1, "{:?}", summary.error);
        assert!(summary.error.unwrap().contains("откачен"));
        assert_eq!(fs::read_to_string(&user_path).unwrap(), user);

        let concurrent = format!("{base}# concurrent edit\n");
        ipc.apply_actions
            .push_back(MockApplyAction::OverwriteDomains(concurrent.clone()));
        ipc.apply_outcomes.push_back(Err(reject()));
        let summary = apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));
        assert!(summary.error.unwrap().contains("конфликта"));
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            concurrent
        );
        let patched = fs::read_to_string(&user_path).unwrap();
        assert!(patched.contains("# local rule"));
        assert!(patched.contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn calibration_rejects_oversized_patch_before_ipc_or_disk_changes() {
        use adpi_config::schema::MAX_CONFIG_FILE_BYTES;

        let dir = temp_config_dir("user-source-cap");
        let base = "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\"]\n";
        let base_path = dir.join(DOMAINS_FILE);
        let user_path = dir.join(DOMAINS_USER_FILE);
        let mut user = "version = 1\n#".to_owned();
        user.push_str(&"x".repeat(MAX_CONFIG_FILE_BYTES as usize - user.len()));
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(&base_path, base).unwrap();
        fs::write(&user_path, &user).unwrap();
        assert_eq!(
            read_user_domains(&dir).unwrap().as_deref(),
            Some(user.as_str())
        );
        let entries = || {
            fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<BTreeSet<_>>()
        };
        let original_entries = entries();

        let target = CalibrateTarget::Domain("new.example.com".to_owned());
        let results = [sample_winning_target(
            "new.example.com",
            "tls_multidisorder",
        )];
        let mut ipc = MockIpc::new(None);
        let summary = apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));

        assert_eq!(ipc.apply_calls, 0);
        let error = summary.error.expect("oversized patch must be rejected");
        assert!(error.contains(DOMAINS_USER_FILE), "{error}");
        assert!(
            error.contains(&MAX_CONFIG_FILE_BYTES.to_string()),
            "{error}"
        );
        assert_eq!(fs::read_to_string(&base_path).unwrap(), base);
        assert_eq!(fs::read_to_string(&user_path).unwrap(), user);
        assert_eq!(entries(), original_entries);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn calibration_edits_both_effective_sources_and_adds_to_existing_user_source() {
        let dir = temp_config_dir("both-sources");
        let base = "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        let user = base.replace("youtube.com", "googlevideo.com");
        let base_path = dir.join(DOMAINS_FILE);
        let user_path = dir.join(DOMAINS_USER_FILE);
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(&base_path, base).unwrap();
        fs::write(&user_path, &user).unwrap();
        let target = CalibrateTarget::Service(CalibrateService::YouTube);
        let mut result = sample_winning_target("youtube.com", "tls_multidisorder");
        result.service = Some(CalibrateService::YouTube);
        let mut ipc = MockIpc::new(None);
        ipc.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "invalid_config",
            "reject",
        )));
        let rejected = apply_calibration_results(
            &target,
            std::slice::from_ref(&result),
            Some(&dir),
            &mut ipc,
            Some(1),
        );
        assert!(rejected.error.unwrap().contains("откачен"));
        assert_eq!(fs::read_to_string(&base_path).unwrap(), base);
        assert_eq!(fs::read_to_string(&user_path).unwrap(), user);
        let applied = apply_calibration_results(&target, &[result], Some(&dir), &mut ipc, Some(1));
        assert!(applied.applied, "{:?}", applied.error);
        assert_eq!(applied.updated_patterns, ["youtube.com", "googlevideo.com"]);
        let reordered = "[\"tls_multidisorder\", \"tls_fake_sni\"]";
        let base_after = fs::read_to_string(&base_path).unwrap();
        assert!(base_after.contains(reordered));
        assert!(fs::read_to_string(&user_path).unwrap().contains(reordered));

        let target = CalibrateTarget::Domain("new.example.com".to_owned());
        let results = [sample_winning_target(
            "new.example.com",
            "tls_multidisorder",
        )];
        let applied = apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));
        assert!(applied.applied, "{:?}", applied.error);
        assert_eq!(applied.added_patterns, ["new.example.com"]);
        assert_eq!(fs::read_to_string(&base_path).unwrap(), base_after);
        assert!(fs::read_to_string(&user_path)
            .unwrap()
            .contains("new.example.com"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn apply_rollback_refuses_to_clobber_concurrent_domains_edit() {
        let dir = temp_config_dir("cas-conflict");
        let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        let concurrent = "version = 1\n\n# external admin edit\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();

        let target = CalibrateTarget::Domain("youtube.com".to_owned());
        let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

        // 1. Другой процесс изменил domains.toml между записью и откатом.
        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc.apply_actions
            .push_back(MockApplyAction::OverwriteDomains(concurrent.to_owned()));
        ipc.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "invalid_config",
            "simulated validation rejection",
        )));

        let summary = apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));
        assert!(!summary.applied);
        let err = summary.error.expect("conflict error expected");
        assert!(err.contains("конфликта"), "{err}");
        assert!(err.contains("резервная копия сохранена"), "{err}");
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            concurrent
        );
        let backups = list_domain_backups(&dir);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
        let _ = fs::remove_file(&backups[0]);

        // 2. Блокировка каталога занята во время отката (также проверяет drop(dir_lock) до apply_config).
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();
        let mut ipc_locked = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc_locked
            .apply_actions
            .push_back(MockApplyAction::HoldDirectoryLock);
        ipc_locked.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "config_locked",
            "simulated lock contention",
        )));

        let locked_summary =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc_locked, Some(1));
        assert!(!locked_summary.applied);
        let locked_err = locked_summary.error.expect("lock conflict error expected");
        assert!(locked_err.contains("конфликта"), "{locked_err}");
        assert!(
            locked_err.contains("резервная копия сохранена"),
            "{locked_err}"
        );
        assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
            .unwrap()
            .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
        assert_eq!(list_domain_backups(&dir).len(), 1);

        drop(ipc_locked);
        let _ = fs::remove_dir_all(&dir);
    }

    fn persist_concurrent_snapshot(dir: &Path) {
        let _lock = DirectoryLock::acquire(dir).unwrap();
        fs::write(dir.join(ACTIVE_FILE_NAME), b"concurrent activation").unwrap();
    }

    #[test]
    fn apply_rollback_keeps_patch_when_another_apply_persists_it() {
        for error_code in ["invalid_config", "ipc_transport_error"] {
            let dir = temp_config_dir(error_code);
            let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
            fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
            fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
            fs::write(dir.join(DOMAINS_FILE), original).unwrap();

            let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
            ipc.apply_outcomes.push_back(Err(CliFailure::new(
                ExitCode::Runtime,
                error_code,
                "simulated apply failure",
            )));
            if error_code == "invalid_config" {
                ipc.apply_actions
                    .push_back(MockApplyAction::PersistActiveSnapshot);
            } else {
                fs::write(dir.join(ACTIVE_FILE_NAME), b"initial snapshot").unwrap();
                ipc.status_payload["config"]["version"] = json!(1);
                let concurrent_dir = dir.clone();
                ipc.status_action = Some(Box::new(move || {
                    persist_concurrent_snapshot(&concurrent_dir)
                }));
            }

            let target = CalibrateTarget::Domain("youtube.com".to_owned());
            let results = [sample_winning_target("youtube.com", "tls_multidisorder")];
            let summary =
                apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));
            let error = summary.error.expect("active snapshot conflict expected");
            assert!(error.contains("active.toml изменился"), "{error}");
            assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
                .unwrap()
                .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
            assert_eq!(
                fs::read(dir.join(ACTIVE_FILE_NAME)).unwrap(),
                b"concurrent activation"
            );
            let backups = list_domain_backups(&dir);
            assert_eq!(backups.len(), 1);
            assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn apply_reports_applied_false_when_service_returns_applied_false() {
        let dir = temp_config_dir("applied-false");
        let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();

        let target = CalibrateTarget::Domain("youtube.com".to_owned());
        let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc.apply_outcomes.push_back(Ok(json!({
            "applied": false,
            "pipeline_attached": false,
        })));

        let summary = apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1));
        assert!(!summary.applied);
        assert!(summary.error.is_none());
        assert_eq!(summary.updated_patterns, vec!["youtube.com"]);
        assert!(
            summary
                .notes
                .iter()
                .any(|note| note.contains("applied = false")),
            "{:?}",
            summary.notes
        );
        assert!(list_domain_backups(&dir).is_empty());
        assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
            .unwrap()
            .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));

        let report = CalibrationReport {
            control: ControlCheck {
                domain: "example.com".to_owned(),
                ok: true,
                target_ip: None,
                latency_ms: Some(12),
                detail: "ok".to_owned(),
            },
            enabled_strategies: vec!["tls_multidisorder".to_owned(), "tls_fake_sni".to_owned()],
            targets: results.to_vec(),
            apply: summary,
        };
        let rendered = render_report(&report, OutputFormat::Text);
        assert!(!rendered.contains("domains.toml не изменён"), "{rendered}");
        assert!(rendered.contains("правила доменов сохранены"), "{rendered}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_handles_policy_apply_failed_with_compensating_resync() {
        let dir = temp_config_dir("policy-apply-failed");
        let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();

        let target = CalibrateTarget::Domain("youtube.com".to_owned());
        let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

        // 1. Компенсирующий apply_config успешен -> domains.toml и active.toml синхронизированы, backup удалён.
        let mut ipc_ok = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc_ok.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "policy_apply_failed",
            "live swap failed",
        )));
        ipc_ok
            .apply_outcomes
            .push_back(Ok(json!({ "applied": true })));

        let summary_ok =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc_ok, Some(1));
        assert!(!summary_ok.applied);
        assert_eq!(ipc_ok.apply_calls, 2);
        assert_eq!(ipc_ok.applied_domains_snapshots.len(), 2);
        assert!(ipc_ok.applied_domains_snapshots[0]
            .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
        assert_eq!(ipc_ok.applied_domains_snapshots[1], original);
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            original
        );
        assert!(list_domain_backups(&dir).is_empty());
        let err_ok = summary_ok.error.expect("error expected");
        assert!(err_ok.contains("синхронизированы"), "{err_ok}");

        // 2. Компенсирующий apply_config также вернул policy_apply_failed -> active.toml уже откачен, backup удалён, есть предупреждение.
        let mut ipc_double = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc_double.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "policy_apply_failed",
            "first swap failed",
        )));
        ipc_double.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "policy_apply_failed",
            "second swap failed",
        )));

        let summary_double =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc_double, Some(2));
        assert!(!summary_double.applied);
        assert_eq!(ipc_double.apply_calls, 2);
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            original
        );
        assert!(list_domain_backups(&dir).is_empty());
        let err_double = summary_double.error.expect("error expected");
        assert!(
            err_double.contains("active.toml возвращены"),
            "{err_double}"
        );
        assert!(err_double.contains("policy_apply_failed"), "{err_double}");

        // 3. Компенсирующий apply_config упал до сохранения -> backup сохранён, предупреждение о расхождении.
        let mut ipc_comp_err = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc_comp_err.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "policy_apply_failed",
            "first swap failed",
        )));
        ipc_comp_err.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "config_locked",
            "compensating apply blocked",
        )));

        let summary_comp_err =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc_comp_err, Some(3));
        assert!(!summary_comp_err.applied);
        assert_eq!(ipc_comp_err.apply_calls, 2);
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            original
        );
        assert_eq!(list_domain_backups(&dir).len(), 1);
        let err_comp = summary_comp_err.error.expect("error expected");
        assert!(err_comp.contains("расхождение"), "{err_comp}");
        assert!(err_comp.contains("резервная копия сохранена"), "{err_comp}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_handles_indeterminate_ipc_error_by_checking_status_version() {
        let dir = temp_config_dir("indeterminate-ipc");
        let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();

        let target = CalibrateTarget::Domain("youtube.com".to_owned());
        let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

        // 1. Store version не изменился -> подтверждено, что store не продвинулся -> CAS-откат и удаление backup.
        let mut ipc_unchanged = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc_unchanged.status_outcomes.push_back(Ok(json!({
            "config": { "storage": "file", "version": 3 }
        })));
        ipc_unchanged.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "transport_timeout",
            "timed out waiting for response",
        )));

        let summary_unchanged =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc_unchanged, Some(3));
        assert!(!summary_unchanged.applied);
        let mut output = String::new();
        append_apply_summary(&mut output, &summary_unchanged);
        assert!(!output.contains("domains.toml не изменён"), "{output}");
        assert!(output.contains("откачен"), "{output}");
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            original
        );
        assert!(list_domain_backups(&dir).is_empty());
        let err_unchanged = summary_unchanged.error.expect("rollback error expected");
        assert!(err_unchanged.contains("откачен"), "{err_unchanged}");

        // 2. Store version продвинулся (3 -> 4) -> НЕ перезаписывать domains.toml, сохранить backup.
        let mut ipc_advanced = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc_advanced.status_outcomes.push_back(Ok(json!({
            "config": { "storage": "file", "version": 4 }
        })));
        ipc_advanced.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "transport_timeout",
            "timed out waiting for response",
        )));

        let summary_advanced =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc_advanced, Some(3));
        assert!(!summary_advanced.applied);
        let mut output = String::new();
        append_apply_summary(&mut output, &summary_advanced);
        assert!(!output.contains("domains.toml не изменён"), "{output}");
        assert!(output.contains("резервная копия сохранена"), "{output}");
        assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
            .unwrap()
            .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
        let backups_adv = list_domain_backups(&dir);
        assert_eq!(backups_adv.len(), 1);
        let err_adv = summary_advanced
            .error
            .expect("indeterminate error expected");
        assert!(err_adv.contains("adpi-cli status"), "{err_adv}");
        assert!(err_adv.contains("adpi-cli config apply"), "{err_adv}");
        assert!(err_adv.contains("резервная копия сохранена"), "{err_adv}");
        let _ = fs::remove_file(&backups_adv[0]);

        // 3. Status недоступен после транспортной ошибки -> НЕ перезаписывать domains.toml, сохранить backup.
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();
        let mut ipc_unreachable = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc_unreachable
            .apply_outcomes
            .push_back(Err(CliFailure::new(
                ExitCode::Runtime,
                "transport_closed",
                "channel closed",
            )));
        ipc_unreachable
            .status_outcomes
            .push_back(Err(CliFailure::new(
                ExitCode::Runtime,
                "transport_closed",
                "service unreachable",
            )));

        let summary_unreachable =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc_unreachable, Some(3));
        assert!(!summary_unreachable.applied);
        assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
            .unwrap()
            .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
        assert_eq!(list_domain_backups(&dir).len(), 1);
        let err_unreach = summary_unreachable
            .error
            .expect("indeterminate error expected");
        assert!(err_unreach.contains("adpi-cli status"), "{err_unreach}");
        assert!(
            err_unreach.contains("резервная копия сохранена"),
            "{err_unreach}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
