//! Активная автокалибровка стратегий обхода DPI (`adpi calibrate`) и безопасное `--apply`.
//!
//! Модуль выполняет управляемый перебор активных стратегий через временный
//! `Command::SetTestOverride` под RAII-гардом [`OverrideGuard`], проверяет
//! достижимость через DoH IPv4 (чтобы обходить DNS-подмену/заглушки провайдера),
//! перепроверяет топ-2 кандидатов и при `--apply` точечно обновляет
//! источников правил с валидацией бандла, атомарной записью и откатом при ошибке IPC.

mod apply;
mod probe;
mod report;
#[cfg(test)]
mod tests;

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use adpi_config::{ConfigBundle, RuleAction};
use adpi_ipc::proto::MAX_TEST_OVERRIDE_TTL_SECS;
use adpi_ipc::{Command, ConfigCommand, IpcTransport, Request, PROTOCOL_VERSION};
use serde_json::Value;

#[cfg(test)]
use self::apply::apply_calibration_results;
use self::apply::{
    apply_calibration_results_with_control, check_apply_blocked_reason, has_applicable_winners,
    sweep_completeness, ApplySummary,
};
#[cfg(test)]
use self::probe::order_candidate_strategies;
use self::probe::{
    calibrate_one_domain_with_cache, check_control_domain,
    order_candidate_strategies_with_extended, CalibrateProber, CalibrationCompleteness,
    SystemProber, YouTubeCdnCache, CONTROL_DOMAIN,
};
use self::report::{append_apply_summary, render_report, CalibrationReport};
use super::diagnose::OutputFormat;
use super::{canonical_config_path, exchange, wire_path, CliFailure, ExitCode, RunResult};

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

    /// Проверенный HTTPS URL (>24 КБ) для Stage 2 проверки TSPU 16KB-блока.
    /// Хост каждого URL покрыт allow-правилом в `config/domains.toml`.
    #[must_use]
    pub(crate) const fn stage2_url(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::YouTube => Some("https://www.youtube.com/"),
            Self::Discord => Some("https://discord.com/"),
            Self::Roblox => Some("https://www.roblox.com/"),
            Self::X => Some("https://x.com/"),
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
                    "youtu.be",
                    "gvt1.com",
                    "gstatic.com",
                    "youtube-nocookie.com",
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
                    "dis.gd",
                    "discordstatus.com",
                    "discordactivities.com",
                    "betterttv.net",
                    "frankerfacez.com",
                ],
            ),
            Self::Roblox => matches_domain_suffix(
                host,
                &[
                    "roblox.com",
                    "rbxcdn.com",
                    "rbx.com",
                    "roblox-api.arkoselabs.com",
                    "rblx.com",
                    "rbxinfra.net",
                    "roblox.net",
                    "roblox.org",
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
    /// Подтверждение на консоли, машинный результат для установщика в stdout.
    AskSetup,
}

impl ApplyMode {
    fn interactive(self) -> bool {
        matches!(self, Self::Ask | Self::AskSetup)
    }
}

/// Порт IPC-взаимодействия со службой AdaptiveDPI.
pub(crate) trait CalibrateIpc {
    fn begin_calibration(&mut self) -> Result<(), CliFailure>;
    fn check_calibration(&mut self) -> Result<(), CliFailure>;
    fn end_calibration(&mut self) -> Result<(), CliFailure>;
    /// Запрашивает текущий `Command::Status`.
    fn status(&mut self) -> Result<Value, CliFailure>;
    /// Временно включает тестовую стратегию для домена.
    fn set_test_override(
        &mut self,
        domain: &str,
        strategy: &str,
        ttl_secs: u64,
    ) -> Result<String, CliFailure>;
    /// Сбрасывает активный тестовый override.
    fn clear_test_override(&mut self, lease: &str) -> Result<(), CliFailure>;
    /// Применяет конфигурацию из каталога через `ConfigCommand::Apply`.
    fn apply_config(&mut self, config_dir: &Path) -> Result<Value, CliFailure>;
}

/// RAII-гард тестового override: гарантирует отправку `ClearTestOverride` в `Drop`.
pub(crate) struct OverrideGuard<'a, I: CalibrateIpc + ?Sized> {
    ipc: &'a mut I,
    lease: String,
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
        let lease = ipc.set_test_override(domain, strategy, clamped_ttl)?;
        Ok(Self { ipc, lease })
    }
}

impl<I: CalibrateIpc + ?Sized> Drop for OverrideGuard<'_, I> {
    fn drop(&mut self) {
        let _ = self.ipc.clear_test_override(&self.lease);
    }
}

struct TransportIpc<'a> {
    transport: &'a mut dyn IpcTransport,
    budget: Duration,
    next_request_id: u64,
    session: Option<(String, Option<u64>)>,
    session_invalid: bool,
}

impl<'a> TransportIpc<'a> {
    fn new(transport: &'a mut dyn IpcTransport, budget: Duration) -> Self {
        Self {
            transport,
            budget,
            next_request_id: 1,
            session: None,
            session_invalid: false,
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
    fn begin_calibration(&mut self) -> Result<(), CliFailure> {
        let response = self.send_command(Command::BeginCalibration)?;
        let token = response
            .get("session")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| {
                CliFailure::new(
                    ExitCode::Runtime,
                    "invalid_session",
                    "service did not return a valid calibration session",
                )
            })?;
        self.session = Some((
            token.to_owned(),
            response.get("version").and_then(Value::as_u64),
        ));
        Ok(())
    }

    fn check_calibration(&mut self) -> Result<(), CliFailure> {
        if self.session_invalid {
            return Err(CliFailure::new(
                ExitCode::Runtime,
                "calibration_expired",
                "a test override expired or could not be released",
            ));
        }
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| {
                CliFailure::new(
                    ExitCode::Runtime,
                    "calibration_expired",
                    "calibration session is missing",
                )
            })?
            .0
            .clone();
        self.send_command(Command::CheckCalibration { session })
            .map(|_| ())
    }

    fn end_calibration(&mut self) -> Result<(), CliFailure> {
        if let Some((session, _)) = self.session.as_ref() {
            self.send_command(Command::EndCalibration {
                session: session.clone(),
            })?;
            self.session = None;
        }
        Ok(())
    }

    fn status(&mut self) -> Result<Value, CliFailure> {
        self.send_command(Command::Status)
    }

    fn set_test_override(
        &mut self,
        domain: &str,
        strategy: &str,
        ttl_secs: u64,
    ) -> Result<String, CliFailure> {
        self.check_calibration()?;
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| {
                CliFailure::new(
                    ExitCode::Runtime,
                    "calibration_expired",
                    "calibration session is missing",
                )
            })?
            .0
            .clone();
        let response = self.send_command(Command::SetSessionTestOverride {
            session,
            domain: domain.to_owned(),
            strategy: strategy.to_owned(),
            ttl_secs,
        })?;
        response
            .get("lease")
            .and_then(Value::as_str)
            .filter(|lease| lease.len() == 64 && lease.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .map(str::to_owned)
            .ok_or_else(|| {
                CliFailure::new(
                    ExitCode::Runtime,
                    "invalid_lease",
                    "service did not return a valid override lease",
                )
            })
    }

    fn clear_test_override(&mut self, lease: &str) -> Result<(), CliFailure> {
        let result = self
            .send_command(Command::ClearLeasedTestOverride {
                lease: lease.to_owned(),
            })
            .map(|_| ());
        if result.is_err() {
            self.session_invalid = true;
        }
        result
    }

    fn apply_config(&mut self, config_dir: &Path) -> Result<Value, CliFailure> {
        self.check_calibration()?;
        let canonical =
            canonical_config_path(config_dir.to_str().ok_or_else(|| {
                CliFailure::new(ExitCode::Usage, "usage", "non-UTF-8 config dir")
            })?)
            .map_err(|error| CliFailure::new(ExitCode::Usage, "usage", error.to_string()))?;
        let wire = wire_path(&canonical)
            .map_err(|error| CliFailure::new(ExitCode::Usage, "usage", error.to_string()))?;
        let (session, version) = self.session.as_ref().ok_or_else(|| {
            CliFailure::new(
                ExitCode::Runtime,
                "calibration_expired",
                "calibration session is missing",
            )
        })?;
        let expected_version = version.ok_or_else(|| {
            CliFailure::new(
                ExitCode::Runtime,
                "calibration_version_missing",
                "configuration version is unavailable",
            )
        })?;
        let response = self.send_command(Command::Config(ConfigCommand::ApplyInCalibration {
            path: wire,
            expected_version,
            session: session.clone(),
        }))?;
        if let Some(version) = response.get("new_version").and_then(Value::as_u64) {
            if let Some((_, current)) = self.session.as_mut() {
                *current = Some(version);
            }
        }
        Ok(response)
    }
}

fn translate_ipc_failure(failure: CliFailure) -> CliFailure {
    let code = failure.payload.code.as_str();
    let message = match code {
        "transport_closed" => {
            "служба AdaptiveDPI не запущена или IPC-канал недоступен (включите службу в меню [1] или выполните: adpi-cli start)"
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

/// Запускает `adpi calibrate` на реальном IPC-транспорте и системных сетевых пробах.
pub(crate) fn run(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    allow_partial: bool,
    extended: bool,
    format: OutputFormat,
    transport: &mut dyn IpcTransport,
    budget: Duration,
) -> RunResult {
    let mut ipc = TransportIpc::new(transport, budget);
    let mut prober = SystemProber;
    let data_root = default_data_root();
    run_with_deps_extended(
        target,
        apply_mode,
        allow_partial,
        extended,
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
#[cfg(test)]
pub(crate) fn run_with_deps(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    format: OutputFormat,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> RunResult {
    run_with_deps_opts(target, apply_mode, false, format, data_root, ipc, prober)
}

/// Выполняет полный цикл калибровки с явным флагом `allow_partial`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn run_with_deps_opts(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    allow_partial: bool,
    format: OutputFormat,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> RunResult {
    run_with_deps_extended(
        target,
        apply_mode,
        allow_partial,
        false,
        format,
        data_root,
        ipc,
        prober,
    )
}

/// Выполняет полный цикл калибровки с явными флагами `allow_partial` и `extended`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_deps_extended(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    allow_partial: bool,
    extended: bool,
    format: OutputFormat,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> RunResult {
    if apply_mode.interactive() {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        // Setup читает stdout после завершения процесса и освобождения аренды.
        let setup_result = std::env::var_os("ADPI_SETUP_CALIBRATION_RESULT").as_deref()
            == Some(std::ffi::OsStr::new("1"));
        let mut stdout = std::io::stdout();
        let mut stderr = std::io::stderr();
        let writer: &mut dyn Write = if setup_result {
            &mut stderr
        } else {
            &mut stdout
        };
        let apply_mode = if setup_result {
            ApplyMode::AskSetup
        } else {
            apply_mode
        };
        return run_with_interactive_deps_extended(
            target,
            apply_mode,
            allow_partial,
            extended,
            format,
            data_root,
            ipc,
            prober,
            &mut reader,
            writer,
        );
    }
    let mut empty = std::io::empty();
    let mut sink = std::io::sink();
    run_with_interactive_deps_extended(
        target,
        apply_mode,
        allow_partial,
        extended,
        format,
        data_root,
        ipc,
        prober,
        &mut empty,
        &mut sink,
    )
}

/// Выполняет полный цикл калибровки с инъектируемыми интерактивными потоками ввода-вывода.
#[cfg(test)]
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
    run_with_interactive_deps_opts(
        target, apply_mode, false, format, data_root, ipc, prober, reader, writer,
    )
}

/// Выполняет полный цикл калибровки с инъектируемыми потоками и флагом `allow_partial`.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_interactive_deps_opts(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    allow_partial: bool,
    format: OutputFormat,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> RunResult {
    run_with_interactive_deps_extended(
        target,
        apply_mode,
        allow_partial,
        false,
        format,
        data_root,
        ipc,
        prober,
        reader,
        writer,
    )
}

/// Выполняет полный цикл калибровки с инъектируемыми потоками и флагами `allow_partial`/`extended`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_interactive_deps_extended(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    allow_partial: bool,
    extended: bool,
    format: OutputFormat,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> RunResult {
    if let Err(failure) = ipc.begin_calibration() {
        return RunResult::failed(failure.code, failure.render(format == OutputFormat::Json));
    }
    struct SessionGuard<'a>(&'a mut dyn CalibrateIpc, bool);
    impl Drop for SessionGuard<'_> {
        fn drop(&mut self) {
            if !self.1 {
                let _ = self.0.end_calibration();
            }
        }
    }
    let mut guard = SessionGuard(ipc, false);
    let result = run_with_session(
        target,
        apply_mode,
        allow_partial,
        extended,
        format,
        data_root,
        guard.0,
        prober,
        reader,
        writer,
    );
    if let Err(failure) = guard.0.check_calibration() {
        return RunResult::failed(failure.code, failure.render(format == OutputFormat::Json));
    }
    if let Err(failure) = guard.0.end_calibration() {
        return RunResult::failed(failure.code, failure.render(format == OutputFormat::Json));
    }
    guard.1 = true;
    result
}

#[allow(clippy::too_many_arguments)]
fn run_with_session(
    target: &CalibrateTarget,
    apply_mode: ApplyMode,
    allow_partial: bool,
    extended: bool,
    format: OutputFormat,
    data_root: Option<&Path>,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> RunResult {
    if apply_mode.interactive() && format == OutputFormat::Json {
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
    let candidate_strategies =
        order_candidate_strategies_with_extended(&enabled_strategies, extended);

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

    let mut cdn_cache = YouTubeCdnCache::new();
    let mut target_results = Vec::new();
    let loaded_bundle = data_root.and_then(|dir| ConfigBundle::load(dir).ok());
    match target {
        CalibrateTarget::Service(service) => {
            for svc in service.targets() {
                let current_configured = loaded_bundle.as_ref().and_then(|bundle| {
                    lookup_current_configured_strategy(bundle, svc.probe_domain())
                });
                match calibrate_one_domain_with_cache(
                    Some(*svc),
                    svc.probe_domain(),
                    svc.stage2_url(),
                    current_configured.as_deref(),
                    &candidate_strategies,
                    &mut cdn_cache,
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
            let current_configured = loaded_bundle
                .as_ref()
                .and_then(|bundle| lookup_current_configured_strategy(bundle, domain));
            match calibrate_one_domain_with_cache(
                None,
                domain,
                None,
                current_configured.as_deref(),
                &candidate_strategies,
                &mut cdn_cache,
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

    if apply_mode.interactive() {
        let preview_report = CalibrationReport {
            control,
            enabled_strategies: candidate_strategies,
            targets: target_results,
            apply: ApplySummary::default(),
        };
        let rendered = render_report(&preview_report, OutputFormat::Text);
        if let Err(error) = write_and_flush(writer, &rendered) {
            return RunResult::failed(
                ExitCode::Runtime,
                super::error_output(false, "interactive_io_failed", &error.to_string()),
            );
        }
        if let Some(blocked_reason) = check_apply_blocked_reason(
            preview_report.control.ok,
            &preview_report.targets,
            allow_partial,
        ) {
            let is_only_partial = sweep_completeness(&preview_report.targets)
                == CalibrationCompleteness::Partial
                && !allow_partial
                && preview_report.control.ok
                && !preview_report.targets.iter().any(|item| {
                    self::probe::classify_paired_outcome(item)
                        == self::probe::PairedOutcome::Regressed
                });
            let msg = if is_only_partial {
                if has_applicable_winners(&preview_report.targets) {
                    format!(
                        "Частичный результат ({}) — domains.toml не изменён (используйте --allow-partial, чтобы применить только подтверждённые сервисы).\n",
                        self::report::describe_tally(&preview_report.targets)
                    )
                } else {
                    format!(
                        "Частичный результат ({}) — подтверждённых сервисов для применения нет, domains.toml не изменён.\n",
                        self::report::describe_tally(&preview_report.targets)
                    )
                }
            } else {
                format!("{blocked_reason} — domains.toml не изменён.\n")
            };
            if let Err(error) = write_and_flush(writer, &msg) {
                return RunResult::failed(
                    ExitCode::Runtime,
                    super::error_output(false, "interactive_io_failed", &error.to_string()),
                );
            }
            let mut blocked_apply = preview_report.apply.clone();
            blocked_apply.apply_blocked_reason = Some(blocked_reason);
            return interactive_success(&blocked_apply, apply_mode);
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
            return interactive_success(&preview_report.apply, apply_mode);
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
            return interactive_success(&preview_report.apply, apply_mode);
        }

        let apply = apply_calibration_results_with_control(
            target,
            &preview_report.targets,
            preview_report.control.ok,
            data_root,
            ipc,
            baseline_store_version,
            allow_partial,
        );
        let mut summary_text = String::new();
        append_apply_summary(&mut summary_text, &apply);
        if let Err(error) = write_and_flush(writer, &summary_text) {
            return RunResult::failed(
                ExitCode::Runtime,
                super::error_output(false, "interactive_io_failed", &error.to_string()),
            );
        }
        if let Some(err) = &apply.error {
            return RunResult {
                code: ExitCode::Runtime,
                stdout: String::new(),
                stderr: super::error_output(false, "apply_failed", err),
            };
        }
        return interactive_success(&apply, apply_mode);
    }

    let apply = match apply_mode {
        ApplyMode::DryRun => ApplySummary::default(),
        ApplyMode::Apply => apply_calibration_results_with_control(
            target,
            &target_results,
            control.ok,
            data_root,
            ipc,
            baseline_store_version,
            allow_partial,
        ),
        ApplyMode::Ask | ApplyMode::AskSetup => unreachable!("ApplyMode::Ask handled above"),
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

fn interactive_success(apply: &ApplySummary, mode: ApplyMode) -> RunResult {
    let stdout = if mode == ApplyMode::AskSetup {
        report::apply_json(apply).to_string()
    } else {
        String::new()
    };
    RunResult::ok(ExitCode::Ok, stdout)
}

fn write_and_flush(writer: &mut dyn Write, text: &str) -> std::io::Result<()> {
    writer.write_all(text.as_bytes())?;
    writer.flush()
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

/// Находит первую настроенную стратегию из `domains.toml` для `domain`.
///
/// Учитывает `exclude`-правила и выбирает наиболее специфичное `allow`-правило
/// (точное совпадение > самый длинный wildcard-суффикс).
fn lookup_current_configured_strategy(bundle: &ConfigBundle, domain: &str) -> Option<String> {
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    let matches_pattern = |pattern: &str| -> Option<usize> {
        let pat_lower = pattern.to_ascii_lowercase();
        if pat_lower == lower {
            return Some(usize::MAX);
        }
        pat_lower.strip_prefix("*.").and_then(|suffix| {
            lower
                .ends_with(&format!(".{suffix}"))
                .then_some(suffix.len())
        })
    };
    let excluded = bundle
        .domains
        .iter()
        .any(|rule| rule.action == RuleAction::Exclude && matches_pattern(&rule.pattern).is_some());
    if excluded {
        return None;
    }
    let matched = bundle
        .domains
        .iter()
        .filter(|rule| rule.action == RuleAction::Allow)
        .filter_map(|rule| {
            let specificity = matches_pattern(&rule.pattern)?;
            let is_excluded_by_rule = rule.exclusions.iter().any(|excl| {
                let excl_lower = excl.to_ascii_lowercase();
                if let Some(suffix) = excl_lower.strip_prefix("*.") {
                    lower.ends_with(&format!(".{suffix}"))
                } else {
                    lower == excl_lower
                }
            });
            (!is_excluded_by_rule).then_some((specificity, rule))
        })
        .max_by_key(|(specificity, _)| *specificity)
        .map(|(_, rule)| rule)?;
    matched
        .strategy_candidates
        .first()
        .map(|strategy| strategy.as_str().to_owned())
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
