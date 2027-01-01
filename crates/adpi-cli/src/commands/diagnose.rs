//! Read-only DPI detector (`adpi diagnose <domain>` and `adpi diagnose --suite`).
//!
//! Runs bounded, local-only probes (system DNS vs DoH, TCP connect on 443, and
//! TLS/SNI HTTPS headers probe) and classifies the most likely interference
//! layer without modifying system state or touching the packet pipeline.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use adpi_config::{ConfigStore, DomainRule, FileConfigStore, RuleAction, SystemClock};
use adpi_ipc::proto::MAX_SELECTION_PAGE;
use adpi_ipc::{Command, DomainCommand, IpcTransport, Request, PROTOCOL_VERSION};
use adpi_model::DomainName;
use adpi_win::doctor::{DoctorProbes, ServiceCheck, SystemProbes};
use adpi_win::doh;
use serde_json::{json, Value};

use super::{dns_verdict, exchange, system_is_sinkhole, ExitCode, RunResult};

const DOH_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_TIMEOUT: Duration = Duration::from_secs(3);
const TLS_TIMEOUT: Duration = Duration::from_secs(5);
const SUITE_DOMAIN_TIMEOUT: Duration = Duration::from_secs(10);
const SUITE_IPC_BUDGET: Duration = Duration::from_secs(2);
const SUITE_MAX_SELECTION_PAGES: usize = 16;
const HTTPS_PORT: u16 = 443;

/// Формат вывода диагностического отчёта.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    /// Человекочитаемый текстовый вывод.
    Text,
    /// Машинно-читаемый JSON.
    Json,
}

/// Роль домена в наборе пакетной диагностики.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuiteRole {
    /// Контрольный чистый сайт для проверки базовой связности.
    Control,
    /// Ключевой целевой сервис.
    Service,
}

impl SuiteRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Service => "service",
        }
    }

    const fn label_ru(self) -> &'static str {
        match self {
            Self::Control => "контрольный",
            Self::Service => "сервис",
        }
    }
}

struct SuiteTarget {
    domain: &'static str,
    role: SuiteRole,
}

const SUITE_TARGETS: [SuiteTarget; 5] = [
    SuiteTarget {
        domain: "example.com",
        role: SuiteRole::Control,
    },
    SuiteTarget {
        domain: "youtube.com",
        role: SuiteRole::Service,
    },
    SuiteTarget {
        domain: "discord.com",
        role: SuiteRole::Service,
    },
    SuiteTarget {
        domain: "roblox.com",
        role: SuiteRole::Service,
    },
    SuiteTarget {
        domain: "x.com",
        role: SuiteRole::Service,
    },
];

/// Состояние службы AdaptiveDPI для сводки `diagnose --suite`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuiteServiceState {
    /// Служба запущена.
    Running,
    /// Служба на паузе (maintenance direct mode).
    Paused,
    /// Служба установлена, но остановлена.
    Stopped,
    /// Служба не установлена в SCM.
    NotInstalled,
    /// Состояние службы не удалось определить.
    Unknown,
}

impl SuiteServiceState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
            Self::NotInstalled => "not_installed",
            Self::Unknown => "unknown",
        }
    }

    const fn label_ru(self) -> &'static str {
        match self {
            Self::Running => "работает (running)",
            Self::Paused => "пауза (paused)",
            Self::Stopped => "остановлена (stopped)",
            Self::NotInstalled => "не установлена (not_installed)",
            Self::Unknown => "неизвестно (unknown)",
        }
    }
}

/// Снимок состояния службы и активных стратегий по доменам.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SuiteServiceInfo {
    /// Состояние службы.
    pub(crate) state: SuiteServiceState,
    /// Состояние data-path pipeline, если служба ответила по IPC.
    pub(crate) pipeline: Option<String>,
    /// Удалось ли связаться со службой по IPC.
    pub(crate) ipc_reachable: bool,
    /// Дополнительное пояснение при недоступности IPC или SCM.
    pub(crate) note: Option<String>,
    /// Карта `domain -> active_strategy` из `Domains(ListSelection)` / `Status`.
    pub(crate) strategies: BTreeMap<String, String>,
}

/// Сырой результат зондирования одного домена (DNS/DoH, TCP/443, TLS/SNI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DomainProbe {
    /// Проверяемый домен.
    pub(crate) domain: String,
    /// Вердикт сравнения системного DNS и DoH.
    pub(crate) dns_status: &'static str,
    /// Адреса из системного резолвера.
    pub(crate) system_addresses: Vec<String>,
    /// Ошибка системного резолвера, если была.
    pub(crate) system_error: Option<String>,
    /// Признак sinkhole-ответа системного резолвера.
    pub(crate) system_sinkhole: bool,
    /// Адреса из DoH.
    pub(crate) doh_addresses: Vec<String>,
    /// Ошибка DoH, если была.
    pub(crate) doh_error: Option<String>,
    /// Выбранный IPv4-адрес для TCP/443-пробы.
    pub(crate) target_ip: Option<Ipv4Addr>,
    /// Результат TCP/443.
    pub(crate) tcp_status: TcpProbeStatus,
    /// Задержка TCP connect в миллисекундах.
    pub(crate) tcp_latency_ms: Option<u64>,
    /// Текст ошибки TCP connect, если была.
    pub(crate) tcp_error: Option<String>,
    /// Результат TLS/SNI-пробы.
    pub(crate) tls_status: TlsProbeStatus,
    /// Задержка TLS-пробы в миллисекундах.
    pub(crate) tls_latency_ms: Option<u64>,
    /// Детали HTTP/WinHTTP результата TLS-пробы.
    pub(crate) tls_detail: TlsProbeDetail,
    /// Итоговый вердикт классификатора.
    pub(crate) verdict: DiagnosisVerdict,
    /// Предупреждение о возможной IPv6-утечке в обход `allow`-правила.
    pub(crate) ipv6_bypass_leak: bool,
}

/// Структурированные детали результата TLS/SNI HTTPS-пробы.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TlsProbeDetail {
    /// HTTP-статус ответа при успешном завершении рукопожатия и получении заголовков.
    pub(crate) http_status: Option<u16>,
    /// Класс ошибки WinHTTP/TLS при сбое.
    pub(crate) error_kind: Option<&'static str>,
    /// Числовой код ошибки WinHTTP/Win32 при сбое.
    pub(crate) os_error: Option<u32>,
}

/// Возвращает `true`, если `ip` является глобально маршрутизируемым IPv6-адресом.
///
/// Исключает: unspecified (`::`), loopback (`::1`), link-local (`fe80::/10`),
/// ULA (`fc00::/7`), IPv4-mapped (`::ffff:0:0/96`), multicast (`ff00::/8`) и
/// documentation (`2001:db8::/32`).
#[must_use]
pub(crate) fn is_globally_routable_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let s = ip.segments();
    let is_link_local = (s[0] & 0xffc0) == 0xfe80;
    let is_ula = (s[0] & 0xfe00) == 0xfc00;
    let is_ipv4_mapped =
        s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff;
    let is_documentation = s[0] == 0x2001 && s[1] == 0x0db8;
    !(is_link_local || is_ula || is_ipv4_mapped || is_documentation)
}

/// Возвращает `true`, когда одновременно выполнены три условия `ipv6_bypass_leak`:
/// 1) домен покрыт активным `allow`-правилом;
/// 2) захват IPv6 выключен (`filter.ipv6 == false`);
/// 3) локальный резолвер вернул хотя бы один глобально маршрутизируемый AAAA.
#[must_use]
pub(crate) fn detect_ipv6_bypass_leak(
    covered_by_allow_rule: bool,
    filter_ipv6: bool,
    system_ipv6_addresses: &[Ipv6Addr],
) -> bool {
    covered_by_allow_rule
        && !filter_ipv6
        && system_ipv6_addresses
            .iter()
            .copied()
            .any(is_globally_routable_ipv6)
}

#[derive(Clone, Debug)]
struct LocalPolicySnapshot {
    filter_ipv6: bool,
    rules: Vec<DomainRule>,
}

impl LocalPolicySnapshot {
    fn load_best_effort() -> Option<Self> {
        let config_dir = SystemProbes::discover().config_dir().to_path_buf();
        let store = FileConfigStore::open(&config_dir, Arc::new(SystemClock::new())).ok()?;
        let current = store.current();
        Some(Self {
            filter_ipv6: current.service.filter.ipv6,
            rules: current.domains.clone(),
        })
    }

    fn covers_allow_rule(&self, domain: &str) -> bool {
        let Ok(parsed) = DomainName::parse(domain) else {
            return false;
        };
        let excluded = self
            .rules
            .iter()
            .any(|rule| rule.action == RuleAction::Exclude && rule.matches(&parsed));
        if excluded {
            return false;
        }
        self.rules
            .iter()
            .any(|rule| rule.action == RuleAction::Allow && rule.matches(&parsed))
    }
}

/// Одна строка отчёта `diagnose --suite`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SuiteEntry {
    /// Роль домена в наборе.
    pub(crate) role: SuiteRole,
    /// Результат сетевых проб домена.
    pub(crate) probe: DomainProbe,
    /// Текущая активная стратегия службы (если выбрана).
    pub(crate) strategy: Option<String>,
}

/// Версия схемы JSON-вывода `diagnose` / `diagnose --suite`.
pub const DIAGNOSE_SCHEMA_VERSION: u32 = 1;

/// Агрегированная сводка по набору целей.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SuiteSummary {
    /// Общее число проверенных целей.
    pub(crate) total: usize,
    /// Число целей с вердиктом `ok`.
    pub(crate) ok: usize,
    /// Число целей с любым не-`ok` и не-`inconclusive` сбоем (`failed`).
    pub(crate) failed: usize,
    /// Число целей с вероятной DPI-блокировкой (`certainty == "likely_dpi"`; строго `0`, если `!control_ok`).
    pub(crate) likely_blocked: usize,
    /// Аддитивный алиас `likely_blocked` для обратной совместимости скриптов.
    pub(crate) blocked: usize,
    /// Число неопределённых проверок или `nxdomain`.
    pub(crate) inconclusive: usize,
    /// Доступен ли контрольный сайт (`example.com`).
    pub(crate) control_ok: bool,
    /// Итоговый заголовок-резюме на русском.
    pub(crate) headline_ru: String,
}

/// Полный агрегированный отчёт пакетной диагностики.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SuiteReport {
    /// Информация о службе и выбранных стратегиях.
    pub(crate) service: SuiteServiceInfo,
    /// Результаты по всем доменам набора.
    pub(crate) entries: Vec<SuiteEntry>,
    /// Итоговая сводка.
    pub(crate) summary: SuiteSummary,
}

/// Outcome of the TCP port-443 reachability check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TcpProbeStatus {
    /// Connected cleanly to `<target>:443`.
    Ok,
    /// Connection attempt timed out.
    Timeout,
    /// Peer actively refused the connection.
    Refused,
    /// Connection was reset during handshake.
    Reset,
    /// Route/network/other I/O error.
    Unreachable,
    /// Skipped because no IPv4 address was available.
    Skipped,
}

impl TcpProbeStatus {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::Refused => "refused",
            Self::Reset => "reset",
            Self::Unreachable => "unreachable",
            Self::Skipped => "skipped",
        }
    }
}

/// Outcome of the TLS/SNI HTTPS headers probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TlsProbeStatus {
    /// TLS handshake + HTTP headers succeeded.
    Ok,
    /// Handshake or header exchange failed (timeout, reset, or cert mismatch).
    BlockedOrFailed,
    /// Skipped because DNS returned NXDOMAIN or TCP could not connect.
    Skipped,
}

impl TlsProbeStatus {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::BlockedOrFailed => "blocked_or_failed",
            Self::Skipped => "skipped",
        }
    }
}

/// Classified DPI diagnosis verdict and actionable hint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DiagnosisVerdict {
    /// Short machine-readable verdict code.
    pub(crate) code: &'static str,
    /// Concise human-readable recommendation.
    pub(crate) hint: &'static str,
}

/// Pure verdict classifier from DNS, TCP, and TLS probe outcomes.
#[must_use]
pub(crate) fn classify_diagnosis(
    dns_status: &str,
    tcp_status: &TcpProbeStatus,
    tls_status: &TlsProbeStatus,
) -> DiagnosisVerdict {
    if dns_status == "doh_nxdomain" {
        return DiagnosisVerdict {
            code: "nxdomain",
            hint: "domain does not exist according to DoH",
        };
    }
    if dns_status == "dns_blocked" {
        return DiagnosisVerdict {
            code: "dns_blocked",
            hint: "system DNS failed or returned a sinkhole while DoH resolved; enable [dns_pin] or DoH",
        };
    }
    match tcp_status {
        TcpProbeStatus::Refused => {
            return DiagnosisVerdict {
                code: "tcp_refused",
                hint:
                    "TCP port 443 actively refused the connection (not proof of DPI or IP blocking)",
            };
        }
        TcpProbeStatus::Reset => {
            return DiagnosisVerdict {
                code: "tcp_reset",
                hint: "TCP port 443 connection was reset during handshake",
            };
        }
        TcpProbeStatus::Timeout => {
            return DiagnosisVerdict {
                code: "tcp_timeout",
                hint: "TCP port 443 connection timed out",
            };
        }
        TcpProbeStatus::Unreachable => {
            return DiagnosisVerdict {
                code: "tcp_unreachable",
                hint: "TCP port 443 is unreachable (routing or local network error)",
            };
        }
        TcpProbeStatus::Skipped => {
            return DiagnosisVerdict {
                code: "inconclusive",
                hint: "no IPv4 address could be resolved to test TCP/TLS reachability",
            };
        }
        TcpProbeStatus::Ok => {}
    }

    match tls_status {
        TlsProbeStatus::Ok => DiagnosisVerdict {
            code: "ok",
            hint: "no DPI block detected on DNS, TCP/443, or TLS/SNI",
        },
        TlsProbeStatus::BlockedOrFailed => DiagnosisVerdict {
            code: "tls_failed",
            hint: "TCP/443 connects but TLS/SNI failed; check domain rules or local network conditions",
        },
        TlsProbeStatus::Skipped => DiagnosisVerdict {
            code: "inconclusive",
            hint: "TLS probe was skipped",
        },
    }
}

/// Classifies the certainty of a diagnosis verdict given control-site reachability.
#[must_use]
pub(crate) fn certainty_for_verdict(code: &str, control_ok: bool) -> &'static str {
    match code {
        "ok" => "confirmed_ok",
        "dns_blocked" | "tls_failed" => {
            if control_ok {
                "likely_dpi"
            } else {
                "observed_failure"
            }
        }
        "tcp_refused" | "tcp_timeout" | "tcp_reset" | "tcp_unreachable" => "observed_failure",
        _ => "inconclusive",
    }
}

/// Classifies a `TcpStream::connect_timeout` error into a coarse status.
fn classify_tcp_error(kind: ErrorKind) -> TcpProbeStatus {
    match kind {
        ErrorKind::TimedOut => TcpProbeStatus::Timeout,
        ErrorKind::ConnectionRefused => TcpProbeStatus::Refused,
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => TcpProbeStatus::Reset,
        _ => TcpProbeStatus::Unreachable,
    }
}

fn stage_timeout(cap: Duration, deadline: Option<Instant>) -> Duration {
    match deadline {
        Some(limit) => cap.min(limit.saturating_duration_since(Instant::now())),
        None => cap,
    }
}

fn run_tcp_stage(
    ip: Ipv4Addr,
    deadline: Option<Instant>,
) -> (TcpProbeStatus, Option<u64>, Option<String>) {
    let tcp_timeout = stage_timeout(TCP_TIMEOUT, deadline);
    if tcp_timeout.is_zero() {
        return (
            TcpProbeStatus::Skipped,
            None,
            Some("domain probe budget exhausted".to_owned()),
        );
    }
    let addr = SocketAddr::from((ip, HTTPS_PORT));
    let started = Instant::now();
    match TcpStream::connect_timeout(&addr, tcp_timeout) {
        Ok(_stream) => (
            TcpProbeStatus::Ok,
            Some(started.elapsed().as_millis() as u64),
            None,
        ),
        Err(error) => (
            classify_tcp_error(error.kind()),
            Some(started.elapsed().as_millis() as u64),
            Some(error.to_string()),
        ),
    }
}

fn classify_tls_probe_result(
    result: Result<doh::TlsProbeDetail, doh::DohError>,
) -> (TlsProbeStatus, TlsProbeDetail) {
    match result {
        Ok(detail) => (
            TlsProbeStatus::Ok,
            TlsProbeDetail {
                http_status: Some(detail.http_status),
                error_kind: None,
                os_error: None,
            },
        ),
        Err(error) => {
            let (error_kind, os_error) = doh::classify_winhttp_error(&error);
            (
                TlsProbeStatus::BlockedOrFailed,
                TlsProbeDetail {
                    http_status: None,
                    error_kind: Some(error_kind),
                    os_error,
                },
            )
        }
    }
}

fn run_tls_stage(
    domain: &str,
    deadline: Option<Instant>,
) -> (TlsProbeStatus, Option<u64>, TlsProbeDetail) {
    let tls_timeout = stage_timeout(TLS_TIMEOUT, deadline);
    if tls_timeout.is_zero() {
        return (TlsProbeStatus::Skipped, None, TlsProbeDetail::default());
    }
    let started = Instant::now();
    let (status, detail) = classify_tls_probe_result(doh::probe_tls_detailed(domain, tls_timeout));
    let elapsed = started.elapsed().as_millis() as u64;
    (status, Some(elapsed), detail)
}

fn probe_domain_stages(
    domain: &str,
    deadline: Option<Instant>,
    policy: Option<&LocalPolicySnapshot>,
) -> DomainProbe {
    // Stage 1: System DNS vs DoH.
    let system_raw = (domain, 0u16)
        .to_socket_addrs()
        .map(|addresses| {
            let mut values: Vec<String> =
                addresses.map(|address| address.ip().to_string()).collect();
            values.sort();
            values.dedup();
            values
        })
        .map_err(|error| error.to_string());
    let system_ipv6: Vec<Ipv6Addr> = system_raw
        .as_ref()
        .ok()
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.parse::<Ipv6Addr>().ok())
                .collect()
        })
        .unwrap_or_default();
    let system_had_ipv6 = !system_ipv6.is_empty();
    let system_ipv4 = system_raw.map(|values| {
        values
            .into_iter()
            .filter(|value| value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()))
            .collect::<Vec<_>>()
    });
    let ipv6_only = system_had_ipv6 && system_ipv4.as_ref().is_ok_and(Vec::is_empty);
    let ipv6_bypass_leak = policy.is_some_and(|snapshot| {
        detect_ipv6_bypass_leak(
            snapshot.covers_allow_rule(domain),
            snapshot.filter_ipv6,
            &system_ipv6,
        )
    });
    let system_sinkhole = system_ipv4
        .as_ref()
        .is_ok_and(|values| system_is_sinkhole(values));
    let doh_answer = doh::query_a(domain, stage_timeout(DOH_TIMEOUT, deadline));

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

    // Pick a target IPv4 for TCP/443 check: prefer a non-sinkhole system IP,
    // falling back to DoH so we can still test IP reachability.
    let target_ip: Option<Ipv4Addr> = if !system_sinkhole {
        system_addresses
            .iter()
            .find_map(|addr| addr.parse::<Ipv4Addr>().ok())
    } else {
        None
    }
    .or_else(|| {
        doh_answer
            .as_ref()
            .ok()
            .and_then(|answer| answer.addresses.first().copied())
    });

    // Stage 2: TCP connect to <target_ip>:443.
    let (tcp_status, tcp_latency_ms, tcp_error) = if dns_status == "doh_nxdomain" {
        (TcpProbeStatus::Skipped, None, None)
    } else if let Some(ip) = target_ip {
        run_tcp_stage(ip, deadline)
    } else {
        (TcpProbeStatus::Skipped, None, None)
    };

    // Stage 3: TLS/SNI HTTPS probe (only when DNS is not NXDOMAIN and TCP succeeded).
    let (tls_status, tls_latency_ms, tls_detail) = if dns_status != "doh_nxdomain"
        && dns_status != "dns_blocked"
        && tcp_status == TcpProbeStatus::Ok
    {
        run_tls_stage(domain, deadline)
    } else {
        (TlsProbeStatus::Skipped, None, TlsProbeDetail::default())
    };

    // Stage 4: Classify overall verdict.
    let verdict = classify_diagnosis(dns_status, &tcp_status, &tls_status);
    let system_error = system_ipv4.err();
    let doh_error = doh_answer.as_ref().err().map(ToString::to_string);

    DomainProbe {
        domain: domain.to_owned(),
        dns_status,
        system_addresses,
        system_error,
        system_sinkhole,
        doh_addresses,
        doh_error,
        target_ip,
        tcp_status,
        tcp_latency_ms,
        tcp_error,
        tls_status,
        tls_latency_ms,
        tls_detail,
        verdict,
        ipv6_bypass_leak,
    }
}

fn probe_domain_bounded(
    domain: &str,
    timeout: Duration,
    policy: Option<LocalPolicySnapshot>,
) -> DomainProbe {
    let (tx, rx) = mpsc::sync_channel(1);
    let target = domain.to_owned();
    let deadline = Instant::now() + timeout;
    std::thread::spawn(move || {
        let probe = probe_domain_stages(&target, Some(deadline), policy.as_ref());
        let _ = tx.send(probe);
    });
    match rx.recv_timeout(timeout) {
        Ok(probe) => probe,
        Err(_) => {
            let dns_status = "inconclusive";
            let tcp_status = TcpProbeStatus::Skipped;
            let tls_status = TlsProbeStatus::Skipped;
            let verdict = classify_diagnosis(dns_status, &tcp_status, &tls_status);
            let message = format!("domain probe timed out after {}s", timeout.as_secs());
            DomainProbe {
                domain: domain.to_owned(),
                dns_status,
                system_addresses: Vec::new(),
                system_error: Some(message.clone()),
                system_sinkhole: false,
                doh_addresses: Vec::new(),
                doh_error: Some(message),
                target_ip: None,
                tcp_status,
                tcp_latency_ms: None,
                tcp_error: None,
                tls_status,
                tls_latency_ms: None,
                tls_detail: TlsProbeDetail::default(),
                verdict,
                ipv6_bypass_leak: false,
            }
        }
    }
}

/// Runs the read-only DPI diagnostic pipeline for `domain`.
pub(crate) fn run(domain: &str, json_output: bool) -> RunResult {
    let policy = LocalPolicySnapshot::load_best_effort();
    let probe = probe_domain_stages(domain, None, policy.as_ref());
    let output = render_output(
        &probe.domain,
        probe.dns_status,
        &probe.system_addresses,
        probe.system_error.as_deref(),
        probe.system_sinkhole,
        &probe.doh_addresses,
        probe.doh_error.as_deref(),
        probe.target_ip,
        &probe.tcp_status,
        probe.tcp_latency_ms,
        probe.tcp_error.as_deref(),
        &probe.tls_status,
        probe.tls_latency_ms,
        &probe.tls_detail,
        &probe.verdict,
        probe.ipv6_bypass_leak,
        json_output,
    );
    RunResult::ok(ExitCode::Ok, output)
}

/// Выполняет пакетную диагностику `adpi diagnose --suite` с best-effort IPC-опросом.
pub(crate) fn run_suite(
    format: OutputFormat,
    transport: &mut dyn IpcTransport,
    budget: Duration,
) -> RunResult {
    let service = collect_service_info(Some(transport), budget, || {
        SystemProbes::discover().service()
    });
    let policy = LocalPolicySnapshot::load_best_effort();
    run_suite_with_probes(format, service, |domain| {
        probe_domain_bounded(domain, SUITE_DOMAIN_TIMEOUT, policy.clone())
    })
}

/// Выполняет пакетную диагностику на переданном снимке службы и функции зондирования.
pub(crate) fn run_suite_with_probes(
    format: OutputFormat,
    service: SuiteServiceInfo,
    mut probe_fn: impl FnMut(&str) -> DomainProbe,
) -> RunResult {
    let mut probes = Vec::with_capacity(SUITE_TARGETS.len());
    for target in SUITE_TARGETS {
        probes.push((target.role, probe_fn(target.domain)));
    }
    let report = build_suite_report(service, probes);
    RunResult::ok(ExitCode::Ok, render_suite_output(&report, format))
}

fn map_scm_service_state(check: ServiceCheck) -> (SuiteServiceState, Option<String>) {
    match check {
        ServiceCheck::Running => (SuiteServiceState::Running, None),
        ServiceCheck::Paused => (SuiteServiceState::Paused, None),
        ServiceCheck::Stopped => (SuiteServiceState::Stopped, None),
        ServiceCheck::NotInstalled => (SuiteServiceState::NotInstalled, None),
        ServiceCheck::AccessDenied => (
            SuiteServiceState::Unknown,
            Some("нет прав на чтение состояния службы в SCM".to_owned()),
        ),
        ServiceCheck::Unknown => (SuiteServiceState::Unknown, None),
    }
}

fn parse_ipc_service_state(value: &Value) -> SuiteServiceState {
    if value.get("paused").and_then(Value::as_bool) == Some(true) {
        return SuiteServiceState::Paused;
    }
    match value.get("state").and_then(Value::as_str) {
        Some("running") => SuiteServiceState::Running,
        Some("paused") => SuiteServiceState::Paused,
        Some("stopped") => SuiteServiceState::Stopped,
        Some(_) => SuiteServiceState::Unknown,
        None => SuiteServiceState::Running,
    }
}

fn insert_strategy_rows(items: &[Value], strategies: &mut BTreeMap<String, String>) {
    for entry in items {
        let Some(domain) = entry.get("domain").and_then(Value::as_str) else {
            continue;
        };
        let Some(strategy) = entry
            .get("active_strategy")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        strategies.insert(domain.to_ascii_lowercase(), strategy.to_owned());
    }
}

/// Best-effort опрос службы через IPC (`Status` + `Domains(ListSelection)`)
/// с fallback на локальный SCM-зонд без ошибок при остановленной/отсутствующей службе.
pub(crate) fn collect_service_info(
    transport: Option<&mut dyn IpcTransport>,
    budget: Duration,
    scm_probe: impl FnOnce() -> ServiceCheck,
) -> SuiteServiceInfo {
    let mut strategies = BTreeMap::new();
    let Some(transport) = transport else {
        let (state, note) = map_scm_service_state(scm_probe());
        return SuiteServiceInfo {
            state,
            pipeline: None,
            ipc_reachable: false,
            note,
            strategies,
        };
    };

    let ipc_budget = budget.min(SUITE_IPC_BUDGET);
    let status_request = Request {
        version: PROTOCOL_VERSION,
        request_id: 1,
        command: Command::Status,
    };
    let status_deadline = Instant::now() + ipc_budget;
    let status_value = match exchange(&status_request, transport, status_deadline, ipc_budget) {
        Ok(value) => value,
        Err(failure) => {
            let (state, scm_note) = map_scm_service_state(scm_probe());
            let note = match state {
                SuiteServiceState::Stopped | SuiteServiceState::NotInstalled => None,
                _ if failure.payload.code == "transport_closed" => {
                    scm_note.or_else(|| Some("IPC-канал службы недоступен".to_owned()))
                }
                _ => scm_note.or(Some(failure.payload.message)),
            };
            return SuiteServiceInfo {
                state,
                pipeline: None,
                ipc_reachable: false,
                note,
                strategies,
            };
        }
    };

    let state = parse_ipc_service_state(&status_value);
    let pipeline = status_value
        .get("pipeline")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    if let Some(domains) = status_value
        .get("selection")
        .and_then(|selection| selection.get("domains"))
        .and_then(Value::as_array)
    {
        insert_strategy_rows(domains, &mut strategies);
    }

    let mut offset = 0_u32;
    let mut request_id = 2_u64;
    for _ in 0..SUITE_MAX_SELECTION_PAGES {
        let selection_request = Request {
            version: PROTOCOL_VERSION,
            request_id,
            command: Command::Domains(DomainCommand::ListSelection {
                offset,
                limit: MAX_SELECTION_PAGE,
            }),
        };
        request_id = request_id.saturating_add(1);
        let page_deadline = Instant::now() + ipc_budget;
        let Ok(page) = exchange(&selection_request, transport, page_deadline, ipc_budget) else {
            break;
        };
        if let Some(entries) = page.get("entries").and_then(Value::as_array) {
            insert_strategy_rows(entries, &mut strategies);
        }
        let Some(next) = page
            .get("next_offset")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
        else {
            break;
        };
        if next <= offset {
            break;
        }
        offset = next;
    }

    SuiteServiceInfo {
        state,
        pipeline,
        ipc_reachable: true,
        note: None,
        strategies,
    }
}

/// Агрегирует результаты проб и снимок службы в [`SuiteReport`].
#[must_use]
pub(crate) fn build_suite_report(
    service: SuiteServiceInfo,
    probes: Vec<(SuiteRole, DomainProbe)>,
) -> SuiteReport {
    let mut entries = Vec::with_capacity(probes.len());
    let mut ok = 0_usize;
    let mut failed = 0_usize;
    let mut inconclusive = 0_usize;
    let mut any_control = false;
    let mut control_ok = true;

    for (role, probe) in probes {
        if role == SuiteRole::Control {
            any_control = true;
            if probe.verdict.code != "ok" {
                control_ok = false;
            }
        }
        match probe.verdict.code {
            "ok" => ok += 1,
            "dns_blocked" | "tls_failed" | "tcp_refused" | "tcp_timeout" | "tcp_reset"
            | "tcp_unreachable" => failed += 1,
            _ => inconclusive += 1,
        }
        let strategy = service
            .strategies
            .get(&probe.domain.to_ascii_lowercase())
            .cloned();
        entries.push(SuiteEntry {
            role,
            probe,
            strategy,
        });
    }

    if !any_control {
        control_ok = false;
    }
    let likely_blocked = if control_ok {
        entries
            .iter()
            .filter(|entry| {
                certainty_for_verdict(entry.probe.verdict.code, control_ok) == "likely_dpi"
            })
            .count()
    } else {
        0
    };
    let blocked = likely_blocked;
    let total = entries.len();
    let headline_ru = if !control_ok {
        "контрольный сайт недоступен — возможна общая проблема с сетью или DNS".to_owned()
    } else if failed == 0 && inconclusive == 0 {
        "все проверенные сервисы доступны без признаков блокировки".to_owned()
    } else if likely_blocked > 0 {
        match service.state {
            SuiteServiceState::Running => format!(
                "контрольный сайт доступен; вероятные блокировки: {likely_blocked} из {total} (сбоев: {failed}, проверьте правила/стратегии)"
            ),
            SuiteServiceState::Paused => format!(
                "контрольный сайт доступен; вероятные блокировки: {likely_blocked} из {total} (сбоев: {failed}, служба на паузе)"
            ),
            SuiteServiceState::Stopped | SuiteServiceState::NotInstalled => format!(
                "контрольный сайт доступен; вероятные блокировки: {likely_blocked} из {total} (сбоев: {failed}, служба не запущена)"
            ),
            SuiteServiceState::Unknown => {
                format!("контрольный сайт доступен; вероятные блокировки: {likely_blocked} из {total} (сбоев: {failed})")
            }
        }
    } else if failed > 0 {
        format!(
            "контрольный сайт доступен; явных DPI-блокировок не подтверждено, сбоев соединения: {failed} из {total}"
        )
    } else {
        format!(
            "контрольный сайт доступен; явных блокировок не найдено, неопределённых проверок: {inconclusive}"
        )
    };

    SuiteReport {
        service,
        entries,
        summary: SuiteSummary {
            total,
            ok,
            failed,
            likely_blocked,
            blocked,
            inconclusive,
            control_ok,
            headline_ru,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_to_json(
    domain: &str,
    dns_status: &str,
    system_addresses: &[String],
    system_error: Option<&str>,
    system_sinkhole: bool,
    doh_addresses: &[String],
    doh_error: Option<&str>,
    target_ip: Option<Ipv4Addr>,
    tcp_status: &TcpProbeStatus,
    tcp_latency_ms: Option<u64>,
    tcp_error: Option<&str>,
    tls_status: &TlsProbeStatus,
    tls_latency_ms: Option<u64>,
    tls_detail: &TlsProbeDetail,
    verdict: &DiagnosisVerdict,
    ipv6_bypass_leak: bool,
    control_ok: bool,
) -> Value {
    let tls_phase = if matches!(tls_status, TlsProbeStatus::Skipped) {
        "skipped"
    } else {
        "https_headers"
    };
    let certainty = certainty_for_verdict(verdict.code, control_ok);
    json!({
        "schema_version": DIAGNOSE_SCHEMA_VERSION,
        "domain": domain,
        "dns": {
            "verdict": dns_status,
            "system_addresses": system_addresses,
            "system_error": system_error,
            "system_sinkhole": system_sinkhole,
            "doh_addresses": doh_addresses,
            "doh_error": doh_error,
        },
        "tcp": {
            "status": tcp_status.as_str(),
            "target": target_ip.map(|ip| format!("{ip}:{HTTPS_PORT}")),
            "latency_ms": tcp_latency_ms,
            "error": tcp_error,
        },
        "tls": {
            "status": tls_status.as_str(),
            "latency_ms": tls_latency_ms,
            "phase": tls_phase,
            "http_status": tls_detail.http_status,
            "error_kind": tls_detail.error_kind,
            "os_error": tls_detail.os_error,
            "endpoint_matched": "unknown",
        },
        "application_status": "not_checked",
        "verdict": verdict.code,
        "outcome_class": verdict.code,
        "certainty": certainty,
        "hint": verdict.hint,
        "ipv6_bypass_leak": ipv6_bypass_leak,
    })
}

fn format_tcp_cell(probe: &DomainProbe) -> String {
    match probe.tcp_latency_ms {
        Some(ms) => format!("{} ({ms} ms)", probe.tcp_status.as_str()),
        None => probe.tcp_status.as_str().to_owned(),
    }
}

fn format_tls_cell(probe: &DomainProbe) -> String {
    match probe.tls_latency_ms {
        Some(ms) => format!("{} ({ms} ms)", probe.tls_status.as_str()),
        None => probe.tls_status.as_str().to_owned(),
    }
}

/// Рендерит отчёт пакетной диагностики в русский табличный вывод или JSON.
#[must_use]
pub(crate) fn render_suite_output(report: &SuiteReport, format: OutputFormat) -> String {
    if format == OutputFormat::Json {
        let entries: Vec<Value> = report
            .entries
            .iter()
            .map(|entry| {
                let mut item = probe_to_json(
                    &entry.probe.domain,
                    entry.probe.dns_status,
                    &entry.probe.system_addresses,
                    entry.probe.system_error.as_deref(),
                    entry.probe.system_sinkhole,
                    &entry.probe.doh_addresses,
                    entry.probe.doh_error.as_deref(),
                    entry.probe.target_ip,
                    &entry.probe.tcp_status,
                    entry.probe.tcp_latency_ms,
                    entry.probe.tcp_error.as_deref(),
                    &entry.probe.tls_status,
                    entry.probe.tls_latency_ms,
                    &entry.probe.tls_detail,
                    &entry.probe.verdict,
                    entry.probe.ipv6_bypass_leak,
                    report.summary.control_ok,
                );
                item["role"] = json!(entry.role.as_str());
                item["strategy"] = json!(entry.strategy);
                item
            })
            .collect();
        return json!({
            "schema_version": DIAGNOSE_SCHEMA_VERSION,
            "service": {
                "state": report.service.state.as_str(),
                "pipeline": report.service.pipeline,
                "ipc_reachable": report.service.ipc_reachable,
                "note": report.service.note,
            },
            "entries": entries,
            "summary": {
                "total": report.summary.total,
                "ok": report.summary.ok,
                "failed": report.summary.failed,
                "likely_blocked": report.summary.likely_blocked,
                "blocked": report.summary.blocked,
                "inconclusive": report.summary.inconclusive,
                "control_ok": report.summary.control_ok,
                "headline": report.summary.headline_ru,
            },
        })
        .to_string();
    }

    let mut out = String::new();
    out.push_str("Пакетная диагностика AdaptiveDPI (diagnose --suite)\n");
    out.push_str("Прикладной результат не проверялся.\n");
    out.push_str(&format!("Служба: {}", report.service.state.label_ru()));
    if let Some(pipeline) = &report.service.pipeline {
        out.push_str(&format!(", pipeline={pipeline}"));
    }
    let ipc_label = if report.service.ipc_reachable {
        "доступен"
    } else {
        "недоступен"
    };
    out.push_str(&format!(", IPC={ipc_label}"));
    if let Some(note) = &report.service.note {
        out.push_str(&format!(" ({note})"));
    }
    out.push('\n');
    out.push('\n');

    out.push_str(&format!(
        "{:<14} {:<13} {:<14} {:<20} {:<28} {:<13} {}\n",
        "Домен", "Роль", "DNS/DoH", "TCP/443", "TLS/SNI", "Диагноз", "Стратегия"
    ));
    out.push_str(&"-".repeat(115));
    out.push('\n');

    for entry in &report.entries {
        let tcp = format_tcp_cell(&entry.probe);
        let tls = format_tls_cell(&entry.probe);
        let strategy = entry.strategy.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "{:<14} {:<13} {:<14} {:<20} {:<28} {:<13} {}\n",
            entry.probe.domain,
            entry.role.label_ru(),
            entry.probe.dns_status,
            tcp,
            tls,
            entry.probe.verdict.code,
            strategy,
        ));
    }

    out.push('\n');
    out.push_str(&format!(
        "Итого: всего {} | доступно {} | сбоев {} | заблокировано {} | неопределено {}\n",
        report.summary.total,
        report.summary.ok,
        report.summary.failed,
        report.summary.blocked,
        report.summary.inconclusive
    ));
    out.push_str(&format!("Вывод: {}\n", report.summary.headline_ru));

    let non_ok: Vec<&SuiteEntry> = report
        .entries
        .iter()
        .filter(|entry| entry.probe.verdict.code != "ok" || entry.probe.ipv6_bypass_leak)
        .collect();
    if !non_ok.is_empty() {
        out.push_str("Детали:\n");
        for entry in non_ok {
            if entry.probe.verdict.code != "ok" {
                out.push_str(&format!(
                    "  - {} ({}): {}\n",
                    entry.probe.domain, entry.probe.verdict.code, entry.probe.verdict.hint
                ));
            }
            if entry.probe.ipv6_bypass_leak {
                out.push_str(&format!(
                    "  - {} (ipv6_bypass_leak): домен в allowlist, filter.ipv6=false, локальный DNS вернул глобально маршрутизируемый AAAA\n",
                    entry.probe.domain
                ));
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_output(
    domain: &str,
    dns_status: &str,
    system_addresses: &[String],
    system_error: Option<&str>,
    system_sinkhole: bool,
    doh_addresses: &[String],
    doh_error: Option<&str>,
    target_ip: Option<Ipv4Addr>,
    tcp_status: &TcpProbeStatus,
    tcp_latency_ms: Option<u64>,
    tcp_error: Option<&str>,
    tls_status: &TlsProbeStatus,
    tls_latency_ms: Option<u64>,
    tls_detail: &TlsProbeDetail,
    verdict: &DiagnosisVerdict,
    ipv6_bypass_leak: bool,
    json_output: bool,
) -> String {
    if json_output {
        return probe_to_json(
            domain,
            dns_status,
            system_addresses,
            system_error,
            system_sinkhole,
            doh_addresses,
            doh_error,
            target_ip,
            tcp_status,
            tcp_latency_ms,
            tcp_error,
            tls_status,
            tls_latency_ms,
            tls_detail,
            verdict,
            ipv6_bypass_leak,
            false,
        )
        .to_string();
    }

    let sys_text = system_error
        .map(|err| format!("error: {err}"))
        .unwrap_or_else(|| {
            if system_addresses.is_empty() {
                "none".to_owned()
            } else {
                system_addresses.join(", ")
            }
        });
    let doh_text = doh_error
        .map(|err| format!("error: {err}"))
        .unwrap_or_else(|| {
            if doh_addresses.is_empty() {
                "none".to_owned()
            } else {
                doh_addresses.join(", ")
            }
        });
    let tcp_detail = match (target_ip, tcp_latency_ms, tcp_error) {
        (Some(ip), Some(ms), None) => format!(" ({ip}:{HTTPS_PORT}, {ms} ms)"),
        (Some(ip), Some(ms), Some(err)) => format!(" ({ip}:{HTTPS_PORT}, {ms} ms, {err})"),
        _ => String::new(),
    };
    let tls_detail = tls_latency_ms
        .map(|ms| format!(" ({ms} ms)"))
        .unwrap_or_default();

    let warning_line = if ipv6_bypass_leak {
        "warning: ipv6_bypass_leak (domain is in allowlist, filter.ipv6=false, and local DNS returned a globally routable AAAA address)\n"
    } else {
        ""
    };

    format!(
        "domain: {domain}\ndns: {dns_status} (system: {sys_text}; doh: {doh_text})\ntcp: {}{tcp_detail}\ntls: {}{tls_detail}\napplication: not_checked\nverdict: {}\nhint: {}\n{warning_line}",
        tcp_status.as_str(),
        tls_status.as_str(),
        verdict.code,
        verdict.hint,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_healthy_domain_as_ok() {
        let verdict = classify_diagnosis("match", &TcpProbeStatus::Ok, &TlsProbeStatus::Ok);
        assert_eq!(verdict.code, "ok");

        let cdn = classify_diagnosis("mismatch", &TcpProbeStatus::Ok, &TlsProbeStatus::Ok);
        assert_eq!(cdn.code, "ok");
    }

    #[test]
    fn classifies_dns_nxdomain_and_dns_blocked() {
        let nx = classify_diagnosis(
            "doh_nxdomain",
            &TcpProbeStatus::Skipped,
            &TlsProbeStatus::Skipped,
        );
        assert_eq!(nx.code, "nxdomain");

        let dns_blk =
            classify_diagnosis("dns_blocked", &TcpProbeStatus::Ok, &TlsProbeStatus::Skipped);
        assert_eq!(dns_blk.code, "dns_blocked");
    }

    #[test]
    fn classifies_tcp_failures_granularly() {
        let cases = [
            (TcpProbeStatus::Timeout, "tcp_timeout"),
            (TcpProbeStatus::Refused, "tcp_refused"),
            (TcpProbeStatus::Reset, "tcp_reset"),
            (TcpProbeStatus::Unreachable, "tcp_unreachable"),
        ];
        for (status, expected) in cases {
            let verdict = classify_diagnosis("match", &status, &TlsProbeStatus::Skipped);
            assert_eq!(verdict.code, expected);
            assert_eq!(
                certainty_for_verdict(verdict.code, true),
                "observed_failure"
            );
            assert_eq!(
                certainty_for_verdict(verdict.code, false),
                "observed_failure"
            );
        }
    }

    #[test]
    fn certainty_matrix_across_control_ok_and_probe_outcomes() {
        let matrix = [
            (
                "ok",
                "match",
                TcpProbeStatus::Ok,
                TlsProbeStatus::Ok,
                "confirmed_ok",
                "confirmed_ok",
            ),
            (
                "dns_blocked",
                "dns_blocked",
                TcpProbeStatus::Skipped,
                TlsProbeStatus::Skipped,
                "likely_dpi",
                "observed_failure",
            ),
            (
                "tls_failed",
                "match",
                TcpProbeStatus::Ok,
                TlsProbeStatus::BlockedOrFailed,
                "likely_dpi",
                "observed_failure",
            ),
            (
                "tcp_refused",
                "match",
                TcpProbeStatus::Refused,
                TlsProbeStatus::Skipped,
                "observed_failure",
                "observed_failure",
            ),
            (
                "tcp_timeout",
                "match",
                TcpProbeStatus::Timeout,
                TlsProbeStatus::Skipped,
                "observed_failure",
                "observed_failure",
            ),
            (
                "tcp_reset",
                "match",
                TcpProbeStatus::Reset,
                TlsProbeStatus::Skipped,
                "observed_failure",
                "observed_failure",
            ),
            (
                "tcp_unreachable",
                "match",
                TcpProbeStatus::Unreachable,
                TlsProbeStatus::Skipped,
                "observed_failure",
                "observed_failure",
            ),
            (
                "inconclusive",
                "match",
                TcpProbeStatus::Skipped,
                TlsProbeStatus::Skipped,
                "inconclusive",
                "inconclusive",
            ),
        ];
        for (expected_code, dns, tcp, tls, cert_ctrl_ok, cert_ctrl_fail) in matrix {
            let verdict = classify_diagnosis(dns, &tcp, &tls);
            assert_eq!(verdict.code, expected_code);
            assert_eq!(certainty_for_verdict(verdict.code, true), cert_ctrl_ok);
            assert_eq!(certainty_for_verdict(verdict.code, false), cert_ctrl_fail);
        }
    }

    #[test]
    fn classifies_sni_block_when_tcp_connects_but_tls_fails() {
        let verdict = classify_diagnosis(
            "match",
            &TcpProbeStatus::Ok,
            &TlsProbeStatus::BlockedOrFailed,
        );
        assert_eq!(verdict.code, "tls_failed");
    }

    #[test]
    fn renders_both_text_and_valid_json() {
        let verdict = classify_diagnosis(
            "match",
            &TcpProbeStatus::Ok,
            &TlsProbeStatus::BlockedOrFailed,
        );
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let text = render_output(
            "example.com",
            "match",
            &["93.184.216.34".to_owned()],
            None,
            false,
            &["93.184.216.34".to_owned()],
            None,
            Some(ip),
            &TcpProbeStatus::Ok,
            Some(25),
            None,
            &TlsProbeStatus::BlockedOrFailed,
            Some(400),
            &TlsProbeDetail::default(),
            &verdict,
            false,
            false,
        );
        assert!(text.contains("domain: example.com"));
        assert!(text.contains("tcp: ok (93.184.216.34:443, 25 ms)"));
        assert!(text.contains("tls: blocked_or_failed (400 ms)"));
        assert!(text.contains("verdict: tls_failed"));
        assert!(text.contains("application: not_checked"));

        let json_text = render_output(
            "example.com",
            "match",
            &["93.184.216.34".to_owned()],
            None,
            false,
            &["93.184.216.34".to_owned()],
            None,
            Some(ip),
            &TcpProbeStatus::Ok,
            Some(25),
            None,
            &TlsProbeStatus::BlockedOrFailed,
            Some(400),
            &TlsProbeDetail::default(),
            &verdict,
            false,
            true,
        );
        let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
        assert_eq!(parsed["schema_version"], DIAGNOSE_SCHEMA_VERSION);
        assert_eq!(parsed["domain"], "example.com");
        assert_eq!(parsed["verdict"], "tls_failed");
        assert_eq!(parsed["outcome_class"], "tls_failed");
        assert_eq!(parsed["certainty"], "observed_failure");
        assert_eq!(parsed["tcp"]["status"], "ok");
        assert_eq!(parsed["tls"]["status"], "blocked_or_failed");
        assert_eq!(parsed["tls"]["phase"], "https_headers");
        assert!(parsed["tls"]["http_status"].is_null());
        assert!(parsed["tls"]["error_kind"].is_null());
        assert!(parsed["tls"]["os_error"].is_null());
        assert_eq!(parsed["tls"]["endpoint_matched"], "unknown");
        assert_eq!(parsed["application_status"], "not_checked");
    }

    #[test]
    fn tls_detail_reports_http_status_and_winhttp_error_metadata() {
        let (ok_200, detail_200) =
            classify_tls_probe_result(Ok(doh::TlsProbeDetail { http_status: 200 }));
        let (ok_503, detail_503) =
            classify_tls_probe_result(Ok(doh::TlsProbeDetail { http_status: 503 }));
        assert_eq!(ok_200, TlsProbeStatus::Ok);
        assert_eq!(ok_503, TlsProbeStatus::Ok);

        for (status, detail, expected_code) in
            [(ok_200, detail_200, 200), (ok_503, detail_503, 503)]
        {
            let verdict = classify_diagnosis("match", &TcpProbeStatus::Ok, &status);
            let json_text = render_output(
                "example.com",
                "match",
                &["93.184.216.34".to_owned()],
                None,
                false,
                &["93.184.216.34".to_owned()],
                None,
                Some(Ipv4Addr::new(93, 184, 216, 34)),
                &TcpProbeStatus::Ok,
                Some(12),
                None,
                &status,
                Some(42),
                &detail,
                &verdict,
                false,
                true,
            );
            let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
            assert_eq!(parsed["schema_version"], 1);
            assert_eq!(parsed["tls"]["status"], "ok");
            assert_eq!(parsed["tls"]["phase"], "https_headers");
            assert_eq!(parsed["tls"]["http_status"], expected_code);
            assert!(parsed["tls"]["error_kind"].is_null());
            assert!(parsed["tls"]["os_error"].is_null());
            assert_eq!(parsed["tls"]["endpoint_matched"], "unknown");
        }

        for (err, expected_kind, expected_code) in [
            (doh::DohError::Timeout, "timeout", None),
            (
                doh::DohError::WinHttp {
                    operation: "WinHttpReceiveResponse",
                    code: 12002,
                },
                "timeout",
                Some(12002),
            ),
            (
                doh::DohError::WinHttp {
                    operation: "WinHttpSendRequest",
                    code: 12175,
                },
                "cert_error",
                Some(12175),
            ),
            (
                doh::DohError::WinHttp {
                    operation: "WinHttpReceiveResponse",
                    code: 12030,
                },
                "reset",
                Some(12030),
            ),
            (
                doh::DohError::WinHttp {
                    operation: "WinHttpSendRequest",
                    code: 12029,
                },
                "connect_error",
                Some(12029),
            ),
        ] {
            let (status, detail) = classify_tls_probe_result(Err(err));
            assert_eq!(status, TlsProbeStatus::BlockedOrFailed);
            let verdict = classify_diagnosis("match", &TcpProbeStatus::Ok, &status);
            let json_text = render_output(
                "example.com",
                "match",
                &["93.184.216.34".to_owned()],
                None,
                false,
                &["93.184.216.34".to_owned()],
                None,
                Some(Ipv4Addr::new(93, 184, 216, 34)),
                &TcpProbeStatus::Ok,
                Some(12),
                None,
                &status,
                Some(42),
                &detail,
                &verdict,
                false,
                true,
            );
            let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
            assert_eq!(parsed["schema_version"], 1);
            assert_eq!(parsed["tls"]["status"], "blocked_or_failed");
            assert_eq!(parsed["tls"]["phase"], "https_headers");
            assert!(parsed["tls"]["http_status"].is_null());
            assert_eq!(parsed["tls"]["error_kind"], expected_kind);
            match expected_code {
                Some(code) => assert_eq!(parsed["tls"]["os_error"], code),
                None => assert!(parsed["tls"]["os_error"].is_null()),
            }
            assert_eq!(parsed["tls"]["endpoint_matched"], "unknown");
        }
    }

    #[test]
    fn parses_diagnose_command_and_rejects_ip_or_wildcard() {
        let cli = crate::parse(["adpi", "diagnose", "Example.COM", "--json"]).expect("parses");
        assert!(cli.json);
        assert_eq!(
            cli.command,
            crate::CliCommand::Diagnose("example.com".to_owned())
        );

        assert!(crate::parse(["adpi", "diagnose", "1.1.1.1"]).is_err());
        assert!(crate::parse(["adpi", "diagnose", "*.example.com"]).is_err());
        assert!(crate::parse(["adpi", "diagnose"]).is_err());
    }

    fn mock_probe(
        domain: &str,
        dns_status: &'static str,
        tcp_status: TcpProbeStatus,
        tls_status: TlsProbeStatus,
    ) -> DomainProbe {
        let verdict = classify_diagnosis(dns_status, &tcp_status, &tls_status);
        let tcp_latency_ms = match tcp_status {
            TcpProbeStatus::Skipped => None,
            _ => Some(18),
        };
        let tls_latency_ms = match tls_status {
            TlsProbeStatus::Skipped => None,
            _ => Some(45),
        };
        DomainProbe {
            domain: domain.to_owned(),
            dns_status,
            system_addresses: vec!["93.184.216.34".to_owned()],
            system_error: None,
            system_sinkhole: dns_status == "dns_blocked",
            doh_addresses: vec!["93.184.216.34".to_owned()],
            doh_error: None,
            target_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
            tcp_status,
            tcp_latency_ms,
            tcp_error: None,
            tls_status,
            tls_latency_ms,
            tls_detail: TlsProbeDetail::default(),
            verdict,
            ipv6_bypass_leak: false,
        }
    }

    struct StubTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
        sent_commands: Vec<Command>,
    }

    impl StubTransport {
        fn new(responses: Vec<adpi_ipc::Response>) -> Self {
            let frames = responses
                .into_iter()
                .map(|response| {
                    let json = response.to_json().expect("encode response");
                    adpi_ipc::encode_frame(json.as_bytes()).expect("encode frame")
                })
                .collect();
            Self {
                responses: frames,
                sent_commands: Vec::new(),
            }
        }
    }

    impl IpcTransport for StubTransport {
        fn send_frame(&mut self, frame: &[u8]) -> Result<(), adpi_ipc::ProtocolError> {
            let payload = adpi_ipc::decode_frame(frame)?;
            let text = std::str::from_utf8(payload).expect("utf8");
            let request = Request::from_json(text)?;
            self.sent_commands.push(request.command);
            Ok(())
        }

        fn recv_frame(&mut self) -> Result<adpi_ipc::RecvFrame, adpi_ipc::ProtocolError> {
            match self.responses.pop_front() {
                Some(frame) => Ok(adpi_ipc::RecvFrame::Frame(frame)),
                None => Ok(adpi_ipc::RecvFrame::Closed),
            }
        }

        fn close(&mut self) {
            self.responses.clear();
        }
    }

    #[test]
    fn suite_targets_include_control_and_key_services() {
        assert_eq!(SUITE_TARGETS.len(), 5);
        assert_eq!(SUITE_TARGETS[0].domain, "example.com");
        assert_eq!(SUITE_TARGETS[0].role, SuiteRole::Control);
        let services: Vec<&str> = SUITE_TARGETS
            .iter()
            .filter(|target| target.role == SuiteRole::Service)
            .map(|target| target.domain)
            .collect();
        assert_eq!(
            services,
            vec!["youtube.com", "discord.com", "roblox.com", "x.com"]
        );
    }

    #[test]
    fn suite_aggregates_and_renders_russian_table_and_json() {
        let mut strategies = BTreeMap::new();
        strategies.insert("youtube.com".to_owned(), "tls_multidisorder".to_owned());
        strategies.insert("discord.com".to_owned(), "tls_fake_sni".to_owned());
        let service = SuiteServiceInfo {
            state: SuiteServiceState::Running,
            pipeline: Some("attached".to_owned()),
            ipc_reachable: true,
            note: None,
            strategies,
        };

        let make_probe = |domain: &str| match domain {
            "example.com" => mock_probe(domain, "match", TcpProbeStatus::Ok, TlsProbeStatus::Ok),
            "youtube.com" => mock_probe(
                domain,
                "match",
                TcpProbeStatus::Ok,
                TlsProbeStatus::BlockedOrFailed,
            ),
            "discord.com" => mock_probe(
                domain,
                "dns_blocked",
                TcpProbeStatus::Skipped,
                TlsProbeStatus::Skipped,
            ),
            "roblox.com" => mock_probe(
                domain,
                "match",
                TcpProbeStatus::Timeout,
                TlsProbeStatus::Skipped,
            ),
            _ => mock_probe(
                domain,
                "inconclusive",
                TcpProbeStatus::Skipped,
                TlsProbeStatus::Skipped,
            ),
        };

        let text_res = run_suite_with_probes(OutputFormat::Text, service.clone(), make_probe);
        assert_eq!(text_res.code, ExitCode::Ok);
        assert!(text_res.stdout.contains("работает (running)"));
        assert!(text_res.stdout.contains("pipeline=attached"));
        assert!(text_res.stdout.contains("IPC=доступен"));
        assert!(text_res.stdout.contains("example.com"));
        assert!(text_res.stdout.contains("youtube.com"));
        assert!(text_res.stdout.contains("tls_multidisorder"));
        assert!(text_res.stdout.contains("tls_fake_sni"));
        assert!(text_res.stdout.contains("tls_failed"));
        assert!(text_res.stdout.contains("dns_blocked"));
        assert!(text_res.stdout.contains("tcp_timeout"));
        assert!(text_res
            .stdout
            .contains("Итого: всего 5 | доступно 1 | сбоев 3 | заблокировано 2 | неопределено 1"));
        assert!(!text_res.stdout.contains("direct"));

        let json_res = run_suite_with_probes(OutputFormat::Json, service, make_probe);
        assert_eq!(json_res.code, ExitCode::Ok);
        let parsed: Value = serde_json::from_str(&json_res.stdout).expect("valid suite json");
        assert_eq!(parsed["schema_version"], DIAGNOSE_SCHEMA_VERSION);
        assert_eq!(parsed["service"]["state"], "running");
        assert_eq!(parsed["service"]["pipeline"], "attached");
        assert_eq!(parsed["service"]["ipc_reachable"], true);
        assert_eq!(parsed["summary"]["total"], 5);
        assert_eq!(parsed["summary"]["ok"], 1);
        assert_eq!(parsed["summary"]["failed"], 3);
        assert_eq!(parsed["summary"]["likely_blocked"], 2);
        assert_eq!(parsed["summary"]["blocked"], 2);
        assert_eq!(parsed["summary"]["inconclusive"], 1);
        assert_eq!(parsed["summary"]["control_ok"], true);
        let entries = parsed["entries"].as_array().expect("entries array");
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["domain"], "example.com");
        assert_eq!(entries[0]["role"], "control");
        assert_eq!(entries[0]["certainty"], "confirmed_ok");
        assert!(entries[0]["strategy"].is_null());
        assert_eq!(entries[1]["domain"], "youtube.com");
        assert_eq!(entries[1]["role"], "service");
        assert_eq!(entries[1]["verdict"], "tls_failed");
        assert_eq!(entries[1]["outcome_class"], "tls_failed");
        assert_eq!(entries[1]["certainty"], "likely_dpi");
        assert_eq!(entries[1]["strategy"], "tls_multidisorder");
    }

    #[test]
    fn suite_reports_control_failure_when_example_com_is_blocked() {
        let service = SuiteServiceInfo {
            state: SuiteServiceState::Stopped,
            pipeline: None,
            ipc_reachable: false,
            note: None,
            strategies: BTreeMap::new(),
        };
        let report = build_suite_report(
            service,
            vec![
                (
                    SuiteRole::Control,
                    mock_probe(
                        "example.com",
                        "match",
                        TcpProbeStatus::Timeout,
                        TlsProbeStatus::Skipped,
                    ),
                ),
                (
                    SuiteRole::Service,
                    mock_probe(
                        "youtube.com",
                        "match",
                        TcpProbeStatus::Ok,
                        TlsProbeStatus::Ok,
                    ),
                ),
            ],
        );
        assert!(!report.summary.control_ok);
        assert!(report
            .summary
            .headline_ru
            .contains("контрольный сайт недоступен"));
    }

    #[test]
    fn collect_service_info_falls_back_to_scm_when_ipc_is_closed() {
        let cases = [
            (ServiceCheck::Running, SuiteServiceState::Running),
            (ServiceCheck::Paused, SuiteServiceState::Paused),
            (ServiceCheck::Stopped, SuiteServiceState::Stopped),
            (ServiceCheck::NotInstalled, SuiteServiceState::NotInstalled),
            (ServiceCheck::AccessDenied, SuiteServiceState::Unknown),
            (ServiceCheck::Unknown, SuiteServiceState::Unknown),
        ];
        for (scm, expected) in cases {
            let (mut transport, _server) = adpi_ipc::transport::MemoryTransport::pair();
            transport.close();
            let info = collect_service_info(Some(&mut transport), Duration::from_secs(1), || scm);
            assert_eq!(info.state, expected);
            assert!(!info.ipc_reachable);
            assert!(info.strategies.is_empty());
        }
    }

    #[test]
    fn collect_service_info_reads_status_and_paginated_selection_from_ipc() {
        let status_resp = adpi_ipc::Response::success(
            1,
            json!({
                "state": "running",
                "paused": false,
                "pipeline": "attached",
                "selection": {
                    "domains": [
                        {"domain": "x.com", "active_strategy": "tls_fake_sni"}
                    ]
                }
            }),
        );
        let page1 = adpi_ipc::Response::success(
            2,
            json!({
                "next_offset": 1,
                "entries": [
                    {"domain": "youtube.com", "active_strategy": null},
                    {"domain": "youtube.com", "active_strategy": "tls_multidisorder"}
                ]
            }),
        );
        let page2 = adpi_ipc::Response::success(
            3,
            json!({
                "next_offset": null,
                "entries": [
                    {"domain": "discord.com", "active_strategy": "tls_fake_sni"}
                ]
            }),
        );
        let mut transport = StubTransport::new(vec![status_resp, page1, page2]);

        let info = collect_service_info(Some(&mut transport), Duration::from_secs(2), || {
            ServiceCheck::Unknown
        });
        assert_eq!(info.state, SuiteServiceState::Running);
        assert_eq!(info.pipeline.as_deref(), Some("attached"));
        assert!(info.ipc_reachable);
        assert_eq!(
            info.strategies.get("youtube.com").map(String::as_str),
            Some("tls_multidisorder")
        );
        assert_eq!(
            info.strategies.get("discord.com").map(String::as_str),
            Some("tls_fake_sni")
        );
        assert_eq!(
            info.strategies.get("x.com").map(String::as_str),
            Some("tls_fake_sni")
        );
        assert_eq!(transport.sent_commands.len(), 3);
    }

    #[test]
    fn collect_service_info_keeps_status_when_list_selection_fails() {
        let status_resp = adpi_ipc::Response::success(
            1,
            json!({
                "state": "paused",
                "paused": true,
                "pipeline": "control_only",
                "selection": {
                    "domains": [
                        {"domain": "youtube.com", "active_strategy": "tls_multidisorder"}
                    ]
                }
            }),
        );
        let sel_err = adpi_ipc::Response::error(2, "access_denied", "forbidden");
        let mut transport = StubTransport::new(vec![status_resp, sel_err]);

        let info = collect_service_info(Some(&mut transport), Duration::from_secs(2), || {
            ServiceCheck::Unknown
        });
        assert_eq!(info.state, SuiteServiceState::Paused);
        assert_eq!(info.pipeline.as_deref(), Some("control_only"));
        assert!(info.ipc_reachable);
        assert_eq!(
            info.strategies.get("youtube.com").map(String::as_str),
            Some("tls_multidisorder")
        );
    }

    #[test]
    fn exhausted_stage_budget_skips_tcp_and_tls_as_inconclusive() {
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        assert!(stage_timeout(TCP_TIMEOUT, Some(expired)).is_zero());
        assert!(stage_timeout(TLS_TIMEOUT, Some(expired)).is_zero());

        let (tcp_status, tcp_latency, tcp_error) =
            run_tcp_stage(Ipv4Addr::new(93, 184, 216, 34), Some(expired));
        assert_eq!(tcp_status, TcpProbeStatus::Skipped);
        assert_eq!(tcp_latency, None);
        assert_eq!(tcp_error.as_deref(), Some("domain probe budget exhausted"));
        assert_eq!(
            classify_diagnosis("match", &tcp_status, &TlsProbeStatus::Skipped).code,
            "inconclusive"
        );

        let (tls_status, tls_latency, _tls_detail) = run_tls_stage("example.com", Some(expired));
        assert_eq!(tls_status, TlsProbeStatus::Skipped);
        assert_eq!(tls_latency, None);
        assert_eq!(
            classify_diagnosis("match", &TcpProbeStatus::Ok, &tls_status).code,
            "inconclusive"
        );
    }

    #[test]
    fn ipv6_bypass_leak_triggers_for_global_aaaa_when_allowed_and_ipv6_disabled() {
        let global: Ipv6Addr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        let google: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        assert!(is_globally_routable_ipv6(global));
        assert!(is_globally_routable_ipv6(google));
        assert!(detect_ipv6_bypass_leak(true, false, &[global]));
        assert!(detect_ipv6_bypass_leak(
            true,
            false,
            &[Ipv6Addr::LOCALHOST, google]
        ));
    }

    #[test]
    fn ipv6_bypass_leak_ignores_non_global_aaaa_addresses() {
        let non_global = [
            "::",                   // unspecified
            "::1",                  // loopback
            "fe80::1",              // link-local
            "febf::1234",           // link-local upper edge (fe80::/10)
            "fc00::1",              // ULA
            "fd12:3456:789a::1",    // ULA
            "::ffff:93.184.216.34", // IPv4-mapped
            "ff02::1",              // multicast
            "2001:db8::1",          // documentation (RFC 3849)
        ];
        for raw in non_global {
            let ip: Ipv6Addr = raw.parse().expect("valid ipv6 literal");
            assert!(!is_globally_routable_ipv6(ip), "must exclude {raw}");
            assert!(
                !detect_ipv6_bypass_leak(true, false, &[ip]),
                "must not leak on {raw}"
            );
        }
    }

    #[test]
    fn ipv6_bypass_leak_requires_allow_rule_and_disabled_ipv6_filter() {
        let global: Ipv6Addr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        // Domain not in allowlist.
        assert!(!detect_ipv6_bypass_leak(false, false, &[global]));
        // filter.ipv6 = true.
        assert!(!detect_ipv6_bypass_leak(true, true, &[global]));
        // Neither.
        assert!(!detect_ipv6_bypass_leak(false, true, &[global]));
    }

    #[test]
    fn ipv6_bypass_leak_is_rendered_in_text_and_json_output() {
        let verdict = classify_diagnosis("match", &TcpProbeStatus::Ok, &TlsProbeStatus::Ok);
        let text = render_output(
            "youtube.com",
            "match",
            &["142.250.185.78".to_owned()],
            None,
            false,
            &["142.250.185.78".to_owned()],
            None,
            Some(Ipv4Addr::new(142, 250, 185, 78)),
            &TcpProbeStatus::Ok,
            Some(12),
            None,
            &TlsProbeStatus::Ok,
            Some(30),
            &TlsProbeDetail::default(),
            &verdict,
            true,
            false,
        );
        assert!(text.contains("ipv6_bypass_leak"), "{text}");

        let raw_json = render_output(
            "youtube.com",
            "match",
            &["142.250.185.78".to_owned()],
            None,
            false,
            &["142.250.185.78".to_owned()],
            None,
            Some(Ipv4Addr::new(142, 250, 185, 78)),
            &TcpProbeStatus::Ok,
            Some(12),
            None,
            &TlsProbeStatus::Ok,
            Some(30),
            &TlsProbeDetail::default(),
            &verdict,
            true,
            true,
        );
        let parsed: Value = serde_json::from_str(&raw_json).expect("valid json");
        assert_eq!(parsed["ipv6_bypass_leak"], Value::Bool(true));
    }
}
