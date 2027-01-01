//! Windows adapter crate for AdaptiveDPI.
//!
//! This crate is the only place where Windows-specific ABI types are allowed.
//! It declares the WinDivert 2.2.2 ABI (`binding`), the narrow capture filter,
//! the address/checksum translation and the fail-open adapter that implements
//! the core `PacketSource` and `PacketSink` ports.
//!
//! Four layers are kept apart. The `binding` module only declares the ABI at
//! compile time and has no `#[link]` attribute. The adapter calls through a
//! [`WinDivertBinding`] table, which tests fill with mocks. The
//! `windivert_loader` module is the only place that loads a module at run time:
//! it validates the installer-provided install root, resolves the table with
//! `LoadLibraryExW`/`GetProcAddress` and owns the module reference. Because the
//! table is `Copy` and the loader's Drop calls `FreeLibrary`, its accessor is
//! `unsafe`: the caller promises every use of the table ends before the loader
//! is dropped, and the composition root keeps the loader alive for the adapter.
//! So no WinDivert symbol is imported through the linker and there is no
//! `#[link]` attribute anywhere in the crate. No
//! test loads WinDivert either: the loader tests use a synthetic fixture DLL
//! whose stubs are never called, and no driver is installed or started. Test
//! binaries link without `WinDivert.lib` or `WinDivert.dll`. See
//! `docs/adr/0001-windivert-binding.md`.
//!
//! Service installation and start/stop sit behind the pure [`Scm`] port in
//! `service_manager`: that module makes no Win32 call, so its tests drive a fake
//! backend and never register a real service.
//!
//! `unsafe` is denied crate-wide and allowed only in modules that must call
//! the C ABI or Win32 service/pipe/Event Log/diagnostic APIs. Every unsafe
//! block carries a SAFETY comment; no diagnostic path starts a service,
//! loads a driver or writes the registry.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(windows)]
#[allow(unsafe_code)]
mod acl;
#[allow(unsafe_code)]
pub mod addr;
pub mod audit;
pub mod binding;
pub mod checksum;
#[allow(unsafe_code)]
pub mod divert;
pub mod dns_cache;
pub mod doctor;
#[allow(unsafe_code)]
pub mod doh;
#[allow(unsafe_code)]
pub mod eventlog;
pub mod filter;
#[allow(unsafe_code)]
pub mod hosts_pin;
pub mod installer;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod installer_windows;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod ipc_server;
pub mod metrics;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod owner_file;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod pid;
pub mod policy_types;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod production;
#[cfg(windows)]
pub mod service;
pub mod service_manager;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod service_manager_windows;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod single_instance;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod tray;
pub mod update_lock;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod update_support;
pub mod vpn;
pub mod watchdog;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windivert_loader;

pub use addr::{from_packet_addr, to_packet_addr};
pub use audit::{
    audit_event_id, bound_tail, default_log_directory, read_tail, AuditController, AuditError,
    AuditLogger, LogSink, LogTail, PrivacyPolicy, RollingFileLog, AUDIT_CLASSIFICATION_EVENT_ID,
    AUDIT_CONFIGURATION_EVENT_ID, AUDIT_DECISION_EVENT_ID, AUDIT_FAILURE_METRIC,
    AUDIT_FAULT_EVENT_ID, AUDIT_OBSERVATION_EVENT_ID, AUDIT_SERVICE_EVENT_ID, DEFAULT_LOG_FILE,
    DEFAULT_MAX_LOG_BYTES, LOG_TAIL_MAX_BYTES, ROTATION_LOCK_FILE,
};
pub use checksum::{inspect as inspect_checksums, ChecksumState};
pub use divert::{
    AdapterStats, CloseOutcome, DivertError, WinDivertBinding, WindowsPacketSink,
    WindowsPacketSource, CLOSE_WAIT_TIMEOUT,
};
pub use dns_cache::{
    DnsCache, SharedDnsCache, DEFAULT_CAPACITY, DEFAULT_TTL_MS, MAX_OBSERVATION_TTL_MS,
};
pub use doctor::{
    active_ts_strategies, evaluate_tcp_timestamps, probe_tcp_timestamps, run as run_doctor,
    CheckStatus, ConfigCheck, ConfigObservation, ConfigProblem, ConflictReport, DoctorCause,
    DoctorProbes, DoctorReport, DoctorVerdict, DriverCheck, FailOpenCheck, ServiceCheck,
    StaticProbes, SystemProbes, Tcp1323RegistryState, TcpTimestampsCheck, DRIVER_FILE,
    SERVICE_NAME, TCP_TIMESTAMPS_HINT, WINDIVERT_SERVICE_NAME, WINWS_PROCESS,
};
#[cfg(windows)]
pub use eventlog::WindowsEventLog;
pub use eventlog::{
    format_utc, format_utc_ms, EventLevel, EventLogError, EventLogSink, MemoryEventLog,
    EVENT_SOURCE, IPC_ERROR_EVENT_ID, SERVICE_ERROR_EVENT_ID, SERVICE_PAUSED_EVENT_ID,
    SERVICE_RESUMED_EVENT_ID, SERVICE_STARTED_EVENT_ID, SERVICE_STOPPED_EVENT_ID,
};
pub use filter::build_filter;
pub use installer::{
    InstallOptions, InstallRecord, InstallReport, Installer, InstallerHost, UninstallReport,
    CONFIG_FILES, INSTALL_RECORD_FILE, INSTALL_RECORD_MAX_BYTES, INSTALL_RECORD_SCHEMA_VERSION,
    MAX_INSTALL_ID_BYTES, OWNER_SID_FILE, PRODUCT_NAME, SERVICE_BINARY_FILE,
};
#[cfg(windows)]
pub use installer_windows::WindowsInstallerHost;
#[cfg(windows)]
pub use ipc_server::{IpcServerError, PipeServer, PipeStats, WindowsPipeClient};
pub use metrics::{
    LatencySnapshot, LocalMetrics, MetricsEvidence, MetricsSnapshot, CLOSE_TIMEOUT_METRIC,
    FAILURE_METRIC, FAIL_OPEN_METRIC, LATENCY_METRIC, LOST_PACKET_METRIC, MAX_LATENCY_SAMPLES,
    QUEUE_DROP_METRIC, SHUTDOWN_FAILURE_METRIC, STRATEGY_SWITCH_METRIC, SUCCESS_METRIC,
    TELEMETRY_ENABLED,
};

/// Порт метрик, который реализует [`LocalMetrics`].
///
/// Реэкспорт из `adpi-core` позволяет вызывающим писать в локальный sink без
/// собственной зависимости на ядро; имена счётчиков остаются каноническими.
pub use adpi_core::Metrics;
#[cfg(windows)]
pub use owner_file::{OwnerFileError, OwnerFilePolicy};
pub use policy_types::{PolicySnapshot, RuleCounts};
#[cfg(windows)]
pub use production::{
    build_runtime_policy, start, start_with_factory, AdapterHandle, DataPath, DataPathConfig,
    DataPathControl, DataPathError, DataPathFactory, DataPathLoader, OpenedAdapter,
    RecoverableSourceError, RuntimePolicy, WindowsDataPathFactory, HANDSHAKE_PRUNE_INTERVAL,
    PACKET_THREAD_NAME,
};
pub use service_manager::{
    Scm, ServiceControl, ServiceControlError, ServiceState, SERVICE_POLL_INTERVAL,
    SERVICE_WAIT_TIMEOUT,
};
#[cfg(windows)]
pub use single_instance::SingleInstanceGuard;
#[cfg(windows)]
pub use tray::{NativeTray, NativeTrayError, NativeTrayEvent, NativeTrayStatus, TrayState};
#[cfg(windows)]
pub use update_support::{
    https_get, verify_p256_sha256_hex, HttpsResponse, UpdateSupportError, HTTPS_TOTAL_DEADLINE,
    MAX_HTTPS_BODY_BYTES, P256_PUBLIC_KEY_BYTES, P256_SIGNATURE_BYTES,
};
pub use watchdog::{Watchdog, DEFAULT_FAILURE_LIMIT};
#[cfg(windows)]
pub use windivert_loader::{
    load_from_install_root, verify_file_version, LoadedWinDivert, LoaderError, DLL_FILE_NAME,
    DRIVER_FILE_NAME, SUPPORTED_WINDIVERT_MAJOR,
};
