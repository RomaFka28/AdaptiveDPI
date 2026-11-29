//! Windows adapter crate for AdaptiveDPI.
//!
//! This crate is the only place where Windows-specific ABI types are allowed.
//! It declares the WinDivert 2.2.2 ABI (`binding`), the narrow capture filter,
//! the address/checksum translation and the fail-open adapter that implements
//! the core `PacketSource` and `PacketSink` ports.
//!
//! Three layers are kept apart. The `binding` module only declares the ABI at
//! compile time and has no `#[link]` attribute. The adapter calls through a
//! [`WinDivertBinding`] table, which tests fill with mocks and which the
//! service layer would fill from a production loader. That loader
//! (`LoadLibraryW`/`GetProcAddress`) does not exist yet: it is Task 14.
//! So nothing in this crate imports a WinDivert symbol, opens `WinDivert.dll` or
//! loads the driver at run time. Test binaries link without `WinDivert.lib` or
//! `WinDivert.dll`. See `docs/adr/0001-windivert-binding.md`.
//!
//! `unsafe` is denied crate-wide and allowed only in modules that must call
//! the C ABI or Win32 service/pipe/Event Log/diagnostic APIs. Every unsafe
//! block carries a SAFETY comment; no diagnostic path starts a service,
//! loads a driver or writes the registry.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[allow(unsafe_code)]
pub mod addr;
#[allow(unsafe_code)]
pub mod audit;
pub mod binding;
pub mod checksum;
#[allow(unsafe_code)]
pub mod divert;
pub mod dns_cache;
pub mod doctor;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod eventlog;
pub mod filter;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod ipc_server;
pub mod metrics;
#[cfg(windows)]
pub mod service;
pub mod watchdog;

pub use addr::{from_packet_addr, to_packet_addr};
#[cfg(windows)]
pub use audit::WindowsEventLog;
pub use audit::{
    AuditError, AuditLogger, EventLevel, EventLogError, EventLogRecord, EventLogWriter,
    FakeEventLog, LogSink, PrivacyPolicy, RollingFileLog, DEFAULT_LOG_FILE, DEFAULT_MAX_LOG_BYTES,
    EVENT_LOG_SOURCE,
};
pub use checksum::{inspect as inspect_checksums, ChecksumState};
pub use divert::{
    AdapterStats, CloseOutcome, DivertError, WinDivertBinding, WindowsPacketSink,
    WindowsPacketSource, CLOSE_WAIT_TIMEOUT,
};
pub use dns_cache::{DnsCache, DEFAULT_TTL_MS};
pub use doctor::{
    run as run_doctor, CheckStatus, ConfigCheck, ConfigProblem, ConflictReport, DoctorProbes,
    DoctorReport, DoctorVerdict, DriverCheck, FailOpenCheck, ServiceCheck, StaticProbes,
    SystemProbes, DRIVER_FILE, SERVICE_NAME, WINDIVERT_SERVICE_NAME, WINWS_PROCESS,
};
pub use filter::build_filter;
#[cfg(windows)]
pub use ipc_server::{IpcServerError, PipeServer, WindowsPipeClient};
pub use metrics::{
    LatencySnapshot, LocalMetrics, MetricsSnapshot, CLOSE_TIMEOUT_METRIC, FAILURE_METRIC,
    FAIL_OPEN_METRIC, LATENCY_METRIC, LOST_PACKET_METRIC, MAX_LATENCY_SAMPLES, QUEUE_DROP_METRIC,
    SHUTDOWN_FAILURE_METRIC, STRATEGY_SWITCH_METRIC, SUCCESS_METRIC, TELEMETRY_ENABLED,
};
pub use watchdog::{Watchdog, DEFAULT_FAILURE_LIMIT};
