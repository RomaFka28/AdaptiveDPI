//! Windows adapter crate for AdaptiveDPI.
//!
//! This crate is the only place where Windows-specific ABI types are allowed.
//! It declares the WinDivert 2.2.2 ABI (`binding`), the narrow capture filter,
//! the address/checksum translation and the fail-open adapter that implements
//! the core `PacketSource` and `PacketSink` ports.
//!
//! No WinDivert function is called through a linked symbol: the adapter takes a
//! [`WinDivertBinding`] function table, which the service layer fills from a
//! dynamic loader and tests fill with mocks. This crate never loads the driver,
//! and test binaries link without `WinDivert.lib` or `WinDivert.dll`.
//! See `docs/adr/0001-windivert-binding.md`.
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
#[allow(unsafe_code)]
pub mod owner_file;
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
    AdapterStats, DivertError, WinDivertBinding, WindowsPacketSink, WindowsPacketSource,
};
pub use dns_cache::{DnsCache, DEFAULT_TTL_MS};
pub use doctor::{
    run as run_doctor, CheckStatus, ConfigCheck, ConfigProblem, ConflictReport, DoctorProbes,
    DoctorReport, DoctorVerdict, DriverCheck, FailOpenCheck, ServiceCheck, StaticProbes,
    SystemProbes, DRIVER_FILE, SERVICE_NAME, WINDIVERT_SERVICE_NAME, WINWS_PROCESS,
};
pub use filter::build_filter;
#[cfg(windows)]
pub use ipc_server::{IpcServerError, PipeServer, PipeStats, WindowsPipeClient};
pub use metrics::{
    LatencySnapshot, LocalMetrics, MetricsSnapshot, FAILURE_METRIC, FAIL_OPEN_METRIC,
    LATENCY_METRIC, MAX_LATENCY_SAMPLES, QUEUE_DROP_METRIC, STRATEGY_SWITCH_METRIC, SUCCESS_METRIC,
    TELEMETRY_ENABLED,
};
#[cfg(windows)]
pub use owner_file::{OwnerFileError, OwnerFilePolicy};
pub use watchdog::{Watchdog, DEFAULT_FAILURE_LIMIT};
