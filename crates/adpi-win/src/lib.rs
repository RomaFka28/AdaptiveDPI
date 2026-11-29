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
//! the C ABI: `addr` and `divert` (WinDivert), `audit` (Event Log writer) and
//! `doctor` (read-only Win32 probes). Every unsafe block carries a SAFETY
//! comment, and no module starts a service, loads a driver or writes the
//! registry from the diagnostic path.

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
pub mod doctor;
pub mod filter;
pub mod metrics;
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
pub use doctor::{
    run as run_doctor, CheckStatus, ConfigCheck, ConfigProblem, ConflictReport, DoctorProbes,
    DoctorReport, DoctorVerdict, DriverCheck, FailOpenCheck, ServiceCheck, StaticProbes,
    SystemProbes, DRIVER_FILE, SERVICE_NAME, WINDIVERT_SERVICE_NAME, WINWS_PROCESS,
};
pub use filter::build_filter;
pub use metrics::{
    LatencySnapshot, LocalMetrics, MetricsSnapshot, FAILURE_METRIC, FAIL_OPEN_METRIC,
    LATENCY_METRIC, MAX_LATENCY_SAMPLES, QUEUE_DROP_METRIC, STRATEGY_SWITCH_METRIC, SUCCESS_METRIC,
    TELEMETRY_ENABLED,
};
pub use watchdog::{Watchdog, DEFAULT_FAILURE_LIMIT};
