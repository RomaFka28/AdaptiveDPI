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
//! `unsafe` is denied crate-wide and allowed only in the modules that must
//! call the C ABI, the Win32 service/pipe/Event Log API or read a C union,
//! where every block carries a SAFETY comment.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[allow(unsafe_code)]
pub mod addr;
pub mod binding;
pub mod checksum;
#[allow(unsafe_code)]
pub mod divert;
pub mod dns_cache;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod eventlog;
pub mod filter;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod ipc_server;
#[cfg(windows)]
pub mod service;
pub mod watchdog;

pub use addr::{from_packet_addr, to_packet_addr};
pub use checksum::{inspect as inspect_checksums, ChecksumState};
pub use divert::{
    AdapterStats, DivertError, WinDivertBinding, WindowsPacketSink, WindowsPacketSource,
};
pub use dns_cache::{DnsCache, DEFAULT_TTL_MS};
pub use filter::build_filter;
#[cfg(windows)]
pub use ipc_server::{IpcServerError, PipeServer, WindowsPipeClient};
pub use watchdog::{Watchdog, DEFAULT_FAILURE_LIMIT};
