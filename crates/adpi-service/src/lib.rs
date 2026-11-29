//! Service lifecycle contracts and Windows service entrypoint for AdaptiveDPI.
//!
//! The crate keeps the pure `ServiceHost` state machine available on every
//! platform and adds the IPC dispatch layer used by the Windows service binary.
//! The binary itself only starts the named pipe server and the lifecycle
//! wrapper; it never loads a driver and never installs a service.

#![forbid(unsafe_code)]

pub mod app;
mod service;
mod shutdown;

pub use app::{dispatch, dispatch_payload, App, FakeApp, ServiceApp};
pub use service::{FakeControl, ServiceControl, ServiceError, ServiceHost, ServiceState};
pub use shutdown::ShutdownSignal;
