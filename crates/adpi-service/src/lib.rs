//! Service lifecycle contracts and Windows service entrypoint for AdaptiveDPI.
//!
//! The crate keeps the pure `ServiceHost` state machine available on every
//! platform and adds the IPC dispatch layer used by the Windows service binary.
//! The binary itself starts the named pipe server and the lifecycle wrapper.
//! It reaches WinDivert only through `adpi_win::production`, never through raw
//! symbols, and it never installs a service or driver.

#![forbid(unsafe_code)]

pub mod app;
pub mod dns_pin;
pub mod learned;
pub mod owner;
mod service;
mod shutdown;
pub mod update;
#[cfg(windows)]
pub mod windows;

pub use app::{
    command_requires_admin, dispatch, dispatch_for, dispatch_payload, dispatch_payload_for, App,
    Authority, DataPathAttachError, DataPathOwner, DataPathStatus, FakeApp, MaintenanceControl,
    ServiceApp,
};
pub use owner::{
    is_service_account, resolve_owner_sid, OwnerSidError, LOCAL_SERVICE_SID, NETWORK_SERVICE_SID,
    OWNER_SID_ENV, OWNER_SID_FILE, SYSTEM_SID,
};
pub use service::{FakeControl, ServiceControl, ServiceError, ServiceHost, ServiceState};
pub use shutdown::ShutdownSignal;
