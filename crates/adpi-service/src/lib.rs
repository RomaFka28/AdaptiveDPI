//! Pure service lifecycle contracts for AdaptiveDPI.

#![forbid(unsafe_code)]

mod service;

pub use service::{FakeControl, ServiceControl, ServiceError, ServiceHost, ServiceState};
