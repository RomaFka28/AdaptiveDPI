//! Pure ports and controller contracts for AdaptiveDPI.
//!
//! Traits use only model types so Windows adapters, replay fakes and tests can
//! implement them without linking a driver.

#![forbid(unsafe_code)]

pub mod testing;
pub mod traits;

pub use traits::{
    Clock, ConfigStore, Controller, DomainResolver, Metrics, PacketSink, PacketSource,
};
