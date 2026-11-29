//! Pure ports and controller contracts for AdaptiveDPI.
//!
//! Traits use only model types so Windows adapters, replay fakes and tests can
//! implement them without linking a driver. Domain classification and flow
//! tracking stay pure as well: they read captured bytes, never open a socket and
//! never query the system resolver.

#![forbid(unsafe_code)]

pub mod classify;
pub mod decision;
pub mod flow_table;
pub mod pipeline;
pub mod resolver;
pub mod testing;
pub mod traits;

pub use classify::{
    classify_by_ip, classify_payload, Classification, ClassificationEvidence, DomainMatch,
    HTTP_PORT, MAX_HANDSHAKE_BYTES, TLS_PORT,
};
pub use decision::{PipelineConfig, PipelineStep};
pub use flow_table::{
    FlowEntry, FlowTable, FlowTableConfig, FlowUpdate, DEFAULT_FLOW_CAPACITY, DEFAULT_FLOW_TTL,
};
pub use pipeline::{Pipeline, PipelineError};
pub use resolver::InMemoryResolver;
pub use traits::{
    Clock, ConfigStore, Controller, DomainResolver, Metrics, PacketSink, PacketSource,
};
