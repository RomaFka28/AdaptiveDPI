//! Pure data contracts shared by every AdaptiveDPI crate.
//!
//! This crate must not depend on Windows APIs or driver bindings; the
//! dependency-boundary test in adpi-core enforces that rule through Cargo's
//! resolved dependency graph.

#![forbid(unsafe_code)]

pub mod cidr;
pub mod domain;
pub mod event;
pub mod flow;
pub mod ids;
pub mod packet;
pub mod redact;

pub use cidr::{CidrError, Ipv4Cidr};
pub use domain::{DomainError, DomainName};
pub use event::{AuditCategory, AuditEvent, Decision};
pub use flow::{FlowKey, Protocol};
pub use ids::{ConfigVersion, StrategyId};
pub use packet::{PacketAddr, PacketDirection, PacketRecord};
pub use redact::{sanitize_public_report, sanitize_text, SanitizeMode, Sanitizer};
