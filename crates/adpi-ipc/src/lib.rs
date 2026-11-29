//! Pure local IPC protocol, framing, transport contract and ACL policy.

#![forbid(unsafe_code)]

pub mod framing;
pub mod proto;
pub mod transport;

pub use framing::{decode_frame, encode_frame, MAX_FRAME_SIZE};
pub use proto::{
    Command, ConfigCommand, DomainCommand, ErrorPayload, PipeAcl, ProtocolError, Request, Response,
    PROTOCOL_VERSION,
};
pub use transport::{IpcTransport, MemoryTransport};
