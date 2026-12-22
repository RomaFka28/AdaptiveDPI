//! Pure local IPC protocol, framing, transport contract and ACL policy.

#![forbid(unsafe_code)]

pub mod endpoint;
pub mod framing;
pub mod proto;
pub mod readiness;
pub mod transport;

pub use endpoint::{pipe_name, LocalEndpoint, PIPE_NAME_PREFIX};
pub use framing::{decode_frame, encode_frame, FrameDecoder, MAX_FRAME_SIZE};
pub use proto::{
    canonicalize_sid, AclError, Command, ConfigCommand, DomainCommand, ErrorPayload, PipeAcl,
    ProtocolError, Request, Response, ADMINISTRATORS_SID, MAX_LOG_TAIL_LINES, PROTOCOL_VERSION,
};
pub use transport::{IpcTransport, MemoryTransport, RecvFrame};
