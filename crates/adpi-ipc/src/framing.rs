//! Length-prefixed framing для локального IPC.

use crate::proto::ProtocolError;

/// Максимальный размер JSON payload кадра.
pub const MAX_FRAME_SIZE: usize = 64 * 1024;

/// Кодирует payload с 4-байтовым big-endian length prefix.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > MAX_FRAME_SIZE {
        return Err(ProtocolError::FrameTooLarge {
            max: MAX_FRAME_SIZE,
            actual: payload.len(),
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Возвращает payload кадра без копирования.
pub fn decode_frame(frame: &[u8]) -> Result<&[u8], ProtocolError> {
    if frame.len() < 4 {
        return Err(ProtocolError::Truncated);
    }
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(ProtocolError::FrameTooLarge {
            max: MAX_FRAME_SIZE,
            actual: len,
        });
    }
    let end = 4usize.checked_add(len).ok_or(ProtocolError::Truncated)?;
    frame.get(4..end).ok_or(ProtocolError::Truncated)
}
