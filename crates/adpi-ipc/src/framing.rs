//! Length-prefixed framing и потоковый декодер для локального IPC.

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
    if frame.len() < end {
        return Err(ProtocolError::Truncated);
    }
    if frame.len() > end {
        return Err(ProtocolError::TrailingBytes);
    }
    Ok(&frame[4..end])
}

/// Инкрементальный декодер кадров из потока.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
    expected: Option<usize>,
}

impl FrameDecoder {
    /// Создаёт пустой декодер.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Добавляет очередной фрагмент потока и возвращает payload при завершении кадра.
    pub fn push(&mut self, mut input: &[u8]) -> Result<Option<Vec<u8>>, ProtocolError> {
        if self.expected.is_none() {
            if self.buffer.len() < 4 {
                let needed = 4 - self.buffer.len();
                let take = needed.min(input.len());
                self.buffer.extend_from_slice(&input[..take]);
                input = &input[take..];
                if self.buffer.len() < 4 {
                    return Ok(None);
                }
            }
            let len = u32::from_be_bytes([
                self.buffer[0],
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
            ]) as usize;
            if len > MAX_FRAME_SIZE {
                return Err(ProtocolError::FrameTooLarge {
                    max: MAX_FRAME_SIZE,
                    actual: len,
                });
            }
            self.expected = Some(4 + len);
        }

        let total = self.expected.expect("expected frame length");
        if self.buffer.len() < total {
            let needed = total - self.buffer.len();
            let take = needed.min(input.len());
            self.buffer.extend_from_slice(&input[..take]);
            if self.buffer.len() < total {
                return Ok(None);
            }
        }

        let payload = self.buffer[4..total].to_vec();
        self.buffer.drain(..total);
        self.expected = None;
        Ok(Some(payload))
    }
}
