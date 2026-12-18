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
///
/// Декодер хранит все байты, которые ещё не образовали полный кадр, включая
/// хвост после уже декодированного кадра. Поэтому один `ReadFile`, вернувший
/// два склеенных кадра, отдаёт первый кадр сразу, а второй — на следующем
/// `push(&[])` без потери байтов.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
    /// Declared length of the frame that poisoned the stream, if any.
    ///
    /// A length prefix is authoritative, so the stream cannot resynchronise
    /// after an oversized frame. Keeping the decoder poisoned stops the
    /// buffer from growing on every later push.
    poisoned: Option<usize>,
}

impl FrameDecoder {
    /// Создаёт пустой декодер.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Добавляет очередной фрагмент потока и возвращает payload при завершении кадра.
    ///
    /// За один вызов возвращается не более одного кадра. Остаток входного
    /// фрагмента сохраняется и будет обработан следующими вызовами (в том числе
    /// с пустым срезом).
    pub fn push(&mut self, input: &[u8]) -> Result<Option<Vec<u8>>, ProtocolError> {
        if let Some(actual) = self.poisoned {
            return Err(ProtocolError::FrameTooLarge {
                max: MAX_FRAME_SIZE,
                actual,
            });
        }
        if self.buffer.len().saturating_add(input.len()) >= 4 {
            let mut header = [0_u8; 4];
            let buffered = self.buffer.len().min(4);
            header[..buffered].copy_from_slice(&self.buffer[..buffered]);
            header[buffered..].copy_from_slice(&input[..4 - buffered]);
            let len = u32::from_be_bytes(header) as usize;
            if len > MAX_FRAME_SIZE {
                self.poisoned = Some(len);
                self.buffer = Vec::new();
                return Err(ProtocolError::FrameTooLarge {
                    max: MAX_FRAME_SIZE,
                    actual: len,
                });
            }
        }
        self.buffer.extend_from_slice(input);

        if self.buffer.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([
            self.buffer[0],
            self.buffer[1],
            self.buffer[2],
            self.buffer[3],
        ]) as usize;
        let total = 4 + len;
        if self.buffer.len() < total {
            return Ok(None);
        }

        let payload = self.buffer[4..total].to_vec();
        self.buffer.drain(..total);
        Ok(Some(payload))
    }
}

#[cfg(test)]
mod tests {
    use super::{FrameDecoder, MAX_FRAME_SIZE};

    #[test]
    fn an_oversized_frame_poisons_without_buffering_more() {
        let mut decoder = FrameDecoder::new();
        let header = ((MAX_FRAME_SIZE + 1) as u32).to_be_bytes();
        assert!(decoder.push(&header).is_err());
        assert!(decoder.buffer.is_empty(), "the oversized frame is dropped");
        assert!(decoder.push(&[0u8; 4096]).is_err());
        assert!(
            decoder.buffer.is_empty(),
            "a poisoned decoder must not grow on later input"
        );
    }

    #[test]
    fn oversized_single_chunk_is_rejected_without_buffering() {
        let mut decoder = FrameDecoder::new();
        let mut chunk = Vec::with_capacity(4 + 1024);
        chunk.extend_from_slice(&((MAX_FRAME_SIZE + 1) as u32).to_be_bytes());
        chunk.extend_from_slice(&[0xab; 1024]);
        let err = decoder.push(&chunk).expect_err("oversized frame must fail");
        assert!(matches!(
            err,
            crate::ProtocolError::FrameTooLarge {
                max: MAX_FRAME_SIZE,
                actual,
            } if actual == MAX_FRAME_SIZE + 1
        ));
        assert!(decoder.buffer.is_empty());
        assert_eq!(decoder.buffer.capacity(), 0);
    }
}
