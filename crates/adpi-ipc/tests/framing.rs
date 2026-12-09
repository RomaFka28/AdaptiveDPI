//! Тесты length-prefixed IPC framing.

use adpi_ipc::framing::{decode_frame, encode_frame, FrameDecoder, MAX_FRAME_SIZE};

#[test]
fn frame_uses_big_endian_length_prefix() {
    let frame = encode_frame(b"{}").unwrap();
    assert_eq!(frame, vec![0, 0, 0, 2, b'{', b'}']);
    assert_eq!(decode_frame(&frame).unwrap(), b"{}");
}

#[test]
fn truncated_frame_is_rejected() {
    assert!(decode_frame(&[0, 0, 0, 4, b'{']).is_err());
}

#[test]
fn oversized_frame_is_rejected_before_allocation() {
    let mut bytes = vec![0u8; 4];
    bytes.copy_from_slice(&((MAX_FRAME_SIZE + 1) as u32).to_be_bytes());
    assert!(decode_frame(&bytes).is_err());
    assert!(encode_frame(&vec![0u8; MAX_FRAME_SIZE + 1]).is_err());
}

#[test]
fn trailing_bytes_are_rejected() {
    let mut frame = encode_frame(b"{}").unwrap();
    frame.push(0);
    assert!(decode_frame(&frame).is_err());
}

#[test]
fn incremental_decoder_handles_fragmented_reads() {
    let frame = encode_frame(b"{\"ok\":true}").unwrap();
    let mut decoder = FrameDecoder::new();
    assert_eq!(decoder.push(&frame[..2]).unwrap(), None);
    assert_eq!(decoder.push(&frame[2..6]).unwrap(), None);
    assert_eq!(
        decoder.push(&frame[6..]).unwrap().unwrap(),
        b"{\"ok\":true}"
    );
}

#[test]
fn decoder_preserves_trailing_bytes_after_a_frame() {
    let first = encode_frame(b"A").unwrap();
    let second = encode_frame(b"B").unwrap();
    let mut input = first.clone();
    input.extend_from_slice(&second);

    let mut decoder = FrameDecoder::new();
    assert_eq!(decoder.push(&input).unwrap().unwrap(), b"A");
    assert_eq!(decoder.push(&[]).unwrap().unwrap(), b"B");
    assert_eq!(decoder.push(&[]).unwrap(), None);
}

#[test]
fn decoder_keeps_a_frame_split_across_the_trailing_tail() {
    let first = encode_frame(b"first").unwrap();
    let second = encode_frame(b"second").unwrap();

    let mut decoder = FrameDecoder::new();
    let combined = [first.as_slice(), &second[..5]].concat();
    assert_eq!(decoder.push(&combined).unwrap().unwrap(), b"first");
    assert_eq!(decoder.push(&second[5..9]).unwrap(), None);
    assert_eq!(decoder.push(&second[9..]).unwrap().unwrap(), b"second");
}

#[test]
fn an_oversized_frame_poisons_the_decoder_without_growing_it() {
    let mut decoder = FrameDecoder::new();
    let header = ((MAX_FRAME_SIZE + 1) as u32).to_be_bytes();
    assert!(decoder.push(&header).is_err());
    // A poisoned stream keeps reporting the same error and never buffers
    // more input, so a caller that logs and continues cannot grow it.
    assert!(decoder.push(&[0u8; 1024]).is_err());
    assert!(decoder.push(&[]).is_err());
}
