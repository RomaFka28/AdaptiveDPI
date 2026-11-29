//! Тесты length-prefixed IPC framing.

use adpi_ipc::framing::{decode_frame, encode_frame, MAX_FRAME_SIZE};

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
