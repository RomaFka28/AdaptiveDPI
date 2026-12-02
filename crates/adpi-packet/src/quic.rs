//! QUIC v1 Initial packet parsing and SNI extraction.
//!
//! Only client Initial packets are handled: the long header carries the
//! destination connection ID that names the RFC 9001 Initial keys, and the
//! payload is protected with AES-128-GCM in exactly one way for version 1.
//! Header protection is removed with the sample at packet-number offset + 4,
//! the packet is decrypted, and CRYPTO frames are reassembled into the
//! ClientHello. CRYPTO frames carry the bare TLS handshake message without a
//! record header (RFC 9001, section 4.1.1), so the handshake-only TLS parser
//! yields the server name when one is present.
//!
//! The input is untrusted capture data. Every boundary is checked, offsets are
//! capped, and any malformed, truncated, non-v1 or unauthentic packet returns
//! an error instead of panicking. A missing SNI is not an error: a decrypted
//! Initial with CRYPTO data that carries no server_name is reported with
//! an empty sni field, because the packet itself is valid.

use crate::quic_crypto::{
    aes128_gcm_open, aes128_header_protection_mask, quic_nonce, quic_v1_initial_keys,
};
use crate::tls::{extract_sni_from_handshake, extract_sni_from_partial_handshake};

/// The only QUIC version this module decrypts.
pub const QUIC_VERSION_1: u32 = 1;

/// Smallest UDP payload a client Initial datagram may have (RFC 9000 14.1).
///
/// The fake builder pads to this length and the pipeline rejects shorter
/// datagrams before attempting decryption.
pub const QUIC_INITIAL_MIN_DATAGRAM_LEN: usize = 1200;

/// Long-header bit pattern that marks an Initial packet in QUIC v1.
const LONG_HEADER_INITIAL: u8 = 0xc0;

/// Long-header fixed bit, required in every QUIC v1 packet.
const FIXED_BIT: u8 = 0x40;

/// Maximum connection ID length permitted by QUIC v1.
const MAX_CONNECTION_ID_LEN: usize = 20;

/// Length of the header-protection sample.
const SAMPLE_LEN: usize = 16;

/// Distance between the packet-number offset and the protection sample.
const SAMPLE_OFFSET: usize = 4;

/// Length of the AES-128-GCM authentication tag.
const AEAD_TAG_LEN: usize = 16;

/// Upper bound on reassembled CRYPTO data.
///
/// The bound keeps a hostile frame offset from forcing an allocation near the
/// varint maximum while staying far above any real ClientHello.
const MAX_CRYPTO_BYTES: u64 = 64 * 1024;

/// Frame type of a CRYPTO frame.
const FRAME_CRYPTO: u64 = 0x06;
/// Frame type of an ACK frame without ECN counts.
const FRAME_ACK: u64 = 0x02;
/// Frame type of an ACK frame with ECN counts.
const FRAME_ACK_ECN: u64 = 0x03;

/// Reason a UDP payload could not be parsed as a QUIC v1 client Initial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicError {
    /// The first byte is not a long-header packet or not an Initial.
    NotInitial,
    /// A long-header packet of a QUIC version other than v1.
    UnsupportedVersion,
    /// The input ended before a declared field or length.
    Truncated,
    /// Header fields contradict each other or a length is not encodable.
    Malformed,
    /// Header protection removal left inconsistent bits.
    HeaderProtection,
    /// AES-GCM authentication failed: the packet is not authentic.
    DecryptionFailed,
    /// A CRYPTO frame declares more data than the reassembly bound allows.
    CryptoTooLarge,
}

impl core::fmt::Display for QuicError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::NotInitial => "packet is not a QUIC long-header Initial",
            Self::UnsupportedVersion => "packet uses an unsupported QUIC version",
            Self::Truncated => "QUIC packet is shorter than its declared lengths",
            Self::Malformed => "QUIC packet header fields contradict each other",
            Self::HeaderProtection => "QUIC header protection is inconsistent",
            Self::DecryptionFailed => "QUIC Initial packet failed authentication",
            Self::CryptoTooLarge => "QUIC CRYPTO data exceeds the reassembly bound",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for QuicError {}

/// Decrypted fields of one QUIC v1 client Initial packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicInitial {
    /// QUIC version, always [`QUIC_VERSION_1`].
    pub version: u32,
    /// Destination connection ID that selects the Initial keys.
    pub dcid: Vec<u8>,
    /// Source connection ID, possibly empty.
    pub scid: Vec<u8>,
    /// Decoded packet number used for the AEAD nonce.
    pub packet_number: u64,
    /// Length of the contiguous CRYPTO bytes reassembled from offset zero.
    ///
    /// None means the packet carried no CRYPTO frame, or the CRYPTO frames did
    /// not start at offset zero in this packet.
    pub crypto_len: Option<usize>,
    /// Server name from the ClientHello, when one is present.
    ///
    /// The name is returned exactly as it appears in the extension; callers
    /// normalize it through DomainName.
    pub sni: Option<String>,
    /// CRYPTO frames carried by this datagram, in wire order.
    ///
    /// Chrome splits the ClientHello over several Initial datagrams, so a
    /// single datagram can hold fragments that neither start at offset zero
    /// nor form a contiguous prefix. The pipeline reassembles them per flow.
    /// The total bytes are capped by [`MAX_CRYPTO_BYTES`].
    pub crypto: Vec<QuicCryptoFragment>,
}

/// One CRYPTO frame of a decrypted Initial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicCryptoFragment {
    /// Offset of this fragment inside the handshake stream.
    pub offset: u64,
    /// Fragment bytes.
    pub data: Vec<u8>,
}

/// Parses and decrypts one QUIC v1 client Initial packet.
///
/// The argument is the UDP payload, not the IPv4 or UDP header. Trailing bytes
/// after the declared Initial length are ignored: they may be coalesced
/// packets, which this parser does not need.
///
/// # Errors
///
/// Returns [`QuicError`] for a non-Initial header, an unsupported version, a
/// truncated or inconsistent length, failed header protection, failed AEAD
/// authentication, or CRYPTO data above the reassembly bound.
pub fn parse_quic_initial(datagram: &[u8]) -> Result<QuicInitial, QuicError> {
    let first = *datagram.first().ok_or(QuicError::Truncated)?;
    if first & 0x80 == 0 || first & LONG_HEADER_INITIAL != LONG_HEADER_INITIAL {
        return Err(QuicError::NotInitial);
    }
    // The long-header type bits must name an Initial packet; Handshake, 0-RTT
    // and Retry use different keys and are outside this parser.
    if first & FIXED_BIT == 0 {
        return Err(QuicError::Malformed);
    }
    if first & 0x30 != 0 {
        return Err(QuicError::NotInitial);
    }
    if datagram.len() < 7 {
        return Err(QuicError::Truncated);
    }

    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    if version != QUIC_VERSION_1 {
        return Err(QuicError::UnsupportedVersion);
    }

    let mut offset = 5;
    let dcid_len = usize::from(*datagram.get(offset).ok_or(QuicError::Truncated)?);
    offset += 1;
    if dcid_len > MAX_CONNECTION_ID_LEN {
        return Err(QuicError::Malformed);
    }
    let dcid = datagram
        .get(offset..offset.checked_add(dcid_len).ok_or(QuicError::Malformed)?)
        .ok_or(QuicError::Truncated)?
        .to_vec();
    offset += dcid_len;

    let scid_len = usize::from(*datagram.get(offset).ok_or(QuicError::Truncated)?);
    offset += 1;
    if scid_len > MAX_CONNECTION_ID_LEN {
        return Err(QuicError::Malformed);
    }
    let scid = datagram
        .get(offset..offset.checked_add(scid_len).ok_or(QuicError::Malformed)?)
        .ok_or(QuicError::Truncated)?
        .to_vec();
    offset += scid_len;

    let token_len = read_varint(datagram, &mut offset)?;
    let token_len = usize::try_from(token_len).map_err(|_| QuicError::Malformed)?;
    let token_end = offset.checked_add(token_len).ok_or(QuicError::Malformed)?;
    if token_end > datagram.len() {
        return Err(QuicError::Truncated);
    }
    offset = token_end;

    let length = read_varint(datagram, &mut offset)?;
    let length = usize::try_from(length).map_err(|_| QuicError::Malformed)?;
    let pn_offset = offset;
    let packet_end = pn_offset.checked_add(length).ok_or(QuicError::Malformed)?;
    if packet_end > datagram.len() {
        return Err(QuicError::Truncated);
    }

    let sample_end = pn_offset
        .checked_add(SAMPLE_OFFSET + SAMPLE_LEN)
        .ok_or(QuicError::Truncated)?;
    if sample_end > packet_end {
        return Err(QuicError::Truncated);
    }
    let sample: [u8; SAMPLE_LEN] = datagram
        .get(pn_offset + SAMPLE_OFFSET..sample_end)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(QuicError::Truncated)?;

    let (keys, _server_keys) = quic_v1_initial_keys(&dcid);
    let mask = aes128_header_protection_mask(&keys.hp, &sample);
    let first_unprotected = first ^ (mask[0] & 0x0f);
    if first_unprotected & LONG_HEADER_INITIAL != LONG_HEADER_INITIAL {
        return Err(QuicError::HeaderProtection);
    }
    let pn_len = usize::from(first_unprotected & 0x03) + 1;
    if length < pn_len + AEAD_TAG_LEN {
        return Err(QuicError::Truncated);
    }

    let mut packet_number = 0u64;
    let mut pn_bytes = [0u8; 4];
    for (index, byte) in datagram[pn_offset..pn_offset + pn_len].iter().enumerate() {
        packet_number = (packet_number << 8) | u64::from(byte ^ mask[1 + index]);
        pn_bytes[index] = byte ^ mask[1 + index];
    }

    // The AEAD associated data is the whole header, from the first byte through
    // the unprotected packet number.
    let mut header = Vec::with_capacity(pn_offset + pn_len);
    header.extend_from_slice(&datagram[..pn_offset]);
    header[0] = first_unprotected;
    header.extend_from_slice(&pn_bytes[..pn_len]);

    let nonce = quic_nonce(&keys.iv, packet_number);
    let ciphertext = datagram
        .get(pn_offset.checked_add(pn_len).ok_or(QuicError::Malformed)?..packet_end)
        .ok_or(QuicError::Truncated)?;
    let plaintext = aes128_gcm_open(&keys.key, &nonce, &header, ciphertext)
        .ok_or(QuicError::DecryptionFailed)?;

    let crypto = reassemble_crypto(&plaintext)?;
    let fragments = collect_crypto_fragments(&plaintext);
    let (crypto_len, sni) = match crypto {
        Some(data) => {
            // The first Initial carries only a prefix of Chrome's ClientHello,
            // so a complete-handshake parse can fail while the SNI is present.
            let sni = extract_sni_from_handshake(&data)
                .ok()
                .or_else(|| extract_sni_from_partial_handshake(&data))
                .map(str::to_owned);
            (Some(data.len()), sni)
        }
        None => (None, None),
    };

    Ok(QuicInitial {
        version,
        dcid,
        scid,
        packet_number,
        crypto_len,
        sni,
        crypto: fragments,
    })
}

/// Reads one QUIC variable-length integer and advances the offset.
fn read_varint(data: &[u8], offset: &mut usize) -> Result<u64, QuicError> {
    let first = *data.get(*offset).ok_or(QuicError::Truncated)?;
    let len = 1usize << (first >> 6);
    let end = offset.checked_add(len).ok_or(QuicError::Truncated)?;
    let bytes = data.get(*offset..end).ok_or(QuicError::Truncated)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    *offset = end;
    Ok(value)
}

/// Walks the decrypted payload and reassembles CRYPTO data starting at zero.
///
/// PADDING and PING frames are skipped, ACK frames are parsed only to find
/// their end, and an unknown frame type stops the scan conservatively. A gap
/// between CRYPTO frames means the handshake spans several packets, which this
/// single-packet parser cannot reassemble, so it reports no crypto data rather
/// than guessing.
/// Collects every complete CRYPTO frame of a decrypted Initial.
///
/// Stops at the first frame this parser does not understand or that is cut by
/// the end of the plaintext: a partial frame is not evidence, and the caller
/// still has the bytes before it. Total bytes stay under [`MAX_CRYPTO_BYTES`].
fn collect_crypto_fragments(plaintext: &[u8]) -> Vec<QuicCryptoFragment> {
    let mut offset = 0usize;
    let mut fragments = Vec::new();
    let mut total = 0u64;
    while offset < plaintext.len() {
        let Ok(frame_type) = read_varint(plaintext, &mut offset) else {
            break;
        };
        match frame_type {
            0x00 | 0x01 => {}
            FRAME_ACK => {
                if skip_ack(plaintext, &mut offset, false).is_err() {
                    break;
                }
            }
            FRAME_ACK_ECN => {
                if skip_ack(plaintext, &mut offset, true).is_err() {
                    break;
                }
            }
            FRAME_CRYPTO => {
                let Ok(frame_offset) = read_varint(plaintext, &mut offset) else {
                    break;
                };
                let Ok(len) = read_varint(plaintext, &mut offset) else {
                    break;
                };
                let Ok(len) = usize::try_from(len) else {
                    break;
                };
                let Some(end) = offset.checked_add(len) else {
                    break;
                };
                let Some(data) = plaintext.get(offset..end) else {
                    break;
                };
                total = total.saturating_add(len as u64);
                if total <= MAX_CRYPTO_BYTES {
                    fragments.push(QuicCryptoFragment {
                        offset: frame_offset,
                        data: data.to_vec(),
                    });
                }
                offset = end;
            }
            _ => break,
        }
    }
    fragments
}

fn reassemble_crypto(plaintext: &[u8]) -> Result<Option<Vec<u8>>, QuicError> {
    let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut offset = 0usize;

    while offset < plaintext.len() {
        let frame_type = read_varint(plaintext, &mut offset)?;
        match frame_type {
            0x00 | 0x01 => {}
            FRAME_ACK => skip_ack(plaintext, &mut offset, false)?,
            FRAME_ACK_ECN => skip_ack(plaintext, &mut offset, true)?,
            FRAME_CRYPTO => {
                let frame_offset = read_varint(plaintext, &mut offset)?;
                let len = read_varint(plaintext, &mut offset)?;
                let len = usize::try_from(len).map_err(|_| QuicError::Malformed)?;
                let end = offset.checked_add(len).ok_or(QuicError::Malformed)?;
                let data = plaintext.get(offset..end).ok_or(QuicError::Truncated)?;
                let total = frame_offset
                    .checked_add(u64::try_from(len).map_err(|_| QuicError::Malformed)?)
                    .ok_or(QuicError::Malformed)?;
                if total > MAX_CRYPTO_BYTES {
                    return Err(QuicError::CryptoTooLarge);
                }
                frames.push((frame_offset, data.to_vec()));
                offset = end;
            }
            _ => break,
        }
    }

    if frames.is_empty() {
        return Ok(None);
    }
    frames.sort_by_key(|(frame_offset, _)| *frame_offset);

    let mut assembled = Vec::new();
    for (frame_offset, data) in frames {
        let frame_offset = usize::try_from(frame_offset).map_err(|_| QuicError::CryptoTooLarge)?;
        if frame_offset > assembled.len() {
            return Ok(None);
        }
        let already = assembled.len() - frame_offset;
        if already < data.len() {
            assembled.extend_from_slice(&data[already..]);
        }
    }
    Ok((!assembled.is_empty()).then_some(assembled))
}

/// Skips the fields of an ACK frame, including its optional ECN counts.
fn skip_ack(data: &[u8], offset: &mut usize, ecn: bool) -> Result<(), QuicError> {
    let _largest_acked = read_varint(data, offset)?;
    let _ack_delay = read_varint(data, offset)?;
    let range_count = read_varint(data, offset)?;
    let _first_range = read_varint(data, offset)?;
    // One range needs at least two bytes; a count above the remaining length
    // cannot be satisfied and would otherwise drive a long loop.
    if range_count > u64::try_from(data.len()).unwrap_or(u64::MAX) {
        return Err(QuicError::Malformed);
    }
    for _ in 0..range_count {
        let _gap = read_varint(data, offset)?;
        let _length = read_varint(data, offset)?;
    }
    if ecn {
        let _ect0 = read_varint(data, offset)?;
        let _ect1 = read_varint(data, offset)?;
        let _ecn_ce = read_varint(data, offset)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_short_header_input_is_rejected() {
        assert_eq!(parse_quic_initial(&[]), Err(QuicError::Truncated));
        assert_eq!(parse_quic_initial(&[0x40]), Err(QuicError::NotInitial));
        assert_eq!(
            parse_quic_initial(&[0xc0, 0, 0, 0, 1, 0, 0]),
            Err(QuicError::Truncated)
        );
    }

    #[test]
    fn versions_other_than_one_are_unsupported() {
        assert_eq!(
            parse_quic_initial(&[0xc0, 0, 0, 0, 2, 0, 0, 0]),
            Err(QuicError::UnsupportedVersion)
        );
    }

    #[test]
    fn oversized_connection_ids_are_rejected() {
        let mut packet = vec![0xc0, 0, 0, 0, 1, 21];
        packet.extend_from_slice(&[0u8; 21]);
        assert_eq!(parse_quic_initial(&packet), Err(QuicError::Malformed));
    }

    #[test]
    fn every_truncation_of_a_header_is_an_error_not_a_panic() {
        let mut packet = vec![0xc0, 0, 0, 0, 1, 8];
        packet.extend_from_slice(&[0u8; 8]);
        packet.push(0); // source connection ID length
        packet.push(0); // token length
        for len in 0..=packet.len() {
            assert!(parse_quic_initial(&packet[..len]).is_err(), "len {len}");
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        for len in 0..400usize {
            let mut data = vec![0u8; len];
            for (index, byte) in data.iter_mut().enumerate() {
                *byte = u8::try_from(index.wrapping_mul(37).wrapping_add(11) & 0xff).unwrap_or(0);
            }
            let _ = parse_quic_initial(&data);

            if let Some(first) = data.first_mut() {
                *first = 0xc0;
                let _ = parse_quic_initial(&data);
            }
        }
    }

    #[test]
    fn a_tampered_ciphertext_fails_authentication() {
        // A structurally complete Initial with an all-zero ciphertext: the
        // sample and AEAD tag are both wrong, so decryption must fail instead
        // of returning attacker-chosen plaintext.
        let mut packet = vec![0xc0, 0, 0, 0, 1, 8];
        packet.extend_from_slice(&[1u8; 8]);
        packet.push(0);
        packet.push(0);
        packet.extend_from_slice(&[0x44, 0x00]); // length: 1024
        packet.extend_from_slice(&[0u8; 1024]);
        assert_eq!(
            parse_quic_initial(&packet),
            Err(QuicError::DecryptionFailed)
        );
    }
}
