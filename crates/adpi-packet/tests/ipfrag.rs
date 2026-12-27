//! Behaviour tests for the opt-in IPv4/UDP fragment builder.
//!
//! Every datagram below is synthetic, built from documentation addresses
//! (RFC 5737 TEST-NET ranges). Reassembly in the tests is independent of the
//! production builder: fragments are placed by their own offset fields, so a
//! wrong offset or a truncated payload cannot pass.

use adpi_packet::{
    checksum16, fragment_tcp_segment, fragment_udp_datagram, pad_udp_datagram,
    rewrite_tcp_timestamp, sum16, tcp_timestamp_option, valid_fragment_bytes,
    valid_tcp_fragment_bytes, TcpTimestamp, DEFAULT_IPV4_MTU, IPV4_FRAGMENT_MAX_BYTES,
    IPV4_FRAGMENT_MIN_BYTES, IPV4_TCP_FRAGMENT_MIN_BYTES, TCP_OPTION_TIMESTAMP, UDP_PADDING_MAX,
    UDP_PADDING_MIN,
};

const SRC: [u8; 4] = [192, 0, 2, 10];
const DST: [u8; 4] = [198, 51, 100, 20];
const SRC_PORT: u16 = 51_515;
const DST_PORT: u16 = 443;
const MORE_FRAGMENTS: u16 = 0x2000;
const DONT_FRAGMENT: u16 = 0x4000;
const FRAGMENT_OFFSET_MASK: u16 = 0x1fff;

/// Builds an unfragmented IPv4/UDP datagram with correct checksums.
fn datagram(payload_len: usize, identification: u16) -> Vec<u8> {
    let udp_len = 8 + payload_len;
    let total_len = 20 + udp_len;
    let mut bytes = vec![0u8; total_len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    bytes[4..6].copy_from_slice(&identification.to_be_bytes());
    bytes[6..8].copy_from_slice(&DONT_FRAGMENT.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&SRC);
    bytes[16..20].copy_from_slice(&DST);
    let header_checksum = checksum16(&bytes[..20]);
    bytes[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    bytes[20..22].copy_from_slice(&SRC_PORT.to_be_bytes());
    bytes[22..24].copy_from_slice(&DST_PORT.to_be_bytes());
    bytes[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    for (index, byte) in bytes[28..].iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&SRC);
    pseudo.extend_from_slice(&DST);
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&bytes[20..]);
    let checksum = checksum16(&pseudo);
    let checksum = if checksum == 0 { u16::MAX } else { checksum };
    bytes[26..28].copy_from_slice(&checksum.to_be_bytes());
    bytes
}

/// Decoded fields of one fragment; asserts the header is independently valid.
struct Fragment<'a> {
    identification: u16,
    flags_fragment: u16,
    ttl: u8,
    protocol: u8,
    payload: &'a [u8],
}

fn fragment(bytes: &[u8]) -> Fragment<'_> {
    assert_eq!(bytes[0] >> 4, 4, "fragment has an IPv4 header");
    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    assert_eq!(header_len, 20, "fragments must not carry IP options");
    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    assert_eq!(total_len, bytes.len(), "declared length matches the buffer");
    assert_eq!(
        sum16(&bytes[..header_len]),
        u16::MAX,
        "IPv4 header checksum verifies"
    );
    assert_eq!(
        u16::from_be_bytes([bytes[6], bytes[7]]) & DONT_FRAGMENT,
        0,
        "a fragment cannot keep the don't-fragment flag"
    );
    Fragment {
        identification: u16::from_be_bytes([bytes[4], bytes[5]]),
        flags_fragment: u16::from_be_bytes([bytes[6], bytes[7]]),
        ttl: bytes[8],
        protocol: bytes[9],
        payload: &bytes[header_len..total_len],
    }
}

/// Places two fragments by their own offset field.
fn reassemble(first: &[u8], second: &[u8]) -> Vec<u8> {
    let first = fragment(first);
    let second = fragment(second);
    assert_eq!(
        first.flags_fragment & MORE_FRAGMENTS,
        MORE_FRAGMENTS,
        "the first fragment is not last"
    );
    assert_eq!(first.flags_fragment & FRAGMENT_OFFSET_MASK, 0);
    assert_eq!(
        second.flags_fragment & MORE_FRAGMENTS,
        0,
        "the second fragment is the last one"
    );
    let offset = usize::from(second.flags_fragment & FRAGMENT_OFFSET_MASK) * 8;
    assert_eq!(
        offset,
        first.payload.len(),
        "the offset continues exactly where the first fragment ends"
    );
    let mut restored = vec![0u8; offset + second.payload.len()];
    restored[..first.payload.len()].copy_from_slice(first.payload);
    restored[offset..].copy_from_slice(second.payload);
    restored
}

#[test]
fn two_fragments_reassemble_into_the_original_datagram() {
    let original = datagram(1200, 0x1234);
    let pair = fragment_udp_datagram(&original, 8).expect("a valid split succeeds");

    assert_eq!(pair.first.len(), 20 + 8 + 8);
    assert_eq!(pair.second.len(), 20 + 1200 - 8);

    let first = fragment(&pair.first);
    let second = fragment(&pair.second);
    assert_eq!(first.identification, 0x1234);
    assert_eq!(second.identification, first.identification);
    assert_ne!(first.identification, 0, "the identification stays non-zero");
    assert_eq!(first.ttl, 64);
    assert_eq!(second.ttl, 64);
    assert_eq!(first.protocol, 17);
    assert_eq!(second.protocol, 17);

    assert_eq!(
        reassemble(&pair.first, &pair.second),
        original[20..].to_vec(),
        "the fragments reassemble into the original IP payload"
    );
    assert_eq!(
        &pair.first[20..28],
        &original[20..28],
        "the UDP header, checksum included, is copied unchanged"
    );
    assert_eq!(
        &pair.second[20..],
        &original[28 + 8..],
        "the second fragment carries the remaining payload unchanged"
    );
    assert_ne!(pair.first, original);
    assert_ne!(pair.second, original);
}

#[test]
fn every_accepted_position_reassembles_exactly() {
    let original = datagram(1200, 0x4321);
    for position in [8, 16, 64, 1000, 1192] {
        let pair = fragment_udp_datagram(&original, position)
            .unwrap_or_else(|| panic!("position {position} splits"));
        assert_eq!(
            reassemble(&pair.first, &pair.second),
            original[20..].to_vec(),
            "position {position} reassembles byte for byte"
        );
    }

    let large = datagram(1500, 0x4321);
    let pair = fragment_udp_datagram(&large, IPV4_FRAGMENT_MAX_BYTES).expect("max position splits");
    assert_eq!(
        reassemble(&pair.first, &pair.second),
        large[20..].to_vec(),
        "the largest accepted position reassembles byte for byte"
    );
}

#[test]
fn a_zero_identification_is_replaced_consistently() {
    let first_datagram = datagram(1200, 0);
    let pair = fragment_udp_datagram(&first_datagram, 8).expect("a valid split succeeds");
    let identification = fragment(&pair.first).identification;

    assert_ne!(identification, 0);
    assert_eq!(fragment(&pair.second).identification, identification);

    // A second Initial to the same server must not reuse the identification:
    // the receiver's reassembly table is keyed by addresses, protocol and id.
    let mut second_datagram = datagram(1200, 0);
    second_datagram[28] ^= 0xff;
    let other = fragment_udp_datagram(&second_datagram, 8).expect("a valid split succeeds");
    assert_ne!(fragment(&other.first).identification, identification);
}

#[test]
fn invalid_positions_are_rejected() {
    let original = datagram(1200, 0x1234);
    for position in [0usize, 7, 9, 1200, 1208, 1400, 1408] {
        assert!(
            fragment_udp_datagram(&original, position).is_none(),
            "position {position} must be rejected"
        );
    }

    assert!(valid_fragment_bytes(IPV4_FRAGMENT_MIN_BYTES));
    assert!(valid_fragment_bytes(IPV4_FRAGMENT_MAX_BYTES));
    assert!(!valid_fragment_bytes(0));
    assert!(!valid_fragment_bytes(IPV4_FRAGMENT_MIN_BYTES - 1));
    assert!(!valid_fragment_bytes(IPV4_FRAGMENT_MAX_BYTES + 8));
    assert!(!valid_fragment_bytes(12));
}

#[test]
fn non_udp_and_unexpected_packets_are_rejected() {
    let original = datagram(1200, 0x1234);

    let mut tcp = original.clone();
    tcp[9] = 6;
    assert!(fragment_udp_datagram(&tcp, 8).is_none(), "TCP is rejected");

    let mut fragmented_input = original.clone();
    fragmented_input[6..8].copy_from_slice(&MORE_FRAGMENTS.to_be_bytes());
    assert!(
        fragment_udp_datagram(&fragmented_input, 8).is_none(),
        "an already fragmented datagram is rejected"
    );

    let mut with_options = original.clone();
    with_options[0] = 0x46;
    with_options.splice(20..20, [0x01, 0x01, 0x01, 0x00]);
    let total_len = with_options.len() as u16;
    with_options[2..4].copy_from_slice(&total_len.to_be_bytes());
    with_options[10..12].copy_from_slice(&[0, 0]);
    let checksum = checksum16(&with_options[..24]);
    with_options[10..12].copy_from_slice(&checksum.to_be_bytes());
    assert!(
        fragment_udp_datagram(&with_options, 8).is_none(),
        "an IPv4 header with options is rejected"
    );

    let mut length_mismatch = original.clone();
    let udp_len = 8 + 1200 - 8;
    length_mismatch[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    assert!(
        fragment_udp_datagram(&length_mismatch, 8).is_none(),
        "a UDP length field that disagrees with the IPv4 payload is rejected"
    );
}

#[test]
fn partial_offload_udp_checksum_is_recomputed_before_fragmentation() {
    let mut original = datagram(1200, 0x1234);
    let udp_len = (original.len() - 20) as u16;
    let mut pseudo_only = Vec::with_capacity(12);
    pseudo_only.extend_from_slice(&SRC);
    pseudo_only.extend_from_slice(&DST);
    pseudo_only.push(0);
    pseudo_only.push(17);
    pseudo_only.extend_from_slice(&udp_len.to_be_bytes());
    let partial_offload = sum16(&pseudo_only);
    assert_ne!(partial_offload, 0, "NDIS partial checksum must be non-zero");
    assert_ne!(
        partial_offload.to_be_bytes(),
        original[26..28],
        "partial offload checksum differs from full UDP checksum"
    );
    original[26..28].copy_from_slice(&partial_offload.to_be_bytes());

    let pair = fragment_udp_datagram(&original, 8).expect("a valid split succeeds");
    let reassembled_udp = reassemble(&pair.first, &pair.second);

    let mut full_pseudo = Vec::with_capacity(12 + reassembled_udp.len());
    full_pseudo.extend_from_slice(&SRC);
    full_pseudo.extend_from_slice(&DST);
    full_pseudo.push(0);
    full_pseudo.push(17);
    full_pseudo.extend_from_slice(&udp_len.to_be_bytes());
    full_pseudo.extend_from_slice(&reassembled_udp);
    assert_eq!(
        sum16(&full_pseudo),
        u16::MAX,
        "reassembled UDP datagram must have a valid full UDP checksum"
    );
}

#[test]
fn partial_offload_udp_checksum_is_recomputed_for_odd_payload_length() {
    let mut original = datagram(1201, 0x5678);
    original[26..28].copy_from_slice(&0x1234u16.to_be_bytes());

    let pair = fragment_udp_datagram(&original, 8).expect("odd payload length splits");
    let reassembled_udp = reassemble(&pair.first, &pair.second);
    let udp_len = (original.len() - 20) as u16;

    let mut full_pseudo = Vec::with_capacity(12 + reassembled_udp.len());
    full_pseudo.extend_from_slice(&SRC);
    full_pseudo.extend_from_slice(&DST);
    full_pseudo.push(0);
    full_pseudo.push(17);
    full_pseudo.extend_from_slice(&udp_len.to_be_bytes());
    full_pseudo.extend_from_slice(&reassembled_udp);
    assert_eq!(
        sum16(&full_pseudo),
        u16::MAX,
        "reassembled odd-length UDP datagram must have a valid full UDP checksum"
    );
}

/// Builds an unfragmented IPv4/TCP segment with correct checksums.
fn tcp_segment(payload_len: usize, identification: u16) -> Vec<u8> {
    let tcp_len = 20 + payload_len;
    let total_len = 20 + tcp_len;
    let mut bytes = vec![0u8; total_len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    bytes[4..6].copy_from_slice(&identification.to_be_bytes());
    bytes[6..8].copy_from_slice(&DONT_FRAGMENT.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 6;
    bytes[12..16].copy_from_slice(&SRC);
    bytes[16..20].copy_from_slice(&DST);
    let header_checksum = checksum16(&bytes[..20]);
    bytes[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    bytes[20..22].copy_from_slice(&SRC_PORT.to_be_bytes());
    bytes[22..24].copy_from_slice(&DST_PORT.to_be_bytes());
    bytes[24..28].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    bytes[28..32].copy_from_slice(&0x0506_0708u32.to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = 0x18; // PSH | ACK
    bytes[34..36].copy_from_slice(&64_240u16.to_be_bytes());
    for (index, byte) in bytes[40..].iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&SRC);
    pseudo.extend_from_slice(&DST);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&bytes[20..]);
    let checksum = checksum16(&pseudo);
    bytes[36..38].copy_from_slice(&checksum.to_be_bytes());
    bytes
}

#[test]
fn tcp_fragment_pos_32_reassembles_with_valid_checksums_and_flags() {
    let original = tcp_segment(120, 0x2222);
    let pair = fragment_tcp_segment(&original, 32).expect("pos_tcp = 32 succeeds");

    assert_eq!(pair.first.len(), 20 + 32);
    assert_eq!(pair.second.len(), 20 + (20 + 120 - 32));

    let first = fragment(&pair.first);
    let second = fragment(&pair.second);
    assert_eq!(first.protocol, 6);
    assert_eq!(second.protocol, 6);
    assert_eq!(first.identification, 0x2222);
    assert_eq!(second.identification, 0x2222);
    assert_eq!(first.flags_fragment, MORE_FRAGMENTS);
    assert_eq!(second.flags_fragment, 32 / 8);

    let reassembled_tcp = reassemble(&pair.first, &pair.second);
    assert_eq!(reassembled_tcp, original[20..].to_vec());

    let mut full_pseudo = Vec::with_capacity(12 + reassembled_tcp.len());
    full_pseudo.extend_from_slice(&SRC);
    full_pseudo.extend_from_slice(&DST);
    full_pseudo.push(0);
    full_pseudo.push(6);
    full_pseudo.extend_from_slice(&(reassembled_tcp.len() as u16).to_be_bytes());
    full_pseudo.extend_from_slice(&reassembled_tcp);
    assert_eq!(sum16(&full_pseudo), u16::MAX);
}

#[test]
fn tcp_fragment_odd_payload_length_reassembles_with_valid_checksum() {
    let original = tcp_segment(121, 0x2223);
    let pair = fragment_tcp_segment(&original, 32).expect("odd-length TCP split succeeds");
    let reassembled_tcp = reassemble(&pair.first, &pair.second);
    assert_eq!(reassembled_tcp, original[20..].to_vec());

    let mut full_pseudo = Vec::with_capacity(12 + reassembled_tcp.len());
    full_pseudo.extend_from_slice(&SRC);
    full_pseudo.extend_from_slice(&DST);
    full_pseudo.push(0);
    full_pseudo.push(6);
    full_pseudo.extend_from_slice(&(reassembled_tcp.len() as u16).to_be_bytes());
    full_pseudo.extend_from_slice(&reassembled_tcp);
    assert_eq!(sum16(&full_pseudo), u16::MAX);
}

#[test]
fn tcp_fragment_zero_id_and_invalid_inputs() {
    let zero_id = tcp_segment(64, 0);
    let pair = fragment_tcp_segment(&zero_id, 32).expect("valid tcp split");
    let id = fragment(&pair.first).identification;
    assert_ne!(id, 0);
    assert_eq!(fragment(&pair.second).identification, id);

    assert!(valid_tcp_fragment_bytes(IPV4_TCP_FRAGMENT_MIN_BYTES));
    assert!(valid_tcp_fragment_bytes(32));
    assert!(!valid_tcp_fragment_bytes(16));
    assert!(!valid_tcp_fragment_bytes(25));
    assert!(!valid_tcp_fragment_bytes(IPV4_FRAGMENT_MAX_BYTES + 8));

    assert!(fragment_tcp_segment(&zero_id, 16).is_none());
    assert!(fragment_tcp_segment(&zero_id, 25).is_none());
    assert!(fragment_tcp_segment(&zero_id, 84).is_none()); // == transport.len()

    let udp = datagram(120, 0x3333);
    assert!(fragment_tcp_segment(&udp, 32).is_none());

    let mut fragmented = zero_id.clone();
    fragmented[6..8].copy_from_slice(&MORE_FRAGMENTS.to_be_bytes());
    assert!(fragment_tcp_segment(&fragmented, 32).is_none());

    let mut with_options = zero_id;
    with_options[0] = 0x46;
    with_options.splice(20..20, [0x01, 0x01, 0x01, 0x00]);
    let total_len = with_options.len() as u16;
    with_options[2..4].copy_from_slice(&total_len.to_be_bytes());
    with_options[10..12].copy_from_slice(&[0, 0]);
    let checksum = checksum16(&with_options[..24]);
    with_options[10..12].copy_from_slice(&checksum.to_be_bytes());
    assert!(fragment_tcp_segment(&with_options, 32).is_none());
}

#[test]
fn udp_fragment_pos_8_and_16_with_into_packets_disorder() {
    let original = datagram(120, 0x4444);
    for pos in [8, 16] {
        let ordered = fragment_udp_datagram(&original, pos)
            .expect("valid udp split")
            .into_packets(false);
        assert_eq!(
            reassemble(&ordered[0], &ordered[1]),
            original[20..].to_vec()
        );

        let disordered = fragment_udp_datagram(&original, pos)
            .expect("valid udp split")
            .into_packets(true);
        assert_eq!(disordered[0], ordered[1]);
        assert_eq!(disordered[1], ordered[0]);
    }
}

#[test]
fn pad_udp_datagram_updates_lengths_and_checksums() {
    assert_eq!(UDP_PADDING_MIN, 2);
    assert_eq!(UDP_PADDING_MAX, 64);
    assert_eq!(DEFAULT_IPV4_MTU, 1_500);

    let original = datagram(100, 0x5555);
    for increment in [2, 16, 64] {
        let padded = pad_udp_datagram(&original, increment, DEFAULT_IPV4_MTU)
            .expect("valid padding succeeds");
        assert_eq!(padded.len(), original.len() + increment);
        assert_eq!(
            u16::from_be_bytes([padded[2], padded[3]]) as usize,
            padded.len()
        );
        assert_eq!(
            u16::from_be_bytes([padded[24], padded[25]]) as usize,
            padded.len() - 20
        );
        assert_eq!(sum16(&padded[..20]), u16::MAX);
        assert_eq!(&padded[original.len()..], vec![0u8; increment].as_slice());

        let udp_len = (padded.len() - 20) as u16;
        let mut full_pseudo = Vec::with_capacity(12 + padded.len() - 20);
        full_pseudo.extend_from_slice(&SRC);
        full_pseudo.extend_from_slice(&DST);
        full_pseudo.push(0);
        full_pseudo.push(17);
        full_pseudo.extend_from_slice(&udp_len.to_be_bytes());
        full_pseudo.extend_from_slice(&padded[20..]);
        assert_eq!(sum16(&full_pseudo), u16::MAX);
    }

    // Invalid increments
    for bad in [0, 1, 65] {
        assert!(pad_udp_datagram(&original, bad, DEFAULT_IPV4_MTU).is_none());
    }

    // MTU fail-open
    let near_mtu = datagram(1_470, 0x5556); // total len = 1498
    assert!(pad_udp_datagram(&near_mtu, 2, DEFAULT_IPV4_MTU).is_some());
    assert!(pad_udp_datagram(&near_mtu, 4, DEFAULT_IPV4_MTU).is_none());
}

#[test]
fn tcp_timestamp_option_read_and_rewrite() {
    assert_eq!(TCP_OPTION_TIMESTAMP, 8);
    let options = [
        0x01,
        0x01, // NOP, NOP
        TCP_OPTION_TIMESTAMP,
        10,
        0x00,
        0x00,
        0x00,
        0x10,
        0xaa,
        0xbb,
        0xcc,
        0xdd, // TSval=16
        0x03,
        0x03,
        0x07, // Window Scale
        0x00, // EOL
    ];
    assert_eq!(
        tcp_timestamp_option(&options),
        Some(TcpTimestamp {
            ts_val: 16,
            ts_ecr: 0xaabb_ccdd,
        })
    );

    let rewritten = rewrite_tcp_timestamp(&options, -20).expect("rewrite succeeds");
    assert_eq!(
        tcp_timestamp_option(&rewritten),
        Some(TcpTimestamp {
            ts_val: u32::MAX - 3, // 16.wrapping_add_signed(-20)
            ts_ecr: 0xaabb_ccdd,
        })
    );
    // All non-TSval bytes preserved byte-for-byte
    assert_eq!(&rewritten[..4], &options[..4]);
    assert_eq!(&rewritten[8..], &options[8..]);

    // Missing or malformed
    assert_eq!(tcp_timestamp_option(&[]), None);
    assert_eq!(rewrite_tcp_timestamp(&[0x03, 0x03, 0x07, 0x00], -1), None);
    assert_eq!(tcp_timestamp_option(&[TCP_OPTION_TIMESTAMP, 8, 0, 0]), None);
    assert_eq!(
        rewrite_tcp_timestamp(&[TCP_OPTION_TIMESTAMP, 10, 0, 0, 0, 1], -1),
        None
    );
}
