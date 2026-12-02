//! The configuration and the packet layer must agree on the accepted
//! fragmentation positions; a silent drift would turn every split into a
//! fail-open at runtime.

#[test]
fn the_config_and_packet_fragment_limits_agree() {
    assert_eq!(
        adpi_config::QUIC_FRAGMENT_MAX_BYTES as usize,
        adpi_packet::IPV4_FRAGMENT_MAX_BYTES,
        "configuration validation and the splitter must accept the same maximum"
    );
    assert_eq!(
        adpi_config::QUIC_FRAGMENT_MIN_BYTES as usize,
        adpi_packet::IPV4_FRAGMENT_MIN_BYTES
    );
    assert!(adpi_packet::valid_fragment_bytes(
        adpi_config::QUIC_FRAGMENT_MAX_BYTES as usize
    ));
    assert!(!adpi_packet::valid_fragment_bytes(
        adpi_config::QUIC_FRAGMENT_MAX_BYTES as usize + 8
    ));
    assert!(!adpi_packet::valid_fragment_bytes(
        adpi_config::QUIC_FRAGMENT_MIN_BYTES as usize - 8
    ));
}
