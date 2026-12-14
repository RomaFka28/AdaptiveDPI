//! TCP Window Size clamping (`wssize`) for real outbound TCP outputs.
//!
//! Advertising a small TCP receive window on the ClientHello forces the remote
//! server to fragment its ServerHello and certificate chain across smaller TCP
//! segments, which can bypass DPI boxes that inspect the server's reply.

use adpi_packet::{fix_tcp_checksum, PacketView};

use crate::plan::{OutPacket, TransformPlan};

/// Offset of the 16-bit TCP Window Size field inside a TCP header.
const TCP_WINDOW_OFFSET: usize = 14;

/// Clamps the TCP Window Size field on every non-impostor IPv4 TCP output in
/// `plan` to at most `window_size` and repairs its TCP checksum.
///
/// A `window_size` of `0` is a fail-open no-op: advertising a zero receive
/// window would stall the peer. Decoy packets (`fake_packets` and any impostor
/// output) are never modified.
#[must_use]
pub fn clamp_plan(mut plan: TransformPlan, window_size: u16) -> TransformPlan {
    if window_size == 0 {
        return plan;
    }
    for output in &mut plan.outputs {
        clamp_output(output, window_size);
    }
    plan
}

fn clamp_output(output: &mut OutPacket, window_size: u16) {
    if output.impostor || output.address.preserve_tcp_checksum {
        return;
    }
    let ip_header_len = {
        let Ok(view) = PacketView::parse(&output.bytes, &output.address) else {
            return;
        };
        if view.tcp().is_none() {
            return;
        }
        usize::from(view.ipv4().header_len)
    };

    let offset = ip_header_len + TCP_WINDOW_OFFSET;
    if output.bytes.len() < offset + 2 {
        return;
    }
    let current_window = u16::from_be_bytes([output.bytes[offset], output.bytes[offset + 1]]);
    if current_window <= window_size {
        return;
    }
    let previous = [output.bytes[offset], output.bytes[offset + 1]];
    output.bytes[offset..offset + 2].copy_from_slice(&window_size.to_be_bytes());
    if fix_tcp_checksum(&mut output.bytes).is_err() {
        // Fail-open: restore original bytes if checksum repair ever fails.
        output.bytes[offset..offset + 2].copy_from_slice(&previous);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adpi_model::PacketAddr;
    use adpi_packet::{fix_ipv4_checksum, tcp_checksum, IPPROTO_TCP};

    fn sample_tcp_packet(window: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 20 + 20 + 8];
        pkt[0] = 0x45;
        let len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50; // data offset = 20 bytes
        pkt[33] = 0x18; // PSH | ACK
        pkt[34..36].copy_from_slice(&window.to_be_bytes());
        pkt[40..48].copy_from_slice(b"12345678");
        fix_ipv4_checksum(&mut pkt).expect("ipv4 checksum");
        fix_tcp_checksum(&mut pkt).expect("tcp checksum");
        pkt
    }

    #[test]
    fn clamps_larger_window_and_repairs_tcp_checksum() {
        let addr = PacketAddr::outbound();
        let pkt = sample_tcp_packet(64240);
        let plan = TransformPlan::direct(&pkt, &addr);
        let clamped = clamp_plan(plan, 2);

        let out = &clamped.outputs[0].bytes;
        assert_eq!(u16::from_be_bytes([out[34], out[35]]), 2);
        let expected_cksum = tcp_checksum(out).expect("tcp checksum");
        assert_eq!(u16::from_be_bytes([out[36], out[37]]), expected_cksum);
    }

    #[test]
    fn keeps_smaller_window_and_zero_limit_untouched() {
        let addr = PacketAddr::outbound();
        let pkt = sample_tcp_packet(1);
        let untouched = clamp_plan(TransformPlan::direct(&pkt, &addr), 4);
        assert_eq!(untouched.outputs[0].bytes, pkt);

        let pkt_large = sample_tcp_packet(64240);
        let zero = clamp_plan(TransformPlan::direct(&pkt_large, &addr), 0);
        assert_eq!(zero.outputs[0].bytes, pkt_large);
    }
}
