//! Local and pre-release throughput benchmarks for `adpi-core`.
//!
//! Runs with `harness = false` using only `std::time::Instant` and
//! `std::hint::black_box` (no extra benchmark dependencies).
//! Set `ADPI_BENCH_QUICK=1` for fast smoke sizes.

use std::hint::black_box;
use std::time::Instant;

use adpi_core::pipeline::{Pipeline, PipelineConfig, PipelineStep};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{
    run_replay, FakeClock, FakeMetrics, FakePacketSink, FakePacketSource, ReplayContext,
    ReplayDisposition, ReplayHandler, ReplayScenario,
};
use adpi_model::{PacketAddr, PacketRecord};
use adpi_packet::{extract_http_host, extract_sni};

const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const SERVER_IP: [u8; 4] = [198, 51, 100, 20];
const CLIENT_PORT: u16 = 51_515;
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;
const TCP_PSH_ACK: u8 = 0x18;

fn is_quick_mode() -> bool {
    std::env::var("ADPI_BENCH_QUICK").is_ok_and(|value| {
        let trimmed = value.trim();
        !trimmed.is_empty() && trimmed != "0"
    })
}

fn tcp_packet(port: u16, seq: u32, payload: &[u8]) -> PacketRecord {
    let total_len = 20 + 20 + payload.len();
    let mut packet = vec![0u8; total_len];

    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&CLIENT_IP);
    packet[16..20].copy_from_slice(&SERVER_IP);

    packet[20..22].copy_from_slice(&CLIENT_PORT.to_be_bytes());
    packet[22..24].copy_from_slice(&port.to_be_bytes());
    packet[24..28].copy_from_slice(&seq.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = TCP_PSH_ACK;
    packet[34..36].copy_from_slice(&0xffffu16.to_be_bytes());
    packet[40..].copy_from_slice(payload);

    PacketRecord::new(packet, PacketAddr::outbound())
}

fn http_payload(host: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

fn tls_client_hello_payload(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let name_len = u16::try_from(name.len()).expect("host fits in TLS SNI length");
    let extension_len = 2 + 1 + 2 + name_len;
    let list_len = 1 + 2 + name_len;

    let mut extensions = Vec::with_capacity(4 + usize::from(extension_len));
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&extension_len.to_be_bytes());
    extensions.extend_from_slice(&list_len.to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&name_len.to_be_bytes());
    extensions.extend_from_slice(name);

    let mut body = Vec::with_capacity(42 + extensions.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0); // session_id length
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites length
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1); // compression_methods length
    body.push(0); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let body_len = body.len();
    let mut handshake = Vec::with_capacity(4 + body_len);
    handshake.push(0x01); // ClientHello
    handshake.push(((body_len >> 16) & 0xff) as u8);
    handshake.push(((body_len >> 8) & 0xff) as u8);
    handshake.push((body_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn tcp_payload(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 40 || bytes[9] != 6 {
        return None;
    }
    let ip_hdr = usize::from(bytes[0] & 0x0f) * 4;
    if bytes.len() < ip_hdr + 20 {
        return None;
    }
    let tcp_hdr = usize::from((bytes[ip_hdr + 12] >> 4) & 0x0f) * 4;
    let start = ip_hdr + tcp_hdr;
    (bytes.len() >= start).then_some(&bytes[start..])
}

struct ClassifyReplayHandler {
    classified: usize,
}

impl ReplayHandler for ClassifyReplayHandler {
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        if let Some(payload) = tcp_payload(&packet.bytes) {
            if extract_sni(payload).is_ok() || extract_http_host(payload).is_ok() {
                self.classified = self.classified.saturating_add(1);
            }
        }
        let _ = context.inject(packet);
        ReplayDisposition::Forwarded
    }
}

fn build_packets(count: usize) -> Vec<PacketRecord> {
    let templates = [
        tcp_packet(HTTPS_PORT, 1, &tls_client_hello_payload("example.com")),
        tcp_packet(HTTP_PORT, 1, &http_payload("example.com")),
        tcp_packet(
            HTTPS_PORT,
            2,
            &tls_client_hello_payload("unlisted.example.net"),
        ),
        tcp_packet(443, 3, b"plain-tcp-data"),
    ];
    let mut packets = Vec::with_capacity(count);
    for idx in 0..count {
        packets.push(templates[idx % templates.len()].clone());
    }
    packets
}

fn print_summary(label: &str, packets: usize, elapsed: std::time::Duration) {
    let secs = elapsed.as_secs_f64();
    let ms = secs * 1_000.0;
    let pps = if secs > 0.0 {
        (packets as f64) / secs
    } else {
        0.0
    };
    println!("{label:<32} packets={packets:>7} elapsed_ms={ms:>9.3} pps={pps:>12.0}");
}

fn bench_replay_scenario(packet_count: usize) {
    let scenario = ReplayScenario::new(build_packets(packet_count));
    let mut handler = ClassifyReplayHandler { classified: 0 };

    let start = Instant::now();
    let report = run_replay(&scenario, &mut handler);
    let elapsed = start.elapsed();

    assert!(
        report.expectations_met(&scenario),
        "replay expectations failed for {packet_count} packets"
    );
    black_box((report.processed, handler.classified));
    print_summary(
        &format!("replay_scenario_{packet_count}"),
        packet_count,
        elapsed,
    );
}

fn bench_pipeline_direct(packet_count: usize) {
    let packets = build_packets(packet_count);
    let source = FakePacketSource::new(packets);
    let sink = FakePacketSink::new();
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let resolver = InMemoryResolver::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        source,
        sink,
        clock,
        metrics,
        resolver,
    );

    let mut processed = 0usize;
    let start = Instant::now();
    while let PipelineStep::Forwarded(_)
    | PipelineStep::Injected(_)
    | PipelineStep::Held
    | PipelineStep::Dropped = pipeline.run_next().expect("pipeline run_next succeeds")
    {
        processed += 1;
    }
    let elapsed = start.elapsed();

    assert_eq!(processed, packet_count);
    black_box(processed);
    print_summary(
        &format!("pipeline_direct_{packet_count}"),
        packet_count,
        elapsed,
    );
}

fn main() {
    let quick = is_quick_mode();
    let sizes: &[usize] = if quick {
        &[100, 500, 1_000]
    } else {
        &[1_000, 10_000, 100_000]
    };

    println!(
        "adpi-core pipeline_bench (mode={})",
        if quick { "quick" } else { "full" }
    );
    for &count in sizes {
        bench_replay_scenario(count);
    }
    for &count in sizes {
        bench_pipeline_direct(count);
    }
}
