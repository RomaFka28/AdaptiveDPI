//! Deterministic synthetic accounting check for the pure pipeline.
//!
//! This is not a soak test, a benchmark or driver-level proof. It runs synthetic
//! packets through the pure `Pipeline` with a `FakeClock`, a fake source, a fake
//! sink and fake metrics: no sleep, no thread, no socket, no driver and no user
//! traffic. Latency and throughput are derived from a fixed synthetic cost per
//! packet, so two runs on any machine produce identical numbers; they describe
//! the fixture, not the machine. The point is to exercise the reporting path, a
//! bounded producer queue and the no-drop accounting over a long run. The queue
//! is filled by the test producer itself, so the occupancy check proves the
//! producer's bound, not pipeline backpressure.
//!
//! A real metrics implementation lives in the Windows adapter and is not linked
//! into this pure target; the driver-level performance/soak gate stays open
//! until an approved window measures real traffic.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::rc::Rc;
use std::time::Duration;

use adpi_core::pipeline::{Pipeline, PipelineStep};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink};
use adpi_core::traits::{Controller, PacketSource};
use adpi_core::PipelineConfig;
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, PacketRecord, StrategyId};
use adpi_packet::{fix_ipv4_checksum, fix_tcp_checksum};
use adpi_strategies::Strategy;

#[allow(dead_code)]
#[path = "../fixtures/generate.rs"]
mod generate;

/// Packets processed per run. Divisible by five so the synthetic cost pattern
/// has an exact mean of 4 microseconds.
const TOTAL_PACKETS: usize = 10_000;

/// Bounded capture queue. The test never lets occupancy exceed this value.
const QUEUE_CAPACITY: usize = 128;

const STRATEGY: &str = "split";

struct AllowController {
    strategy: StrategyId,
}

impl Controller for AllowController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        if domain.is_some() {
            Decision::Apply(self.strategy.clone())
        } else {
            Decision::Direct
        }
    }

    fn observe(&self, _event: &AuditEvent) {}
}

/// Packet source backed by the same bounded queue the test fills.
struct QueueSource {
    queue: Rc<RefCell<VecDeque<PacketRecord>>>,
}

impl PacketSource for QueueSource {
    type Error = Infallible;

    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error> {
        Ok(self.queue.borrow_mut().pop_front())
    }
}

/// Allowed packet with its own source port, so each group of six allowed
/// packets forms a new flow and the injection path runs many times instead of
/// once. The HTTP host is the only classification signal; the port is not.
fn allowed_packet(index: usize, seq: u32) -> PacketRecord {
    let mut record = generate::http_get(generate::ALLOWED_HOST, seq);
    let source_port = 20_000 + u16::try_from(index / 10).expect("source port fits u16");
    record.bytes_mut()[20..22].copy_from_slice(&source_port.to_be_bytes());
    fix_tcp_checksum(record.bytes_mut()).expect("fixture TCP segment is valid");
    record
}

/// SYN for the allowed flow in this ten-packet group.
fn syn_packet(index: usize, seq: u32) -> PacketRecord {
    let mut record = generate::tcp_packet(80, seq.wrapping_sub(1), 0x02, b"");
    let source_port = 20_000 + u16::try_from(index / 10).expect("source port fits u16");
    record.bytes_mut()[20..22].copy_from_slice(&source_port.to_be_bytes());
    fix_ipv4_checksum(record.bytes_mut()).expect("fixture IPv4 header is valid");
    fix_tcp_checksum(record.bytes_mut()).expect("fixture TCP segment is valid");
    record
}

/// One packet of the fixed mix: SYN, allowed, unknown, truncated, garbage.
fn packet(index: usize) -> PacketRecord {
    let seq = u32::try_from(index).expect("packet index fits in u32");
    match index % 10 {
        0 => syn_packet(index, seq + 1),
        1 => allowed_packet(index, seq),
        2..=7 => generate::http_get(generate::UNKNOWN_HOST, seq),
        8 => generate::truncated_tcp(),
        _ => generate::not_ip(),
    }
}

/// Fixed synthetic handling cost for one packet: 2..=6 microseconds.
fn synthetic_cost(index: usize) -> Duration {
    Duration::from_micros(2 + u64::try_from(index % 5).expect("small remainder"))
}

/// Nearest-rank percentile over sorted durations.
fn percentile(sorted: &[Duration], percent: u64) -> Duration {
    assert!(!sorted.is_empty(), "percentile needs at least one sample");
    let len = u64::try_from(sorted.len()).expect("sample count fits in u64");
    let rank = (percent * len).div_ceil(100);
    let index = usize::try_from(rank.max(1) - 1).expect("rank fits in usize");
    sorted[index]
}

#[derive(Debug, PartialEq, Eq)]
struct AccountingReport {
    processed: usize,
    forwarded: usize,
    injected: usize,
    sent: usize,
    peak_occupancy: usize,
    capacity: usize,
    synthetic_elapsed: Duration,
    p50: Duration,
    p95: Duration,
    throughput_pps: u64,
}

fn run_accounting() -> AccountingReport {
    let queue = Rc::new(RefCell::new(VecDeque::with_capacity(QUEUE_CAPACITY)));
    let clock = FakeClock::new();
    let config = PipelineConfig {
        strategies: vec![
            Strategy::tcp_split(StrategyId::new(STRATEGY), 5).expect("valid split profile")
        ]
        .into(),
        ..PipelineConfig::default()
    };
    let mut pipeline = Pipeline::new(
        config,
        QueueSource {
            queue: Rc::clone(&queue),
        },
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: StrategyId::new(STRATEGY),
    });

    let mut produced = 0usize;
    let mut processed = 0usize;
    let mut forwarded = 0usize;
    let mut injected = 0usize;
    let mut expected_sends = 0usize;
    let mut peak_occupancy = 0usize;
    let mut durations: Vec<Duration> = Vec::with_capacity(TOTAL_PACKETS);

    loop {
        {
            let mut queue = queue.borrow_mut();
            while produced < TOTAL_PACKETS && queue.len() < QUEUE_CAPACITY {
                queue.push_back(packet(produced));
                produced += 1;
            }
            peak_occupancy = peak_occupancy.max(queue.len());
        }

        match pipeline.run_next() {
            Ok(PipelineStep::Forwarded(_)) => {
                forwarded += 1;
                expected_sends += 1;
            }
            Ok(PipelineStep::Injected(plan)) => {
                injected += 1;
                expected_sends += plan.outputs.len() + plan.fake_packets.len();
            }
            // A segmented ClientHello is held; its packets are drained later.
            Ok(PipelineStep::Held | PipelineStep::Dropped) => {}
            Ok(PipelineStep::Shutdown) => break,
            Err(error) => panic!("synthetic accounting pipeline failed: {error:?}"),
        }

        let index = processed;
        durations.push(synthetic_cost(index));
        clock.advance(synthetic_cost(index));
        processed += 1;
    }

    assert_eq!(
        produced, TOTAL_PACKETS,
        "the producer must emit every packet"
    );
    assert_eq!(processed, TOTAL_PACKETS, "every packet must be processed");
    assert_eq!(forwarded + injected, TOTAL_PACKETS, "no packet may vanish");
    assert!(
        injected > 100,
        "the allowed mix must exercise the injection path more than once, got {injected}"
    );
    assert_eq!(
        pipeline.sink().len(),
        expected_sends,
        "every forwarding and injection output must reach the sink"
    );
    assert!(
        queue.borrow().is_empty(),
        "the bounded queue must drain at the end of the run"
    );
    assert!(
        peak_occupancy <= QUEUE_CAPACITY,
        "queue occupancy must never exceed its bound"
    );
    assert_eq!(
        peak_occupancy, QUEUE_CAPACITY,
        "the test producer must fill its bound; this is not pipeline backpressure"
    );

    let mut sorted = durations.clone();
    sorted.sort_unstable();
    let synthetic_elapsed: Duration = durations.iter().copied().sum();
    let p50 = percentile(&sorted, 50);
    let p95 = percentile(&sorted, 95);
    let total_nanos = synthetic_elapsed.as_nanos();
    let throughput_pps = (u128::try_from(TOTAL_PACKETS).expect("count fits u128") * 1_000_000_000
        / total_nanos) as u64;

    assert_eq!(synthetic_elapsed, Duration::from_millis(40));
    assert_eq!(p50, Duration::from_micros(4));
    assert_eq!(p95, Duration::from_micros(6));
    assert_eq!(throughput_pps, 250_000);

    AccountingReport {
        processed,
        forwarded,
        injected,
        sent: pipeline.sink().len(),
        peak_occupancy,
        capacity: QUEUE_CAPACITY,
        synthetic_elapsed,
        p50,
        p95,
        throughput_pps,
    }
}

#[test]
fn synthetic_accounting_is_deterministic_and_lossless() {
    let first = run_accounting();
    let second = run_accounting();

    println!(
        "synthetic accounting: processed={} forwarded={} injected={} sent={} queue={}/{} synthetic_elapsed_ms={} synthetic_p50_us={} synthetic_p95_us={} synthetic_throughput_pps={}",
        first.processed,
        first.forwarded,
        first.injected,
        first.sent,
        first.peak_occupancy,
        first.capacity,
        first.synthetic_elapsed.as_millis(),
        first.p50.as_micros(),
        first.p95.as_micros(),
        first.throughput_pps
    );

    assert_eq!(
        first, second,
        "the synthetic accounting must be reproducible on any machine"
    );
}
