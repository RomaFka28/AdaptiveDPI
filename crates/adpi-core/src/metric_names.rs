//! Canonical names of the typed metrics shared by every layer.
//!
//! Producers live in different crates: the pipeline and the selector are pure
//! core code, the WinDivert adapter and the in-memory sink live in `adpi-win`.
//! Keeping the wire names here is what lets `adpi-win::MetricsSnapshot` map its
//! typed fields without an `adpi-core` → `adpi-win` dependency and without
//! duplicating string literals in each producer.
//!
//! Names are a contract: renaming one silently breaks the typed snapshot and
//! any future dashboard, so change them only together with the consumer.

/// Successful handshake completions.
///
/// Counted once per reported outcome by the bounded observer
/// (`Pipeline::finish_pending_handshake` -> `HandshakeOutcome::Success`) and
/// by the manual `Pipeline::record_success` compatibility path.
pub const HANDSHAKE_SUCCESS_METRIC: &str = "handshake.success";

/// Failed handshake completions.
///
/// Counted once per reported outcome by the bounded observer
/// (`Pipeline::finish_pending_handshake` for Reset, Timeout and Retransmit)
/// and by the manual `Pipeline::record_failure` compatibility path.
pub const HANDSHAKE_FAILURE_METRIC: &str = "handshake.failure";

/// Handshake latency observations, one per reported outcome.
///
/// Written by `Pipeline::finish_pending_handshake` after the outcome counter,
/// and by the manual record_success/record_failure compatibility path.
pub const HANDSHAKE_LATENCY_METRIC: &str = "handshake.latency";

/// Fail-open events in which the original packet was actually delivered.
///
/// This is the typed, delivered-only counter. `pipeline.fail_open` keeps
/// counting attempted fail-opens, and `pipeline.fail_open.failed` keeps
/// counting attempts whose fallback was not delivered.
pub const ADAPTER_FAIL_OPEN_METRIC: &str = "adapter.fail_open";

/// Real strategy switches.
///
/// Counted only when `DomainState::current` actually changes through an
/// adaptive decision; choosing the initial strategy, repairing candidates and
/// pure probes are not switches.
pub const STRATEGY_SWITCH_METRIC: &str = "strategy.switches";

/// Packets that were truly lost by the adapter queue.
///
/// A packet returned by the driver after the handle closed, a pending packet
/// whose reinjection on close failed, and an unsuccessful direct send of an
/// overflow/impostor/loopback packet are losses: it was already removed from
/// the driver and cannot be returned. A successful overflow-direct send is not
/// a drop.
pub const ADAPTER_QUEUE_DROP_METRIC: &str = "adapter.queue_drops";

use crate::pipeline::{
    METRIC_DELIVERY_DROPPED, METRIC_DIRECT, METRIC_FAIL_OPEN, METRIC_FAIL_OPEN_FAILED,
    METRIC_FAST_DIRECT, METRIC_FLOW_OVERFLOW, METRIC_INJECTED, METRIC_PACKETS, METRIC_PARSE_ERRORS,
    METRIC_REASSEMBLY_ABANDONED, METRIC_REASSEMBLY_FLUSHED, METRIC_REASSEMBLY_HELD,
    METRIC_REASSEMBLY_RELEASED, METRIC_REASSEMBLY_TAIL_BYTES, METRIC_SINK_ERRORS,
    METRIC_SINK_PANICS, METRIC_SOURCE_ERRORS, METRIC_STICKY_DIRECT, METRIC_TLS_ECH_SEEN,
    METRIC_UDP_CAPTURED, METRIC_UDP_FAIL_OPEN, METRIC_UDP_FAKE_EMPTY, METRIC_UDP_FAKE_SENT,
    METRIC_UDP_FRAGMENTED, METRIC_UDP_INITIAL, METRIC_UDP_NOT_ALLOWED, METRIC_UDP_NO_SNI,
    METRIC_UDP_REASSEMBLED, METRIC_UDP_TRANSFORMED,
};

/// Identifier of a counter that sits on the packet hot path.
///
/// The hot path stores these counters in a fixed array of atomics, so an
/// increment neither takes a mutex nor allocates the metric name. Every variant
/// maps to the byte-identical string of its canonical constant through
/// `CounterId::name`, and `CounterId::from_name` maps a name back, which keeps
/// callers that only hold a string on the same storage.
///
/// The discriminants are contiguous starting at zero and follow `CounterId::ALL`;
/// `adpi-win::metrics` relies on that when it indexes its counter array.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// Every variant must also be listed in [`CounterId::ALL`]. A discriminant
/// beyond the fixed array is still counted by name through the extras map
/// instead of panicking, but that path takes the mutex. A variant missing in
/// the middle of `ALL` would index a valid slot of the wrong counter, so the
/// contiguous-ALL test is the guard that keeps both mistakes out.
pub enum CounterId {
    /// Captured packets processed by the pipeline.
    Packets,
    /// Packets delivered unchanged.
    Direct,
    /// Applied transform plans.
    Injected,
    /// Failed sink sends.
    SinkErrors,
    /// Sink panics.
    SinkPanics,
    /// Delivery queue abandoned while the handle was already closed.
    DeliveryDropped,
    /// Failed source reads.
    SourceErrors,
    /// Unparseable captured packets.
    ParseErrors,
    /// Direct sends after the inspection limit of a decided flow.
    FastDirect,
    /// Direct sends because of a sticky flow decision.
    StickyDirect,
    /// Flow table overflows.
    FlowOverflow,
    /// Packets held for ClientHello reassembly.
    ReassemblyHeld,
    /// Packets released by a successful rewrite of a held ClientHello.
    ReassemblyReleased,
    /// Packets released unchanged by a fail-open flush.
    ReassemblyFlushed,
    /// Abandoned reassemblies.
    ReassemblyAbandoned,
    /// Bytes after the first TLS record released unchanged.
    ReassemblyTailBytes,
    /// Fail-open attempts.
    FailOpen,
    /// Fail-open attempts whose fallback was not delivered.
    FailOpenFailed,
    /// Delivered fail-open originals (the typed snapshot field).
    FailOpenDelivered,
    /// Packets truly lost by the adapter queue (the typed snapshot field).
    QueueDrop,
    /// Real strategy switches (the typed snapshot field).
    StrategySwitches,
    /// Successful handshakes (the typed snapshot field).
    Success,
    /// Failed handshakes (the typed snapshot field).
    Failure,
    /// Captured datagrams that reached the opt-in branch.
    UdpCaptured,
    /// Datagrams that decrypted as a QUIC Initial.
    UdpInitial,
    /// Datagrams replaced on the wire.
    UdpTransformed,
    /// Datagrams replaced by two IPv4 fragments.
    UdpFragmented,
    /// Datagrams whose original was delivered unchanged.
    UdpFailOpen,
    /// Fake datagrams accepted by the sink.
    UdpFakeSent,
    /// Initials whose SNI was assembled from several CRYPTO datagrams.
    UdpReassembled,
    /// Initials without a usable SNI.
    UdpNoSni,
    /// Initials whose SNI is not allowlisted.
    UdpNotAllowed,
    /// Allowlisted Initials without a fake datagram.
    UdpFakeEmpty,
    /// TLS ClientHello messages carrying the Encrypted Client Hello (`0xfe0d`) extension.
    TlsEchSeen,
}

impl CounterId {
    /// Every variant in discriminant order.
    pub const ALL: [Self; 34] = [
        Self::Packets,
        Self::Direct,
        Self::Injected,
        Self::SinkErrors,
        Self::SinkPanics,
        Self::DeliveryDropped,
        Self::SourceErrors,
        Self::ParseErrors,
        Self::FastDirect,
        Self::StickyDirect,
        Self::FlowOverflow,
        Self::ReassemblyHeld,
        Self::ReassemblyReleased,
        Self::ReassemblyFlushed,
        Self::ReassemblyAbandoned,
        Self::ReassemblyTailBytes,
        Self::FailOpen,
        Self::FailOpenFailed,
        Self::FailOpenDelivered,
        Self::QueueDrop,
        Self::StrategySwitches,
        Self::Success,
        Self::Failure,
        Self::UdpCaptured,
        Self::UdpInitial,
        Self::UdpTransformed,
        Self::UdpFragmented,
        Self::UdpFailOpen,
        Self::UdpFakeSent,
        Self::UdpReassembled,
        Self::UdpNoSni,
        Self::UdpNotAllowed,
        Self::UdpFakeEmpty,
        Self::TlsEchSeen,
    ];

    /// Number of counters covered by the enum.
    pub const COUNT: usize = Self::ALL.len();

    /// Canonical metric name, byte-identical to the matching constant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Packets => METRIC_PACKETS,
            Self::Direct => METRIC_DIRECT,
            Self::Injected => METRIC_INJECTED,
            Self::SinkErrors => METRIC_SINK_ERRORS,
            Self::SinkPanics => METRIC_SINK_PANICS,
            Self::DeliveryDropped => METRIC_DELIVERY_DROPPED,
            Self::SourceErrors => METRIC_SOURCE_ERRORS,
            Self::ParseErrors => METRIC_PARSE_ERRORS,
            Self::FastDirect => METRIC_FAST_DIRECT,
            Self::StickyDirect => METRIC_STICKY_DIRECT,
            Self::FlowOverflow => METRIC_FLOW_OVERFLOW,
            Self::ReassemblyHeld => METRIC_REASSEMBLY_HELD,
            Self::ReassemblyReleased => METRIC_REASSEMBLY_RELEASED,
            Self::ReassemblyFlushed => METRIC_REASSEMBLY_FLUSHED,
            Self::ReassemblyAbandoned => METRIC_REASSEMBLY_ABANDONED,
            Self::ReassemblyTailBytes => METRIC_REASSEMBLY_TAIL_BYTES,
            Self::FailOpen => METRIC_FAIL_OPEN,
            Self::FailOpenFailed => METRIC_FAIL_OPEN_FAILED,
            Self::FailOpenDelivered => ADAPTER_FAIL_OPEN_METRIC,
            Self::QueueDrop => ADAPTER_QUEUE_DROP_METRIC,
            Self::StrategySwitches => STRATEGY_SWITCH_METRIC,
            Self::Success => HANDSHAKE_SUCCESS_METRIC,
            Self::Failure => HANDSHAKE_FAILURE_METRIC,
            Self::UdpCaptured => METRIC_UDP_CAPTURED,
            Self::UdpInitial => METRIC_UDP_INITIAL,
            Self::UdpTransformed => METRIC_UDP_TRANSFORMED,
            Self::UdpFragmented => METRIC_UDP_FRAGMENTED,
            Self::UdpFailOpen => METRIC_UDP_FAIL_OPEN,
            Self::UdpFakeSent => METRIC_UDP_FAKE_SENT,
            Self::UdpReassembled => METRIC_UDP_REASSEMBLED,
            Self::UdpNoSni => METRIC_UDP_NO_SNI,
            Self::UdpNotAllowed => METRIC_UDP_NOT_ALLOWED,
            Self::UdpFakeEmpty => METRIC_UDP_FAKE_EMPTY,
            Self::TlsEchSeen => METRIC_TLS_ECH_SEEN,
        }
    }

    /// Returns the counter with this exact canonical name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|id| id.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variant_round_trips_through_its_name() {
        for id in CounterId::ALL {
            assert_eq!(CounterId::from_name(id.name()), Some(id));
        }
        assert_eq!(CounterId::from_name("pipeline.unknown"), None);
        assert_eq!(CounterId::from_name(""), None);
    }

    #[test]
    fn discriminants_are_contiguous_in_all_order() {
        for (index, id) in CounterId::ALL.iter().enumerate() {
            assert_eq!(*id as usize, index, "{} is out of order", id.name());
        }
        assert_eq!(CounterId::COUNT, CounterId::ALL.len());
    }

    #[test]
    fn reassembly_tail_bytes_has_the_agreed_wire_name() {
        assert_eq!(
            CounterId::ReassemblyTailBytes.name(),
            "pipeline.reassembly.tail_bytes"
        );
    }

    #[test]
    fn enum_names_are_unique() {
        let mut names: Vec<&str> = CounterId::ALL.iter().map(|id| id.name()).collect();
        names.sort_unstable();
        let unique = names.len();
        names.dedup();
        assert_eq!(names.len(), unique);
    }

    #[test]
    fn tls_ech_seen_has_the_agreed_wire_name() {
        assert_eq!(CounterId::TlsEchSeen.name(), "tls_ech_seen");
        assert_eq!(
            CounterId::from_name("tls_ech_seen"),
            Some(CounterId::TlsEchSeen)
        );
    }
}
