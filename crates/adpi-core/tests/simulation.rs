//! Deterministic simulation of noisy signals and global degradation.
//!
//! The scenario is a fixed script: no randomness, no threads and no sockets.
//! RST, retransmission and timeout are treated as indirect signals, exactly as
//! the spec warns, so a burst of noise must not flap the selected strategy.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use adpi_core::{BreakerConfig, CircuitBreaker, SelectionPolicy, Selector};
use adpi_model::{Decision, DomainName, FlowKey, Protocol, StrategyId};

const ROUNDS: u16 = 40;
const ROUND: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
enum Signal {
    Ok,
    Rst,
    Retransmission,
    Timeout,
}

/// Fixed noise cycle. Failures are isolated by successes so the breaker never
/// sees three consecutive failures, which mirrors sparse RST or timeout noise.
const NOISE: [Signal; 10] = [
    Signal::Ok,
    Signal::Rst,
    Signal::Ok,
    Signal::Ok,
    Signal::Retransmission,
    Signal::Ok,
    Signal::Timeout,
    Signal::Ok,
    Signal::Ok,
    Signal::Ok,
];

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).expect("valid test domain")
}

fn strategy(name: &str) -> StrategyId {
    StrategyId::new(name)
}

fn flow(port: u16) -> FlowKey {
    FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        port,
        443,
        Protocol::Tcp,
    )
}

fn apply(
    selector: &mut Selector,
    domain: &DomainName,
    strategy: &StrategyId,
    signal: Signal,
    now: Duration,
) {
    match signal {
        Signal::Ok => selector.record_success(domain, strategy, Duration::from_millis(4), now),
        Signal::Rst => selector.record_failure(domain, strategy, Duration::from_millis(4), now),
        Signal::Retransmission => {
            selector.record_success(domain, strategy, Duration::from_millis(40), now);
        }
        Signal::Timeout => {
            selector.record_failure(domain, strategy, Duration::from_millis(200), now);
        }
    }
}

#[test]
fn noisy_rst_retransmission_and_timeout_do_not_flap() {
    let policy = SelectionPolicy {
        global_breaker: BreakerConfig {
            failures: 1_000,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let candidates = [strategy("tcp_split"), strategy("tls_record_split")];
    let domains = [
        domain("discord.com"),
        domain("youtube.com"),
        domain("github.com"),
    ];

    for (index, example) in domains.iter().enumerate() {
        selector.ensure_domain(example, &candidates, Duration::ZERO);

        for round in 0..ROUNDS {
            let now = ROUND * u32::from(round);
            for (offset, signal) in NOISE.iter().enumerate() {
                // A small phase shift keeps the two strategies statistically
                // similar without ever giving one a sustained advantage.
                let shifted = NOISE[(offset + index) % NOISE.len()];
                apply(&mut selector, example, &candidates[0], *signal, now);
                apply(&mut selector, example, &candidates[1], shifted, now);
            }

            let decision = selector.decide(&flow(1_000 + round), example, &candidates, now);
            assert_eq!(
                decision,
                Decision::Apply(candidates[0].clone()),
                "noise must not switch {example} away from the initial strategy"
            );
            selector.complete_handshake(&flow(1_000 + round));
        }

        let state = selector.domain_state(example).expect("domain state");
        assert_eq!(state.current(), Some(&candidates[0]));
        assert_eq!(
            state
                .breaker(&candidates[0])
                .expect("strategy breaker")
                .state(),
            CircuitBreaker::Closed,
            "sparse noise must not open the breaker"
        );
        assert_eq!(
            state.switch_budget().remaining(ROUND * u32::from(ROUNDS)),
            6,
            "no switch may consume the budget"
        );
    }

    assert_eq!(selector.global_breaker().state(), CircuitBreaker::Closed);
}

#[test]
fn global_degradation_moves_all_domains_to_direct() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let candidates = [strategy("tcp_split"), strategy("tls_record_split")];
    let domains = [
        domain("discord.com"),
        domain("youtube.com"),
        domain("github.com"),
        domain("twitter.com"),
    ];

    for example in &domains {
        selector.ensure_domain(example, &candidates, Duration::ZERO);
    }

    for (index, example) in domains.iter().enumerate() {
        for attempt in 0..3 {
            selector.record_failure(
                example,
                &candidates[0],
                Duration::from_millis(5),
                Duration::from_secs(300 + index as u64 * 10 + attempt),
            );
        }
    }

    assert!(
        matches!(selector.global_breaker().state(), CircuitBreaker::Open(_)),
        "twelve diffuse failures must open the global breaker"
    );

    for example in &domains {
        assert_eq!(
            selector.decide(&flow(15), example, &candidates, Duration::from_secs(350)),
            Decision::Direct,
            "{example} must fail open after global degradation"
        );
    }

    let fresh = domain("fresh.example");
    selector.ensure_domain(&fresh, &candidates, Duration::ZERO);
    assert_eq!(
        selector.decide(&flow(16), &fresh, &candidates, Duration::from_secs(350)),
        Decision::Direct,
        "global degradation covers domains that never failed themselves"
    );
}
