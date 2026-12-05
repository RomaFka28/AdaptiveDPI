//! Deterministic simulation of noisy signals and global degradation.
//!
//! The scenario is a fixed script: no randomness, no threads and no sockets.
//! RST, retransmission and timeout are treated as indirect signals, exactly as
//! the spec warns, so a burst of noise must not flap the selected strategy.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use adpi_core::{
    Breaker, BreakerConfig, CircuitBreaker, ProbeOutcome, SelectionPolicy, Selector, SwitchReason,
};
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
/// sees a series of three failures, which mirrors sparse RST, retransmission or
/// timeout noise. RST, retransmission and timeout are all indirect failure
/// signals, exactly as the spec warns.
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

/// Deterministic latency jitter: 3..=9 ms depending on round and position.
///
/// Real handshakes never report a constant latency, so the simulation must not
/// either. No randomness is involved and every run is reproducible.
fn jitter(round: u16, offset: usize) -> Duration {
    Duration::from_millis(3 + (u64::from(round) + offset as u64) % 7)
}

fn apply(
    selector: &mut Selector,
    domain: &DomainName,
    strategy: &StrategyId,
    signal: Signal,
    latency: Duration,
    now: Duration,
) {
    match signal {
        Signal::Ok => selector.record_success(domain, strategy, latency, now),
        Signal::Rst => selector.record_failure(domain, strategy, latency, now),
        // A retransmission means the first attempt was lost or filtered: it is
        // a failure signal, not a slow success.
        Signal::Retransmission => {
            selector.record_failure(domain, strategy, latency + Duration::from_millis(40), now);
        }
        Signal::Timeout => {
            selector.record_failure(domain, strategy, Duration::from_millis(200), now);
        }
    }
}

#[test]
fn noisy_rst_retransmission_and_timeout_do_not_flap() {
    let mut selector = Selector::new(SelectionPolicy::default());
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
                let latency = jitter(round, offset);
                apply(
                    &mut selector,
                    example,
                    &candidates[0],
                    *signal,
                    latency,
                    now,
                );
                apply(
                    &mut selector,
                    example,
                    &candidates[1],
                    shifted,
                    latency,
                    now,
                );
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
fn a_failed_first_candidate_converges_to_a_probed_alternative() {
    // Deterministic bounded convergence: A fails three times, its breaker opens
    // and the selector probes B. After five successful B probes (the minimum
    // evidence) the recovering switch happens inside the switch budget, and C
    // is never touched. No clock, socket or randomness is involved.
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("converge.example");
    let candidates = [
        strategy("tcp_split"),
        strategy("fake_tls"),
        strategy("tls_record_split"),
    ];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            Duration::from_millis(5),
            Duration::from_secs(second),
        );
    }
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(|state| state.breaker(&candidates[0]))
            .map(Breaker::state),
        Some(CircuitBreaker::Open(Duration::from_secs(63)))
    );

    for second in 3..=7 {
        let probe = flow(500 + second as u16);
        assert_eq!(
            selector.decide(&probe, &example, &candidates, Duration::from_secs(second)),
            Decision::Probe(candidates[1].clone()),
            "B is the only eligible experiment while A is open"
        );
        selector.record_success(
            &example,
            &candidates[1],
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
        selector.complete_handshake(&probe);
    }

    // Dwell (60 s from the initial choice) has elapsed by t=60 while A is still
    // inside its cooldown; B already has the minimum sample count.
    let switch = flow(520);
    assert_eq!(
        selector.decide(&switch, &example, &candidates, Duration::from_secs(60)),
        Decision::Apply(candidates[1].clone())
    );

    let state = selector.domain_state(&example).expect("domain state");
    assert_eq!(state.current(), Some(&candidates[1]));
    assert_eq!(state.switches(), 1);
    assert_eq!(
        state.last_switch_reason(),
        Some(SwitchReason::BreakerRecovery)
    );
    assert_eq!(
        state.probe_attempts(Duration::from_secs(60)),
        5,
        "one attempt per real probe reservation"
    );
    assert!(
        state.probe_budget_remaining(Duration::from_secs(60)) > 0,
        "convergence must stay within the probe budget"
    );
    assert_eq!(state.last_probe_outcome(), ProbeOutcome::Success);
    assert_eq!(
        state.score(&candidates[2]).map(|score| score.attempts()),
        Some(0),
        "C must never be probed during convergence"
    );
    assert_eq!(
        state.switch_budget().remaining(Duration::from_secs(60)),
        5,
        "the recovering switch consumes exactly one switch from the budget"
    );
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

#[test]
fn failures_separated_by_success_do_not_open_the_breaker() {
    // Starting hypothesis in the plan was "3 failures / 60 s". The implemented
    // rule is a *series*: any success resets the failure window, so three
    // failures scattered across the window with successes between them must not
    // open the breaker. See breaker.rs for the documented deviation.
    let mut breaker = Breaker::new(BreakerConfig::default());
    breaker.record_failure(Duration::from_secs(1));
    breaker.record_success(Duration::from_secs(2));
    breaker.record_failure(Duration::from_secs(10));
    breaker.record_success(Duration::from_secs(11));
    breaker.record_failure(Duration::from_secs(20));

    assert_eq!(breaker.state(), CircuitBreaker::Closed);
    assert_eq!(breaker.failures_in_window(Duration::from_secs(20)), 1);
    assert!(breaker.permits(Duration::from_secs(21)));

    for second in 30..33 {
        breaker.record_failure(Duration::from_secs(second));
    }
    assert!(
        matches!(breaker.state(), CircuitBreaker::Open(_)),
        "an unbroken series of three failures still opens the breaker"
    );
}

#[test]
fn asymmetric_two_failure_burst_keeps_the_current_strategy() {
    // Noise is asymmetric in practice: only the currently applied strategy sees
    // a short RST burst. Two fresh failures must not demote a long stable
    // history; the third one is the reviewed recency boundary.
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        breaker: BreakerConfig {
            failures: 100,
            ..BreakerConfig::default()
        },
        global_breaker: BreakerConfig {
            failures: 1_000,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("discord.com");
    let candidates = [strategy("tcp_split"), strategy("tls_record_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..100 {
        selector.record_success(
            &example,
            &candidates[0],
            Duration::from_millis(4),
            Duration::ZERO,
        );
    }
    for _ in 0..5 {
        selector.record_success(
            &example,
            &candidates[1],
            Duration::from_millis(4),
            Duration::ZERO,
        );
    }

    selector.record_failure(
        &example,
        &candidates[0],
        Duration::from_millis(4),
        Duration::from_secs(100),
    );
    selector.record_failure(
        &example,
        &candidates[0],
        Duration::from_millis(4),
        Duration::from_secs(101),
    );
    assert_eq!(
        selector.decide(&flow(25), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[0].clone()),
        "a two-failure RST burst must not flap the strategy"
    );

    selector.record_failure(
        &example,
        &candidates[0],
        Duration::from_millis(4),
        Duration::from_secs(102),
    );
    assert_eq!(
        selector.decide(&flow(26), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[1].clone()),
        "three fresh failures are a sustained signal"
    );
}
