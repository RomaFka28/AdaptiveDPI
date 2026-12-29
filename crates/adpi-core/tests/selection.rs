//! Scoring, hysteresis, breaker and switch budget behaviour.
//!
//! Every test drives the pure core with explicit timestamps: no thread, socket,
//! sleep or system clock is involved.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use adpi_core::metric_names::STRATEGY_SWITCH_METRIC;
use adpi_core::selection::SELECTION_STATUS_MAX_STRATEGIES;
use adpi_core::testing::FakeMetrics;
use adpi_core::{
    AttemptOutcome, Breaker, BreakerConfig, CircuitBreaker, Controller, DomainState, MetricsDebug,
    ProbeOutcome, SelectionPolicy, Selector, SelectorController, StrategyScore, SwitchBudget,
    DEFAULT_HYSTERESIS, LATENCY_BUDGET, MIN_SCORE_SAMPLES, WILSON_Z,
};
use adpi_core::{RuleCandidates, RuleIndex, RuleKey};
use adpi_model::{Decision, DomainName, FlowKey, Ipv4Cidr, Protocol, StrategyId};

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

fn millis(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn seed_successes(score: &mut StrategyScore, count: u32, latency: Duration) {
    for _ in 0..count {
        score.record_success(latency, Duration::ZERO);
    }
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

#[test]
fn wilson_lower_bound_is_conservative_for_small_samples() {
    assert!((WILSON_Z - 1.96).abs() < f64::EPSILON);

    let mut many = StrategyScore::new();
    seed_successes(&mut many, 10, millis(1));
    assert!(
        (many.wilson_lower_bound() - 0.7225).abs() < 0.001,
        "10/10 should be about 0.722, got {}",
        many.wilson_lower_bound()
    );

    let mut single = StrategyScore::new();
    single.record_success(millis(1), Duration::ZERO);
    assert!(single.wilson_lower_bound() > 0.0);
    assert!(
        single.wilson_lower_bound() < 0.25,
        "one success must stay weak, got {}",
        single.wilson_lower_bound()
    );

    let empty = StrategyScore::new();
    assert_eq!(empty.wilson_lower_bound(), 0.0);

    let mut failures = StrategyScore::new();
    for _ in 0..10 {
        failures.record_failure(millis(1), Duration::ZERO);
    }
    assert_eq!(failures.wilson_lower_bound(), 0.0);
}

#[test]
fn latency_penalty_lowers_the_score() {
    assert_eq!(LATENCY_BUDGET, Duration::from_millis(20));

    let mut fast = StrategyScore::new();
    seed_successes(&mut fast, 20, millis(1));

    let mut slow = StrategyScore::new();
    seed_successes(&mut slow, 20, millis(40));

    assert_eq!(fast.wilson_lower_bound(), slow.wilson_lower_bound());
    assert!(fast.latency_penalty() < slow.latency_penalty());
    assert!(fast.score() > slow.score());
    assert!(
        (slow.latency_penalty() - 0.5).abs() < 1e-9,
        "latency beyond the budget is capped at the maximum penalty"
    );

    let mut within = StrategyScore::new();
    seed_successes(&mut within, 20, millis(10));
    assert!(within.latency_penalty() < slow.latency_penalty());
}

#[test]
fn insufficient_samples_are_ineligible() {
    assert_eq!(MIN_SCORE_SAMPLES, 5);

    let mut score = StrategyScore::new();
    assert_eq!(score.score(), 0.0);
    assert!(!score.is_eligible(MIN_SCORE_SAMPLES));

    seed_successes(&mut score, 4, millis(1));
    assert!(!score.is_eligible(MIN_SCORE_SAMPLES));

    score.record_success(millis(1), Duration::ZERO);
    assert!(score.is_eligible(MIN_SCORE_SAMPLES));
}

#[test]
fn ewma_smooths_success_and_latency() {
    let mut score = StrategyScore::new();

    score.record_success(millis(10), Duration::ZERO);
    assert!((score.ewma_success() - 1.0).abs() < 1e-9);
    assert_eq!(score.ewma_latency(), millis(10));

    score.record_success(millis(20), Duration::from_secs(1));
    assert_eq!(score.ewma_latency(), millis(12));

    score.record(AttemptOutcome::Failure, millis(20), Duration::from_secs(2));
    assert!((score.ewma_success() - 0.8).abs() < 1e-9);
    assert_eq!(score.consecutive_failures(), 1);

    score.record_success(millis(20), Duration::from_secs(3));
    assert_eq!(score.consecutive_failures(), 0);
    assert_eq!(score.attempts(), 4);
    assert_eq!(score.successes(), 3);
}

// ---------------------------------------------------------------------------
// Circuit breaker and switch budget
// ---------------------------------------------------------------------------

#[test]
fn breaker_opens_after_three_failures_and_recovers_after_cooldown() {
    let config = BreakerConfig::default();
    assert_eq!(config.failures, 3);
    assert_eq!(config.window, Duration::from_secs(60));
    assert_eq!(config.cooldown, Duration::from_secs(60));

    let mut breaker = Breaker::new(config);
    assert_eq!(breaker.state(), CircuitBreaker::Closed);
    assert!(breaker.permits(Duration::ZERO));

    breaker.record_failure(Duration::from_secs(1));
    breaker.record_failure(Duration::from_secs(2));
    assert_eq!(breaker.state(), CircuitBreaker::Closed);

    breaker.record_failure(Duration::from_secs(3));
    assert_eq!(
        breaker.state(),
        CircuitBreaker::Open(Duration::from_secs(63))
    );
    assert!(!breaker.permits(Duration::from_secs(62)));

    assert!(breaker.permits(Duration::from_secs(63)));
    assert_eq!(breaker.state(), CircuitBreaker::HalfOpen);
    assert!(
        !breaker.permits(Duration::from_secs(63)),
        "half-open allows exactly one probe"
    );

    breaker.record_success(Duration::from_secs(64));
    assert_eq!(breaker.state(), CircuitBreaker::Closed);
}

#[test]
fn half_open_failure_reopens_the_breaker() {
    let mut breaker = Breaker::new(BreakerConfig::default());
    for second in 1..=3 {
        breaker.record_failure(Duration::from_secs(second));
    }
    assert!(breaker.permits(Duration::from_secs(63)));

    breaker.record_failure(Duration::from_secs(63));

    assert_eq!(
        breaker.state(),
        CircuitBreaker::Open(Duration::from_secs(123))
    );
    assert!(!breaker.permits(Duration::from_secs(100)));
}

#[test]
fn failures_outside_the_window_do_not_open_the_breaker() {
    let mut breaker = Breaker::new(BreakerConfig::default());

    breaker.record_failure(Duration::ZERO);
    breaker.record_failure(Duration::from_secs(61));
    breaker.record_failure(Duration::from_secs(122));

    assert_eq!(breaker.state(), CircuitBreaker::Closed);
    assert!(breaker.permits(Duration::from_secs(122)));
}

#[test]
fn switch_budget_allows_six_switches_per_hour() {
    let mut budget = SwitchBudget::new(6, Duration::from_secs(3_600));
    let one_hour = Duration::from_secs(3_600);

    for second in 0..6 {
        assert!(budget.record(Duration::from_secs(second)));
    }
    assert_eq!(budget.remaining(Duration::from_secs(10)), 0);
    assert!(!budget.allows(Duration::from_secs(10)));
    assert!(!budget.record(Duration::from_secs(10)));

    assert!(
        budget.allows(one_hour),
        "the first switch expires after one hour"
    );
}

#[test]
fn selection_policy_defaults_match_the_starting_hypothesis() {
    let policy = SelectionPolicy::default();

    assert_eq!(policy.min_dwell, Duration::from_secs(60));
    assert_eq!(policy.max_switches_per_domain_per_hour, 6);
    assert_eq!(policy.switch_window, Duration::from_secs(3_600));
    assert_eq!(policy.max_probes_per_domain_per_hour, 12);
    assert_eq!(policy.min_samples, MIN_SCORE_SAMPLES);
    assert!(policy.hysteresis > 0.0);
    assert_eq!(policy.breaker, BreakerConfig::default());
    assert_eq!(policy.breaker.probe_timeout, Duration::from_secs(10));
    assert_eq!(policy.global_breaker.failures, 12);
    assert_eq!(policy.pin_capacity, 4_096);
    assert_eq!(policy.pin_ttl, Duration::from_secs(120));
    assert_eq!(policy.domain_capacity, 4_096);
    assert_eq!(policy.domain_ttl, Duration::from_secs(3_600));
}

// ---------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------

#[test]
fn a_new_strategy_does_not_win_after_one_success() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(5), Duration::ZERO);
    }
    selector.record_success(&example, &candidates[1], millis(1), Duration::ZERO);

    assert_eq!(
        selector.decide(&flow(1), &example, &candidates, Duration::from_secs(120)),
        Decision::Probe(candidates[1].clone()),
        "one success earns a probe, not the current strategy"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[0])
    );
}
#[test]
fn switch_requires_an_advantage_above_hysteresis() {
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];

    let mut slightly_better = Selector::new(SelectionPolicy::default());
    slightly_better.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..20 {
        slightly_better.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
        slightly_better.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
    }
    assert_eq!(
        slightly_better.decide(&flow(2), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[0].clone()),
        "a marginal difference must not justify a switch"
    );

    let mut clearly_better = Selector::new(SelectionPolicy::default());
    clearly_better.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..20 {
        clearly_better.record_success(&example, &candidates[0], millis(10), Duration::ZERO);
        clearly_better.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
    }
    assert_eq!(
        clearly_better.decide(&flow(3), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[1].clone())
    );
}

#[test]
fn dwell_time_delays_the_switch() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(10), Duration::ZERO);
        selector.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
    }

    assert_eq!(
        selector.decide(&flow(4), &example, &candidates, Duration::from_secs(59)),
        Decision::Apply(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(5), &example, &candidates, Duration::from_secs(60)),
        Decision::Apply(candidates[1].clone())
    );
}

#[test]
fn switch_budget_blocks_another_switch() {
    let policy = SelectionPolicy {
        max_switches_per_domain_per_hour: 1,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [
        strategy("tcp_split"),
        strategy("fake_tls"),
        strategy("tls_record_split"),
    ];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(20), Duration::ZERO);
        selector.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
        selector.record_success(&example, &candidates[2], Duration::ZERO, Duration::ZERO);
    }

    assert_eq!(
        selector.decide(&flow(6), &example, &candidates, Duration::from_secs(61)),
        Decision::Apply(candidates[1].clone())
    );

    // Make the third strategy clearly better than the new current one.
    for _ in 0..10 {
        selector.record_success(
            &example,
            &candidates[1],
            millis(100),
            Duration::from_secs(70),
        );
    }
    for _ in 0..5 {
        selector.record_success(
            &example,
            &candidates[2],
            Duration::ZERO,
            Duration::from_secs(70),
        );
    }

    assert_eq!(
        selector.decide(&flow(7), &example, &candidates, Duration::from_secs(180)),
        Decision::Apply(candidates[1].clone()),
        "the hourly budget forbids the second switch"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .expect("domain state")
            .switch_budget()
            .remaining(Duration::from_secs(180)),
        0
    );
}

#[test]
fn set_policy_updates_existing_breakers_and_global_limits_in_place() {
    let example = domain("update-breakers.example");
    let candidates = [strategy("tcp_split")];
    let mut selector = Selector::new(SelectionPolicy::default());
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    selector.record_failure(&example, &candidates[0], millis(1), Duration::ZERO);
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .state(),
        CircuitBreaker::Closed,
        "the default threshold needs three failures"
    );

    selector.set_policy(SelectionPolicy {
        breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        global_breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    });

    selector.record_failure(&example, &candidates[0], millis(1), Duration::from_secs(1));

    assert!(
        matches!(
            selector
                .domain_state(&example)
                .unwrap()
                .breaker(&candidates[0])
                .unwrap()
                .state(),
            CircuitBreaker::Open(_)
        ),
        "the existing domain breaker must use the new threshold"
    );
    assert!(
        matches!(selector.global_breaker().state(), CircuitBreaker::Open(_)),
        "the global breaker must use the new threshold"
    );
}

#[test]
fn set_policy_updates_an_existing_domain_switch_budget_in_place() {
    let old = SelectionPolicy {
        max_switches_per_domain_per_hour: 1,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(old);
    let example = domain("update-budget.example");
    let candidates = [
        strategy("tcp_split"),
        strategy("fake_tls"),
        strategy("tls_record_split"),
    ];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(20), Duration::ZERO);
        selector.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
        selector.record_success(&example, &candidates[2], Duration::ZERO, Duration::ZERO);
    }
    assert_eq!(
        selector.decide(&flow(106), &example, &candidates, Duration::from_secs(61)),
        Decision::Apply(candidates[1].clone())
    );

    for _ in 0..10 {
        selector.record_success(
            &example,
            &candidates[1],
            millis(100),
            Duration::from_secs(70),
        );
    }
    for _ in 0..5 {
        selector.record_success(
            &example,
            &candidates[2],
            Duration::ZERO,
            Duration::from_secs(70),
        );
    }

    selector.set_policy(SelectionPolicy {
        max_switches_per_domain_per_hour: 2,
        ..old
    });
    let state = selector.domain_state(&example).expect("domain state");
    assert_eq!(state.switch_budget().max(), 2);
    assert_eq!(state.switch_budget().window(), old.switch_window);
    assert_eq!(
        state.switches(),
        1,
        "the recorded switch history is preserved"
    );

    assert_eq!(
        selector.decide(&flow(107), &example, &candidates, Duration::from_secs(180)),
        Decision::Apply(candidates[2].clone()),
        "the raised budget allows the second switch"
    );
}

#[test]
fn circuit_breaker_forces_direct_until_a_successful_probe() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .state(),
        CircuitBreaker::Open(Duration::from_secs(63))
    );
    assert_eq!(
        selector.decide(&flow(8), &example, &candidates, Duration::from_secs(10)),
        Decision::Quarantine(Duration::from_secs(53)),
        "a fully quarantined domain reports quarantine instead of plain Direct"
    );
    assert_eq!(
        selector.decide(&flow(9), &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone()),
        "the half-open recovery is an explicit probe"
    );
    selector.record_success(&example, &candidates[0], millis(5), Duration::from_secs(64));
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .state(),
        CircuitBreaker::Closed
    );
}
#[test]
fn failed_strategy_does_not_block_alternative_candidates() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 110..=112 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    let probe = flow(70);
    assert_eq!(
        selector.decide(&probe, &example, &candidates, Duration::from_secs(120)),
        Decision::Probe(candidates[1].clone()),
        "a failed strategy must not block an untested alternative"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[0]),
        "a probe does not switch current before sustained evidence"
    );
    selector.complete_handshake(&probe);

    for second in 0..MIN_SCORE_SAMPLES {
        selector.record_success(
            &example,
            &candidates[1],
            millis(1),
            Duration::from_secs(20 + second),
        );
    }
    assert_eq!(
        selector.decide(&flow(71), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[1].clone()),
        "a proven alternative can replace the failed strategy"
    );
}

#[test]
fn exploration_is_paced_once_per_domain_dwell() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [
        strategy("tcp_split"),
        strategy("fake_tls"),
        strategy("tls_split"),
    ];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }

    assert_eq!(
        selector.decide(&flow(88), &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[1].clone())
    );
    selector.record_success(&example, &candidates[1], millis(1), Duration::from_secs(60));
    assert_eq!(
        selector.decide(&flow(89), &example, &candidates, Duration::from_secs(61)),
        Decision::Apply(candidates[0].clone()),
        "a second untested candidate must wait for the next dwell window"
    );
}

#[test]
fn low_sample_candidate_is_probed_without_switching_current() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }

    assert_eq!(
        selector.decide(&flow(72), &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[1].clone()),
        "an unobserved candidate must get a real probe"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[0]),
        "exploration must not flip current prematurely"
    );
}

#[test]
fn per_flow_pin_holds_until_handshake_completion() {
    // The scenario reaches t=120 s; the pin must stay live for the whole
    // handshake, so the test opts out of the default 120 s read TTL.
    let mut selector = Selector::new(SelectionPolicy {
        pin_ttl: Duration::from_secs(3_600),
        ..SelectionPolicy::default()
    });
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    let pinned_flow = flow(10);
    assert_eq!(
        selector.decide(&pinned_flow, &example, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(10), Duration::ZERO);
        selector.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
    }

    assert_eq!(
        selector.decide(
            &pinned_flow,
            &example,
            &candidates,
            Duration::from_secs(120)
        ),
        Decision::Apply(candidates[0].clone()),
        "an active flow keeps its strategy while the handshake is incomplete"
    );
    assert_eq!(
        selector.decide(&flow(11), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[1].clone()),
        "a new flow may use the switched strategy"
    );

    selector.complete_handshake(&pinned_flow);
    assert!(selector.pinned_strategy(&pinned_flow).is_none());
    assert_eq!(
        selector.decide(
            &pinned_flow,
            &example,
            &candidates,
            Duration::from_secs(120)
        ),
        Decision::Apply(candidates[1].clone())
    );
}

#[test]
fn global_degradation_forces_every_domain_to_direct() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let candidates = [strategy("tcp_split")];
    let domains = [
        domain("a.example"),
        domain("b.example"),
        domain("c.example"),
        domain("d.example"),
    ];

    for example in &domains {
        selector.ensure_domain(example, &candidates, Duration::ZERO);
        for second in 0..3 {
            selector.record_failure(
                example,
                &candidates[0],
                millis(5),
                Duration::from_secs(100 + second),
            );
        }
    }

    assert_eq!(
        selector.global_breaker().state(),
        CircuitBreaker::Open(Duration::from_secs(162))
    );

    let healthy = domain("healthy.example");
    selector.ensure_domain(&healthy, &candidates, Duration::ZERO);
    assert_eq!(
        selector.decide(&flow(12), &healthy, &candidates, Duration::from_secs(103)),
        Decision::Direct,
        "a healthy domain still fails open when the global breaker is open"
    );
    for example in &domains {
        assert_eq!(
            selector.decide(&flow(13), example, &candidates, Duration::from_secs(103)),
            Decision::Direct
        );
    }
}
#[test]
fn diffuse_failures_open_global_breaker_after_twelve() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let candidates = [strategy("tcp_split")];
    let domains = [
        domain("a.example"),
        domain("b.example"),
        domain("c.example"),
        domain("d.example"),
    ];

    for (index, example) in domains.iter().enumerate() {
        selector.ensure_domain(example, &candidates, Duration::ZERO);
        for second in 0..3 {
            selector.record_failure(
                example,
                &candidates[0],
                millis(5),
                Duration::from_secs(100 + second),
            );
        }
        if index < 3 {
            assert_eq!(
                selector.global_breaker().state(),
                CircuitBreaker::Closed,
                "nine diffuse failures must not trip the global breaker"
            );
        }
    }

    assert_eq!(
        selector.global_breaker().state(),
        CircuitBreaker::Open(Duration::from_secs(162))
    );
    let healthy = domain("healthy.example");
    selector.ensure_domain(&healthy, &candidates, Duration::ZERO);
    assert_eq!(
        selector.decide(&flow(75), &healthy, &candidates, Duration::from_secs(103)),
        Decision::Direct
    );
}

#[test]
fn failed_probe_does_not_count_as_global_degradation() {
    let policy = SelectionPolicy {
        global_breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }

    let probe = flow(79);
    assert_eq!(
        selector.decide(&probe, &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[1].clone())
    );
    selector.record_failure_for_flow(
        &probe,
        &example,
        &candidates[1],
        millis(5),
        Duration::from_secs(61),
    );

    assert_eq!(selector.global_breaker().state(), CircuitBreaker::Closed);
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[1])
            .unwrap()
            .failures_in_window(Duration::from_secs(61)),
        1
    );
}

#[test]
fn global_success_resets_the_diffuse_failure_window() {
    let policy = SelectionPolicy {
        global_breaker: BreakerConfig {
            failures: 2,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let first = domain("a.example");
    let second = domain("b.example");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&first, &candidates, Duration::ZERO);
    selector.ensure_domain(&second, &candidates, Duration::ZERO);

    selector.record_failure(&first, &candidates[0], millis(5), Duration::ZERO);
    selector.record_success(&first, &candidates[0], millis(5), Duration::from_secs(1));
    selector.record_failure(&second, &candidates[0], millis(5), Duration::from_secs(2));

    assert_eq!(selector.global_breaker().state(), CircuitBreaker::Closed);
}

#[test]
fn recovery_does_not_switch_to_a_zero_success_candidate() {
    let policy = SelectionPolicy {
        breaker: BreakerConfig {
            failures: 10,
            ..BreakerConfig::default()
        },
        global_breaker: BreakerConfig {
            failures: 1_000,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 0..10 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }
    for second in 0..5 {
        selector.record_failure(
            &example,
            &candidates[1],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(80), &example, &candidates, Duration::from_secs(10)),
        Decision::Probe(candidates[1].clone()),
        "an eligible but never-successful fallback must remain a probe"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[0])
    );
}

#[test]
fn fallback_switch_requires_hysteresis_and_dwell() {
    let policy = SelectionPolicy {
        hysteresis: 10.0,
        min_dwell: Duration::from_secs(1_000),
        global_breaker: BreakerConfig {
            failures: 1_000,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..5 {
        selector.record_success(&example, &candidates[0], millis(20), Duration::ZERO);
        selector.record_success(&example, &candidates[1], millis(1), Duration::ZERO);
    }
    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(81), &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(82), &example, &candidates, Duration::from_secs(64)),
        Decision::Probe(candidates[1].clone()),
        "a fallback probe must not bypass hysteresis/dwell"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[0])
    );
}

#[test]
fn probes_do_not_consume_the_switch_budget() {
    let policy = SelectionPolicy {
        max_switches_per_domain_per_hour: 0,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }

    assert_eq!(
        selector.decide(&flow(86), &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[1].clone())
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .switch_budget()
            .remaining(Duration::from_secs(60)),
        0
    );
}

#[test]
fn recovery_promotes_a_proven_alternative_despite_stale_current_score() {
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }
    for _ in 0..5 {
        selector.record_success(&example, &candidates[1], millis(2), Duration::ZERO);
    }
    for second in 118..=120 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(87), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[1].clone()),
        "an unavailable current strategy must not keep a stale high-score baseline"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .state(),
        CircuitBreaker::Open(Duration::from_secs(180)),
        "recovery only takes the fast path while the current cooldown still blocks"
    );
}

#[test]
fn fallback_probe_is_single_flight() {
    let policy = SelectionPolicy {
        hysteresis: 10.0,
        min_dwell: Duration::from_secs(1_000),
        global_breaker: BreakerConfig {
            failures: 1_000,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..5 {
        selector.record_success(&example, &candidates[0], millis(20), Duration::ZERO);
        selector.record_success(&example, &candidates[1], millis(1), Duration::ZERO);
    }
    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(83), &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(84), &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[1].clone())
    );
    assert_eq!(
        selector.decide(&flow(85), &example, &candidates, Duration::from_secs(63)),
        Decision::Direct,
        "only one fallback probe may be in flight"
    );
}

#[test]
fn expired_global_probe_reopens_the_global_breaker() {
    let policy = SelectionPolicy {
        global_breaker: BreakerConfig {
            failures: 1,
            probe_timeout: Duration::from_secs(10),
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    selector.record_failure(&example, &candidates[0], millis(5), Duration::ZERO);

    assert_eq!(
        selector.decide(&flow(74), &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(75), &example, &candidates, Duration::from_secs(70)),
        Decision::Direct
    );
    assert_eq!(
        selector.global_breaker().state(),
        CircuitBreaker::Open(Duration::from_secs(130))
    );
}

#[test]
fn pin_capacity_is_bounded_and_expired_pins_are_replaced() {
    let policy = SelectionPolicy {
        pin_capacity: 1,
        pin_ttl: Duration::from_millis(1),
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    let first = flow(76);
    assert_eq!(
        selector.decide(&first, &example, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(77), &example, &candidates, Duration::ZERO),
        Decision::Direct,
        "a full live pin table must fail open"
    );
    assert!(selector.pinned_strategy(&flow(77)).is_none());

    assert_eq!(
        selector.decide(&flow(78), &example, &candidates, Duration::from_millis(2)),
        Decision::Apply(candidates[0].clone())
    );
    assert!(selector.pinned_strategy(&first).is_none());
    assert!(selector.pinned_strategy(&flow(78)).is_some());
}

#[test]
fn a_blocked_domain_does_not_consume_the_global_probe() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let candidates = [strategy("tcp_split")];
    let degraded = [
        domain("a.example"),
        domain("b.example"),
        domain("c.example"),
        domain("d.example"),
    ];

    for example in &degraded {
        selector.ensure_domain(example, &candidates, Duration::ZERO);
        for second in 0..3 {
            selector.record_failure(
                example,
                &candidates[0],
                millis(5),
                Duration::from_secs(100 + second),
            );
        }
    }

    let late = domain("late.example");
    selector.ensure_domain(&late, &candidates, Duration::ZERO);
    for second in 0..3 {
        selector.record_failure(
            &late,
            &candidates[0],
            millis(5),
            Duration::from_secs(110 + second),
        );
    }

    assert_eq!(
        selector.decide(&flow(20), &late, &candidates, Duration::from_secs(162)),
        Decision::Quarantine(Duration::from_secs(10)),
        "the late strategy is still inside its own cooldown"
    );

    let healthy = domain("healthy.example");
    selector.ensure_domain(&healthy, &candidates, Duration::ZERO);
    assert_eq!(
        selector.decide(&flow(21), &healthy, &candidates, Duration::from_secs(162)),
        Decision::Probe(candidates[0].clone()),
        "the global probe remains available for a healthy domain"
    );
    assert_eq!(selector.global_breaker().state(), CircuitBreaker::HalfOpen);

    selector.record_success(
        &healthy,
        &candidates[0],
        millis(5),
        Duration::from_secs(162),
    );
    assert_eq!(selector.global_breaker().state(), CircuitBreaker::Closed);
}
#[test]
fn half_open_probe_expires_without_an_outcome() {
    let mut breaker = Breaker::new(BreakerConfig::default());
    for second in 1..=3 {
        breaker.record_failure(Duration::from_secs(second));
    }

    assert!(breaker.permits(Duration::from_secs(63)));
    // The default probe deadline is 10 s after the probe starts.
    assert!(!breaker.permits(Duration::from_secs(72)));
    assert!(!breaker.ready(Duration::from_secs(73)));
    assert!(!breaker.permits(Duration::from_secs(73)));
    assert_eq!(
        breaker.state(),
        CircuitBreaker::Open(Duration::from_secs(133))
    );
}

#[test]
fn probe_timeout_is_configurable_and_expiry_reopens_the_breaker() {
    let config = BreakerConfig {
        probe_timeout: Duration::from_millis(5),
        ..BreakerConfig::default()
    };
    let mut breaker = Breaker::new(config);
    for second in 1..=3 {
        breaker.record_failure(Duration::from_secs(second));
    }

    assert!(breaker.permits(Duration::from_secs(63)));
    assert!(!breaker.ready(Duration::from_millis(63_005)));
    assert!(!breaker.permits(Duration::from_millis(63_005)));
    assert_eq!(
        breaker.state(),
        CircuitBreaker::Open(Duration::from_millis(123_005))
    );
}

#[test]
fn expired_probe_reopens_instead_of_retrying() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(30), &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(31), &example, &candidates, Duration::from_secs(64)),
        Decision::Direct,
        "the probe is still in flight"
    );
    assert_eq!(
        selector.decide(&flow(31), &example, &candidates, Duration::from_secs(73)),
        Decision::Quarantine(Duration::from_secs(60)),
        "an expired probe reopens the strategy instead of retrying"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .state(),
        CircuitBreaker::Open(Duration::from_secs(133))
    );
}
#[test]
fn a_pinned_flow_does_not_consume_the_domain_probe() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    let pinned = flow(32);
    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::from_secs(63)),
        Decision::Apply(candidates[0].clone()),
        "a pinned retransmission keeps its strategy"
    );
    assert_eq!(
        selector.decide(&flow(33), &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone()),
        "the strategy probe is still available for a new flow"
    );
    assert_eq!(
        selector.decide(&flow(34), &example, &candidates, Duration::from_secs(63)),
        Decision::Direct,
        "the new flow consumed the probe"
    );
}
#[test]
fn a_pinned_flow_survives_a_half_open_probe_in_flight() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    let pinned = flow(35);
    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(36), &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone()),
        "a new flow starts the half-open probe"
    );
    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::from_secs(63)),
        Decision::Apply(candidates[0].clone()),
        "the pinned flow must not become Direct during HalfOpen"
    );
    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::from_secs(64)),
        Decision::Apply(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(37), &example, &candidates, Duration::from_secs(64)),
        Decision::Direct,
        "the pinned flow did not consume another probe"
    );
}
#[test]
fn a_pinned_flow_does_not_consume_the_global_probe() {
    // The global cooldown ends at t=162 s, past the default pin TTL: the pin
    // must stay live for the scenario, so this test uses a longer TTL.
    let mut selector = Selector::new(SelectionPolicy {
        pin_ttl: Duration::from_secs(3_600),
        ..SelectionPolicy::default()
    });
    let candidates = [strategy("tcp_split")];
    let healthy = domain("healthy.example");
    let pinned = flow(38);

    selector.ensure_domain(&healthy, &candidates, Duration::ZERO);
    assert_eq!(
        selector.decide(&pinned, &healthy, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );

    for example in [
        domain("a.example"),
        domain("b.example"),
        domain("c.example"),
        domain("d.example"),
    ] {
        selector.ensure_domain(&example, &candidates, Duration::ZERO);
        for second in 0..3 {
            selector.record_failure(
                &example,
                &candidates[0],
                millis(5),
                Duration::from_secs(100 + second),
            );
        }
    }
    assert_eq!(
        selector.global_breaker().state(),
        CircuitBreaker::Open(Duration::from_secs(162))
    );

    assert_eq!(
        selector.decide(&pinned, &healthy, &candidates, Duration::from_secs(162)),
        Decision::Apply(candidates[0].clone()),
        "the pinned flow keeps working once the global cooldown expires"
    );
    assert_eq!(
        selector.decide(&flow(39), &healthy, &candidates, Duration::from_secs(162)),
        Decision::Probe(candidates[0].clone()),
        "the global probe is still available to a new flow"
    );
    assert_eq!(selector.global_breaker().state(), CircuitBreaker::HalfOpen);
    assert_eq!(
        selector.decide(&flow(40), &healthy, &candidates, Duration::from_secs(163)),
        Decision::Direct
    );
    assert_eq!(
        selector.decide(&pinned, &healthy, &candidates, Duration::from_secs(163)),
        Decision::Apply(candidates[0].clone()),
        "the pinned flow must not become Direct while the global probe is in flight"
    );
}
#[test]
fn a_pin_survives_candidate_replacement_until_handshake_completion() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    let pinned = flow(41);
    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );

    // A live policy swap changes the candidates, but an active flow keeps its
    // pin until handshake completion: new flows use the new set, the pinned
    // flow finishes the strategy it already started.
    let replacement = [strategy("fake_tls")];
    assert_eq!(
        selector.decide(&pinned, &example, &replacement, Duration::from_secs(1)),
        Decision::Apply(candidates[0].clone()),
        "a pinned flow keeps its strategy across a candidate replacement"
    );
    assert_eq!(selector.pinned_strategy(&pinned), Some(&candidates[0]));

    selector.complete_handshake(&pinned);
    assert_eq!(selector.pinned_strategy(&pinned), None);
    assert_eq!(
        selector.decide(&pinned, &example, &replacement, Duration::from_secs(2)),
        Decision::Apply(candidates[1].clone()),
        "the next decision after release uses the current candidates"
    );
}

#[test]
fn empty_candidates_do_not_create_domain_state() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let unknown = domain("unknown.example");

    assert_eq!(
        selector.decide(&flow(14), &unknown, &[], Duration::ZERO),
        Decision::Direct
    );
    assert!(
        selector.domain_state(&unknown).is_none(),
        "a Direct decision with no candidates must not allocate domain state"
    );
}

// ---------------------------------------------------------------------------
// Third-review regressions
// ---------------------------------------------------------------------------

#[test]
fn global_half_open_probe_does_not_reserve_domain_probes() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let candidates = [strategy("tcp_split")];
    let domains = [
        domain("a.example"),
        domain("b.example"),
        domain("c.example"),
        domain("d.example"),
    ];

    for example in &domains {
        selector.ensure_domain(example, &candidates, Duration::ZERO);
        for second in 0..3 {
            selector.record_failure(
                example,
                &candidates[0],
                millis(5),
                Duration::from_secs(100 + second),
            );
        }
    }
    assert_eq!(
        selector.global_breaker().state(),
        CircuitBreaker::Open(Duration::from_secs(162))
    );

    // The global cooldown expires: exactly one domain may take the global probe.
    assert_eq!(
        selector.decide(
            &flow(90),
            &domains[0],
            &candidates,
            Duration::from_secs(162)
        ),
        Decision::Probe(candidates[0].clone())
    );
    for (index, example) in domains.iter().enumerate().skip(1) {
        assert_eq!(
            selector.decide(
                &flow(91 + index as u16),
                example,
                &candidates,
                Duration::from_secs(162)
            ),
            Decision::Direct,
            "{example} must not reserve a domain probe while the global probe is in flight"
        );
    }

    // The global probe expires without an outcome; the global breaker reopens.
    assert_eq!(
        selector.decide(
            &flow(95),
            &domains[1],
            &candidates,
            Duration::from_secs(172)
        ),
        Decision::Direct
    );
    assert_eq!(
        selector.global_breaker().state(),
        CircuitBreaker::Open(Duration::from_secs(232))
    );

    // After the next cooldown the untouched domain gets a clean probe. A
    // phantom reservation must not have reopened its breaker with a failure
    // that no flow ever produced.
    assert_eq!(
        selector.decide(
            &flow(96),
            &domains[1],
            &candidates,
            Duration::from_secs(232)
        ),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector
            .domain_state(&domains[1])
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .state(),
        CircuitBreaker::HalfOpen
    );
}

#[test]
fn fresh_failures_outweigh_a_long_success_history() {
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        breaker: BreakerConfig {
            failures: 100,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..100 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }
    for second in 100..103 {
        // Fast RST-like failures: latency must not be what makes the history
        // look stale, only the raw success count.
        selector.record_failure(
            &example,
            &candidates[0],
            millis(1),
            Duration::from_secs(second),
        );
    }
    for second in 110..120 {
        selector.record_success(
            &example,
            &candidates[1],
            millis(1),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(97), &example, &candidates, Duration::from_secs(200)),
        Decision::Apply(candidates[1].clone()),
        "recent failures must outweigh a stale lifetime success count"
    );
}

#[test]
fn half_open_current_does_not_bypass_the_normal_comparison() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }
    for _ in 0..10 {
        selector.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
    }
    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    // The cooldown has elapsed, so the current strategy is HalfOpen rather than
    // blocked. A candidate above the bare hysteresis threshold must not skip
    // the half-open probe of the current strategy.
    assert_eq!(
        selector.decide(&flow(98), &example, &candidates, Duration::from_secs(64)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[0])
    );
}

#[test]
fn failed_global_probe_reopens_the_global_breaker() {
    let policy = SelectionPolicy {
        global_breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    selector.record_failure(&example, &candidates[0], millis(5), Duration::ZERO);
    assert_eq!(
        selector.global_breaker().state(),
        CircuitBreaker::Open(Duration::from_secs(60))
    );

    let probe = flow(99);
    assert_eq!(
        selector.decide(&probe, &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[0].clone())
    );
    selector.record_failure_for_flow(
        &probe,
        &example,
        &candidates[0],
        millis(5),
        Duration::from_secs(61),
    );

    assert_eq!(
        selector.global_breaker().state(),
        CircuitBreaker::Open(Duration::from_secs(121)),
        "a failed half-open probe is real global degradation"
    );
}

#[test]
fn last_change_tracks_only_real_transitions() {
    let mut breaker = Breaker::new(BreakerConfig::default());
    assert_eq!(breaker.last_change(), Duration::ZERO);

    breaker.record_success(Duration::from_secs(5));
    assert_eq!(
        breaker.last_change(),
        Duration::ZERO,
        "a success on a closed breaker is not a transition"
    );

    for second in 1..=3 {
        breaker.record_failure(Duration::from_secs(second));
    }
    assert_eq!(breaker.last_change(), Duration::from_secs(3));

    breaker.record_failure(Duration::from_secs(4));
    assert_eq!(
        breaker.last_change(),
        Duration::from_secs(3),
        "an ignored failure while open is not a transition"
    );

    assert!(breaker.permits(Duration::from_secs(63)));
    assert_eq!(breaker.last_change(), Duration::from_secs(63));

    breaker.record_success(Duration::from_secs(64));
    assert_eq!(breaker.last_change(), Duration::from_secs(64));

    breaker.record_success(Duration::from_secs(70));
    assert_eq!(
        breaker.last_change(),
        Duration::from_secs(64),
        "repeated successes on a closed breaker keep the transition time"
    );
}

#[test]
fn domain_state_is_bounded_by_capacity_and_ttl() {
    let capacity_policy = SelectionPolicy {
        domain_capacity: 2,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(capacity_policy);
    let candidates = [strategy("tcp_split")];
    let first = domain("first.example");
    let second = domain("second.example");
    let third = domain("third.example");
    selector.ensure_domain(&first, &candidates, Duration::ZERO);
    selector.ensure_domain(&second, &candidates, Duration::from_secs(1));
    selector.ensure_domain(&third, &candidates, Duration::from_secs(2));

    assert!(
        selector.domain_state(&first).is_none(),
        "the least recently used domain is evicted at capacity"
    );
    assert!(selector.domain_state(&second).is_some());
    assert!(selector.domain_state(&third).is_some());

    let ttl_policy = SelectionPolicy {
        domain_ttl: Duration::from_secs(10),
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(ttl_policy);
    let stale = domain("stale.example");
    let fresh = domain("fresh.example");
    selector.ensure_domain(&stale, &candidates, Duration::ZERO);
    selector.ensure_domain(&fresh, &candidates, Duration::from_secs(20));

    assert!(
        selector.domain_state(&stale).is_none(),
        "an idle domain past the TTL is evicted"
    );
    assert!(selector.domain_state(&fresh).is_some());
}

#[test]
fn expired_pins_are_not_used_on_read() {
    let policy = SelectionPolicy {
        pin_ttl: Duration::from_secs(10),
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    let pinned = flow(15);
    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(16), &example, &candidates, Duration::from_secs(9)),
        Decision::Apply(candidates[0].clone())
    );
    assert!(
        selector.pinned_strategy(&pinned).is_some(),
        "the pin is still live nine seconds after it was created"
    );
    assert_eq!(
        selector.decide(&flow(17), &example, &candidates, Duration::from_secs(12)),
        Decision::Apply(candidates[0].clone())
    );
    assert!(
        selector.pinned_strategy(&pinned).is_none(),
        "a pin past its TTL must read as absent, not only be pruned at capacity"
    );
}

#[test]
fn hysteresis_default_is_exact_and_the_boundary_is_strict() {
    assert_eq!(DEFAULT_HYSTERESIS, 0.05);
    assert_eq!(SelectionPolicy::default().hysteresis, 0.05);

    let policy = SelectionPolicy {
        hysteresis: 0.0,
        min_dwell: Duration::ZERO,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
        selector.record_success(&example, &candidates[1], millis(1), Duration::ZERO);
    }

    assert_eq!(
        selector.decide(&flow(17), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[0].clone()),
        "equal scores must not cross even a zero hysteresis threshold"
    );
}

#[test]
fn complete_handshake_releases_a_live_domain_probe_without_a_failure() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    let probe = flow(18);
    assert_eq!(
        selector.decide(&probe, &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone())
    );
    assert!(selector.complete_handshake(&probe));

    // The probe deadline was 73 s. Releasing the pin must not turn the live
    // probe into a timeout failure once that deadline passes.
    assert_eq!(
        selector.decide(&flow(19), &example, &candidates, Duration::from_secs(80)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .state(),
        CircuitBreaker::HalfOpen
    );
}

#[test]
fn complete_handshake_releases_the_global_probe_too() {
    let policy = SelectionPolicy {
        global_breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    selector.record_failure(&example, &candidates[0], millis(5), Duration::ZERO);

    let probe = flow(21);
    assert_eq!(
        selector.decide(&probe, &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(selector.global_breaker().state(), CircuitBreaker::HalfOpen);
    assert!(selector.complete_handshake(&probe));

    assert_eq!(
        selector.decide(&flow(22), &example, &candidates, Duration::from_secs(80)),
        Decision::Probe(candidates[0].clone()),
        "the global probe stays available after an outcome-less completion"
    );
    assert_eq!(selector.global_breaker().state(), CircuitBreaker::HalfOpen);
}

// ---------------------------------------------------------------------------
// Stale probe ownership (re-review N1)
// ---------------------------------------------------------------------------

#[test]
fn stale_domain_probe_pin_does_not_release_a_newer_probe() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    let stale = flow(200);
    assert_eq!(
        selector.decide(&stale, &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone()),
        "the first probe is issued at the cooldown boundary"
    );
    assert_eq!(
        selector.decide(&flow(201), &example, &candidates, Duration::from_secs(80)),
        Decision::Quarantine(Duration::from_secs(60)),
        "the unanswered probe times out and reopens the strategy"
    );

    let live = flow(202);
    assert_eq!(
        selector.decide(&live, &example, &candidates, Duration::from_secs(140)),
        Decision::Probe(candidates[0].clone()),
        "after the next cooldown a fresh probe is issued"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .probe_deadline(),
        Some(Duration::from_secs(150))
    );

    assert!(selector.complete_handshake(&stale));
    assert_eq!(
        selector.decide(&flow(203), &example, &candidates, Duration::from_secs(141)),
        Decision::Direct,
        "a stale pin must not free a newer probe token"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[0])
            .unwrap()
            .probe_deadline(),
        Some(Duration::from_secs(150))
    );
}

#[test]
fn stale_global_probe_pin_does_not_release_a_newer_global_probe() {
    let policy = SelectionPolicy {
        global_breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    selector.record_failure(&example, &candidates[0], millis(5), Duration::ZERO);

    let stale = flow(210);
    assert_eq!(
        selector.decide(&stale, &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(211), &example, &candidates, Duration::from_secs(71)),
        Decision::Direct,
        "the unanswered global probe times out"
    );

    let live = flow(212);
    assert_eq!(
        selector.decide(&live, &example, &candidates, Duration::from_secs(131)),
        Decision::Probe(candidates[0].clone())
    );
    assert_eq!(
        selector.global_breaker().probe_deadline(),
        Some(Duration::from_secs(141))
    );

    assert!(selector.complete_handshake(&stale));
    assert_eq!(
        selector.decide(&flow(213), &example, &candidates, Duration::from_secs(132)),
        Decision::Direct,
        "a stale pin must not free a newer global probe token"
    );
    assert_eq!(
        selector.global_breaker().probe_deadline(),
        Some(Duration::from_secs(141))
    );
}

// ---------------------------------------------------------------------------
// Domain half-open probe acquisition (re-review N2)
// ---------------------------------------------------------------------------

#[test]
fn half_open_probe_is_single_flight_across_prepare_and_switch() {
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
        selector.record_success(&example, &candidates[1], millis(1), Duration::ZERO);
    }
    for second in 87..=89 {
        selector.record_failure(
            &example,
            &candidates[1],
            millis(5),
            Duration::from_secs(second),
        );
    }
    for second in 108..=110 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    let current_probe = flow(220);
    assert_eq!(
        selector.decide(
            &current_probe,
            &example,
            &candidates,
            Duration::from_secs(170)
        ),
        Decision::Probe(candidates[0].clone()),
        "the current strategy takes its half-open probe"
    );

    let fallback = flow(221);
    assert_eq!(
        selector.decide(&fallback, &example, &candidates, Duration::from_secs(170)),
        Decision::Probe(candidates[1].clone()),
        "the fallback probe is the only alternative while the current one is in flight"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .unwrap()
            .breaker(&candidates[1])
            .unwrap()
            .probe_deadline(),
        Some(Duration::from_secs(180)),
        "prepare_probe must consume the strategy breaker token"
    );

    selector.record_failure(
        &example,
        &candidates[0],
        millis(5),
        Duration::from_secs(170),
    );
    assert_eq!(
        selector.decide(&flow(222), &example, &candidates, Duration::from_secs(170)),
        Decision::Direct,
        "a strategy with a live probe token must not be probed twice"
    );
}

// ---------------------------------------------------------------------------
// Domain lifetime and pinned flows (re-review N3)
// ---------------------------------------------------------------------------

#[test]
fn pinned_domain_activity_keeps_it_alive_past_ttl() {
    let policy = SelectionPolicy {
        domain_ttl: Duration::from_secs(10),
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    let pinned = flow(230);
    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&pinned, &example, &candidates, Duration::from_secs(6)),
        Decision::Apply(candidates[0].clone())
    );

    let fresh = domain("fresh.example");
    selector.ensure_domain(&fresh, &candidates, Duration::from_secs(12));

    assert!(
        selector.domain_state(&example).is_some(),
        "a pinned flow's decisions refresh the domain TTL"
    );
    assert!(selector.domain_state(&fresh).is_some());
}

#[test]
fn domain_eviction_releases_its_pins() {
    let policy = SelectionPolicy {
        domain_capacity: 1,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let candidates = [strategy("tcp_split")];
    let first = domain("first.example");
    let second = domain("second.example");
    selector.ensure_domain(&first, &candidates, Duration::ZERO);

    let pinned = flow(231);
    assert_eq!(
        selector.decide(&pinned, &first, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );
    assert!(selector.pinned_strategy(&pinned).is_some());

    selector.ensure_domain(&second, &candidates, Duration::from_secs(1));

    assert!(selector.domain_state(&first).is_none());
    assert!(
        selector.pinned_strategy(&pinned).is_none(),
        "evicting a domain must release its pins"
    );
}

// ---------------------------------------------------------------------------
// Feedback without a domain (re-review N4)
// ---------------------------------------------------------------------------

#[test]
fn feedback_for_an_unknown_domain_does_not_create_state() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let unknown = domain("unknown.example");
    let candidate = strategy("tcp_split");

    selector.record_success(&unknown, &candidate, millis(1), Duration::ZERO);
    selector.record_failure(&unknown, &candidate, millis(1), Duration::from_secs(1));
    assert!(selector.domain_state(&unknown).is_none());

    let empty = domain("empty.example");
    selector.ensure_domain(&empty, &[], Duration::ZERO);
    selector.record_success(&empty, &candidate, millis(1), Duration::ZERO);
    assert!(
        selector
            .domain_state(&empty)
            .unwrap()
            .score(&candidate)
            .is_none(),
        "feedback must not invent a candidate for an empty domain"
    );
}

// ---------------------------------------------------------------------------
// Recency boundary and stale candidate evidence (re-review N5, N6)
// ---------------------------------------------------------------------------

#[test]
fn recency_boundary_two_failures_stay_three_switch() {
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
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..100 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }
    for _ in 0..5 {
        selector.record_success(&example, &candidates[1], millis(1), Duration::ZERO);
    }
    for second in 100..=101 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(1),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(240), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[0].clone()),
        "two fresh failures must not demote a long stable history"
    );

    selector.record_failure(
        &example,
        &candidates[0],
        millis(1),
        Duration::from_secs(102),
    );
    assert_eq!(
        selector.decide(&flow(241), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[1].clone()),
        "a third fresh failure tips the balance"
    );
}

#[test]
fn stale_candidate_score_is_reverified_by_probe() {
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
    let stale_after = policy.domain_ttl;
    let mut selector = Selector::new(policy);
    let example = domain("example.com");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..100 {
        selector.record_success(&example, &candidates[0], millis(1), Duration::ZERO);
    }
    for _ in 0..5 {
        selector.record_success(&example, &candidates[1], millis(1), Duration::ZERO);
    }

    let late = stale_after + Duration::from_secs(1);
    for second in 0..3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(1),
            late + Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(
            &flow(250),
            &example,
            &candidates,
            late + Duration::from_secs(5)
        ),
        Decision::Probe(candidates[1].clone()),
        "stale evidence must be re-probed instead of promoted"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[0])
    );
}

// ---------------------------------------------------------------------------
// Probe budget, timeout and quarantine
// ---------------------------------------------------------------------------

#[test]
fn probe_budget_bounds_candidate_experiments() {
    let policy = SelectionPolicy {
        max_probes_per_domain_per_hour: 2,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("probe-budget.example");
    let candidates = [
        strategy("tcp_split"),
        strategy("fake_tls"),
        strategy("tls_record_split"),
    ];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    // A opens its breaker at t=3; B becomes the only untested alternative.
    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    let first = flow(401);
    assert_eq!(
        selector.decide(&first, &example, &candidates, Duration::from_secs(3)),
        Decision::Probe(candidates[1].clone())
    );
    selector.record_success(&example, &candidates[1], millis(1), Duration::from_secs(3));
    selector.complete_handshake(&first);

    let second = flow(402);
    assert_eq!(
        selector.decide(&second, &example, &candidates, Duration::from_secs(4)),
        Decision::Probe(candidates[1].clone())
    );
    selector.record_success(&example, &candidates[1], millis(1), Duration::from_secs(4));
    selector.complete_handshake(&second);

    let third = flow(403);
    assert_eq!(
        selector.decide(&third, &example, &candidates, Duration::from_secs(5)),
        Decision::Direct,
        "an exhausted probe budget must never be bypassed by another experiment"
    );
    let state = selector.domain_state(&example).expect("domain state");
    assert_eq!(state.probe_attempts(Duration::from_secs(5)), 2);
    assert_eq!(state.probe_budget_remaining(Duration::from_secs(5)), 0);
    assert_eq!(
        state.current(),
        Some(&candidates[0]),
        "the initial strategy stays active while the budget blocks experiments"
    );
    assert_eq!(
        state.score(&candidates[2]).map(StrategyScore::attempts),
        Some(0),
        "no probe of the third candidate"
    );
}

#[test]
fn probe_timeout_expiry_consumes_exactly_one_attempt() {
    let policy = SelectionPolicy {
        max_probes_per_domain_per_hour: 1,
        breaker: BreakerConfig {
            probe_timeout: Duration::from_secs(1),
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("probe-timeout.example");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(411), &example, &candidates, Duration::from_secs(3)),
        Decision::Probe(candidates[1].clone())
    );

    // The probe deadline was 4 s. At t=4 expiry records the single breaker
    // verdict, but it must not charge a second probe attempt.
    assert_eq!(
        selector.decide(&flow(412), &example, &candidates, Duration::from_secs(4)),
        Decision::Direct
    );
    let state = selector.domain_state(&example).expect("domain state");
    assert_eq!(state.probe_attempts(Duration::from_secs(4)), 1);
    assert_eq!(state.probe_budget_remaining(Duration::from_secs(4)), 0);
    assert_eq!(state.last_probe_outcome(), ProbeOutcome::Timeout);
    assert_eq!(
        state
            .breaker(&candidates[1])
            .expect("candidate breaker")
            .failures_in_window(Duration::from_secs(4)),
        1,
        "expiry must produce exactly one breaker failure"
    );
}

#[test]
fn expired_half_open_probe_reopens_the_breaker_without_recharging_budget() {
    let policy = SelectionPolicy {
        min_dwell: Duration::from_secs(5),
        max_probes_per_domain_per_hour: 3,
        breaker: BreakerConfig {
            cooldown: Duration::from_secs(10),
            probe_timeout: Duration::from_secs(1),
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("half-open-expiry.example");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    // B opens at t=3 and its cooldown ends at t=13.
    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[1],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(421), &example, &candidates, Duration::from_secs(14)),
        Decision::Probe(candidates[1].clone()),
        "a cooled-down strategy is re-verified by one probe"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .expect("domain state")
            .probe_attempts(Duration::from_secs(14)),
        1
    );

    // At t=16 exploration is still paced by min_dwell, so the decision reaches
    // the score comparison, which expires the probe and reopens the breaker.
    assert_eq!(
        selector.decide(&flow(422), &example, &candidates, Duration::from_secs(16)),
        Decision::Apply(candidates[0].clone())
    );
    let state = selector.domain_state(&example).expect("domain state");
    assert_eq!(
        state
            .breaker(&candidates[1])
            .expect("candidate breaker")
            .state(),
        CircuitBreaker::Open(Duration::from_secs(26))
    );
    assert_eq!(state.probe_attempts(Duration::from_secs(16)), 1);
    assert_eq!(state.last_probe_outcome(), ProbeOutcome::Timeout);
}

#[test]
fn all_quarantined_candidates_return_an_explicit_quarantine() {
    let mut selector = Selector::new(SelectionPolicy::default());
    let example = domain("quarantine.example");
    let candidates = [strategy("tcp_split")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(&flow(431), &example, &candidates, Duration::from_secs(10)),
        Decision::Quarantine(Duration::from_secs(53)),
        "a fully quarantined domain is distinguishable from ordinary Direct"
    );
    let status = selector.selection_status(false);
    let selection = status
        .domains
        .iter()
        .find(|entry| entry.domain == example)
        .expect("domain in selection status");
    assert_eq!(
        selection.quarantined,
        vec![(candidates[0].clone(), Duration::from_secs(53))]
    );
    assert_eq!(selection.probe_attempts, 0);
    assert_eq!(selection.probe_budget_remaining, 12);
    assert_eq!(selection.last_probe_outcome, ProbeOutcome::None);

    // The breaker remains the only unblocking state: once its cooldown passes,
    // the quarantine view is empty because the same breaker is half-open.
    assert_eq!(
        selector.decide(&flow(432), &example, &candidates, Duration::from_secs(63)),
        Decision::Probe(candidates[0].clone())
    );
    let status = selector.selection_status(false);
    assert!(status.domains[0].quarantined.is_empty());
}

#[test]
fn config_apply_keeps_recorded_probe_attempts() {
    let policy = SelectionPolicy {
        max_probes_per_domain_per_hour: 2,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let example = domain("probe-budget-config.example");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for second in 1..=3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(5),
            Duration::from_secs(second),
        );
    }
    for second in 3..=4 {
        let probe = flow(440 + second as u16);
        assert_eq!(
            selector.decide(&probe, &example, &candidates, Duration::from_secs(second)),
            Decision::Probe(candidates[1].clone())
        );
        selector.record_success(
            &example,
            &candidates[1],
            millis(1),
            Duration::from_secs(second),
        );
        selector.complete_handshake(&probe);
    }

    selector.set_policy(SelectionPolicy {
        max_probes_per_domain_per_hour: 5,
        ..SelectionPolicy::default()
    });
    let state = selector.domain_state(&example).expect("domain state");
    assert_eq!(
        state.probe_attempts(Duration::from_secs(4)),
        2,
        "config apply must not erase recorded attempts"
    );
    assert_eq!(state.probe_budget_remaining(Duration::from_secs(4)), 3);

    assert_eq!(
        selector.decide(&flow(445), &example, &candidates, Duration::from_secs(5)),
        Decision::Probe(candidates[1].clone()),
        "the raised limit allows the next experiment"
    );
}

// ---------------------------------------------------------------------------
// Typed switch metrics
// ---------------------------------------------------------------------------

// R3: селектор держит порт без Send/Sync, поэтому Rc-based FakeMetrics
// заворачивается в Arc намеренно; production LocalMetrics потокобезопасен.
#[allow(clippy::arc_with_non_send_sync)]
fn metrics_handle(metrics: &FakeMetrics) -> Arc<dyn MetricsDebug> {
    Arc::new(metrics.clone())
}

fn selector_with_metrics(metrics: &FakeMetrics) -> Selector {
    Selector::with_metrics(SelectionPolicy::default(), metrics_handle(metrics))
}

#[test]
fn a_real_switch_counts_exactly_one_strategy_switch() {
    let metrics = FakeMetrics::new();
    let mut selector = selector_with_metrics(&metrics);
    let example = domain("switch-metric.example");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(10), Duration::ZERO);
        selector.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
    }

    assert_eq!(
        metrics.counter(STRATEGY_SWITCH_METRIC),
        0,
        "choosing the initial strategy is not a switch"
    );
    assert_eq!(
        selector.decide(&flow(301), &example, &candidates, Duration::from_secs(120)),
        Decision::Apply(candidates[1].clone())
    );
    assert_eq!(metrics.counter(STRATEGY_SWITCH_METRIC), 1);

    assert_eq!(
        selector.decide(&flow(302), &example, &candidates, Duration::from_secs(121)),
        Decision::Apply(candidates[1].clone())
    );
    assert_eq!(
        metrics.counter(STRATEGY_SWITCH_METRIC),
        1,
        "repeating the current strategy must not count again"
    );
}

#[test]
fn probes_and_direct_decisions_do_not_count_as_switches() {
    let metrics = FakeMetrics::new();
    let mut selector = selector_with_metrics(&metrics);
    let example = domain("probe-metric.example");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];

    assert_eq!(
        selector.decide(&flow(311), &example, &[], Duration::ZERO),
        Decision::Direct
    );
    assert!(
        selector.domain_state(&example).is_none(),
        "an empty candidate list must not create domain state"
    );
    assert_eq!(metrics.counter(STRATEGY_SWITCH_METRIC), 0);

    assert_eq!(
        selector.decide(&flow(312), &example, &candidates, Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(313), &example, &candidates, Duration::from_secs(60)),
        Decision::Probe(candidates[1].clone())
    );
    assert_eq!(metrics.counter(STRATEGY_SWITCH_METRIC), 0);
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[0]),
        "a probe keeps the current strategy"
    );
}

#[test]
fn replacing_candidates_is_not_a_switch() {
    let metrics = FakeMetrics::new();
    let mut selector = selector_with_metrics(&metrics);
    let example = domain("replace-metric.example");
    let first = [strategy("tcp_split")];
    let replacement = [strategy("fake_tls")];

    assert_eq!(
        selector.decide(&flow(321), &example, &first, Duration::ZERO),
        Decision::Apply(first[0].clone())
    );
    assert_eq!(
        selector.decide(&flow(322), &example, &replacement, Duration::ZERO),
        Decision::Apply(replacement[0].clone())
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&replacement[0])
    );
    assert_eq!(
        metrics.counter(STRATEGY_SWITCH_METRIC),
        0,
        "ensure_candidates repairs the current strategy without spending the switch metric"
    );
}

#[test]
fn a_half_open_transition_that_changes_current_counts_once() {
    let metrics = FakeMetrics::new();
    let mut selector = selector_with_metrics(&metrics);
    let example = domain("half-open-switch.example");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    // Candidate B builds a strong history, then opens its own breaker at t=0.
    for _ in 0..20 {
        selector.record_success(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
    }
    for _ in 0..3 {
        selector.record_failure(&example, &candidates[1], Duration::ZERO, Duration::ZERO);
    }

    // Current A earns a poor latency record and then blocks at t=70, while B's
    // breaker has already passed its cooldown and is half-open again.
    let late = Duration::from_secs(70);
    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(20), late);
    }
    for second in 0..3 {
        selector.record_failure(
            &example,
            &candidates[0],
            millis(20),
            late + Duration::from_secs(second),
        );
    }

    assert_eq!(
        selector.decide(
            &flow(331),
            &example,
            &candidates,
            late + Duration::from_secs(30)
        ),
        Decision::Probe(candidates[1].clone()),
        "a half-open candidate is promoted through a probe"
    );
    assert_eq!(
        selector
            .domain_state(&example)
            .and_then(DomainState::current),
        Some(&candidates[1]),
        "the half-open transition changed the current strategy"
    );
    assert_eq!(
        metrics.counter(STRATEGY_SWITCH_METRIC),
        1,
        "a half-open transition that changes current is a switch"
    );
}

#[test]
fn selector_controller_emits_switch_metric_through_decide_with_now() {
    let metrics = FakeMetrics::new();
    let example = domain("controller-metric.example");
    let candidates = vec![strategy("tcp_split"), strategy("fake_tls")];
    let mut controller = SelectorController::with_metrics(
        SelectionPolicy::default(),
        BTreeMap::from([(example.clone(), candidates.clone())]),
        metrics_handle(&metrics),
    );
    controller.set_auto_switch(true);

    assert_eq!(
        controller.decide_at(&flow(341), Some(&example), Duration::ZERO),
        Decision::Apply(candidates[0].clone())
    );
    for _ in 0..20 {
        controller.record_success(
            &flow(341),
            &example,
            &candidates[0],
            millis(10),
            Duration::ZERO,
        );
        controller.record_success(
            &flow(341),
            &example,
            &candidates[1],
            Duration::ZERO,
            Duration::ZERO,
        );
    }

    assert_eq!(
        controller.decide_at(&flow(342), Some(&example), Duration::from_secs(120)),
        Decision::Apply(candidates[1].clone())
    );
    assert_eq!(metrics.counter(STRATEGY_SWITCH_METRIC), 1);
}

#[test]
fn selector_controller_applies_exact_then_longest_suffix() {
    let mut index = RuleIndex::default();
    index.insert_suffix(domain("example.com"), vec![strategy("suffix")], Vec::new());
    index.insert_suffix(domain("b.example.com"), vec![strategy("long")], Vec::new());
    let mut exact = BTreeMap::new();
    exact.insert(domain("a.example.com"), vec![strategy("exact")]);
    let mut controller = SelectorController::with_rules(
        SelectionPolicy::default(),
        RuleCandidates::new(exact, index),
    );

    assert_eq!(
        controller.decide_at(&flow(350), Some(&domain("a.example.com")), Duration::ZERO),
        Decision::Apply(strategy("exact")),
        "exact wins over a matching suffix"
    );
    assert_eq!(
        controller.decide_at(&flow(351), Some(&domain("a.b.example.com")), Duration::ZERO),
        Decision::Apply(strategy("long")),
        "the longest suffix wins"
    );
    assert_eq!(
        controller.decide_at(
            &flow(352),
            Some(&domain("other.example.com")),
            Duration::ZERO
        ),
        Decision::Apply(strategy("suffix"))
    );
    assert_eq!(
        controller.decide_at(&flow(353), Some(&domain("example.com")), Duration::ZERO),
        Decision::Direct,
        "a wildcard never matches its bare suffix"
    );
}

#[test]
fn selector_controller_decides_an_ipv4_flow_with_a_synthetic_key() {
    let mut index = RuleIndex::default();
    index.insert_ipv4(
        Ipv4Cidr::parse("203.0.113.0/24").expect("canonical CIDR"),
        vec![strategy("cidr")],
    );
    index.insert_ipv4(
        Ipv4Cidr::parse("203.0.113.7/32").expect("canonical CIDR"),
        vec![strategy("host")],
    );
    index.exclude_ipv4(Ipv4Cidr::parse("203.0.113.9/32").expect("canonical CIDR"));
    let controller = SelectorController::with_rules(
        SelectionPolicy::default(),
        RuleCandidates::new(BTreeMap::new(), index),
    );

    let first = controller
        .decide_ip(
            &flow(360),
            "203.0.113.7".parse().expect("IPv4"),
            Duration::ZERO,
        )
        .expect("the /32 rule matches");
    assert_eq!(
        first.key(),
        &RuleKey::Ipv4("203.0.113.7".parse().expect("IPv4"))
    );
    assert_eq!(first.key().display_domain().as_str(), "ip-203.0.113.7");
    assert_eq!(first.decision, Decision::Apply(strategy("host")));
    assert_eq!(
        controller
            .selection_status()
            .domains
            .iter()
            .map(|row| row.domain.as_str())
            .collect::<Vec<_>>(),
        vec!["ip-203.0.113.7"],
        "status reports the IPv4 rule key as an IP-rule key"
    );

    assert_eq!(
        controller
            .decide_ip(
                &flow(361),
                "203.0.113.8".parse().expect("IPv4"),
                Duration::ZERO
            )
            .map(|decision| decision.decision),
        Some(Decision::Apply(strategy("cidr"))),
        "a sibling address uses the wider prefix"
    );
    assert_eq!(
        controller.decide_ip(
            &flow(362),
            "203.0.113.9".parse().expect("IPv4"),
            Duration::ZERO
        ),
        None,
        "the exclude prefix wins over the allow"
    );
    assert_eq!(
        controller.decide_ip(
            &flow(363),
            "198.51.100.1".parse().expect("IPv4"),
            Duration::ZERO
        ),
        None
    );
}

#[test]
fn selector_controller_reconciles_state_created_by_a_suffix_rule() {
    let mut index = RuleIndex::default();
    index.insert_suffix(domain("example.com"), vec![strategy("suffix")], Vec::new());
    let mut controller = SelectorController::with_rules(
        SelectionPolicy::default(),
        RuleCandidates::new(BTreeMap::new(), index),
    );
    let subdomain = domain("a.example.com");
    assert_eq!(
        controller.decide_at(&flow(370), Some(&subdomain), Duration::ZERO),
        Decision::Apply(strategy("suffix"))
    );

    let mut index = RuleIndex::default();
    index.insert_suffix(domain("example.com"), vec![strategy("renamed")], Vec::new());
    controller.replace_rules(
        SelectionPolicy::default(),
        RuleCandidates::new(BTreeMap::new(), index),
        Duration::from_secs(1),
    );

    assert!(
        controller.domain_state(&subdomain).is_some(),
        "a rule that still matches must keep its domain state"
    );
    assert_eq!(
        controller.decide_at(&flow(371), Some(&subdomain), Duration::from_secs(2)),
        Decision::Apply(strategy("renamed")),
        "the new suffix candidate is used"
    );
}

#[test]
fn an_ip_shaped_domain_and_ipv4_rule_never_share_state() {
    let ip: Ipv4Addr = "203.0.113.7".parse().expect("IPv4");
    let ip_shaped = domain("ip-203.0.113.7");
    let mut index = RuleIndex::default();
    index.insert_ipv4(
        Ipv4Cidr::parse("203.0.113.0/24").expect("canonical CIDR"),
        vec![strategy("cidr")],
    );
    let mut exact = BTreeMap::new();
    exact.insert(ip_shaped.clone(), vec![strategy("domain")]);
    let rules = RuleCandidates::new(exact, index);
    let mut controller = SelectorController::with_rules(SelectionPolicy::default(), rules.clone());

    assert_eq!(
        controller.decide_at(&flow(380), Some(&ip_shaped), Duration::ZERO),
        Decision::Apply(strategy("domain"))
    );
    let ip_decision = controller
        .decide_ip(&flow(381), ip, Duration::ZERO)
        .expect("the CIDR rule matches");
    assert_eq!(ip_decision.key(), &RuleKey::Ipv4(ip));
    assert_eq!(ip_decision.decision, Decision::Apply(strategy("cidr")));

    let domain_state = controller.domain_state(&ip_shaped).expect("domain state");
    let ip_state = controller.ipv4_state(ip).expect("IPv4 state");
    assert_eq!(domain_state.current(), Some(&strategy("domain")));
    assert_eq!(ip_state.current(), Some(&strategy("cidr")));
    assert_ne!(domain_state, ip_state, "the states must not be shared");

    controller.record_failure(
        &flow(380),
        &ip_shaped,
        &strategy("domain"),
        millis(1),
        Duration::from_secs(1),
    );
    assert!(
        controller
            .ipv4_state(ip)
            .expect("IPv4 state remains")
            .score(&strategy("domain"))
            .is_none(),
        "a domain outcome must not enter the IPv4 state"
    );

    controller.replace_rules(SelectionPolicy::default(), rules, Duration::from_secs(2));
    assert!(
        controller.domain_state(&ip_shaped).is_some(),
        "reconciliation must keep the domain state"
    );
    assert!(
        controller.ipv4_state(ip).is_some(),
        "reconciliation must keep the IPv4 state"
    );

    let status = controller.selection_status();
    let rows: Vec<_> = status
        .domains
        .iter()
        .filter(|row| row.domain == ip_shaped)
        .collect();
    assert_eq!(rows.len(), 2, "both states stay visible in status");
    assert!(rows.iter().any(|row| row.ipv4 == Some(ip)));
    assert!(rows.iter().any(|row| row.ipv4.is_none()));
}

#[test]
fn an_earlier_ip_decision_does_not_rewind_the_controller_clock() {
    let ip: Ipv4Addr = "203.0.113.7".parse().expect("IPv4");
    let mut index = RuleIndex::default();
    index.insert_ipv4(
        Ipv4Cidr::parse("203.0.113.0/24").expect("canonical CIDR"),
        vec![strategy("cidr")],
    );
    let mut exact = BTreeMap::new();
    exact.insert(domain("first.example"), vec![strategy("domain")]);
    exact.insert(domain("second.example"), vec![strategy("domain")]);
    let mut controller = SelectorController::with_rules(
        SelectionPolicy::default(),
        RuleCandidates::new(exact, index),
    );

    assert_eq!(
        controller.decide_at(
            &flow(390),
            Some(&domain("first.example")),
            Duration::from_secs(10)
        ),
        Decision::Apply(strategy("domain"))
    );

    // This call is older than the previous decision. It must still apply the
    // IP rule, but it must not move the controller clock backwards.
    let ip_decision = controller
        .decide_ip(&flow(391), ip, Duration::from_secs(5))
        .expect("the CIDR rule matches");
    assert_eq!(ip_decision.decision, Decision::Apply(strategy("cidr")));
    assert_eq!(ip_decision.key(), &RuleKey::Ipv4(ip));

    assert_eq!(
        controller.decide(&flow(392), Some(&domain("second.example"))),
        Decision::Apply(strategy("domain"))
    );
    let state = controller
        .domain_state(&domain("second.example"))
        .expect("the compatible decide created state");
    assert_eq!(
        state.last_seen(),
        Duration::from_secs(10),
        "decide() must use the monotonic controller clock, not the earlier IP time"
    );
}
#[test]
fn selection_status_reports_per_strategy_success_and_latency() {
    let example = domain("metrics.example");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    let mut selector = Selector::new(SelectionPolicy::default());
    selector.ensure_domain(&example, &candidates, Duration::ZERO);

    selector.record_success(&example, &candidates[0], millis(20), Duration::from_secs(1));
    selector.record_success(&example, &candidates[0], millis(30), Duration::from_secs(2));
    selector.record_failure(&example, &candidates[1], millis(10), Duration::from_secs(2));

    let status = selector.selection_status(false);
    let row = status
        .domains
        .iter()
        .find(|row| row.domain.as_str() == "metrics.example")
        .expect("domain row");
    assert!(!row.strategies_truncated);
    assert_eq!(row.strategies.len(), 2, "both candidates stay visible");

    let split = row
        .strategies
        .iter()
        .find(|entry| entry.strategy.as_str() == "tcp_split")
        .expect("successful strategy");
    assert_eq!((split.attempts, split.successes), (2, 2));
    assert_eq!(split.success_ppm, Some(1_000_000));
    assert!(split.ttfb_micros.is_some_and(|micros| micros > 0));

    let fake = row
        .strategies
        .iter()
        .find(|entry| entry.strategy.as_str() == "fake_tls")
        .expect("failed strategy");
    assert_eq!((fake.attempts, fake.successes), (1, 0));
    assert_eq!(fake.success_ppm, Some(0));
    assert!(fake.ttfb_micros.is_some());
}

#[test]
fn selection_status_truncates_the_strategy_list_per_domain() {
    let example = domain("many-strategies.example");
    let candidates: Vec<StrategyId> = (0..10)
        .map(|index| strategy(&format!("s{index}")))
        .collect();
    let mut selector = Selector::new(SelectionPolicy::default());
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for candidate in &candidates {
        selector.record_success(&example, candidate, millis(5), Duration::from_secs(1));
    }

    let status = selector.selection_status(false);
    let row = status
        .domains
        .iter()
        .find(|row| row.domain.as_str() == "many-strategies.example")
        .expect("domain row");
    assert_eq!(row.strategies.len(), SELECTION_STATUS_MAX_STRATEGIES);
    assert!(
        row.strategies_truncated,
        "the omitted candidates are reported"
    );
}
#[test]
fn strategy_counters_survive_an_adaptive_switch() {
    let example = domain("switch-metrics.example");
    let candidates = [strategy("tcp_split"), strategy("fake_tls")];
    let unused = strategy("unused");
    let mut selector = Selector::new(SelectionPolicy::default());
    selector.ensure_domain(&example, &candidates, Duration::ZERO);
    for _ in 0..20 {
        selector.record_success(&example, &candidates[0], millis(10), Duration::ZERO);
        selector.record_success(&example, &candidates[1], millis(1), Duration::ZERO);
    }

    assert_eq!(
        selector.decide(&flow(400), &example, &candidates, Duration::from_secs(60)),
        Decision::Apply(candidates[1].clone()),
        "the lower latency switches the active strategy"
    );

    selector.ensure_domain(
        &example,
        &[candidates[0].clone(), candidates[1].clone(), unused.clone()],
        Duration::from_secs(60),
    );
    let status = selector.selection_status(false);
    let row = status
        .domains
        .iter()
        .find(|row| row.domain.as_str() == "switch-metrics.example")
        .expect("domain row");
    assert_eq!(row.active_strategy.as_ref(), Some(&candidates[1]));
    assert_eq!(row.strategies.len(), 3);
    for id in [&candidates[0], &candidates[1]] {
        let entry = row
            .strategies
            .iter()
            .find(|entry| &entry.strategy == id)
            .expect("recorded strategy");
        assert_eq!((entry.attempts, entry.successes), (20, 20));
    }
    let unused = row
        .strategies
        .iter()
        .find(|entry| entry.strategy == unused)
        .expect("untouched strategy");
    assert_eq!(unused.attempts, 0);
    assert_eq!(unused.success_ppm, None);
    assert_eq!(unused.ttfb_micros, None);
}

#[test]
fn discord_voice_gateway_subdomains_match_wildcards_and_ru_excludes_win() {
    let mut index = RuleIndex::default();
    index.insert_suffix(
        DomainName::parse("discord.media").expect("valid domain"),
        vec![strategy("tls_fake_sni"), strategy("tls_multidisorder")],
        Vec::new(),
    );
    index.insert_suffix(
        DomainName::parse("discord.gg").expect("valid domain"),
        vec![strategy("tls_fake_sni"), strategy("tls_multidisorder")],
        Vec::new(),
    );
    index.insert_suffix(
        DomainName::parse("gosuslugi.ru").expect("valid domain"),
        vec![strategy("tls_fake_sni")],
        Vec::new(),
    );
    index.exclude_exact(DomainName::parse("gosuslugi.ru").expect("valid domain"));
    index.exclude_subdomains(DomainName::parse("gosuslugi.ru").expect("valid domain"));
    index.exclude_exact(DomainName::parse("sberbank.ru").expect("valid domain"));
    index.exclude_subdomains(DomainName::parse("sberbank.ru").expect("valid domain"));

    let mut exact = BTreeMap::new();
    exact.insert(
        DomainName::parse("gosuslugi.ru").expect("valid domain"),
        vec![strategy("tls_fake_sni")],
    );
    exact.insert(
        DomainName::parse("sberbank.ru").expect("valid domain"),
        vec![strategy("tls_fake_sni")],
    );

    let rules = RuleCandidates::new(exact, index);

    let media_host = DomainName::parse("c-fra1-a1b2c3d4.discord.media").expect("valid domain");
    assert_eq!(
        rules.candidates_for(&media_host),
        Some([strategy("tls_fake_sni"), strategy("tls_multidisorder")].as_slice()),
        "wildcard *.discord.media must match c-<region>-<hash>.discord.media"
    );

    let gg_host = DomainName::parse("c-rot1-99887766.discord.gg").expect("valid domain");
    assert_eq!(
        rules.candidates_for(&gg_host),
        Some([strategy("tls_fake_sni"), strategy("tls_multidisorder")].as_slice()),
        "wildcard *.discord.gg must match c-<region>-<hash>.discord.gg"
    );

    for excluded in [
        "gosuslugi.ru",
        "esia.gosuslugi.ru",
        "sberbank.ru",
        "online.sberbank.ru",
    ] {
        let host = DomainName::parse(excluded).expect("valid domain");
        assert!(
            rules.candidates_for(&host).is_none(),
            "RU exclude rule must override allow for {excluded}"
        );
    }
}

// One row per ten seconds. Only the chosen column is observable by each selector.
#[derive(Clone, Copy)]
enum Handshake {
    Fast,
    Slow,
    Failed,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Replay {
    successes: usize,
    direct: usize,
    switches: u64,
    // First successful handshake after the first observed failure, in ticks.
    recovery: Option<usize>,
}

fn replay(rows: &[[Handshake; 2]], passive: bool, adaptive: bool) -> Replay {
    let policy = SelectionPolicy {
        passive_failover: passive,
        ..SelectionPolicy::default()
    };
    let name = domain("matrix.example");
    let candidates = [strategy("first"), strategy("second")];
    let mut selector = SelectorController::new(
        policy,
        BTreeMap::from([(name.clone(), candidates.to_vec())]),
    );
    selector.set_auto_switch(adaptive);
    let mut result = Replay::default();
    let mut first_failure = None;
    let mut observations = [0_u64; 2];

    for (tick, row) in rows.iter().enumerate() {
        let now = Duration::from_secs(tick as u64 * 10);
        let key = flow(1000 + tick as u16);
        let decision = selector.decide_at(&key, Some(&name), now);
        let state = selector.domain_state(&name).unwrap();
        let current = state.current().cloned();
        if !adaptive && !passive {
            assert_eq!(current.as_ref(), Some(&candidates[0]));
        }
        let remaining = state.switch_budget().remaining(now);
        let shadow: Option<adpi_core::WouldSwitch> =
            state.would_switch(&candidates, &policy, None, false, now);
        assert_eq!(shadow, state.would_switch);
        assert_eq!(state.current(), current.as_ref());
        assert_eq!(state.switch_budget().remaining(now), remaining);
        if !adaptive && !passive {
            assert!(shadow.is_none());
        }

        let chosen = match decision {
            Decision::Apply(id) | Decision::Probe(id) => id,
            Decision::Direct | Decision::Quarantine(_) => {
                result.direct += 1;
                continue;
            }
        };
        let index = candidates.iter().position(|id| id == &chosen).unwrap();
        observations[index] += 1;
        let ownership = selector.flow_probe_ownership(&key);
        let (outcome, latency) = match row[index] {
            Handshake::Failed => {
                first_failure.get_or_insert(tick);
                (adpi_core::HandshakeOutcome::Reset, millis(100))
            }
            success => {
                let latency = if matches!(success, Handshake::Slow) {
                    millis(40)
                } else {
                    millis(1)
                };
                result.successes += 1;
                if let Some(start) = first_failure {
                    result.recovery.get_or_insert(tick - start);
                }
                (adpi_core::HandshakeOutcome::Success, latency)
            }
        };
        selector.record_outcome_with_probe(
            &key,
            &name,
            &chosen,
            outcome,
            latency,
            now + latency,
            ownership,
        );
        // The next passive decision will already have performed failover.
        // Inspect the prediction while the first candidate is still current.
        if passive
            && !adaptive
            && now >= policy.min_dwell
            && first_failure.is_some_and(|start| tick == start + 2)
        {
            let at = now + latency;
            let state = selector.domain_state(&name).unwrap();
            let prediction = state
                .would_switch(&candidates, &policy, None, false, at)
                .expect("three consecutive failures predict passive failover");
            assert_eq!(prediction.candidate, candidates[1]);
            assert_eq!(prediction.budget_remaining, remaining);
            assert_eq!(state.current(), Some(&candidates[0]));
            assert_eq!(state.switch_budget().remaining(at), remaining);
        }
        selector.complete_flow(&key);
    }

    let state = selector.domain_state(&name).unwrap();
    result.switches = state.switches();
    for (id, count) in candidates.iter().zip(observations) {
        let score = state.score(id).unwrap();
        // Passive feedback updates only breakers. Fixed mode has both gates off.
        let count = if adaptive { count } else { 0 };
        assert_eq!(score.attempts(), count);
        assert_eq!(
            score.is_eligible(policy.min_samples),
            count >= policy.min_samples
        );
        if count == 0 {
            assert_eq!(score.score(), 0.0);
        }
    }
    result
}

#[test]
fn compare_selection_modes_on_identical_handshake_timelines() {
    use Handshake::{Failed, Fast, Slow};

    let stable = [[Fast, Slow]; 36];
    let mut outage = stable;
    outage[8..11].fill([Failed, Failed]);
    let mut early_failure = [[Fast, Fast]; 12];
    early_failure[..3].fill([Failed, Fast]);
    let mut primary_fails = [[Fast, Fast]; 42];
    primary_fails[32..].fill([Failed, Fast]);
    let mut changed = [[Slow, Fast]; 42];
    changed[32..].fill([Fast, Failed]);

    // Direct counts use the same denominator as successes, including quarantine.
    // Order: fixed (both gates off), passive failover, active selection.
    // The active selector promotes the fast second candidate at tick 31.
    // When that candidate fails at tick 32, the return costs three handshakes.
    let steady = |n| (n, 0, 0, None);
    for (scenario, rows, expected) in [
        ("stable", &stable[..], [steady(36); 3]),
        (
            "brief outage",
            &outage[..],
            [
                (33, 0, 0, Some(3)),
                (33, 0, 1, Some(3)),
                (33, 0, 1, Some(3)),
            ],
        ),
        (
            "slow success",
            &[[Slow, Fast]; 36][..],
            [steady(36), steady(36), (36, 0, 1, None)],
        ),
        ("few samples", &[[Slow, Fast]; 7][..], [steady(7); 3]),
        (
            "early failure",
            &early_failure[..],
            [(9, 0, 0, Some(3)), (9, 0, 1, Some(3)), (9, 0, 1, Some(3))],
        ),
        (
            "primary fails",
            &primary_fails[..],
            [(32, 0, 0, None), (39, 0, 1, Some(3)), (41, 0, 1, Some(1))],
        ),
        (
            "best changes",
            &changed[..],
            [steady(42), steady(42), (39, 0, 2, Some(3))],
        ),
        ("tie", &[[Fast, Fast]; 36][..], [steady(36); 3]),
        (
            "all fail",
            &[[Failed, Failed]; 10][..],
            // Adaptive holds off extra failing sweeps once sweep backoff activates.
            [(0, 0, 0, None), (0, 4, 1, None), (0, 4, 0, None)],
        ),
    ] {
        for ((passive, adaptive), (successes, direct, switches, recovery)) in
            [(false, false), (true, false), (true, true)]
                .into_iter()
                .zip(expected)
        {
            assert_eq!(
                replay(rows, passive, adaptive),
                Replay {
                    successes,
                    direct,
                    switches,
                    recovery
                },
                "{scenario}, passive={passive}, adaptive={adaptive}"
            );
        }
    }
}

#[test]
fn t32_auto_upgrade_requires_auto_switch_ratio_and_cooldown() {
    use adpi_core::domain_state::{DomainState, AUTO_UPGRADE_COOLDOWN, SUCCESS_GUARD};

    let secs = Duration::from_secs;
    let key = adpi_core::rules::RuleKey::Domain(domain("stream.example"));
    let s1 = strategy("s1");
    let s2 = strategy("s2");
    let s3 = strategy("s3");
    let candidates = vec![s1.clone(), s2.clone(), s3.clone()];
    let mut state = DomainState::new(key, &candidates, SelectionPolicy::default(), Duration::ZERO);

    state.record_goodput(&s1, 100_000, Duration::ZERO);
    state.record_goodput(&s2, 129_000, Duration::ZERO);
    // Ниже 1.3x: перехода нет даже при auto_switch = true.
    assert_eq!(state.maybe_auto_upgrade(&candidates, true, secs(20)), None);

    state.record_goodput(&s2, 130_000, secs(20));
    // При auto_switch = false переход строго запрещён.
    assert_eq!(state.maybe_auto_upgrade(&candidates, false, secs(20)), None);
    assert_eq!(state.current(), Some(&s1));

    // При auto_switch = true и >= 1.3x: переход на s2.
    assert_eq!(
        state.maybe_auto_upgrade(&candidates, true, secs(20)),
        Some(s2.clone())
    );
    assert_eq!(state.current(), Some(&s2));

    // Внутри cooldown 60 s повторный upgrade заблокирован.
    state.record_goodput(&s3, 300_000, secs(25));
    assert_eq!(
        state.maybe_auto_upgrade(
            &candidates,
            true,
            secs(20) + AUTO_UPGRADE_COOLDOWN - secs(1)
        ),
        None
    );
    // После cooldown переход разрешён.
    assert_eq!(
        state.maybe_auto_upgrade(&candidates, true, secs(20) + AUTO_UPGRADE_COOLDOWN),
        Some(s3.clone())
    );

    // Проверка success_guard = 12 s.
    let _ = state.observe(
        &s3,
        adpi_core::scoring::AttemptOutcome::Success,
        millis(5),
        secs(100),
    );
    assert!(state.success_guard_active(secs(100)));
    assert!(state.success_guard_active(secs(100) + SUCCESS_GUARD - secs(1)));
    assert!(!state.success_guard_active(secs(100) + SUCCESS_GUARD));
    state.record_goodput(&s1, 1_000_000, secs(105));
    assert_eq!(state.maybe_auto_upgrade(&candidates, true, secs(105)), None);
}

#[test]
fn t32_sweep_cap_and_backoff_with_one_full_sweep() {
    use adpi_core::domain_state::{
        DomainState, SWEEP_BACKOFF_INITIAL, SWEEP_BACKOFF_MAX, SWEEP_CAP,
    };

    let key = adpi_core::rules::RuleKey::Domain(domain("sweep.example"));
    let candidates: Vec<_> = (0..6).map(|i| strategy(&format!("s{i}"))).collect();
    let mut state = DomainState::new(key, &candidates, SelectionPolicy::default(), Duration::ZERO);

    // Первый полный свип нового хоста: 6 проб без backoff.
    for i in 0..candidates.len() {
        assert!(state.sweep_allows_probe(Duration::ZERO), "probe {i}");
        state.record_sweep_probe(candidates.len(), Duration::ZERO);
    }
    assert!(!state.sweep_allows_probe(Duration::ZERO));
    assert_eq!(
        state.sweep_backoff_remaining(Duration::ZERO),
        Some(SWEEP_BACKOFF_INITIAL)
    );

    // После 120 s включается sweep_cap = 4 и backoff удваивается до 240 s.
    let mut now = SWEEP_BACKOFF_INITIAL;
    for _ in 0..SWEEP_CAP {
        assert!(state.sweep_allows_probe(now));
        state.record_sweep_probe(candidates.len(), now);
    }
    assert!(!state.sweep_allows_probe(now));
    assert_eq!(
        state.sweep_backoff_remaining(now),
        Some(SWEEP_BACKOFF_INITIAL * 2)
    );

    // Доводим backoff до потолка 1800 s.
    for _ in 0..6 {
        now += SWEEP_BACKOFF_MAX;
        for _ in 0..SWEEP_CAP {
            state.record_sweep_probe(candidates.len(), now);
        }
    }
    assert_eq!(state.sweep_backoff_remaining(now), Some(SWEEP_BACKOFF_MAX));

    // Успех сбрасывает backoff.
    state.reset_sweep_backoff();
    assert!(state.sweep_allows_probe(now));
    assert_eq!(state.sweep_backoff_remaining(now), None);
}

#[test]
fn t32_plan_wide_penalty_and_dpi_redirect_ban() {
    use adpi_core::rules::RuleKey;
    use adpi_core::verdicts::{DpiRedirect, DPI_REDIRECT_LABEL};
    use std::net::Ipv4Addr;

    let secs = Duration::from_secs;
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        min_samples: 0,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let s1 = strategy("s1");
    let s2 = strategy("s2");
    let d1 = domain("one.example");
    let r1 = RuleKey::Domain(d1.clone());
    let r2 = RuleKey::Domain(domain("two.example"));
    let ip1 = Ipv4Addr::new(198, 51, 100, 1);
    let ip2 = Ipv4Addr::new(198, 51, 100, 2);
    let blocked_ip = Ipv4Addr::new(198, 51, 100, 99);

    // Недоступный IP (tcp_failing) не должен засчитываться в план-широкий штраф.
    selector.note_ip_state(blocked_ip, true, false, secs(1));
    assert!(!selector.note_reachable_host_failure(&r1, blocked_ip, &s1, secs(1)));
    assert!(!selector.note_reachable_host_failure(&r2, blocked_ip, &s1, secs(1)));
    assert!(!selector.is_plan_wide_penalized(&s1));

    // 1 достижимый хост (даже повторно) ещё не включает план-широкий штраф.
    assert!(!selector.note_reachable_host_failure(&r1, ip1, &s1, secs(2)));
    assert!(!selector.note_reachable_host_failure(&r1, ip1, &s1, secs(3)));
    assert!(!selector.is_plan_wide_penalized(&s1));

    // 2-й разный достижимый хост включает штраф.
    assert!(selector.note_reachable_host_failure(&r2, ip2, &s1, secs(4)));
    assert!(selector.is_plan_wide_penalized(&s1));

    selector.clear_plan_wide_penalty(&s1);
    assert!(!selector.is_plan_wide_penalized(&s1));

    // DPI-редирект 302 банит стратегию на существующем домене с меткой dpi_redirect.
    let mut f = flow(40_001);
    f.dst_ip = std::net::IpAddr::V4(ip1);
    let _ = selector.decide(&f, &d1, &[s1.clone(), s2.clone()], secs(5));
    let redirect = DpiRedirect::new(302, "http://block.isp.local/").unwrap();
    selector.note_dpi_redirect(&r1, ip1, &s1, &redirect, secs(600), secs(6));
    let state = selector.rule_state(&r1).unwrap();
    let would = state
        .would_switch
        .as_ref()
        .expect("would_switch should be populated");
    assert_eq!(
        would.reason,
        adpi_core::domain_state::WouldSwitchReason::Verdict
    );
    assert_eq!(would.evidence, DPI_REDIRECT_LABEL);
    assert_eq!(would.candidate, s2);
}

#[test]
fn t32_selector_applies_plan_wide_penalty_and_handles_collapse_and_upgrade() {
    use adpi_core::rules::RuleKey;
    use adpi_core::verdicts::{DpiRedirect, DPI_REDIRECT_LABEL};
    use std::net::Ipv4Addr;

    let secs = Duration::from_secs;
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        min_samples: 0,
        ..SelectionPolicy::default()
    };
    let mut selector = Selector::new(policy);
    let s1 = strategy("s1");
    let s2 = strategy("s2");
    let d1 = domain("alpha.example");
    let r1 = RuleKey::Domain(d1.clone());
    let r2 = RuleKey::Domain(domain("beta.example"));
    let ip1 = Ipv4Addr::new(198, 51, 100, 10);
    let ip2 = Ipv4Addr::new(198, 51, 100, 11);

    // После 2 разных достижимых хостов s1 штрафуется и выбор падает на s2,
    // при этом state.candidates сохраняет полный список.
    assert!(!selector.note_reachable_host_failure(&r1, ip1, &s1, secs(1)));
    assert!(selector.note_reachable_host_failure(&r2, ip2, &s1, secs(2)));
    let mut f = flow(41_001);
    f.dst_ip = std::net::IpAddr::V4(ip1);
    assert_eq!(
        selector.decide(&f, &d1, &[s1.clone(), s2.clone()], secs(3)),
        adpi_model::Decision::Apply(s2.clone())
    );
    assert_eq!(
        selector.rule_state(&r1).unwrap().candidates().len(),
        2,
        "plan-wide penalty must not shrink state.candidates"
    );
    // В ветке stable (adaptive = false) штраф также применяется без урезания списка.
    let mut f_stable = flow(41_002);
    f_stable.dst_ip = std::net::IpAddr::V4(ip1);
    assert_eq!(
        selector.decide_adaptive(&f_stable, &d1, &[s1.clone(), s2.clone()], secs(4), false),
        adpi_model::Decision::Apply(s2.clone())
    );
    assert_eq!(selector.rule_state(&r1).unwrap().candidates().len(), 2);

    // Если альтернатива находится в HalfOpen, override не должен обходить single-flight через Apply.
    let short_policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        min_samples: 0,
        breaker: adpi_core::breaker::BreakerConfig {
            failures: 1,
            cooldown: secs(10),
            ..adpi_core::breaker::BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut sel_ho = Selector::new(short_policy);
    let _ = sel_ho.decide(&f, &d1, &[s1.clone(), s2.clone()], secs(1));
    sel_ho.record_failure(&d1, &s2, millis(5), secs(1));
    assert!(!sel_ho.note_reachable_host_failure(&r1, ip1, &s1, secs(2)));
    assert!(sel_ho.note_reachable_host_failure(&r2, ip2, &s1, secs(2)));
    // После cooldown s2 переходит в HalfOpen; override не должен возвращать Apply(s2).
    let mut f_ho = flow(41_003);
    f_ho.dst_ip = std::net::IpAddr::V4(ip1);
    assert_ne!(
        sel_ho.decide(&f_ho, &d1, &[s1.clone(), s2.clone()], secs(12)),
        adpi_model::Decision::Apply(s2.clone())
    );

    // handle_goodput_collapse переключает домен и очищает устаревший would_switch.
    let mut sel2 = Selector::new(policy);
    let _ = sel2.decide(&f, &d1, &[s1.clone(), s2.clone()], secs(1));
    let redirect = DpiRedirect::new(307, "http://block.isp.local/").unwrap();
    sel2.note_dpi_redirect(&r1, ip1, &s1, &redirect, secs(600), secs(2));
    assert_eq!(
        sel2.rule_state(&r1)
            .unwrap()
            .would_switch
            .as_ref()
            .unwrap()
            .evidence,
        DPI_REDIRECT_LABEL
    );
    assert_eq!(
        sel2.handle_goodput_collapse(&r1, 5_000, secs(3)),
        Some(s2.clone())
    );
    assert!(sel2.rule_state(&r1).unwrap().would_switch.is_none());

    // try_auto_upgrade строго требует auto_switch = true.
    assert_eq!(sel2.try_auto_upgrade(&r1, false, secs(10)), None);
}

#[test]
fn selector_controller_shares_zone_group_state_and_respects_no_direct() {
    use adpi_core::rules::{zone_group_domain, DomainExclusion, RuleCandidates, RuleIndex};
    use adpi_core::selection::SelectorController;
    use adpi_core::traits::Controller;
    use adpi_model::{Decision, DomainName};

    let s1 = strategy("s1");
    let apex = DomainName::parse("discord.media").unwrap();
    let group_key = zone_group_domain("discord.media").unwrap();
    let sub1 = DomainName::parse("a.discord.media").unwrap();
    let sub2 = DomainName::parse("b.discord.media").unwrap();
    let excluded = DomainName::parse("excluded.discord.media").unwrap();
    let unknown = DomainName::parse("other.example").unwrap();

    let mut index = RuleIndex::default();
    index.insert_suffix(
        apex.clone(),
        vec![s1.clone()],
        vec![DomainExclusion::Exact(excluded.clone())],
    );
    index.insert_suffix_group(apex.clone(), group_key.clone(), vec![s1.clone()]);
    index.mark_no_direct_suffix(apex);

    let candidates = RuleCandidates::new(std::collections::BTreeMap::new(), index);
    let mut controller = SelectorController::with_rules(SelectionPolicy::default(), candidates);
    controller.set_auto_switch(true);

    let f1 = flow(53_001);
    let f2 = flow(53_002);
    let f3 = flow(53_003);
    let f4 = flow(53_004);

    assert_eq!(
        controller.decide_at(&f1, Some(&sub1), Duration::from_secs(1)),
        Decision::Apply(s1.clone())
    );
    assert_eq!(
        controller.decide_at(&f2, Some(&sub2), Duration::from_secs(2)),
        Decision::Apply(s1.clone())
    );

    let status = controller.selection_status();
    assert_eq!(
        status.domains.len(),
        1,
        "subdomains in one zone group must share a single DomainState"
    );
    assert_eq!(status.domains[0].domain, group_key);

    // Per-rule exclusion and empty candidates still fail open to Direct.
    assert_eq!(
        controller.decide_at(&f4, Some(&excluded), Duration::from_secs(3)),
        Decision::Direct
    );
    assert_eq!(
        controller.decide_at(&f3, Some(&unknown), Duration::from_secs(3)),
        Decision::Direct
    );
}
