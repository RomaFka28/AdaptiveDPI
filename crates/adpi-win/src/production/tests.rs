use super::{build_runtime_policy, exact_domain, selection_policy};
use adpi_config::{ConfigBundle, ServiceConfig};

#[test]
fn runtime_policy_carries_the_flow_cutoff_limit() {
    let mut service = ServiceConfig::default();
    service.limits.max_data_packets = 7;
    let bundle = ConfigBundle {
        service,
        domains: Vec::new(),
        strategies: Vec::new(),
    };

    let policy = build_runtime_policy(&bundle).expect("the default policy builds");

    assert_eq!(
        policy.pipeline.max_data_packets, 7,
        "the configured cutoff must reach the pipeline"
    );
    assert_eq!(
        ServiceConfig::default().limits.max_data_packets,
        0,
        "the shipped default keeps the cutoff disabled"
    );
}

#[test]
fn wildcard_patterns_are_not_exact_domains() {
    assert!(exact_domain("*.example.com").is_none());
    assert!(exact_domain("example.com").is_some());
    assert!(exact_domain("Example.COM.").is_some());
}

#[test]
fn selection_policy_uses_the_breaker_limits() {
    let mut service = ServiceConfig::default();
    service.limits.min_dwell_seconds = 5;
    service.limits.max_switches_per_domain_per_hour = 3;
    service.limits.max_probes_per_domain_per_hour = 7;
    service.breaker.failures = 4;
    service.breaker.window_seconds = 11;
    service.breaker.cooldown_seconds = 13;

    let policy = selection_policy(&service);

    assert_eq!(
        policy.min_dwell,
        std::time::Duration::from_secs(60),
        "the 60 s dwell floor is a hard safety bound"
    );
    assert_eq!(policy.max_switches_per_domain_per_hour, 3);
    assert_eq!(policy.max_probes_per_domain_per_hour, 7);
    assert_eq!(policy.breaker.failures, 4);
    assert_eq!(policy.breaker.window, std::time::Duration::from_secs(11));
    assert_eq!(
        policy.breaker.cooldown,
        std::time::Duration::from_secs(60),
        "the 60 s cooldown floor is a hard safety bound"
    );
}

#[test]
fn selection_policy_clamps_unsafe_switch_and_dwell_values() {
    let mut service = ServiceConfig::default();
    service.limits.max_switches_per_domain_per_hour = 60;
    service.limits.max_probes_per_domain_per_hour = 600;
    service.limits.min_dwell_seconds = 10;
    service.breaker.cooldown_seconds = 1;

    let policy = selection_policy(&service);

    assert_eq!(policy.max_switches_per_domain_per_hour, 6);
    assert_eq!(policy.max_probes_per_domain_per_hour, 60);
    assert_eq!(policy.min_dwell, std::time::Duration::from_secs(60));
    assert_eq!(policy.breaker.cooldown, std::time::Duration::from_secs(60));
}

#[test]
fn selector_switches_are_published_to_local_metrics() {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use adpi_core::selection::{SelectionPolicy, SelectorController};
    use adpi_core::Controller;
    use adpi_model::{DomainName, FlowKey, Protocol};

    use crate::metrics::LocalMetrics;

    let domain = DomainName::parse("switch.example.com").expect("valid domain");
    let candidates = vec![
        adpi_model::StrategyId::new("tcp_split"),
        adpi_model::StrategyId::new("fake_tls"),
    ];
    let mut by_domain = BTreeMap::new();
    by_domain.insert(domain.clone(), candidates.clone());
    let metrics = LocalMetrics::new();
    let mut controller = SelectorController::with_metrics(
        SelectionPolicy::default(),
        by_domain,
        Arc::new(metrics.clone()),
    );
    controller.set_auto_switch(true);
    let flow = FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        51_515,
        443,
        Protocol::Tcp,
    );
    let now = Duration::ZERO;

    let _ = controller.decide_at(&flow, Some(&domain), now);
    for _ in 0..20 {
        controller.record_success(
            &flow,
            &domain,
            &candidates[0],
            Duration::from_millis(10),
            now,
        );
        controller.record_success(&flow, &domain, &candidates[1], Duration::ZERO, now);
    }
    assert_eq!(metrics.snapshot().strategy_switches, 0);
    assert_eq!(
        controller.decide_at(&flow, Some(&domain), Duration::from_secs(120)),
        adpi_model::Decision::Apply(candidates[1].clone())
    );
    assert_eq!(metrics.snapshot().strategy_switches, 1);
}

#[test]
fn two_pending_versionless_publications_only_acknowledge_the_exact_generation() {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use adpi_core::selection::SelectionPolicy;
    use adpi_core::PipelineConfig;

    use super::RuntimePolicy;
    use crate::divert::CloseOutcome;
    use crate::metrics::LocalMetrics;

    use super::AdapterHandle;

    #[derive(Debug)]
    struct TestHandle;

    impl AdapterHandle for TestHandle {
        fn close(&self) -> CloseOutcome {
            CloseOutcome::Closed
        }

        fn is_open(&self) -> bool {
            true
        }
    }

    fn policy() -> RuntimePolicy {
        RuntimePolicy {
            pipeline: PipelineConfig::default(),
            selection: SelectionPolicy::default(),
            candidates: BTreeMap::new(),
            rule_index: super::RuleIndex::default(),
            quic: None,
            skipped_rules: Vec::new(),
        }
    }

    let state = Arc::new(super::DataPathState::new(
        Arc::new(TestHandle),
        LocalMetrics::new(),
    ));
    let live = Arc::new(super::LivePolicyState::new(policy()));
    let control = super::DataPathControl {
        state,
        policy: Arc::clone(&live),
        resolver: crate::dns_cache::SharedDnsCache::default(),
    };

    {
        let mut live = live.lock();
        live.policy = policy();
        live.version = None;
        live.generation = 2;
    }
    {
        let mut live = live.lock();
        live.policy = policy();
        live.version = None;
        live.generation = 3;
    }
    live.mark_applied(3, None, Vec::new(), super::RuleCounts::default());

    assert!(
        matches!(
            control.wait_for_policy(2, None),
            Err(super::DataPathError::Superseded)
        ),
        "when both active versions are None, only the exact generation succeeds"
    );
    control
        .wait_for_policy(3, None)
        .expect("the exact installed generation is acknowledged");
}

#[test]
fn two_pending_publications_leave_the_older_waiter_superseded() {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use adpi_core::selection::SelectionPolicy;
    use adpi_core::PipelineConfig;

    use super::RuntimePolicy;
    use crate::divert::CloseOutcome;
    use crate::metrics::LocalMetrics;

    use super::AdapterHandle;

    #[derive(Debug)]
    struct TestHandle;

    impl AdapterHandle for TestHandle {
        fn close(&self) -> CloseOutcome {
            CloseOutcome::Closed
        }

        fn is_open(&self) -> bool {
            true
        }
    }

    fn policy() -> RuntimePolicy {
        RuntimePolicy {
            pipeline: PipelineConfig::default(),
            selection: SelectionPolicy::default(),
            candidates: BTreeMap::new(),
            rule_index: super::RuleIndex::default(),
            quic: None,
            skipped_rules: Vec::new(),
        }
    }

    let state = Arc::new(super::DataPathState::new(
        Arc::new(TestHandle),
        LocalMetrics::new(),
    ));
    let live = Arc::new(super::LivePolicyState::new(policy()));
    let control = super::DataPathControl {
        state,
        policy: Arc::clone(&live),
        resolver: crate::dns_cache::SharedDnsCache::default(),
    };
    control.set_policy_snapshot_version(Some(1));

    // Two publications are pending when the newer generation is installed.
    {
        let mut live = live.lock();
        live.policy = policy();
        live.version = Some(2);
        live.generation = 2;
    }
    {
        let mut live = live.lock();
        live.policy = policy();
        live.version = Some(3);
        live.generation = 3;
    }
    live.mark_applied(3, Some(3), Vec::new(), super::RuleCounts::default());

    assert!(
        matches!(
            control.wait_for_policy(2, Some(2)),
            Err(super::DataPathError::Superseded)
        ),
        "the older waiter must not be acknowledged by the newer installation"
    );
    control
        .wait_for_policy(3, Some(3))
        .expect("the installed waiter is acknowledged");
}

#[test]
fn applying_a_live_policy_keeps_pipeline_pins_and_publishes_atomically() {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use adpi_core::pipeline::{Pipeline, PipelineConfig};
    use adpi_core::selection::{SelectionPolicy, SelectorController};
    use adpi_core::testing::{FakePacketSink, FakePacketSource};
    use adpi_core::Controller;
    use adpi_model::{Decision, DomainName, FlowKey, Protocol, StrategyId};
    use adpi_strategies::Strategy;

    use crate::audit::{AuditController, RollingFileLog};
    use crate::eventlog::MemoryEventLog;
    use crate::metrics::LocalMetrics;

    let domain = DomainName::parse("discord.com").expect("valid domain");
    let split = StrategyId::new("tls_split");
    let fake = StrategyId::new("tls_fake_sni");
    let pipeline_config = PipelineConfig {
        strategies: vec![
            Strategy::tls_record_split(split.clone(), 1).expect("split profile"),
            Strategy::fake_tls(
                fake.clone(),
                DomainName::parse("fake.example.net").expect("valid fake host"),
                3,
            )
            .expect("fake tls profile"),
        ]
        .into(),
        ..PipelineConfig::default()
    };
    let mut initial_candidates = BTreeMap::new();
    initial_candidates.insert(domain.clone(), vec![split.clone()]);

    let flow = FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        51_515,
        443,
        Protocol::Tcp,
    );
    let mut controller = SelectorController::with_metrics(
        SelectionPolicy::default(),
        initial_candidates.clone(),
        std::sync::Arc::new(LocalMetrics::new()),
    );
    assert_eq!(
        controller.decide_at(&flow, Some(&domain), Duration::ZERO),
        Decision::Apply(split.clone())
    );
    assert_eq!(controller.pinned_strategy(&flow), Some(split.clone()));

    let mut pipeline = Pipeline::new(
        pipeline_config.clone(),
        FakePacketSource::new([]),
        FakePacketSink::new(),
        super::SystemClock::new(),
        LocalMetrics::new(),
        crate::dns_cache::SharedDnsCache::default(),
    )
    .with_controller(AuditController::new(
        controller,
        RollingFileLog::new(
            std::env::temp_dir().join("adpi-production-policy-replace"),
            crate::audit::DEFAULT_MAX_LOG_BYTES,
        ),
        MemoryEventLog::default(),
    ));

    let live = super::LivePolicyState::new(super::RuntimePolicy {
        pipeline: pipeline_config.clone(),
        selection: SelectionPolicy::default(),
        candidates: initial_candidates,
        rule_index: super::RuleIndex::default(),
        quic: None,
        skipped_rules: Vec::new(),
    });
    let mut replacement_candidates = BTreeMap::new();
    replacement_candidates.insert(domain.clone(), vec![fake.clone()]);
    {
        let mut live = live.lock();
        live.policy = super::RuntimePolicy {
            pipeline: pipeline_config,
            selection: SelectionPolicy::default(),
            candidates: replacement_candidates,
            rule_index: super::RuleIndex::default(),
            quic: None,
            skipped_rules: vec!["replaced".to_owned()],
        };
        live.version = Some(9);
        live.generation += 1;
    }

    super::apply_pending_policy(&mut pipeline, &live);

    let snapshot = {
        let live = live.lock();
        crate::policy_types::PolicySnapshot {
            version: live.active_version,
            skipped_rules: live.active_skipped_rules.clone(),
            rule_counts: live.active_rule_counts,
        }
    };
    assert_eq!(snapshot.version, Some(9));
    assert_eq!(snapshot.skipped_rules, vec!["replaced".to_owned()]);
    assert_eq!(
        pipeline.controller().inner().pinned_strategy(&flow),
        Some(split),
        "the live swap must not clear an active flow pin"
    );
    assert_eq!(
        pipeline.controller_mut().inner_mut().decide_at(
            &FlowKey::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                51_516,
                443,
                Protocol::Tcp,
            ),
            Some(&domain),
            Duration::from_millis(1),
        ),
        Decision::Apply(fake),
        "a new flow uses the new candidates"
    );
}

#[test]
fn data_path_control_shares_the_auto_switch_gate_with_selection_status() {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use adpi_core::selection::SelectionPolicy;
    use adpi_core::PipelineConfig;

    use super::{DataPathError, RuntimePolicy};
    use crate::divert::CloseOutcome;
    use crate::metrics::LocalMetrics;

    use super::AdapterHandle;

    #[derive(Debug)]
    struct TestHandle;

    impl AdapterHandle for TestHandle {
        fn close(&self) -> CloseOutcome {
            CloseOutcome::Closed
        }

        fn is_open(&self) -> bool {
            true
        }
    }

    fn build_control(
        policy: RuntimePolicy,
    ) -> (super::DataPathControl, Arc<super::LivePolicyState>) {
        let state = Arc::new(super::DataPathState::new(
            Arc::new(TestHandle),
            LocalMetrics::new(),
        ));
        let live = Arc::new(super::LivePolicyState::new(policy));
        let control = super::DataPathControl {
            state,
            policy: Arc::clone(&live),
            resolver: crate::dns_cache::SharedDnsCache::default(),
        };
        (control, live)
    }

    let policy = RuntimePolicy {
        pipeline: PipelineConfig::default(),
        selection: SelectionPolicy::default(),
        candidates: BTreeMap::new(),
        rule_index: super::RuleIndex::default(),
        quic: None,
        skipped_rules: Vec::new(),
    };
    let (control, live) = build_control(policy.clone());

    assert!(!control.selection_status().auto_switch);
    control
        .set_auto_switch(true)
        .expect("an open data path accepts the admin gate");
    assert!(control.selection_status().auto_switch);
    assert!(
        live.selection.auto_switch(),
        "the packet thread must observe the same atomic gate"
    );
    control
        .set_auto_switch(false)
        .expect("the gate can be disabled explicitly");
    assert!(!control.selection_status().auto_switch);

    control.state.mark_fatal();
    assert!(
        matches!(
            control.set_auto_switch(true),
            Err(DataPathError::CloseFailed)
        ),
        "a fatal data path must reject the admin gate"
    );

    let (stopping, _) = build_control(policy);
    stopping.state.mark_stopping();
    assert!(
        matches!(stopping.set_auto_switch(true), Err(DataPathError::Stopped)),
        "a stopped data path must reject the admin gate"
    );
}
