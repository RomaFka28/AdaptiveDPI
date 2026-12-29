use super::*;
const RULES: &str = r#"version=1
[[rules]]
pattern="*.example.org"
action="allow"
strategy_candidates=["tls_split"]
exclusions=["local.example.org"]
[[rules]]
pattern="blocked.example.org"
action="exclude"
[[rules]]
pattern="192.0.2.0/24"
action="allow"
strategy_candidates=["fake"]
"#;
#[test]
fn fail_open() {
    let p = Policy::parse(RULES).unwrap();
    for host in [
        "example.org",
        "local.example.org",
        "unknown.net",
        "::1",
        "bad host",
    ] {
        assert_ne!(p.reason(host), "unsupported");
    }
    assert_eq!(p.reason("blocked.example.org"), "excluded");
    for host in ["WWW.example.org", "192.0.2.1"] {
        assert_eq!(p.reason(host), "unsupported");
    }
}
#[test]
fn transactional() {
    let raw = MacProfile::default_local().to_toml().unwrap();
    let store = Store::new(&raw, RULES).unwrap();
    let old = store.snapshot().unwrap();
    for bad in ["", "version=2", "[", "version=1\nunknown=true"] {
        assert!(store.reload(&raw, bad).is_err());
        assert!(Arc::ptr_eq(&old, &store.snapshot().unwrap()));
    }
    assert!(store
        .reload(&raw.replace("127.0.0.1", "0.0.0.0"), RULES)
        .is_err());
    assert!(Policy::parse(&" ".repeat(MAX_CONFIG_FILE_BYTES as usize + 1)).is_err());
    store
        .reload(&raw, &RULES.replace("example.org", "example.net"))
        .unwrap();
    assert_eq!(old.policy.reason("a.example.org"), "unsupported");
    assert_eq!(
        store.snapshot().unwrap().policy.reason("a.example.org"),
        "unmatched"
    );
}

#[test]
fn invalid_allow_keeps_last_generation() {
    let raw = MacProfile::default_local().to_toml().unwrap();
    let store = Store::new(&raw, RULES).unwrap();
    let old = store.snapshot().unwrap();
    for bad in ["[]", r#"[""]"#] {
        assert!(store
            .reload(&raw, &RULES.replace(r#"["tls_split"]"#, bad))
            .is_err());
        assert!(Arc::ptr_eq(&old, &store.snapshot().unwrap()));
    }
}

#[test]
fn excluded_exact_allow_does_not_override_suffix() {
    let rules = format!(
        "{RULES}\n{}",
        r#"[[rules]]
pattern="a.example.org"
action="allow"
strategy_candidates=["direct"]
exclusions=["a.example.org"]"#
    );
    assert_eq!(
        Policy::parse(&rules).unwrap().reason("a.example.org"),
        "unsupported"
    );
}

#[test]
fn exclude_ignores_candidates() {
    let rules = RULES.replace(
        "action=\"exclude\"",
        "action=\"exclude\"\nstrategy_candidates=[\"tls_split\"]",
    );
    assert_eq!(
        Policy::parse(&rules).unwrap().reason("blocked.example.org"),
        "excluded"
    );
}

#[test]
fn concurrent_snapshots_never_mix_documents() {
    let raw = MacProfile::default_local().to_toml().unwrap();
    let store = Store::new(&raw, RULES).unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..1000 {
                    let snap = store.snapshot().unwrap();
                    assert_eq!(
                        snap.profile.listen_addr().unwrap().port() == 10808,
                        snap.policy.reason("a.example.org") == "unsupported"
                    );
                }
            });
        }
        for _ in 0..20 {
            store
                .reload(
                    &raw.replace("10808", "10809"),
                    &RULES.replace("example.org", "example.net"),
                )
                .unwrap();
            store.reload(&raw, RULES).unwrap();
        }
    });
}

#[test]
fn user_override_is_canonical_and_atomic() {
    let raw = MacProfile::default_local().to_toml().unwrap();
    let store = Store::new(&raw, RULES).unwrap();
    let user = r#"version=1
[[rules]]
pattern="*.EXAMPLE.ORG"
action="exclude"
"#;
    store.reload_with_user(&raw, RULES, Some(user)).unwrap();
    let loaded = store.snapshot().unwrap();
    assert_eq!(loaded.policy.reason("a.example.org"), "excluded");
    assert_eq!(loaded.policy.reason("192.0.2.1"), "unsupported");
    assert!(store
        .reload_with_user(&raw, RULES, Some("version=2"))
        .is_err());
    assert!(Arc::ptr_eq(&loaded, &store.snapshot().unwrap()));
    assert!(store
        .reload_with_user(
            &raw,
            RULES,
            Some(&" ".repeat(MAX_CONFIG_FILE_BYTES as usize + 1))
        )
        .is_err());
}

#[test]
fn cidr_exclusions_are_distinct_from_unmatched_addresses() {
    let exclude = r#"[[rules]]
pattern="192.0.2.128/25"
action="exclude"
"#;
    for base in ["version=1\n", RULES] {
        let policy = Policy::parse(&format!("{base}{exclude}")).unwrap();
        assert!(policy
            .0
            .candidates_for_ip([192, 0, 2, 128].into())
            .is_none());
        assert_eq!(
            policy
                .0
                .candidates_for_ip([192, 0, 2, 127].into())
                .is_some(),
            base == RULES
        );
        assert_eq!(policy.reason("192.0.2.128"), "excluded");
        assert_eq!(policy.reason("192.0.2.255"), "excluded");
        assert_eq!(policy.reason("192.0.3.0"), "unmatched");
        assert_eq!(
            policy.reason("192.0.2.127"),
            if base == RULES {
                "unsupported"
            } else {
                "unmatched"
            }
        );
    }
}

#[test]
fn generation_counts_only_committed_reloads() {
    let raw = MacProfile::default_local().to_toml().unwrap();
    let store = Store::new(&raw, RULES).unwrap();
    let old = store.snapshot().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..10 {
                    store.reload(&raw, RULES).unwrap();
                    assert!(store.reload(&raw, "version=2").is_err());
                }
            });
        }
    });
    assert_eq!(old.generation, 1);
    assert_eq!(store.snapshot().unwrap().generation, 41);
}

fn limited(max: usize) -> String {
    let mut profile = MacProfile::default_local();
    profile.limits.max_pending_flows = max;
    profile.to_toml().unwrap()
}

#[test]
fn lower_limit_preserves_existing_leases() {
    let store = Store::new(&limited(2), RULES).unwrap();
    let a = store.try_reserve().unwrap().unwrap();
    let b = store.try_reserve().unwrap().unwrap();
    assert!(store.try_reserve().unwrap().is_none());
    store.reload(&limited(1), RULES).unwrap();
    assert_eq!(a.snapshot().generation, 1);
    drop(a);
    assert!(store.try_reserve().unwrap().is_none());
    drop(b);
    let next = store.try_reserve().unwrap().unwrap();
    assert_eq!(next.snapshot().generation, 2);
    assert_eq!(store.active_flows(), 1);
    drop(next);
    assert_eq!(store.active_flows(), 0);
}

#[test]
fn competing_flows_never_exceed_capacity() {
    let store = Store::new(&limited(3), RULES).unwrap();
    let barrier = std::sync::Barrier::new(13);
    std::thread::scope(|scope| {
        for _ in 0..12 {
            scope.spawn(|| {
                let _lease = store.try_reserve().unwrap();
                barrier.wait();
                barrier.wait();
            });
        }
        barrier.wait();
        let active = store.active_flows();
        barrier.wait();
        assert_eq!(active, 3);
    });
    assert_eq!(store.active_flows(), 0);
}

#[test]
fn capabilities_never_mask_windivert_strategies() {
    use crate::profile::{capabilities_report, evaluate_strategy_support, BackendMode};

    for mode in [
        BackendMode::LocalConnectProxy,
        BackendMode::TransparentProxy,
    ] {
        let report = capabilities_report(mode);
        assert!(report.backend.supports_direct);
        assert!(!report.backend.supports_packet_split);
        assert!(!report.backend.supports_fake_packets);
        assert!(!report.backend.supports_udp_transform);
        assert!(evaluate_strategy_support(mode, "direct").supported);
        for id in [
            "tcp_split",
            "tls_split",
            "tls_record_split",
            "tls_multidisorder",
            "seqovl",
            "mss",
            "wssize",
            "fake_tls",
            "quic_fake",
            "voice_fake",
            "direct+tls_split",
            "composite_v1",
            "totally_unknown",
        ] {
            assert!(
                !evaluate_strategy_support(mode, id).supported,
                "{id} must remain unsupported on {mode:?}"
            );
        }
    }
}

#[test]
fn adaptive_breaker_ignores_neutral_and_dns_outcomes() {
    use crate::adaptive::{AdaptiveEngine, FlowOutcome};
    use adpi_core::breaker::BreakerConfig;

    let engine = AdaptiveEngine::new(
        BreakerConfig {
            failures: 2,
            window: Duration::from_secs(60),
            cooldown: Duration::from_secs(30),
            probe_timeout: Duration::from_secs(5),
        },
        4,
        Duration::from_secs(3_600),
    );
    let t0 = Duration::from_secs(10);
    for neutral in [
        FlowOutcome::Cancelled,
        FlowOutcome::PathChanged,
        FlowOutcome::Indeterminate,
        FlowOutcome::DnsFailure,
    ] {
        assert!(!engine.record_outcome("direct", neutral, t0).unwrap());
    }
    assert!(!engine
        .record_outcome("direct", FlowOutcome::TransportFailure, t0)
        .unwrap());
    assert!(engine
        .record_outcome(
            "direct",
            FlowOutcome::ServiceFailure,
            t0 + Duration::from_secs(1)
        )
        .unwrap());
    let snap = engine.snapshots(t0 + Duration::from_secs(2));
    assert_eq!(snap[0].state, "open");
    // Unsupported candidate is skipped even if requested first.
    let chosen = engine.select_candidate(
        BackendMode::LocalConnectProxy,
        &["tls_split".into(), "direct".into()],
        t0 + Duration::from_secs(2),
    );
    assert_eq!(chosen, "direct");
}

#[test]
fn calibration_enforces_hard_budgets_and_confirmation() {
    use crate::adaptive::{
        CalibrationBudget, CalibrationSession, CalibrationVerdict, FlowOutcome,
        MAX_CALIBRATION_PROBES, MAX_CALIBRATION_TOTAL_BYTES,
    };

    let over = CalibrationBudget {
        max_probes: MAX_CALIBRATION_PROBES + 1,
        ..CalibrationBudget::default()
    };
    assert!(CalibrationSession::start(BackendMode::LocalConnectProxy, over).is_err());

    let over_bytes = CalibrationBudget {
        max_total_bytes: MAX_CALIBRATION_TOTAL_BYTES + 1,
        ..CalibrationBudget::default()
    };
    assert!(CalibrationSession::start(BackendMode::LocalConnectProxy, over_bytes).is_err());

    // Single pass without independent confirmation must be rejected.
    let mut unconfirmed =
        CalibrationSession::start(BackendMode::LocalConnectProxy, CalibrationBudget::default())
            .unwrap();
    assert!(unconfirmed
        .record_probe("tls_split", 128, 100, FlowOutcome::Success, false)
        .is_err());
    unconfirmed
        .record_probe("direct", 1024, 100, FlowOutcome::Success, false)
        .unwrap();
    assert_eq!(
        unconfirmed.finish(),
        CalibrationVerdict::Rejected {
            reason: "missing_independent_confirmation"
        }
    );

    // Independent confirmation succeeds inside budget.
    let mut confirmed =
        CalibrationSession::start(BackendMode::LocalConnectProxy, CalibrationBudget::default())
            .unwrap();
    confirmed
        .record_probe("direct", 1024, 100, FlowOutcome::Success, false)
        .unwrap();
    confirmed
        .record_probe("direct", 1024, 100, FlowOutcome::Success, true)
        .unwrap();
    assert_eq!(
        confirmed.finish(),
        CalibrationVerdict::Confirmed {
            strategy_id: "direct".into()
        }
    );
}

#[test]
fn update_verification_blocks_downgrade_and_rolls_back_crash() {
    use crate::update::{
        sha256_hex, verify_manifest, ReleaseManifest, UpdateExpectations, UpdateJournal,
        UpdateState,
    };

    let digest = sha256_hex(b"release-payload");
    let manifest = ReleaseManifest {
        version: "1.2.0".into(),
        ipc_protocol_version: 1,
        team_id: "TEAM123456".into(),
        bundle_id: "com.adaptivedpi.mac".into(),
        payload_sha256: digest.clone(),
        signature_present: true,
    };
    let ok = verify_manifest(
        &manifest,
        &UpdateExpectations {
            current_version: "1.1.3",
            expected_team_id: "TEAM123456",
            expected_bundle_id: "com.adaptivedpi.mac",
            expected_ipc_version: 1,
            actual_payload_sha256: &digest,
        },
    );
    assert!(ok.allowed);

    let downgrade = verify_manifest(
        &manifest,
        &UpdateExpectations {
            current_version: "1.2.0",
            expected_team_id: "TEAM123456",
            expected_bundle_id: "com.adaptivedpi.mac",
            expected_ipc_version: 1,
            actual_payload_sha256: &digest,
        },
    );
    assert!(!downgrade.allowed);
    assert_eq!(downgrade.reason, "downgrade_or_same_version");

    let bad_sha = verify_manifest(
        &manifest,
        &UpdateExpectations {
            current_version: "1.1.3",
            expected_team_id: "TEAM123456",
            expected_bundle_id: "com.adaptivedpi.mac",
            expected_ipc_version: 1,
            actual_payload_sha256: &"0".repeat(64),
        },
    );
    assert!(!bad_sha.allowed);
    assert_eq!(bad_sha.reason, "sha256_mismatch");

    let unsigned = ReleaseManifest {
        signature_present: false,
        ..manifest.clone()
    };
    let no_sig = verify_manifest(
        &unsigned,
        &UpdateExpectations {
            current_version: "1.1.3",
            expected_team_id: "TEAM123456",
            expected_bundle_id: "com.adaptivedpi.mac",
            expected_ipc_version: 1,
            actual_payload_sha256: &digest,
        },
    );
    assert!(!no_sig.allowed);
    assert_eq!(no_sig.reason, "missing_signature");

    let mut journal = UpdateJournal::idle("1.1.3");
    journal.stage("1.2.0");
    assert!(journal.recover_interrupted());
    assert_eq!(journal.state, UpdateState::RolledBack);
    assert_eq!(journal.previous_version, "1.1.3");
    assert!(!journal.recover_interrupted());
}

#[test]
fn metrics_snapshot_tracks_decisions_bytes_outcomes_and_reloads() {
    let raw = MacProfile::default_local().to_toml().unwrap();
    let store = Store::new(&raw, RULES).unwrap();
    store.record_decision("direct");
    store.record_decision("unsupported");
    store.record_bytes(120, 480);
    store
        .record_outcome("direct", FlowOutcome::Cancelled, Duration::from_secs(1))
        .unwrap();
    assert!(store.reload(&raw, "version=2").is_err());
    store.reload(&raw, RULES).unwrap();
    let snap = store.metrics_snapshot();
    assert_eq!(snap.generation, 2);
    assert_eq!(snap.decisions.direct, 1);
    assert_eq!(snap.decisions.unsupported, 1);
    assert_eq!(snap.bytes.upstream, 120);
    assert_eq!(snap.bytes.downstream, 480);
    assert_eq!(snap.outcomes.cancelled, 1);
    assert_eq!(snap.reloads.committed, 1);
    assert_eq!(snap.reloads.rejected, 1);
}

#[cfg(target_os = "macos")]
#[test]
fn migrate_and_atomic_write_preserve_user_rules() {
    use crate::files::{migrate_windows_domains, write_atomic_file};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("adpi-migrate-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

    let base_bytes = RULES.as_bytes();
    let user_rules = "version=1\n[[rules]]\npattern=\"safe.example.org\"\naction=\"exclude\"\n";
    write_atomic_file(&dir, "domains.toml", base_bytes).unwrap();
    write_atomic_file(&dir, "domains.user.toml", user_rules.as_bytes()).unwrap();

    let report = migrate_windows_domains(
        &dir.join("domains.toml"),
        Some(&dir.join("domains.user.toml")),
        BackendMode::LocalConnectProxy,
    )
    .unwrap();
    assert!(report.valid);
    assert!(report.service_toml_ignored);
    assert_eq!(report.base_rules, 3);
    assert_eq!(report.user_rules_preserved, 1);
    assert!(report.unsupported_strategies.contains(&"tls_split".into()));
    assert!(report.unsupported_strategies.contains(&"fake".into()));

    assert!(write_atomic_file(&dir, "../escape.toml", b"x").is_err());
    fs::remove_dir_all(&dir).unwrap();
}

fn synthetic_client_hello(host: &str) -> Vec<u8> {
    let host_bytes = host.as_bytes();
    let sni_name_len = host_bytes.len();
    let sni_list_len = 1 + 2 + sni_name_len;
    let sni_ext_len = 2 + sni_list_len;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xAA; 32]); // random
    body.push(0x00); // session_id_len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression methods
    body.extend_from_slice(&((4 + sni_ext_len) as u16).to_be_bytes()); // exts len
    body.extend_from_slice(&[0x00, 0x00]); // SNI ext type
    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    body.push(0x00); // host_name
    body.extend_from_slice(&(sni_name_len as u16).to_be_bytes());
    body.extend_from_slice(host_bytes);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let len = body.len();
    hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn tls_record_split_preserves_exact_payload_and_fails_open() {
    use crate::tls_split::{split_tls_record, TlsRecordSplitMode};

    let ch = synthetic_client_hello("www.youtube.com");
    let orig_payload = &ch[5..];

    for mode in [TlsRecordSplitMode::MidSld, TlsRecordSplitMode::SniExt] {
        let out = split_tls_record(&ch, mode).expect("valid client hello must split");
        assert_eq!(out.len(), ch.len() + 5);
        assert_eq!(&out[0..3], &[0x16, 0x03, 0x01]);
        let len1 = u16::from_be_bytes([out[3], out[4]]) as usize;
        let rec2_off = 5 + len1;
        assert_eq!(&out[rec2_off..rec2_off + 3], &[0x16, 0x03, 0x01]);
        let len2 = u16::from_be_bytes([out[rec2_off + 3], out[rec2_off + 4]]) as usize;
        assert_eq!(rec2_off + 5 + len2, out.len());

        let mut reassembled = Vec::with_capacity(orig_payload.len());
        reassembled.extend_from_slice(&out[5..rec2_off]);
        reassembled.extend_from_slice(&out[rec2_off + 5..]);
        assert_eq!(reassembled, orig_payload);

        if mode == TlsRecordSplitMode::MidSld {
            // Confirm split actually bisected "youtube".
            assert!(out[5..rec2_off].ends_with(b"you"));
            assert!(out[rec2_off + 5..].starts_with(b"tube.com"));
        }
    }

    // Fail-open passthrough for non-TLS, truncated, and empty inputs.
    assert!(split_tls_record(b"GET / HTTP/1.1\r\n\r\n", TlsRecordSplitMode::MidSld).is_none());
    assert!(split_tls_record(&ch[..10], TlsRecordSplitMode::MidSld).is_none());
    assert!(split_tls_record(&[], TlsRecordSplitMode::SniExt).is_none());
}

#[test]
fn pac_generator_routes_only_allowed_domains() {
    use crate::pac::generate_pac_script;

    let user = r#"version = 1
[[rules]]
pattern = "safe.example.org"
action = "exclude"
"#;
    let pac = generate_pac_script(RULES, Some(user), 10808).unwrap();
    assert!(pac.contains("PROXY 127.0.0.1:10808; SOCKS5 127.0.0.1:10808; DIRECT"));
    assert!(pac.contains("\"example.org\""));
    assert!(pac.contains("\"safe.example.org\""));
    assert!(pac.contains("\"blocked.example.org\""));
    assert!(pac.contains("192.168.*"));
    assert!(!pac.contains("100.64.*"));
    assert!(pac.contains("isCgnat(h)"));
    assert!(pac.contains("n < 64 || n > 127"));
    assert!(!pac.contains("192.0.2.0/24"));
    assert!(generate_pac_script(RULES, None, 0).is_err());
}

#[test]
fn macos_flow_strategies_supported_and_oob_disorder_rejected() {
    use crate::profile::{evaluate_strategy_support, BackendMode};

    for id in [
        "direct",
        "macos_tlsrec_midsld",
        "macos_tlsrec_sniext",
        "macos_clienthello_split",
        "macos_oob_split",
    ] {
        assert!(
            evaluate_strategy_support(BackendMode::LocalConnectProxy, id).supported,
            "{id} should be supported"
        );
    }
    let bad = evaluate_strategy_support(BackendMode::LocalConnectProxy, "oob+disorder");
    assert!(!bad.supported);
    assert_eq!(bad.reason, "incompatible_oob_and_disorder_on_macos");
}

#[test]
fn per_domain_failover_advances_and_recovers_on_success() {
    use crate::adaptive::{AdaptiveEngine, FlowOutcome};

    let engine = AdaptiveEngine::default();
    let t0 = Duration::from_secs(10);
    let host = " WWW.Example.ORG ";

    assert_eq!(
        engine.select_for_domain(host, true, t0),
        "macos_tlsrec_midsld"
    );
    assert!(!engine
        .record_domain_outcome(
            host,
            "macos_tlsrec_midsld",
            FlowOutcome::TransportFailure,
            t0
        )
        .unwrap());
    assert_eq!(
        engine.select_for_domain(host, true, t0),
        "macos_tlsrec_midsld"
    );
    assert!(engine
        .record_domain_outcome(
            host,
            "macos_tlsrec_midsld",
            FlowOutcome::ServiceFailure,
            t0 + Duration::from_secs(1),
        )
        .unwrap());
    assert_eq!(
        engine.select_for_domain(host, true, t0 + Duration::from_secs(2)),
        "macos_tlsrec_sniext"
    );

    // Exhaust second strategy -> third strategy.
    assert!(!engine
        .record_domain_outcome(
            host,
            "macos_tlsrec_sniext",
            FlowOutcome::TransportFailure,
            t0 + Duration::from_secs(2),
        )
        .unwrap());
    assert!(engine
        .record_domain_outcome(
            host,
            "macos_tlsrec_sniext",
            FlowOutcome::TransportFailure,
            t0 + Duration::from_secs(3),
        )
        .unwrap());
    assert_eq!(
        engine.select_for_domain(host, true, t0 + Duration::from_secs(4)),
        "macos_clienthello_split"
    );

    // Exhaust third strategy -> direct.
    assert!(!engine
        .record_domain_outcome(
            host,
            "macos_clienthello_split",
            FlowOutcome::ServiceFailure,
            t0 + Duration::from_secs(4),
        )
        .unwrap());
    assert!(engine
        .record_domain_outcome(
            host,
            "macos_clienthello_split",
            FlowOutcome::ServiceFailure,
            t0 + Duration::from_secs(5),
        )
        .unwrap());
    assert_eq!(
        engine.select_for_domain(host, true, t0 + Duration::from_secs(6)),
        "direct"
    );

    // After cooldown, half-open probe succeeds and recovers primary strategy.
    let after_cooldown = t0 + Duration::from_secs(40);
    assert_eq!(
        engine.select_for_domain(host, true, after_cooldown),
        "macos_tlsrec_midsld"
    );
    assert!(!engine
        .record_domain_outcome(
            host,
            "macos_tlsrec_midsld",
            FlowOutcome::Success,
            after_cooldown
        )
        .unwrap());
    assert_eq!(
        engine.select_for_domain(host, true, after_cooldown + Duration::from_secs(1)),
        "macos_tlsrec_midsld"
    );
}

#[test]
fn per_domain_selection_fails_open_for_unmatched_and_excluded() {
    let raw = MacProfile::default_local().to_toml().unwrap();
    let store = Store::new(&raw, RULES).unwrap();
    let t0 = Duration::from_secs(1);

    assert_eq!(
        store.select_strategy_for_host("www.example.org", t0),
        "macos_tlsrec_midsld"
    );
    assert_eq!(
        store.select_strategy_for_host("blocked.example.org", t0),
        "direct"
    );
    assert_eq!(
        store.select_strategy_for_host("local.example.org", t0),
        "direct"
    );
    assert_eq!(store.select_strategy_for_host("unknown.net", t0), "direct");
    assert_eq!(store.select_strategy_for_host("127.0.0.1", t0), "direct");
    assert_eq!(store.select_strategy_for_host("bad host", t0), "direct");
}

#[test]
fn per_domain_neutral_outcomes_never_fail_over() {
    use crate::adaptive::{AdaptiveEngine, FlowOutcome};

    let engine = AdaptiveEngine::default();
    let t0 = Duration::from_secs(5);
    for neutral in [
        FlowOutcome::Cancelled,
        FlowOutcome::PathChanged,
        FlowOutcome::Indeterminate,
        FlowOutcome::DnsFailure,
    ] {
        assert!(!engine
            .record_domain_outcome("video.example.org", "macos_tlsrec_midsld", neutral, t0)
            .unwrap());
        assert!(!engine
            .record_domain_outcome("video.example.org", "macos_tlsrec_midsld", neutral, t0)
            .unwrap());
    }
    assert_eq!(
        engine.select_for_domain("video.example.org", true, t0),
        "macos_tlsrec_midsld"
    );
    assert_eq!(engine.tracked_domain_count(), 0);
}

#[test]
fn per_domain_tracker_enforces_max_tracked_domains_cap() {
    use crate::adaptive::{AdaptiveEngine, FlowOutcome, MAX_TRACKED_DOMAINS};

    let engine = AdaptiveEngine::default();
    let t0 = Duration::from_secs(10);
    for i in 0..MAX_TRACKED_DOMAINS {
        let host = format!("d{i}.example.org");
        let _ = engine
            .record_domain_outcome(
                &host,
                "macos_tlsrec_midsld",
                FlowOutcome::TransportFailure,
                t0,
            )
            .unwrap();
    }
    assert_eq!(engine.tracked_domain_count(), MAX_TRACKED_DOMAINS);

    let overflow = "overflow.example.org";
    assert!(!engine
        .record_domain_outcome(
            overflow,
            "macos_tlsrec_midsld",
            FlowOutcome::TransportFailure,
            t0,
        )
        .unwrap());
    assert_eq!(engine.tracked_domain_count(), MAX_TRACKED_DOMAINS);
    assert_eq!(engine.select_for_domain(overflow, true, t0), "direct");
}
