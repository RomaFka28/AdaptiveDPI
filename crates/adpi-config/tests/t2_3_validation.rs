//! Validation and shipped-catalog tests for T2.3 (`syndata`, `voice_fake` v2, T2.2 fooling).

use std::path::PathBuf;

use adpi_config::{
    validate_bundle, ConfigBundle, RiskLevel, ServiceConfig, ValidationCode, VoiceFakeConfig,
    VoiceFakeMode,
};

fn repo_config_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config")
}

fn load_shipped_bundle() -> ConfigBundle {
    let dir = repo_config_dir();
    ConfigBundle::load(&dir).expect("shipped config loads")
}

#[test]
fn shipped_catalog_keeps_eight_enabled_and_adds_four_disabled_opt_in_profiles() {
    let bundle = load_shipped_bundle();
    validate_bundle(&bundle).expect("shipped bundle validates");

    let enabled: Vec<&str> = bundle
        .strategies
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(
        enabled,
        vec![
            "tls_split",
            "tls_multidisorder",
            "tls_fake_sni",
            "http_host_split",
            "tls_fake_badsum",
            "tls_fake_md5",
            "tls_split_wssize",
            "tls_fake_autottl",
        ]
    );

    let disabled: Vec<(&str, RiskLevel)> = bundle
        .strategies
        .iter()
        .filter(|s| !s.enabled)
        .map(|s| (s.id.as_str(), s.risk))
        .collect();
    assert_eq!(
        disabled,
        vec![
            ("tls_hostfakesplit", RiskLevel::Medium),
            ("tls_fake_ts_md5", RiskLevel::Medium),
            ("tls_seqovl_681", RiskLevel::Medium),
            ("tls_syndata", RiskLevel::High),
        ]
    );
}

#[test]
fn extended_fooling_parameters_validate_and_reject_seq_offset_conflict() {
    let mut bundle = load_shipped_bundle();
    let idx = bundle
        .strategies
        .iter()
        .position(|s| s.id.as_str() == "tls_fake_ts_md5")
        .expect("tls_fake_ts_md5");
    bundle.strategies[idx].enabled = true;
    validate_bundle(&bundle).expect("enabled tls_fake_ts_md5 validates");

    // Adding tcp_seq_offset alongside seq_offset > 0 must fail validation.
    let step_idx = bundle.strategies[idx]
        .steps
        .as_ref()
        .expect("steps")
        .iter()
        .position(|s| s.kind == "fake")
        .expect("fake step");
    bundle.strategies[idx].steps.as_mut().expect("steps")[step_idx]
        .parameters
        .insert("tcp_seq_offset".to_owned(), toml::Value::Integer(-500));
    let err = validate_bundle(&bundle).expect_err("conflict must fail");
    assert!(
        err.issues()
            .iter()
            .any(|i| i.code() == ValidationCode::InvalidStrategyParameter
                && i.field().ends_with("tcp_seq_offset")),
        "{err:?}"
    );

    // Setting seq_offset = 0 resolves the conflict and allows tcp_flags_unset_ack too.
    let step = &mut bundle.strategies[idx].steps.as_mut().expect("steps")[step_idx];
    step.parameters
        .insert("seq_offset".to_owned(), toml::Value::Integer(0));
    step.parameters
        .insert("tcp_flags_unset_ack".to_owned(), toml::Value::Boolean(true));
    validate_bundle(&bundle).expect("resolved tcp_seq_offset validates");
}

#[test]
fn syndata_requires_high_risk_xor_payload_and_single_step() {
    // Valid high-risk syndata with fake_host.
    let mut bundle = load_shipped_bundle();
    let idx = bundle
        .strategies
        .iter()
        .position(|s| s.id.as_str() == "tls_syndata")
        .expect("tls_syndata");
    bundle.strategies[idx].enabled = true;
    validate_bundle(&bundle).expect("valid tls_syndata");

    // Risk != high must fail.
    bundle.strategies[idx].risk = RiskLevel::Medium;
    let err = validate_bundle(&bundle).expect_err("medium risk must fail");
    assert!(
        err.issues()
            .iter()
            .any(|i| i.code() == ValidationCode::InvalidStrategyParameter
                && i.field().ends_with(".risk")),
        "{err:?}"
    );
    bundle.strategies[idx].risk = RiskLevel::High;

    // Both fake_host and payload_len must fail.
    bundle.strategies[idx].steps.as_mut().expect("steps")[0]
        .parameters
        .insert("payload_len".to_owned(), toml::Value::Integer(16));
    let err = validate_bundle(&bundle).expect_err("both fake_host and payload_len must fail");
    assert!(
        err.issues()
            .iter()
            .any(|i| i.field().ends_with(".payload_len")),
        "{err:?}"
    );

    // Neither fake_host nor payload_len must fail.
    bundle.strategies[idx].steps.as_mut().expect("steps")[0]
        .parameters
        .remove("fake_host");
    bundle.strategies[idx].steps.as_mut().expect("steps")[0]
        .parameters
        .remove("payload_len");
    let err = validate_bundle(&bundle).expect_err("missing both must fail");
    assert!(
        err.issues()
            .iter()
            .any(|i| i.code() == ValidationCode::MissingStrategyParameter),
        "{err:?}"
    );

    // Mixing syndata with split step must fail.
    bundle.strategies[idx].steps.as_mut().expect("steps")[0]
        .parameters
        .insert("payload_len".to_owned(), toml::Value::Integer(16));
    bundle.strategies[idx]
        .steps
        .as_mut()
        .expect("steps")
        .push(adpi_config::StrategyStep {
            kind: "split".to_owned(),
            parameters: [("split_offset".to_owned(), toml::Value::Integer(1))]
                .into_iter()
                .collect(),
        });
    let err = validate_bundle(&bundle).expect_err("mixing syndata with split must fail");
    assert!(
        err.issues()
            .iter()
            .any(|i| i.code() == ValidationCode::InvalidStrategySteps),
        "{err:?}"
    );
}

#[test]
fn voice_fake_v2_validates_and_skips_default_fields_on_serialize() {
    let default_fake = VoiceFakeConfig::default();
    let encoded = toml::to_string(&default_fake).expect("serialize default");
    assert!(!encoded.contains("mode"), "{encoded}");
    assert!(!encoded.contains("delay_ms"), "{encoded}");

    let mut bundle = load_shipped_bundle();
    bundle.service.voice.enabled = true;
    bundle.service.filter.udp = true;
    bundle.service.voice.fake = Some(VoiceFakeConfig {
        ttl: 0,
        repeats: 2,
        mode: VoiceFakeMode::PreJunk,
        delay_ms: 10,
    });
    validate_bundle(&bundle).expect("pre_junk with delay_ms=10 validates");

    // quic_initial with delay_ms > 0 fails.
    bundle.service.voice.fake = Some(VoiceFakeConfig {
        ttl: 0,
        repeats: 2,
        mode: VoiceFakeMode::QuicInitial,
        delay_ms: 1,
    });
    let err = validate_bundle(&bundle).expect_err("quic_initial delay must fail");
    assert!(
        err.issues()
            .iter()
            .any(|i| i.code() == ValidationCode::InvalidVoiceConfig
                && i.field() == "service.voice.fake.delay_ms"),
        "{err:?}"
    );

    // delay_ms > 50 fails.
    bundle.service.voice.fake = Some(VoiceFakeConfig {
        ttl: 0,
        repeats: 2,
        mode: VoiceFakeMode::PreJunk,
        delay_ms: 51,
    });
    let err = validate_bundle(&bundle).expect_err("delay_ms=51 must fail");
    assert!(
        err.issues()
            .iter()
            .any(|i| i.code() == ValidationCode::InvalidVoiceConfig
                && i.field() == "service.voice.fake.delay_ms"),
        "{err:?}"
    );

    // Default ServiceConfig stays valid without changing defaults.
    let _ = ServiceConfig::default();
}
