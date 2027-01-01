//! Behavioural tests for the versioned TOML schema and its semantic validation.

use std::path::{Path, PathBuf};

use adpi_config::{
    migrate_service_toml, quic_capture_enabled, validate_bundle, ConfigBundle, ConfigError,
    ConfigWarning, LearningProvenance, RuleAction, StartMode, UpdateMode, UpdateSource,
    ValidationCode, ValidationError, DNS_PIN_MAX_HOSTS, DNS_PIN_MAX_REFRESH_SECONDS,
    DNS_PIN_MIN_REFRESH_SECONDS, SCHEMA_VERSION,
};
use adpi_model::DomainName;

const SERVICE: &str = r#"version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = false
quic = false
ports = [80, 443]

[queue]
capacity = 1024
batch_size = 32
max_wait_micros = 2000

[limits]
start_mode = "demand"
auto_switch = false
max_switches_per_domain_per_hour = 6
max_probes_per_domain_per_hour = 12
min_dwell_seconds = 60
handshake_budget_micros = 5000
max_data_packets = 0

[limits.updates]
mode = "automatic"
source = "github_releases"

[breaker]
failures = 3
window_seconds = 60
cooldown_seconds = 60
"#;

const DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split", "tls_fake_sni"]
exclusions = ["cdn.discord.com"]

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "ads.example.com"
action = "exclude"
"#;

const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[strategies.parameters]
ttl = 3
fake_host = "example.org"
"#;

fn parse(service: &str, domains: &str, strategies: &str) -> ConfigBundle {
    ConfigBundle::from_toml_strs(service, domains, strategies).expect("fixture should parse")
}

fn valid_bundle() -> ConfigBundle {
    parse(SERVICE, DOMAINS, STRATEGIES)
}

fn bundle_with_service(service: &str) -> ConfigBundle {
    parse(service, DOMAINS, STRATEGIES)
}

/// Turns both opt-in filter switches on in the base fixture.
fn quic_filters() -> String {
    SERVICE
        .replace("udp = false", "udp = true")
        .replace("quic = false", "quic = true")
}

/// Adds the opt-in quic section with the given fake parameters.
fn with_quic_section(service: &str, ttl: u32, repeats: u32, host: &str) -> String {
    service.replace(
        "[queue]",
        &format!(
            "[quic]\nenabled = true\n\n[quic.fake]\nfake_host = \"{host}\"\nttl = {ttl}\nrepeats = {repeats}\n\n[queue]"
        ),
    )
}

/// Returns the base fixture with both switches and a complete quic section.
fn valid_quic_service() -> String {
    with_quic_section(&quic_filters(), 3, 2, "example.org")
}

/// Adds a fragment_bytes key to the enabled opt-in quic section.
fn with_fragment_bytes(service: &str, fragment_bytes: u32) -> String {
    service.replace(
        "[quic]\nenabled = true",
        &format!("[quic]\nenabled = true\nfragment_bytes = {fragment_bytes}"),
    )
}

fn assert_issue(error: &ValidationError, code: ValidationCode, field_fragment: &str) {
    assert!(
        error
            .issues()
            .iter()
            .any(|issue| issue.code() == code && issue.field().contains(field_fragment)),
        "expected {code:?} on a field containing {field_fragment:?}, got {error}"
    );
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate lives two levels below the workspace root")
        .to_path_buf()
}

#[test]
fn valid_v1_config_parses_and_validates() {
    let bundle = valid_bundle();

    assert_eq!(bundle.service.version, SCHEMA_VERSION);
    assert_eq!(bundle.domains.len(), 3);
    assert_eq!(bundle.strategies.len(), 2);
    assert_eq!(
        validate_bundle(&bundle).expect("valid fixture"),
        Vec::<ConfigWarning>::new()
    );
}

#[test]
fn legacy_queue_settings_preserve_values_and_warn_only_for_clamped_batches() {
    for batch_size in [1, 64, 65] {
        for wait in [0, 1, 2000, 20_000] {
            let service = SERVICE
                .replace("capacity = 1024", "capacity = 4096")
                .replace("batch_size = 32", &format!("batch_size = {batch_size}"))
                .replace(
                    "max_wait_micros = 2000",
                    &format!("max_wait_micros = {wait}"),
                );
            let bundle = ConfigBundle::from_toml_strs(&service, DOMAINS, STRATEGIES).unwrap();
            let queue = &bundle.service.queue;
            assert_eq!(queue.capacity, 4096);
            assert_eq!(queue.batch_size, batch_size);
            assert_eq!(queue.max_wait_micros, wait);
            if wait == 0 {
                let err = validate_bundle(&bundle).unwrap_err();
                assert!(err
                    .issues()
                    .iter()
                    .any(|issue| issue.field() == "service.queue.max_wait_micros"));
                continue;
            }
            let warnings = validate_bundle(&bundle).unwrap();
            if batch_size == 65 {
                assert_eq!(warnings.len(), 1);
                assert_eq!(warnings[0].code, "queue.batch_size_clamped");
                assert!(warnings[0].message.contains("65"));
                assert!(warnings[0].message.contains("64"));
            } else {
                assert!(warnings.is_empty());
            }
        }
    }
}

#[test]
fn default_service_config_is_safe() {
    let parsed = valid_bundle();
    let service = adpi_config::ServiceConfig::default();
    assert_eq!(service.version, SCHEMA_VERSION);
    assert_eq!(service.limits.start_mode, StartMode::Demand);
    assert!(!service.limits.auto_switch);
    assert_eq!(service.limits.updates.mode, UpdateMode::Automatic);
    assert_eq!(service.limits.updates.source, UpdateSource::GitHubReleases);
    assert!(
        service.limits.passive_failover.is_none(),
        "the legacy switch stays unset"
    );
    assert!(
        service.learning.passive_failover,
        "P4 enables passive failover for allowlist rules by default"
    );
    assert_eq!(
        service.limits.passive_failover_timeout_secs, 10,
        "the outcome bound defaults to 10 s even while the opt-in is off"
    );
    assert_eq!(service.limits.max_probes_per_domain_per_hour, 12);
    assert_eq!(
        service.limits.max_data_packets, 0,
        "the cutoff is off by default and keeps the previous behaviour"
    );
    assert!(service.filter.ipv4);
    assert!(service.filter.tcp);
    assert!(!service.filter.ipv6);
    assert!(!service.filter.udp);
    assert!(!service.filter.quic);
    assert!(!service.quic.enabled);
    assert!(service.quic.fake.is_none());
    assert_eq!(service.filter.ports, vec![80, 443]);

    let default_bundle = ConfigBundle {
        service,
        domains: parsed.domains,
        strategies: parsed.strategies,
    };
    validate_bundle(&default_bundle).expect("defaults must be safe");

    let parsed = valid_bundle().service;
    assert_eq!(parsed.limits.start_mode, StartMode::Demand);
    assert!(!parsed.limits.auto_switch);
    assert!(parsed.limits.passive_failover.is_none());
    assert!(parsed.learning.passive_failover);
    assert_eq!(parsed.limits.passive_failover_timeout_secs, 10);
    assert_eq!(parsed.limits.updates.mode, UpdateMode::Automatic);
    assert_eq!(parsed.limits.updates.source, UpdateSource::GitHubReleases);
    assert!(parsed.filter.ipv4);
    assert!(parsed.filter.tcp);
    assert!(!parsed.filter.ipv6);
    assert!(!parsed.filter.udp);
    assert!(!parsed.filter.quic);
    assert!(!parsed.quic.enabled);
    assert!(parsed.quic.fake.is_none());
    assert_eq!(parsed.filter.ports, vec![80, 443]);
}

#[test]
fn unknown_fields_are_rejected() {
    let service = SERVICE.replace("[filter]", "[filter]\nipv5 = true");
    let error = ConfigBundle::from_toml_strs(&service, DOMAINS, STRATEGIES).unwrap_err();
    match &error {
        ConfigError::Parse { message, .. } => assert!(message.contains("unknown field")),
        other => panic!("expected a schema parse error, got {other}"),
    }

    let domains = DOMAINS.replace(
        "strategy_candidates = [\"tls_split\"]",
        "strategy_candidate = [\"tls_split\"]",
    );
    let error = ConfigBundle::from_toml_strs(SERVICE, &domains, STRATEGIES).unwrap_err();
    match &error {
        ConfigError::Parse { message, .. } => assert!(message.contains("unknown field")),
        other => panic!("expected a schema parse error, got {other}"),
    }

    let strategies = STRATEGIES.replace("risk = \"low\"", "risks = \"low\"");
    let error = ConfigBundle::from_toml_strs(SERVICE, DOMAINS, &strategies).unwrap_err();
    match &error {
        ConfigError::Parse { message, .. } => assert!(message.contains("unknown field")),
        other => panic!("expected a schema parse error, got {other}"),
    }
}

#[test]
fn unsupported_versions_are_rejected() {
    for found in [2_i64, 0] {
        let service = SERVICE.replace("version = 1", &format!("version = {found}"));
        match ConfigBundle::from_toml_strs(&service, DOMAINS, STRATEGIES).unwrap_err() {
            ConfigError::UnsupportedVersion { file, found: value } => {
                assert_eq!(file, "service.toml");
                assert_eq!(value, found);
            }
            other => panic!("expected an unsupported service version, got {other}"),
        }
    }

    // A bundle assembled in Rust still fails validation instead of activating.
    let mut bundle = valid_bundle();
    bundle.service.version = 2;
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::UnsupportedVersion,
        "service.version",
    );

    let domains = DOMAINS.replace("version = 1", "version = 2");
    match ConfigBundle::from_toml_strs(SERVICE, &domains, STRATEGIES).unwrap_err() {
        ConfigError::UnsupportedVersion { file, found } => {
            assert_eq!(file, "domains.toml");
            assert_eq!(found, 2);
        }
        other => panic!("expected an unsupported version error, got {other}"),
    }

    let strategies = STRATEGIES.replace("version = 1", "version = 2");
    match ConfigBundle::from_toml_strs(SERVICE, DOMAINS, &strategies).unwrap_err() {
        ConfigError::UnsupportedVersion { file, found } => {
            assert_eq!(file, "strategies.toml");
            assert_eq!(found, 2);
        }
        other => panic!("expected an unsupported version error, got {other}"),
    }
}

#[test]
fn invalid_thresholds_are_rejected() {
    let cases = [
        ("capacity = 1024", "capacity = 0", "queue.capacity"),
        ("capacity = 1024", "capacity = 65537", "queue.capacity"),
        ("batch_size = 32", "batch_size = 0", "queue.batch_size"),
        ("batch_size = 32", "batch_size = 2048", "queue.batch_size"),
        (
            "max_wait_micros = 2000",
            "max_wait_micros = 0",
            "queue.max_wait_micros",
        ),
        (
            "max_wait_micros = 2000",
            "max_wait_micros = 20001",
            "queue.max_wait_micros",
        ),
        (
            "max_switches_per_domain_per_hour = 6",
            "max_switches_per_domain_per_hour = 0",
            "limits.max_switches_per_domain_per_hour",
        ),
        (
            "max_switches_per_domain_per_hour = 6",
            "max_switches_per_domain_per_hour = 61",
            "limits.max_switches_per_domain_per_hour",
        ),
        (
            "max_probes_per_domain_per_hour = 12",
            "max_probes_per_domain_per_hour = 0",
            "limits.max_probes_per_domain_per_hour",
        ),
        (
            "max_probes_per_domain_per_hour = 12",
            "max_probes_per_domain_per_hour = 61",
            "limits.max_probes_per_domain_per_hour",
        ),
        (
            "min_dwell_seconds = 60",
            "min_dwell_seconds = 0",
            "limits.min_dwell_seconds",
        ),
        (
            "min_dwell_seconds = 60",
            "min_dwell_seconds = 3601",
            "limits.min_dwell_seconds",
        ),
        (
            "handshake_budget_micros = 5000",
            "handshake_budget_micros = 0",
            "limits.handshake_budget_micros",
        ),
        (
            "handshake_budget_micros = 5000",
            "handshake_budget_micros = 50001",
            "limits.handshake_budget_micros",
        ),
        (
            "max_data_packets = 0",
            "max_data_packets = 4097",
            "limits.max_data_packets",
        ),
        ("failures = 3", "failures = 0", "breaker.failures"),
        ("failures = 3", "failures = 21", "breaker.failures"),
        (
            "window_seconds = 60",
            "window_seconds = 0",
            "breaker.window_seconds",
        ),
        (
            "cooldown_seconds = 60",
            "cooldown_seconds = 0",
            "breaker.cooldown_seconds",
        ),
        (
            "cooldown_seconds = 60",
            "cooldown_seconds = 3601",
            "breaker.cooldown_seconds",
        ),
    ];

    for (from, to, field) in cases {
        let service = SERVICE.replace(from, to);
        assert_ne!(
            service, SERVICE,
            "threshold case for {field} must change the TOML"
        );

        let bundle = bundle_with_service(&service);
        let error = validate_bundle(&bundle).unwrap_err();
        assert_issue(&error, ValidationCode::ThresholdOutOfRange, field);
    }
}

#[test]
fn missing_max_data_packets_keeps_the_cutoff_disabled() {
    let legacy = SERVICE.replace("max_data_packets = 0\n", "");
    assert_ne!(legacy, SERVICE, "the fixture must contain the cutoff field");

    let bundle = bundle_with_service(&legacy);
    assert_eq!(
        bundle.service.limits.max_data_packets, 0,
        "an older service.toml must keep parsing with the cutoff off"
    );
    validate_bundle(&bundle).expect("omitting the cutoff must stay valid");
}

#[test]
fn vpn_auto_pause_defaults_false_and_is_omitted_when_default() {
    let bundle = bundle_with_service(SERVICE);
    assert!(!bundle.service.limits.vpn_auto_pause);
    let serialized = toml::to_string(&bundle.service).expect("serialize service");
    assert!(
        !serialized.contains("vpn_auto_pause"),
        "default vpn_auto_pause=false must be omitted for rollback compatibility"
    );

    let enabled_toml = SERVICE.replace(
        "auto_switch = false\n",
        "auto_switch = false\nvpn_auto_pause = true\n",
    );
    let enabled = bundle_with_service(&enabled_toml);
    assert!(enabled.service.limits.vpn_auto_pause);
    let serialized_enabled = toml::to_string(&enabled.service).expect("serialize enabled");
    assert!(serialized_enabled.contains("vpn_auto_pause = true"));
}

#[test]
fn empty_allowlist_is_rejected() {
    let empty = "version = 1\n";
    let bundle = parse(SERVICE, empty, STRATEGIES);
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(&error, ValidationCode::EmptyAllowlist, "domains");

    let only_exclusions = r#"version = 1

[[rules]]
pattern = "example.com"
action = "exclude"
"#;
    let bundle = parse(SERVICE, only_exclusions, STRATEGIES);
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(&error, ValidationCode::EmptyAllowlist, "domains");
}

#[test]
fn invalid_strategy_reference_is_rejected() {
    let domains = DOMAINS.replacen(
        "\"tls_split\", \"tls_fake_sni\"",
        "\"tls_split\", \"tls_missing\"",
        1,
    );
    let bundle = parse(SERVICE, &domains, STRATEGIES);
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::UnknownStrategy,
        "strategy_candidates",
    );
    assert!(
        error.to_string().contains("tls_missing"),
        "error should name the unknown strategy: {error}"
    );

    let strategies = STRATEGIES.replace(
        "id = \"tls_fake_sni\"\nenabled = true",
        "id = \"tls_fake_sni\"\nenabled = false",
    );
    let bundle = parse(SERVICE, DOMAINS, &strategies);
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::UnknownStrategy,
        "strategy_candidates",
    );
}

#[test]
fn unsafe_mvp_settings_are_rejected() {
    let transport_cases = [
        ("ipv4 = true", "ipv4 = false"),
        ("tcp = true", "tcp = false"),
        ("ipv6 = false", "ipv6 = true"),
    ];
    for (from, to) in transport_cases {
        let service = SERVICE.replace(from, to);
        let bundle = bundle_with_service(&service);
        let error = validate_bundle(&bundle).unwrap_err();
        assert_issue(&error, ValidationCode::UnsafeTransport, "service.filter");
    }

    let service = SERVICE.replace("start_mode = \"demand\"", "start_mode = \"automatic\"");
    let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
    assert_issue(&error, ValidationCode::UnsafeStartMode, "limits.start_mode");

    let service = SERVICE.replace("auto_switch = false", "auto_switch = true");
    let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::UnsafeAutoSwitch,
        "limits.auto_switch",
    );
    let message = error
        .issues()
        .iter()
        .find(|issue| issue.code() == ValidationCode::UnsafeAutoSwitch)
        .map(|issue| issue.message())
        .unwrap_or_default();
    assert!(
        message.contains("auto-switch enable"),
        "the config gate must name the explicit admin command: {message}"
    );

    let service = SERVICE.replace("mode = \"automatic\"", "mode = \"manual\"");
    let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
    assert_issue(&error, ValidationCode::UnsafeUpdatePolicy, "limits.updates");
}

#[test]
fn narrow_inbound_is_opt_in_and_requires_ipv4_tcp_capture() {
    let bundle = valid_bundle();
    assert!(
        !bundle.service.filter.narrow_inbound,
        "the shipped default keeps the wide inbound clause"
    );

    let service = SERVICE.replace(
        "ports = [80, 443]",
        "narrow_inbound = true\nports = [80, 443]",
    );
    let bundle = bundle_with_service(&service);
    validate_bundle(&bundle).expect("the opt-in is valid with IPv4 TCP capture");
    assert!(bundle.service.filter.narrow_inbound);

    let without_tcp = service.replace("tcp = true", "tcp = false");
    let error = validate_bundle(&bundle_with_service(&without_tcp)).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::InvalidFilter,
        "service.filter.narrow_inbound",
    );
}

#[test]
fn quic_capture_requires_both_switches_and_the_opt_in_section() {
    let udp_only = SERVICE.replace("udp = false", "udp = true");
    let quic_only = SERVICE.replace("quic = false", "quic = true");
    let switches_without_section = quic_filters();
    let section_without_switches = with_quic_section(SERVICE, 3, 1, "example.org");

    for (service, field) in [
        (udp_only, "service.filter"),
        (quic_only, "service.filter"),
        (switches_without_section, "service.quic.enabled"),
        (section_without_switches, "service.filter"),
    ] {
        let bundle = bundle_with_service(&service);
        let error = validate_bundle(&bundle).unwrap_err();
        assert_issue(&error, ValidationCode::InvalidFilter, field);
        assert!(
            !quic_capture_enabled(&bundle.service),
            "an inconsistent opt-in must not enable capture"
        );
    }
}

#[test]
fn valid_quic_opt_in_parses_and_validates() {
    let bundle = bundle_with_service(&valid_quic_service());
    validate_bundle(&bundle).expect("a complete opt-in is valid");
    assert!(
        quic_capture_enabled(&bundle.service),
        "a complete opt-in satisfies the shared predicate"
    );

    assert!(bundle.service.filter.udp);
    assert!(bundle.service.filter.quic);
    assert!(bundle.service.quic.enabled);
    let fake = bundle.service.quic.fake.as_ref().expect("fake section");
    assert_eq!(fake.fake_host, "example.org");
    assert_eq!(fake.ttl, 3);
    assert_eq!(fake.repeats, 2);

    let defaults = SERVICE.replace(
        "[queue]",
        "[quic]\nenabled = false\n\n[quic.fake]\nfake_host = \"example.org\"\n\n[queue]",
    );
    let bundle = bundle_with_service(&defaults);
    validate_bundle(&bundle).expect("a disabled section with defaults is inert and valid");
    let fake = bundle.service.quic.fake.as_ref().expect("fake section");
    assert_eq!(fake.ttl, 3);
    assert_eq!(fake.repeats, 1);
}

#[test]
fn quic_fake_parameters_are_range_checked() {
    for (ttl, repeats, host, field) in [
        (0, 1, "example.org", "service.quic.fake.ttl"),
        (9, 1, "example.org", "service.quic.fake.ttl"),
        (3, 0, "example.org", "service.quic.fake.repeats"),
        (3, 9, "example.org", "service.quic.fake.repeats"),
        (3, 1, "not a domain", "service.quic.fake.fake_host"),
    ] {
        let service = with_quic_section(&quic_filters(), ttl, repeats, host);
        let bundle = bundle_with_service(&service);
        let error = validate_bundle(&bundle).unwrap_err();
        assert_issue(&error, ValidationCode::InvalidQuicConfig, field);
        assert!(!quic_capture_enabled(&bundle.service));
    }

    let missing = quic_filters().replace("[queue]", "[quic]\nenabled = true\n\n[queue]");
    let error = validate_bundle(&bundle_with_service(&missing)).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::InvalidQuicConfig,
        "service.quic.fake",
    );
}

#[test]
fn quic_fragment_bytes_are_range_checked() {
    for value in [8, 16, 1400] {
        let service = with_fragment_bytes(&valid_quic_service(), value);
        let bundle = bundle_with_service(&service);
        validate_bundle(&bundle).expect("a multiple of eight in range is valid");
        assert_eq!(bundle.service.quic.fragment_bytes, value);
        assert!(quic_capture_enabled(&bundle.service));
    }

    let off = with_fragment_bytes(&valid_quic_service(), 0);
    let bundle = bundle_with_service(&off);
    validate_bundle(&bundle).expect("zero keeps fragmentation off");
    assert_eq!(bundle.service.quic.fragment_bytes, 0);

    for value in [1, 4, 7, 9, 1408] {
        let service = with_fragment_bytes(&valid_quic_service(), value);
        let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
        assert_issue(
            &error,
            ValidationCode::InvalidQuicConfig,
            "service.quic.fragment_bytes",
        );
    }

    // An inert section is still a configuration mistake, not a silent default.
    let disabled = with_fragment_bytes(&with_quic_section(SERVICE, 3, 1, "example.org"), 7)
        .replace("enabled = true", "enabled = false");
    let error = validate_bundle(&bundle_with_service(&disabled)).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::InvalidQuicConfig,
        "service.quic.fragment_bytes",
    );
}

#[test]
fn quic_opt_in_still_rejects_ipv6() {
    let service = valid_quic_service().replace("ipv6 = false", "ipv6 = true");
    let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
    assert_issue(&error, ValidationCode::UnsafeTransport, "service.filter");
}

#[test]
fn invalid_ports_are_rejected() {
    for ports in [
        "ports = []",
        "ports = [80, 22]",
        "ports = [80, 8080]",
        "ports = [80, 9443]",
        "ports = [80, 80]",
        "ports = [80, 443, 2053, 2053]",
    ] {
        let service = SERVICE.replace("ports = [80, 443]", ports);
        let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
        assert_issue(&error, ValidationCode::InvalidFilter, "filter.ports");
    }
}

#[test]
fn optional_discord_tcp_ports_are_accepted() {
    assert_eq!(adpi_config::MVP_TCP_PORTS, [80, 443]);
    assert_eq!(
        adpi_config::DISCORD_OPTIONAL_TCP_PORTS,
        [2053, 2083, 2087, 2096, 8443]
    );
    assert_eq!(
        adpi_config::ALLOWED_TCP_PORTS,
        [80, 443, 2053, 2083, 2087, 2096, 8443]
    );
    assert_eq!(adpi_config::FilterConfig::default().ports, vec![80, 443]);

    let service = SERVICE.replace(
        "ports = [80, 443]",
        "ports = [80, 443, 2053, 2083, 2087, 2096, 8443]",
    );
    let warnings = validate_bundle(&bundle_with_service(&service))
        .expect("all optional Discord TCP ports must validate");
    assert!(
        warnings.is_empty(),
        "unexpected warnings for Discord TCP ports: {warnings:?}"
    );

    for port in adpi_config::DISCORD_OPTIONAL_TCP_PORTS {
        let service = SERVICE.replace("ports = [80, 443]", &format!("ports = [80, 443, {port}]"));
        validate_bundle(&bundle_with_service(&service))
            .unwrap_or_else(|err| panic!("Discord port {port} must be accepted: {err}"));
    }
}

#[test]
fn duplicate_strategy_ids_are_rejected() {
    let strategies = format!(
        "{STRATEGIES}\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"high\"\ncost = 5\n"
    );
    let bundle = parse(SERVICE, DOMAINS, &strategies);
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(&error, ValidationCode::DuplicateStrategy, "strategies");
}

#[test]
fn duplicate_domain_patterns_are_rejected() {
    let domains = format!(
        "{DOMAINS}\n[[rules]]\npattern = \"discord.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n"
    );
    let bundle = parse(SERVICE, &domains, STRATEGIES);
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::DuplicatePattern,
        "domains[3].pattern",
    );
    assert!(
        error.to_string().contains("discord.com"),
        "duplicate error must name the pattern, got {error}"
    );
}

#[test]
fn randomize_split_requires_sni_positions() {
    let positions = STRATEGIES.replace(
        "split_offset = 1",
        "split_positions = [\"sni\", \"midsld\"]\nrandomize_split = true",
    );
    validate_bundle(&parse(SERVICE, DOMAINS, &positions)).expect("randomized split is valid");

    let numeric = STRATEGIES.replace(
        "split_offset = 1",
        "split_offset = 1\nrandomize_split = true",
    );
    let error = validate_bundle(&parse(SERVICE, DOMAINS, &numeric)).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::InvalidStrategyParameter,
        "randomize_split",
    );

    let no_sni = STRATEGIES.replace(
        "split_offset = 1",
        "split_positions = [\"midsld\"]\nrandomize_split = true",
    );
    let error = validate_bundle(&parse(SERVICE, DOMAINS, &no_sni)).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::InvalidStrategyParameter,
        "randomize_split",
    );
}

#[test]
fn randomize_split_in_a_typed_step_requires_sni() {
    let valid = COMPOSITE_FIXTURE
        .replace(
            "split_positions = [\"midsld\"]",
            "split_positions = [\"sni\", \"midsld\"]",
        )
        .replace("disorder = true", "disorder = true\nrandomize_split = true");
    let domains = domains_for("composite_shipped");
    validate_bundle(&parse(SERVICE, &domains, &valid))
        .expect("a typed split step with sni and randomize validates");

    let invalid = COMPOSITE_FIXTURE.replace(
        "split_positions = [\"midsld\"]",
        "split_positions = [\"midsld\"]\nrandomize_split = true",
    );
    let error = composite_error(&invalid);
    assert_issue(
        &error,
        ValidationCode::InvalidStrategyParameter,
        "randomize_split",
    );
}

#[test]
fn malformed_domain_patterns_are_rejected() {
    for pattern in [
        "exa mple.com",
        "*discord.com",
        "foo.*.com",
        "*",
        "discord.com/path",
        "discord..com",
    ] {
        let domains = DOMAINS.replace("\"discord.com\"", &format!("\"{pattern}\""));
        assert_ne!(domains, DOMAINS, "malformed pattern must change the TOML");
        match ConfigBundle::from_toml_strs(SERVICE, &domains, STRATEGIES) {
            Err(ConfigError::Parse { message, .. }) => assert!(
                message.contains("pattern"),
                "error should name the rule pattern, got: {message}"
            ),
            other => panic!("expected a rule pattern parse error, got {other:?}"),
        }
    }
}

#[test]
fn validation_rejects_malformed_patterns_in_constructed_bundles() {
    let mut bundle = valid_bundle();
    bundle.domains[0].pattern = "bad pattern".to_owned();
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(&error, ValidationCode::InvalidPattern, "domains");
}

#[test]
fn domain_patterns_are_canonicalized_before_matching() {
    let domains = r#"version = 1

[[rules]]
pattern = "Discord.COM."
action = "allow"
strategy_candidates = ["tls_split"]
exclusions = ["CDN.Discord.COM."]

[[rules]]
pattern = "*.Example.COM."
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let bundle = parse(SERVICE, domains, STRATEGIES);

    assert_eq!(bundle.domains[0].pattern, "discord.com");
    assert_eq!(
        bundle.domains[0].exclusions,
        vec!["cdn.discord.com".to_owned()]
    );
    assert_eq!(bundle.domains[1].pattern, "*.example.com");

    let discord = DomainName::parse("Discord.COM.").unwrap();
    assert_eq!(discord.as_str(), "discord.com");
    assert!(bundle.domains[0].matches(&discord));
    assert!(!bundle.domains[0].matches(&DomainName::parse("cdn.discord.com").unwrap()));
    assert!(!bundle.domains[0].matches(&DomainName::parse("notdiscord.com").unwrap()));

    let wildcard = &bundle.domains[1];
    assert!(wildcard.matches(&DomainName::parse("cdn.example.com").unwrap()));
    assert!(!wildcard.matches(&DomainName::parse("example.com").unwrap()));
    assert!(!wildcard.matches(&DomainName::parse("badexample.com").unwrap()));
}

#[test]
fn constructed_bundles_can_be_canonicalized() {
    let mut bundle = valid_bundle();
    bundle.domains[0].pattern = "Discord.COM.".to_owned();
    bundle.domains[0].exclusions = vec!["CDN.Discord.COM.".to_owned()];

    bundle.canonicalize().expect("patterns canonicalize");
    assert_eq!(bundle.domains[0].pattern, "discord.com");
    assert_eq!(
        bundle.domains[0].exclusions,
        vec!["cdn.discord.com".to_owned()]
    );
    validate_bundle(&bundle).expect("canonical bundle validates");
}

#[test]
fn a_default_quic_section_is_omitted_from_persisted_snapshots() {
    let service = adpi_config::ServiceConfig::default();
    let text = toml::to_string(&service).expect("the service document serializes");
    assert!(
        !text.contains("[quic]"),
        "a default QUIC section must not break rollback to a pre-QUIC build: {text}"
    );
    let parsed: adpi_config::ServiceConfig =
        toml::from_str(&text).expect("a persisted service document round-trips");
    assert_eq!(parsed, service);

    let mut fragmenting = service.clone();
    fragmenting.quic.fragment_bytes = 8;
    let text = toml::to_string(&fragmenting).expect("a fragment position is persisted");
    assert!(
        text.contains("[quic]") && text.contains("fragment_bytes = 8"),
        "an operator-set fragment position must survive a snapshot: {text}"
    );
    let parsed: adpi_config::ServiceConfig =
        toml::from_str(&text).expect("the fragmenting document round-trips");
    assert_eq!(parsed, fragmenting);

    let mut enabled = service.clone();
    enabled.filter.udp = true;
    enabled.filter.quic = true;
    enabled.quic.enabled = true;
    enabled.quic.fake = Some(adpi_config::QuicFakeConfig {
        fake_host: "www.google.com".to_owned(),
        ttl: 3,
        repeats: 1,
    });
    let text = toml::to_string(&enabled).expect("an enabled QUIC section serializes");
    assert!(
        text.contains("[quic]"),
        "an operator-enabled section is persisted: {text}"
    );
    let parsed: adpi_config::ServiceConfig =
        toml::from_str(&text).expect("the enabled document round-trips");
    assert_eq!(parsed, enabled);
}

#[test]
fn a_default_narrow_inbound_is_omitted_from_persisted_snapshots() {
    let service = adpi_config::ServiceConfig::default();
    let text = toml::to_string(&service).expect("the service document serializes");
    assert!(
        !text.contains("narrow_inbound"),
        "an off switch must not break rollback to a build that predates it: {text}"
    );
    let parsed: adpi_config::ServiceConfig =
        toml::from_str(&text).expect("a persisted service document round-trips");
    assert_eq!(parsed, service);

    let mut narrowed = service.clone();
    narrowed.filter.narrow_inbound = true;
    let text = toml::to_string(&narrowed).expect("the opt-in is persisted");
    assert!(
        text.contains("narrow_inbound = true"),
        "an operator-enabled switch must survive a snapshot: {text}"
    );
    let parsed: adpi_config::ServiceConfig =
        toml::from_str(&text).expect("the narrowed document round-trips");
    assert_eq!(parsed, narrowed);
}

#[test]
fn legacy_passive_failover_stays_unset_and_round_trips() {
    let bundle = valid_bundle();
    assert!(
        bundle.service.limits.passive_failover.is_none(),
        "an absent legacy key stays unset; [learning] supplies the P4 default"
    );
    assert_eq!(
        bundle.service.limits.passive_failover_timeout_secs, 10,
        "an absent timeout key must default to 10 s"
    );

    let service = SERVICE.replace(
        "auto_switch = false",
        "auto_switch = false\npassive_failover = true\npassive_failover_timeout_secs = 30",
    );
    let bundle = bundle_with_service(&service);
    assert_eq!(bundle.service.limits.passive_failover, Some(true));
    assert_eq!(bundle.service.limits.passive_failover_timeout_secs, 30);
    validate_bundle(&bundle).expect("passive failover is independent of the auto_switch gate");

    let text = toml::to_string(&bundle.service).expect("service serializes");
    assert!(
        text.contains("passive_failover = true"),
        "an operator-enabled opt-in must survive a snapshot: {text}"
    );
    assert!(
        text.contains("passive_failover_timeout_secs = 30"),
        "a non-default outcome bound must survive a snapshot: {text}"
    );
    let parsed: adpi_config::ServiceConfig =
        toml::from_str(&text).expect("an enabled document round-trips");
    assert_eq!(parsed, bundle.service);

    // The off value is omitted so a rollback to a build without the field
    // keeps parsing the snapshot written by this one.
    let default = adpi_config::ServiceConfig::default();
    let text = toml::to_string(&default).expect("the default document serializes");
    assert!(
        !text.contains("passive_failover"),
        "an off switch must not break rollback to a build that predates it: {text}"
    );
    assert!(
        !text.contains("passive_failover_timeout_secs"),
        "the default bound is omitted too, so rollback keeps parsing: {text}"
    );
    let parsed: adpi_config::ServiceConfig =
        toml::from_str(&text).expect("a persisted default document round-trips");
    assert_eq!(parsed, default);
}

#[test]
fn learning_passive_failover_is_input_only_and_legacy_off_still_wins() {
    let config = adpi_config::ServiceConfig::default();
    assert!(
        config.learning.passive_failover,
        "P4 turns passive failover on for allowlist rules by default"
    );

    // [learning] is input-only: snapshots carry the effective switch in the
    // legacy key, which an older build already parses. The default snapshot
    // stays free of both keys and therefore rolls back to opt-in behaviour.
    let text = toml::to_string(&config).expect("default service serializes");
    assert!(!text.contains("[learning]"), "input-only section: {text}");
    assert!(
        !text.contains("passive_failover"),
        "no effective switch is written for the default: {text}"
    );

    let mut off = config.clone();
    off.learning.passive_failover = false;
    let text = toml::to_string(&off).expect("disabled service serializes");
    assert!(
        !text.contains("[learning]"),
        "the section is never written to a snapshot: {text}"
    );

    // An explicit legacy value survives a snapshot and takes precedence, so a
    // rollback and an operator's old opt-out keep working.
    let mut legacy_off = config.clone();
    legacy_off.limits.passive_failover = Some(false);
    let text = toml::to_string(&legacy_off).expect("legacy off serializes");
    assert!(text.contains("passive_failover = false"), "{text}");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("legacy off parses");
    assert_eq!(parsed.limits.passive_failover, Some(false));
}

#[test]
fn a_learning_kill_switch_survives_the_snapshot_and_wins_over_legacy_on() {
    let mut config = adpi_config::ServiceConfig::default();
    config.learning.passive_failover = false;
    // A legacy true must not resurrect a feature the new kill switch turned off.
    config.limits.passive_failover = Some(true);
    config.resolve_learning();
    assert!(!config.learning.passive_failover);

    let text = toml::to_string(&config).expect("service serializes");
    let mut parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("snapshot parses");
    // The input-only section is gone; the legacy key carries the kill switch.
    parsed.resolve_learning();
    assert!(!parsed.learning.passive_failover);
    assert_eq!(
        parsed.limits.passive_failover,
        Some(false),
        "the kill switch is encoded in the legacy key"
    );
}

#[test]
fn a_learning_only_kill_switch_is_normalized_when_parsing_sources() {
    let service = format!("{SERVICE}\n[learning]\npassive_failover = false\n");
    let bundle = bundle_with_service(&service);
    assert!(
        !bundle.service.learning.passive_failover,
        "the source switch is parsed"
    );
    assert_eq!(
        bundle.service.limits.passive_failover,
        Some(false),
        "parsing encodes the kill switch into the legacy key"
    );
}
#[test]
fn learning_provenance_reports_learning_when_learning_turns_off() {
    let service = SERVICE
        .replace(
            "auto_switch = false",
            "auto_switch = false\npassive_failover = true",
        )
        .to_owned()
        + "\n[learning]\npassive_failover = false\n";
    let bundle = bundle_with_service(&service);

    let provenance = bundle.service.effective_learning_provenance();
    assert_eq!(provenance.source_section, "learning");
    assert!(
        !provenance.effective,
        "learning off stays off over limits on"
    );
    assert!(!provenance.learning_value);
    assert_eq!(provenance.limits_value, Some(true));
    assert_eq!(bundle.service.learning_provenance, Some(provenance));
}

#[test]
fn learning_provenance_reports_limits_kill_switch_over_learning_on() {
    let service = SERVICE
        .replace(
            "auto_switch = false",
            "auto_switch = false\npassive_failover = false",
        )
        .to_owned()
        + "\n[learning]\npassive_failover = true\n";
    let bundle = bundle_with_service(&service);

    let provenance = bundle.service.effective_learning_provenance();
    assert_eq!(provenance.source_section, "limits");
    assert!(!provenance.effective, "the limits kill switch always wins");
    assert!(provenance.learning_value);
    assert_eq!(provenance.limits_value, Some(false));
}

#[test]
fn learning_provenance_defaults_to_on() {
    let bundle = valid_bundle();
    let provenance = bundle.service.effective_learning_provenance();
    assert_eq!(provenance.source_section, "default");
    assert!(provenance.effective);
    assert!(provenance.learning_value);
    assert_eq!(provenance.limits_value, None);
    assert_eq!(provenance, LearningProvenance::default());
    assert_eq!(
        adpi_config::ServiceConfig::default().effective_learning_provenance(),
        LearningProvenance::default()
    );
}

#[test]
fn learning_provenance_survives_repeated_resolve_and_old_snapshots_still_load() {
    let mut config = adpi_config::ServiceConfig::default();
    config.learning.passive_failover = false;
    config.limits.passive_failover = Some(true);
    config.resolve_learning();
    // Load, config apply and the store resolve in sequence; recapturing
    // the normalised values would lose the learning source.
    config.resolve_learning();
    let provenance = config.effective_learning_provenance();
    assert_eq!(provenance.source_section, "learning");
    assert!(!provenance.effective);
    assert_eq!(provenance.limits_value, Some(true));

    // Snapshots stay byte-compatible: no provenance key is written, so a
    // snapshot without the field (written by an older build) still loads.
    let text = toml::to_string(&config).expect("service serializes");
    assert!(!text.contains("learning_provenance"), "{text}");
    assert!(!text.contains("learning_value"), "{text}");
    assert!(!text.contains("[learning]"), "{text}");
    let mut parsed: adpi_config::ServiceConfig =
        toml::from_str(&text).expect("snapshot without the field loads");
    parsed.resolve_learning();
    assert!(!parsed.learning.passive_failover);
    assert_eq!(parsed.limits.passive_failover, Some(false));
    // The snapshot cannot carry the source: the encoded kill switch
    // re-derives as the limits source, with the effective value intact.
    assert_eq!(
        parsed.effective_learning_provenance().source_section,
        "limits"
    );
    assert_eq!(parsed, config, "provenance must not affect bundle equality");

    // A clone mutated after resolving recaptures instead of keeping the
    // stale source: limits is still the encoded kill switch here.
    let mut mutated = config.clone();
    mutated.learning.passive_failover = true;
    mutated.resolve_learning();
    let mutated = mutated.effective_learning_provenance();
    assert_eq!(mutated.source_section, "limits");
    assert!(mutated.learning_value);
}

#[test]
fn passive_failover_timeout_is_bounded() {
    for (value, accepted) in [(0_u32, false), (1, true), (120, true), (121, false)] {
        let service = SERVICE.replace(
            "auto_switch = false",
            &format!("auto_switch = false\npassive_failover = true\npassive_failover_timeout_secs = {value}"),
        );
        let bundle = bundle_with_service(&service);
        if accepted {
            validate_bundle(&bundle).unwrap_or_else(|error| {
                panic!("{value} s must be accepted, got {error}");
            });
            assert_eq!(bundle.service.limits.passive_failover_timeout_secs, value);
        } else {
            let error = validate_bundle(&bundle).expect_err("out-of-range timeout is rejected");
            assert_issue(
                &error,
                ValidationCode::ThresholdOutOfRange,
                "service.limits.passive_failover_timeout_secs",
            );
        }
    }
}

#[test]
fn shipped_config_files_are_valid_and_keep_safe_defaults() {
    let bundle =
        ConfigBundle::load(&workspace_root().join("config")).expect("shipped config loads");
    let warnings = validate_bundle(&bundle).expect("shipped config validates");
    assert!(
        !warnings
            .iter()
            .any(|warning| warning.code == "strategy.fake_tls_without_split"),
        "the shipped fake TLS profile must carry a split: {warnings:?}"
    );

    let service = &bundle.service;
    assert_eq!(service.version, SCHEMA_VERSION);
    assert_eq!(service.limits.start_mode, StartMode::Demand);
    assert!(!service.limits.auto_switch);
    assert!(service.limits.passive_failover.is_none());
    assert!(service.learning.passive_failover);
    assert_eq!(service.limits.passive_failover_timeout_secs, 10);
    assert_eq!(service.limits.updates.mode, UpdateMode::Automatic);
    assert_eq!(service.limits.updates.source, UpdateSource::GitHubReleases);
    assert!(
        service.dns_pin.enabled,
        "the shipped document pins the hijacked name"
    );
    assert_eq!(
        service.dns_pin.hosts,
        vec!["yt3.ggpht.com".to_owned(), "tr.rbxcdn.com".to_owned()]
    );
    assert_eq!(
        service.dns_pin.refresh_seconds, 600,
        "the shipped document re-checks the pin"
    );
    assert!(
        service.dns_pin.verify,
        "the shipped document proves its pins"
    );
    assert!(service.filter.ipv4);
    assert!(service.filter.tcp);
    assert!(!service.filter.ipv6);
    assert!(
        service.filter.udp,
        "the shipped document enables UDP capture for Discord voice"
    );
    assert!(!service.filter.quic);
    assert!(
        service.voice.enabled,
        "the shipped document enables Discord voice"
    );
    let voice_fake = service.voice.fake.as_ref().expect("voice fake profile");
    assert_eq!(voice_fake.ttl, 0);
    assert_eq!(voice_fake.repeats, 6);
    assert_eq!(service.filter.ports, vec![80, 443]);

    let allow: Vec<&str> = bundle
        .domains
        .iter()
        .filter(|rule| rule.action == RuleAction::Allow)
        .map(|rule| rule.pattern.as_str())
        .collect();
    for expected in [
        "discord.com",
        "youtube.com",
        "x.com",
        "github.com",
        "roblox.com",
        "*.rbxcdn.com",
        "roblox-api.arkoselabs.com",
    ] {
        assert!(
            allow.contains(&expected),
            "missing allow rule for {expected}"
        );
    }
    assert!(bundle.strategies.len() >= 3);
    let enabled_count = bundle
        .strategies
        .iter()
        .filter(|strategy| strategy.enabled)
        .count();
    assert!(enabled_count >= 8);
    let disabled_ids: Vec<&str> = bundle
        .strategies
        .iter()
        .filter(|strategy| !strategy.enabled)
        .map(|strategy| strategy.id.as_str())
        .collect();
    assert_eq!(
        disabled_ids,
        vec![
            "tls_hostfakesplit",
            "tls_fake_ts_md5",
            "tls_seqovl_681",
            "tls_syndata",
        ]
    );

    let fake = bundle
        .strategies
        .iter()
        .find(|strategy| strategy.id.as_str() == "tls_fake_sni")
        .expect("the shipped configuration keeps the fake TLS strategy");
    assert_eq!(
        fake.parameters
            .get("split_offset")
            .and_then(toml::Value::as_integer),
        Some(1),
        "the shipped fake TLS profile splits right after the record header"
    );
    // A/B 2026-12-08: две копии дают тот же результат, что шесть, но без
    // трёхкратных дублей и лишних ACK.
    assert_eq!(
        fake.parameters
            .get("repeats")
            .and_then(toml::Value::as_integer),
        Some(2)
    );
    assert_eq!(
        fake.parameters
            .get("seq_offset")
            .and_then(toml::Value::as_integer),
        Some(1000)
    );
}

#[test]
fn migration_defaults_missing_version_with_a_warning() {
    let without_version = SERVICE
        .strip_prefix("version = 1\n")
        .expect("fixture starts with a version line");

    let (service, warnings) =
        migrate_service_toml(without_version).expect("legacy document migrates");
    assert_eq!(service.version, SCHEMA_VERSION);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "schema.version_defaulted");

    let unsupported = SERVICE.replace("version = 1", "version = 2");
    assert!(matches!(
        migrate_service_toml(&unsupported),
        Err(ConfigError::UnsupportedVersion { file, found }) if file == "service.toml" && found == 2
    ));

    // A BOM is legal only at the very start, so the injected version line
    // must go after it.
    let with_bom = format!("\u{feff}{without_version}");
    let (service, warnings) =
        migrate_service_toml(&with_bom).expect("BOM legacy document migrates");
    assert_eq!(service.version, SCHEMA_VERSION);
    assert_eq!(warnings.len(), 1);
}

fn single_strategy(id: &str, parameters: &str) -> String {
    format!(
        "version = 1\n\n[[strategies]]\nid = \"{id}\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\n{parameters}"
    )
}

fn domains_for(id: &str) -> String {
    format!(
        "version = 1\n\n[[rules]]\npattern = \"discord.com\"\naction = \"allow\"\nstrategy_candidates = [\"{id}\"]\n"
    )
}

fn validate_strategy_warnings(id: &str, parameters: &str) -> Vec<ConfigWarning> {
    let domains = domains_for(id);
    let strategies = single_strategy(id, parameters);
    let bundle = ConfigBundle::from_toml_strs(SERVICE, &domains, &strategies)
        .unwrap_or_else(|error| panic!("fixture for {id} should parse: {error}"));
    validate_bundle(&bundle)
        .unwrap_or_else(|error| panic!("fixture for {id} should validate: {error}"))
}

fn validate_strategy(id: &str, parameters: &str) -> ValidationError {
    let domains = domains_for(id);
    let strategies = single_strategy(id, parameters);
    let bundle = ConfigBundle::from_toml_strs(SERVICE, &domains, &strategies)
        .unwrap_or_else(|error| panic!("fixture for {id} should parse: {error}"));
    validate_bundle(&bundle).expect_err("invalid strategy parameters must be rejected")
}

#[test]
fn legacy_service_document_without_version_loads_with_a_warning() {
    let legacy = SERVICE
        .strip_prefix("version = 1\n")
        .expect("fixture starts with a version line");

    let (bundle, warnings) =
        ConfigBundle::from_toml_strs_with_warnings(legacy, DOMAINS, STRATEGIES)
            .expect("legacy document migrates instead of failing");
    assert_eq!(bundle.service.version, SCHEMA_VERSION);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "schema.version_defaulted");
}

#[test]
fn parse_diagnostics_preserve_line_and_column() {
    let service = SERVICE.replace("[filter]", "[filter]\nipv5 = true");
    match ConfigBundle::from_toml_strs(&service, DOMAINS, STRATEGIES).unwrap_err() {
        ConfigError::Parse {
            message,
            line,
            column,
            ..
        } => {
            assert!(message.contains("unknown field"), "got {message}");
            assert_eq!(line, Some(4), "unknown field is on line 4");
            assert_eq!(column, Some(1), "unknown field starts in column 1");
        }
        other => panic!("expected a parse error, got {other}"),
    }
}

#[test]
fn missing_required_strategy_parameters_are_rejected() {
    let cases = [
        ("tls_split", "", "split_offset"),
        ("tls_fake_sni", "ttl = 3\n", "fake_host"),
        ("tls_fake_sni", "fake_host = \"example.org\"\n", "ttl"),
        ("http_host_split", "", "split_offset"),
    ];

    for (id, parameters, missing) in cases {
        let error = validate_strategy(id, parameters);
        assert_issue(&error, ValidationCode::MissingStrategyParameter, missing);
    }
}

#[test]
fn invalid_strategy_parameter_types_and_ranges_are_rejected() {
    let cases = [
        ("tls_split", "split_offset = \"1\"\n", "split_offset"),
        ("tls_split", "split_offset = 0\n", "split_offset"),
        ("tls_split", "split_offset = 16385\n", "split_offset"),
        (
            "tls_fake_sni",
            "fake_host = \"not a host\"\nttl = 3\n",
            "fake_host",
        ),
        ("tls_fake_sni", "fake_host = 7\nttl = 3\n", "fake_host"),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 17\n",
            "ttl",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 8\nfake_template = \"unknown\"\n",
            "fake_template",
        ),
        ("http_host_split", "split_offset = 70000\n", "split_offset"),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nrepeats = 0\n",
            "repeats",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nrepeats = 9\n",
            "repeats",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nseq_offset = 65536\n",
            "seq_offset",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nsplit_offset = 0\n",
            "split_offset",
        ),
        ("tls_split", "split_offset = 1\ndisorder = 1\n", "disorder"),
        ("tls_split", "split_offset = 1\nseqovl = 1025\n", "seqovl"),
        ("tls_split", "split_offset = 1\nseqovl = -1\n", "seqovl"),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nsplit_offset = 1\nseqovl = 1025\n",
            "seqovl",
        ),
    ];

    for (id, parameters, field) in cases {
        let error = validate_strategy(id, parameters);
        assert_issue(&error, ValidationCode::InvalidStrategyParameter, field);
    }
}

#[test]
fn fake_tls_without_split_warns_about_a_whole_client_hello() {
    let parameters = "fake_host = \"example.org\"\nttl = 8\nrepeats = 6\nseq_offset = 1000\n";
    let warnings = validate_strategy_warnings("tls_fake_sni", parameters);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.code == "strategy.fake_tls_without_split"),
        "unexpected warnings: {warnings:?}"
    );
}

#[test]
fn oversized_split_offset_for_fake_tls_warns_only_about_the_split() {
    // The shipped profile pairs repeats with split_offset, so the missing-split
    // warning must stay silent here.

    let parameters = "fake_host = \"example.org\"\nttl = 3\nrepeats = 6\nseq_offset = 1000\nsplit_offset = 2000\n";
    let warnings = validate_strategy_warnings("tls_fake_sni", parameters);
    assert!(
        warnings.iter().any(
            |warning| warning.code == "strategy.split_offset_above_typical_mtu"
                && warning.message.contains("only the split is inert")
        ),
        "unexpected warnings: {warnings:?}"
    );
    assert!(
        !warnings
            .iter()
            .any(|warning| warning.code == "strategy.fake_tls_without_split"),
        "a configured split must not trigger the missing-split warning: {warnings:?}"
    );
}

#[test]
fn unknown_strategy_parameters_and_ids_are_rejected() {
    let error = validate_strategy("tls_split", "split_offset = 1\nbogus = 2\n");
    assert_issue(&error, ValidationCode::UnknownStrategyParameter, "bogus");

    let error = validate_strategy("tls_custom", "");
    assert_issue(
        &error,
        ValidationCode::UnknownStrategyId,
        "strategies[0].id",
    );
}

#[test]
fn unavailable_strategy_profiles_and_parameters_fail_closed() {
    let error = validate_strategy("tls_disorder", "first_segment = 2\nsecond_segment = 1\n");
    assert_issue(
        &error,
        ValidationCode::UnknownStrategyId,
        "strategies[0].id",
    );

    let error = validate_strategy("tls_split", "split_offset = 1\nrepeat = 1\n");
    assert_issue(&error, ValidationCode::UnknownStrategyParameter, "repeat");

    let error = validate_strategy(
        "tls_fake_sni",
        "fake_host = \"example.org\"\nttl = 3\nrepeat = 1\n",
    );
    assert_issue(&error, ValidationCode::UnknownStrategyParameter, "repeat");
}

#[test]
fn shipped_config_lists_only_implemented_profiles_and_parameters() {
    let bundle =
        ConfigBundle::load(&workspace_root().join("config")).expect("shipped config loads");
    validate_bundle(&bundle).expect("shipped config validates");

    let ids: Vec<&str> = bundle
        .strategies
        .iter()
        .map(|strategy| strategy.id.as_str())
        .collect();
    assert!(
        !ids.contains(&"tls_disorder"),
        "shipped config must not list unimplemented strategy tls_disorder"
    );
    for strategy in &bundle.strategies {
        assert!(
            !strategy.parameters.contains_key("repeat"),
            "{} must not declare the unimplemented repeat parameter",
            strategy.id
        );
    }
}

#[test]
fn shipped_config_offers_an_implemented_alternative_for_every_allowed_domain() {
    let bundle =
        ConfigBundle::load(&workspace_root().join("config")).expect("shipped config loads");
    let enabled: Vec<&str> = bundle
        .strategies
        .iter()
        .filter(|strategy| strategy.enabled)
        .map(|strategy| strategy.id.as_str())
        .collect();

    for rule in bundle
        .domains
        .iter()
        .filter(|rule| rule.action == RuleAction::Allow)
    {
        let distinct: std::collections::BTreeSet<&str> = rule
            .strategy_candidates
            .iter()
            .map(|candidate| candidate.as_str())
            .collect();
        assert!(
            distinct.len() >= 2,
            "{} must list at least two candidates so the selector can switch",
            rule.pattern
        );
        for candidate in &distinct {
            assert!(
                enabled.iter().any(|enabled_id| enabled_id == candidate),
                "{} candidate {candidate} must be an enabled, implemented strategy",
                rule.pattern
            );
        }
    }
}

#[test]
fn retired_alpha_configuration_explains_the_compatibility_break() {
    let error = validate_strategy("tls_disorder", "first_segment = 2\nsecond_segment = 1\n");
    assert_issue(
        &error,
        ValidationCode::UnknownStrategyId,
        "strategies[0].id",
    );
    assert!(
        error.issues().iter().any(|issue| issue
            .message()
            .contains("never had a runtime implementation")),
        "retired strategy diagnostic must explain the compatibility break: {error}"
    );

    let error = validate_strategy("tls_split", "split_offset = 1\nrepeat = 1\n");
    assert_issue(&error, ValidationCode::UnknownStrategyParameter, "repeat");
    assert!(
        error
            .issues()
            .iter()
            .any(|issue| issue.message().contains("does not change behaviour")),
        "retired parameter diagnostic must explain that behaviour is unchanged: {error}"
    );

    // A user who removed the strategy block but left the domain candidate must
    // still see the compatibility explanation, not only "not present".
    let bundle = ConfigBundle::from_toml_strs(
        SERVICE,
        &domains_for("tls_disorder"),
        &single_strategy("tls_split", "split_offset = 1\n"),
    )
    .expect("fixture with a retired domain candidate parses");
    let error = validate_bundle(&bundle).expect_err("missing strategy must fail closed");
    assert_issue(
        &error,
        ValidationCode::UnknownStrategy,
        "strategy_candidates",
    );
    assert!(
        error.issues().iter().any(|issue| issue
            .message()
            .contains("never had a runtime implementation")),
        "retired domain candidate must explain the compatibility break: {error}"
    );
}

#[test]
fn large_split_offsets_are_accepted_with_an_inert_warning() {
    let bundle = ConfigBundle::from_toml_strs(
        SERVICE,
        &domains_for("tls_split"),
        &single_strategy("tls_split", "split_offset = 2048\n"),
    )
    .expect("large but in-range offset parses");

    let warnings = validate_bundle(&bundle).expect("in-range offset must stay accepted");
    assert!(
        warnings.iter().any(|warning| {
            warning.code == "strategy.split_offset_above_typical_mtu"
                && warning.message.contains("2048")
        }),
        "a split offset above a typical MTU payload must be reported as possibly inert: {warnings:?}"
    );
}

#[test]
fn a_large_split_offset_advisory_follows_the_profile_shape() {
    let domains = domains_for("composite_shipped");
    let fake_and_split = COMPOSITE_FIXTURE.replace(
        "split_positions = [\"midsld\"]\ndisorder = true\nseqovl = 8",
        "split_offset = 2048",
    );
    let bundle = ConfigBundle::from_toml_strs(SERVICE, &domains, &fake_and_split)
        .expect("the fake+split fixture parses");
    let warnings = validate_bundle(&bundle).expect("an in-range offset stays accepted");
    let advisory = warnings
        .iter()
        .find(|warning| warning.code == "strategy.split_offset_above_typical_mtu")
        .expect("a large offset in a composite is reported");
    assert!(
        advisory
            .message
            .contains("fake ClientHello copies are still emitted"),
        "a fake step keeps fakes even when the split is inert: {}",
        advisory.message
    );

    let split_only = r#"version = 1

[[strategies]]
id = "composite_shipped"
enabled = true
risk = "low"
cost = 10

[[strategies.steps]]
kind = "split"
split_offset = 2048
"#;
    let bundle = ConfigBundle::from_toml_strs(SERVICE, &domains, split_only)
        .expect("the split-only fixture parses");
    let warnings = validate_bundle(&bundle).expect("an in-range offset stays accepted");
    let advisory = warnings
        .iter()
        .find(|warning| warning.code == "strategy.split_offset_above_typical_mtu")
        .expect("a large offset in a split-only composite is reported");
    assert!(
        advisory.message.contains("falls back to direct"),
        "a split-only profile becomes inert: {}",
        advisory.message
    );
}

#[test]
fn split_offset_warning_uses_the_strategy_specific_mtu_limit() {
    // tls_split counts from the TLS record payload: 1448 - 5 header - 1 byte
    // tail leaves 1442 as the largest useful offset.
    let tls_accepted = ConfigBundle::from_toml_strs(
        SERVICE,
        &domains_for("tls_split"),
        &single_strategy("tls_split", "split_offset = 1442\n"),
    )
    .expect("boundary offset parses");
    assert!(
        validate_bundle(&tls_accepted)
            .expect("1442 still leaves one byte of the TLS record")
            .is_empty(),
        "1442 still splits one IPv4/TCP segment with timestamps"
    );

    let tls_warned = ConfigBundle::from_toml_strs(
        SERVICE,
        &domains_for("tls_split"),
        &single_strategy("tls_split", "split_offset = 1443\n"),
    )
    .expect("boundary offset parses");
    let warnings = validate_bundle(&tls_warned).expect("1443 stays accepted");
    assert!(
        warnings.iter().any(|warning| {
            warning.code == "strategy.split_offset_above_typical_mtu"
                && warning.message.contains("1443")
                && warning.message.contains("1442")
        }),
        "tls_split must warn with the offending offset and its 1442 limit: {warnings:?}"
    );

    // http_host_split counts from the TCP payload, so its documented boundary
    // is the full 1448-byte payload of a timestamped segment.
    let http_accepted = ConfigBundle::from_toml_strs(
        SERVICE,
        &domains_for("http_host_split"),
        &single_strategy("http_host_split", "split_offset = 1448\n"),
    )
    .expect("boundary offset parses");
    assert!(
        validate_bundle(&http_accepted)
            .expect("1448 is the documented TCP payload boundary")
            .is_empty(),
        "1448 is still within the documented single-segment boundary"
    );

    let http_warned = ConfigBundle::from_toml_strs(
        SERVICE,
        &domains_for("http_host_split"),
        &single_strategy("http_host_split", "split_offset = 1449\n"),
    )
    .expect("boundary offset parses");
    let warnings = validate_bundle(&http_warned).expect("1449 stays accepted");
    assert!(
        warnings.iter().any(|warning| {
            warning.code == "strategy.split_offset_above_typical_mtu"
                && warning.message.contains("1449")
                && warning.message.contains("1448")
        }),
        "http_host_split must warn with the offending offset and its 1448 limit: {warnings:?}"
    );
}

#[test]
fn non_finite_strategy_parameters_are_rejected() {
    let mut bundle = valid_bundle();
    bundle
        .strategies
        .get_mut(0)
        .expect("fixture has a strategy")
        .parameters
        .insert("split_offset".to_owned(), toml::Value::Float(f64::NAN));

    let error = validate_bundle(&bundle).expect_err("NaN parameters must not activate");
    assert_issue(
        &error,
        ValidationCode::InvalidStrategyParameter,
        "split_offset",
    );
}

#[test]
fn non_integer_version_diagnostic_keeps_its_span() {
    let service = SERVICE.replace("version = 1", "version = \"one\"");
    match ConfigBundle::from_toml_strs(&service, DOMAINS, STRATEGIES).unwrap_err() {
        ConfigError::Parse { line, column, .. } => {
            assert_eq!(line, Some(1));
            assert!(column.is_some(), "the parser must report a column");
        }
        other => panic!("expected a parse error, got {other}"),
    }
}

#[test]
fn ip_literals_and_tld_wildcards_are_not_domain_policy_patterns() {
    // A bare IPv4 address is rejected while the pattern is canonicalized: it
    // must use CIDR notation instead of being read as four numeric labels.
    let bare_ipv4 = DOMAINS.replacen("discord.com", "127.0.0.1", 1);
    assert!(matches!(
        ConfigBundle::from_toml_strs(SERVICE, &bare_ipv4, STRATEGIES),
        Err(ConfigError::Parse { .. })
    ));

    for pattern in ["*.com", "localhost"] {
        let domains = DOMAINS.replacen("discord.com", pattern, 1);
        let bundle = parse(SERVICE, &domains, STRATEGIES);
        let error = validate_bundle(&bundle).expect_err("unsafe domain pattern must fail");
        assert_issue(&error, ValidationCode::InvalidPattern, "pattern");
    }
}

#[test]
fn ipv6_literal_is_rejected_during_domain_canonicalization() {
    let domains = DOMAINS.replacen("discord.com", "::1", 1);
    assert!(matches!(
        ConfigBundle::from_toml_strs(SERVICE, &domains, STRATEGIES),
        Err(ConfigError::Parse { .. })
    ));
}

#[test]
fn partial_filter_section_requires_its_fields() {
    let service = r#"version = 1

[filter]
ipv4 = true
"#;
    match ConfigBundle::from_toml_strs(service, DOMAINS, STRATEGIES).unwrap_err() {
        ConfigError::Parse { message, .. } => assert!(message.contains("missing field")),
        other => panic!("expected a missing-field parse error, got {other}"),
    }
}

#[test]
fn legacy_parse_diagnostic_removes_the_injected_version_line() {
    let legacy = "[queue]\ncapacity = \"bad\"\n";
    match ConfigBundle::from_toml_strs(legacy, DOMAINS, STRATEGIES).unwrap_err() {
        ConfigError::Parse { line, column, .. } => {
            assert_eq!(line, Some(2), "the injected version line must be removed");
            assert!(column.is_some(), "the parser must report a column");
        }
        other => panic!("expected a parse error, got {other}"),
    }
}

#[test]
fn selector_safety_bounds_are_enforced() {
    for (from, to, field) in [
        (
            "max_switches_per_domain_per_hour = 6",
            "max_switches_per_domain_per_hour = 7",
            "limits.max_switches_per_domain_per_hour",
        ),
        (
            "min_dwell_seconds = 60",
            "min_dwell_seconds = 59",
            "limits.min_dwell_seconds",
        ),
        (
            "cooldown_seconds = 60",
            "cooldown_seconds = 59",
            "service.breaker.cooldown_seconds",
        ),
    ] {
        let service = SERVICE.replace(from, to);
        let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
        assert_issue(&error, ValidationCode::ThresholdOutOfRange, field);
    }

    assert!(
        validate_bundle(&bundle_with_service(SERVICE)).is_ok(),
        "the boundary values 6 switches, 60 s dwell and 60 s cooldown are valid"
    );
}

#[test]
fn semantic_split_positions_and_fake_modifiers_are_accepted() {
    let strategies = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld", "endhost"]

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[strategies.parameters]
sni = "cover.example"
ttl = 3
repeats = 2
split_positions = ["midsld"]
rnd = true
dupsid = true
tcp_md5 = true
tcp_ts_up = true
ack_offset = -100
badsum = true
"#;
    let bundle = parse(SERVICE, DOMAINS, strategies);
    validate_bundle(&bundle).expect("the new opt-in parameters must validate");

    // The rotation list replaces the explicit fake SNI and stays compatible
    // with the legacy fake_host spelling.
    let rotation = strategies.replace(
        "sni = \"cover.example\"",
        "fake_host = \"cover.example\"\nrndsni = [\"a.example\", \"b.example\"]",
    );
    let bundle = parse(SERVICE, DOMAINS, &rotation);
    validate_bundle(&bundle).expect("rndsni with fake_host must validate");
}

#[test]
fn split_position_offsets_and_ip_id_zero_are_accepted() {
    let strategies = single_strategy(
        "tls_multidisorder",
        "split_positions = [\"sld+3\", \"midsld-1\", \"endhost-1\"]\ndisorder = true\n",
    );
    let bundle =
        ConfigBundle::from_toml_strs(SERVICE, &domains_for("tls_multidisorder"), &strategies)
            .expect("the offset fixture parses");
    validate_bundle(&bundle).expect("split offsets must validate");

    let strategies = single_strategy(
        "tls_fake_sni",
        "fake_host = \"cover.example\"\nttl = 3\nip_id_zero = true\n",
    );
    let bundle = ConfigBundle::from_toml_strs(SERVICE, &domains_for("tls_fake_sni"), &strategies)
        .expect("the fake fixture parses");
    validate_bundle(&bundle).expect("ip_id_zero must validate");

    for bad in ["sld+65", "midsld-100", "foo+1", "sni+"] {
        let error = validate_strategy(
            "tls_multidisorder",
            &format!("split_positions = [\"{bad}\"]\ndisorder = true\n"),
        );
        assert_issue(
            &error,
            ValidationCode::InvalidStrategyParameter,
            "split_positions",
        );
    }
}
#[test]
fn disorder_and_seqovl_validate_only_on_top_of_a_real_split() {
    let strategies = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 16
disorder = true
seqovl = 16

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[strategies.parameters]
fake_host = "example.org"
ttl = 3
repeats = 2
split_positions = ["sni"]
disorder = true
seqovl = 8
"#;
    let bundle = parse(SERVICE, DOMAINS, strategies);
    validate_bundle(&bundle).expect("disorder and seqovl with a real split must validate");

    // The upper bound mirrors TlsRecordSplitProfile::MAX_SEQOVL; explicit zero
    // means "no overlap" and is accepted.
    let boundary = strategies.replace("seqovl = 16", "seqovl = 1024");
    let bundle = parse(SERVICE, DOMAINS, &boundary);
    validate_bundle(&bundle).expect("the 1024-byte overlap is accepted");

    let no_overlap = strategies.replace("seqovl = 8", "seqovl = 0");
    let bundle = parse(SERVICE, DOMAINS, &no_overlap);
    validate_bundle(&bundle).expect("explicit zero disables the overlap");

    let error = validate_strategy("http_host_split", "split_offset = 1\nseqovl = 1\n");
    assert_issue(&error, ValidationCode::UnknownStrategyParameter, "seqovl");
    let error = validate_strategy("http_host_split", "split_offset = 1\ndisorder = true\n");
    assert_issue(&error, ValidationCode::UnknownStrategyParameter, "disorder");
}

#[test]
fn tls_multidisorder_accepts_the_split_schema_and_requires_a_real_split() {
    for parameters in [
        "split_positions = [\"sni\", \"midsld\"]\ndisorder = true\n",
        "split_offset = 16\ndisorder = true\nseqovl = 16\n",
    ] {
        let strategies = single_strategy("tls_multidisorder", parameters);
        let bundle =
            ConfigBundle::from_toml_strs(SERVICE, &domains_for("tls_multidisorder"), &strategies)
                .expect("the multidisorder fixture parses");
        validate_bundle(&bundle).expect("the split schema and disorder must validate");
    }

    let error = validate_strategy("tls_multidisorder", "disorder = true\n");
    assert_issue(
        &error,
        ValidationCode::MissingStrategyParameter,
        "split_offset",
    );

    let error = validate_strategy(
        "tls_multidisorder",
        "split_offset = 1\nsplit_positions = [\"sni\"]\ndisorder = true\n",
    );
    assert_issue(
        &error,
        ValidationCode::InvalidStrategyParameter,
        "split_positions",
    );

    let error = validate_strategy("tls_multidisorder", "disorder = true\nseqovl = 8\n");
    assert_issue(&error, ValidationCode::InvalidStrategyParameter, "seqovl");

    let error = validate_strategy(
        "tls_multidisorder",
        "split_positions = [\"sni\"]\nbogus = 1\n",
    );
    assert_issue(&error, ValidationCode::UnknownStrategyParameter, "bogus");
}

#[test]
fn invalid_semantic_split_and_fake_parameter_combinations_are_rejected() {
    let cases = [
        (
            "tls_split",
            "split_positions = [\"nope\"]\n",
            "split_positions",
        ),
        ("tls_split", "split_positions = []\n", "split_positions"),
        (
            "tls_split",
            "split_positions = [\"sni\", \"sni\"]\n",
            "split_positions",
        ),
        (
            "tls_split",
            "split_offset = 1\nsplit_positions = [\"sni\"]\n",
            "split_positions",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nsplit_offset = 1\nsplit_positions = [\"sni\"]\n",
            "split_positions",
        ),
        (
            "tls_fake_sni",
            "sni = \"example.org\"\nrndsni = [\"a.example\"]\nttl = 3\n",
            "rndsni",
        ),
        (
            "tls_fake_sni",
            "sni = \"example.org\"\nfake_host = \"example.net\"\nttl = 3\n",
            "sni",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nack_offset = 65536\n",
            "ack_offset",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nack_offset = -65536\n",
            "ack_offset",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nrnd = 1\n",
            "rnd",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nrndsni = []\n",
            "rndsni",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nseqovl = 1\n",
            "seqovl",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nrndsni = [\"bad host\"]\n",
            "rndsni",
        ),
        (
            "tls_split",
            "split_positions = [\"sni\", \"sni\", \"sni\", \"sni\", \"sni\", \"sni\", \"sni\", \"sni\", \"sni\"]\n",
            "split_positions",
        ),
    ];

    for (id, parameters, field) in cases {
        let error = validate_strategy(id, parameters);
        assert_issue(&error, ValidationCode::InvalidStrategyParameter, field);
    }

    // http_host_split has no semantic positions: the parameter is unknown, not
    // merely invalid, so the diagnostic lists the supported names.
    let error = validate_strategy(
        "http_host_split",
        "split_offset = 1\nsplit_positions = [\"sni\"]\n",
    );
    assert_issue(
        &error,
        ValidationCode::UnknownStrategyParameter,
        "split_positions",
    );
}

#[test]
fn fake_tls_with_split_positions_does_not_warn_about_a_whole_client_hello() {
    let parameters =
        "fake_host = \"example.org\"\nttl = 8\nrepeats = 6\nsplit_positions = [\"sni\"]\n";
    let warnings = validate_strategy_warnings("tls_fake_sni", parameters);
    assert!(
        !warnings
            .iter()
            .any(|warning| warning.code == "strategy.fake_tls_without_split"),
        "a configured split must not trigger the missing-split warning: {warnings:?}"
    );
}

#[test]
fn suffix_and_ipv4_cidr_rules_validate_and_normalize() {
    let domains = r#"version = 1

[[rules]]
pattern = "*.Example.COM."
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "203.0.113.0/24"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "198.51.100.7/32"
action = "exclude"
"#;
    let bundle = parse(SERVICE, domains, STRATEGIES);
    validate_bundle(&bundle).expect("all three pattern kinds validate");

    assert_eq!(bundle.domains[0].pattern, "*.example.com");
    assert_eq!(bundle.domains[1].pattern, "203.0.113.0/24");
    assert_eq!(bundle.domains[2].pattern, "198.51.100.7/32");
}

#[test]
fn non_canonical_ipv4_rule_patterns_are_rejected_at_parse_time() {
    for pattern in [
        "2001:db8::/32",
        "203.0.113.1/24",
        "203.0.113.0/33",
        "203.0.113.0/024",
        "203.0.113.0:443/24",
        " 203.0.113.0/24",
        "203.0.113.0",
    ] {
        let domains = format!(
            "version = 1\n\n[[rules]]\npattern = {pattern:?}\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n"
        );
        assert!(
            ConfigBundle::from_toml_strs(SERVICE, &domains, STRATEGIES).is_err(),
            "{pattern:?} must not parse as a rule pattern"
        );
    }
}

#[test]
fn a_cidr_rule_cannot_list_domain_exclusions() {
    let domains = r#"version = 1

[[rules]]
pattern = "203.0.113.0/24"
action = "allow"
strategy_candidates = ["tls_split"]
exclusions = ["cdn.example.com"]
"#;
    let bundle = parse(SERVICE, domains, STRATEGIES);
    let error = validate_bundle(&bundle).expect_err("a CIDR rule cannot carry domain exclusions");
    assert_issue(
        &error,
        ValidationCode::InvalidPattern,
        "domains[0].exclusions",
    );
}

#[test]
fn an_exclude_rule_cannot_list_exclusions() {
    let domains = r#"version = 1

[[rules]]
pattern = "*.example.com"
action = "exclude"
exclusions = ["kept.example.com"]
"#;
    let bundle = parse(SERVICE, domains, STRATEGIES);
    let error = validate_bundle(&bundle).expect_err("an exclude rule cannot carve names back in");
    assert_issue(
        &error,
        ValidationCode::InvalidPattern,
        "domains[0].exclusions",
    );
}

const COMPOSITE_FIXTURE: &str = r#"version = 1

[[strategies]]
id = "composite_shipped"
enabled = true
risk = "medium"
cost = 20

[[strategies.steps]]
kind = "fake"
fake_host = "www.google.com"
ttl = 8
repeats = 6
badsum = true
seq_offset = 1000

[[strategies.steps]]
kind = "split"
split_positions = ["midsld"]
disorder = true
seqovl = 8
"#;

fn composite_error(strategies: &str) -> ValidationError {
    let domains = domains_for("composite_shipped");
    let bundle = ConfigBundle::from_toml_strs(SERVICE, &domains, strategies)
        .unwrap_or_else(|error| panic!("composite fixture should parse: {error}"));
    validate_bundle(&bundle).expect_err("invalid composite steps must be rejected")
}

#[test]
fn typed_fake_and_split_steps_validate() {
    let domains = domains_for("composite_shipped");
    let bundle = parse(SERVICE, &domains, COMPOSITE_FIXTURE);
    validate_bundle(&bundle).expect("fake+split composite must validate");

    let strategy = &bundle.strategies[0];
    assert!(
        strategy.parameters.is_empty(),
        "a composed profile uses steps, not flat parameters"
    );
    let steps = strategy.steps.as_deref().expect("steps are present");
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].kind, "fake");
    assert_eq!(steps[0].parameters["ttl"].as_integer(), Some(8));
    assert_eq!(steps[0].parameters["badsum"].as_bool(), Some(true));
    assert_eq!(steps[1].kind, "split");
    assert_eq!(
        steps[1].parameters["split_positions"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
}

#[test]
fn composed_steps_round_trip_through_a_persisted_snapshot() {
    let domains = domains_for("composite_shipped");
    let bundle = parse(SERVICE, &domains, COMPOSITE_FIXTURE);
    let encoded = toml::to_string_pretty(&toml::Value::try_from(&bundle).expect("serializes"))
        .expect("encodes");
    let decoded: ConfigBundle = toml::from_str(&encoded).expect("decodes");
    assert_eq!(
        decoded.strategies[0].steps, bundle.strategies[0].steps,
        "a composite survives the active snapshot round trip"
    );

    // A legacy profile keeps the earlier document shape: no empty steps key
    // appears, so existing snapshots stay byte-compatible.
    let encoded = toml::to_string_pretty(
        &toml::Value::try_from(parse(SERVICE, DOMAINS, STRATEGIES)).expect("serializes"),
    )
    .expect("encodes");
    assert!(
        !encoded.contains("steps"),
        "flat profiles must not serialize a steps key: {encoded}"
    );
}

#[test]
fn split_only_and_fake_only_composites_validate() {
    let fake_only = COMPOSITE_FIXTURE
        .split("\n[[strategies.steps]]\nkind = \"split\"")
        .next()
        .expect("fixture has a split step");
    let domains = domains_for("composite_shipped");
    let bundle = parse(SERVICE, &domains, fake_only);
    validate_bundle(&bundle).expect("fake-only composite must validate");

    let split_only = fake_only.replace(
        "kind = \"fake\"\nfake_host = \"www.google.com\"\nttl = 8\nrepeats = 6\nseq_offset = 1000",
        "kind = \"split\"\nsplit_offset = 1",
    );
    let bundle = parse(SERVICE, &domains, &split_only);
    validate_bundle(&bundle).expect("split-only composite must validate");
}

#[test]
fn composite_step_shape_errors_are_rejected() {
    let domains = domains_for("composite_shipped");
    let empty = r#"version = 1

[[strategies]]
id = "composite_shipped"
enabled = true
risk = "medium"
cost = 20
steps = []
"#;
    let bundle = ConfigBundle::from_toml_strs(SERVICE, &domains, empty)
        .expect("the empty list still parses");
    assert_issue(
        &validate_bundle(&bundle).expect_err("empty steps must fail"),
        ValidationCode::InvalidStrategySteps,
        "steps",
    );

    let unknown = COMPOSITE_FIXTURE.replace("kind = \"fake\"", "kind = \"accelerate\"");
    assert_issue(
        &composite_error(&unknown),
        ValidationCode::InvalidStrategySteps,
        "steps[0].kind",
    );

    let duplicate = COMPOSITE_FIXTURE.replace("kind = \"split\"", "kind = \"fake\"");
    assert_issue(
        &composite_error(&duplicate),
        ValidationCode::InvalidStrategySteps,
        "steps[1].kind",
    );

    let mixed = COMPOSITE_FIXTURE.replace(
        "[[strategies.steps]]\nkind = \"fake\"",
        "[strategies.parameters]\nsplit_offset = 1\n\n[[strategies.steps]]\nkind = \"fake\"",
    );
    assert_issue(
        &composite_error(&mixed),
        ValidationCode::InvalidStrategySteps,
        "parameters",
    );
}

#[test]
fn composite_step_parameter_errors_are_rejected() {
    let fake_with_split =
        COMPOSITE_FIXTURE.replace("seq_offset = 1000", "seq_offset = 1000\nsplit_offset = 1");
    assert_issue(
        &composite_error(&fake_with_split),
        ValidationCode::UnknownStrategyParameter,
        "steps[0].split_offset",
    );

    let split_with_fake = COMPOSITE_FIXTURE.replace(
        "split_positions = [\"midsld\"]",
        "split_positions = [\"midsld\"]\nfake_host = \"cover.example\"",
    );
    assert_issue(
        &composite_error(&split_with_fake),
        ValidationCode::UnknownStrategyParameter,
        "steps[1].fake_host",
    );

    let missing_ttl = COMPOSITE_FIXTURE.replace("ttl = 8\n", "");
    assert_issue(
        &composite_error(&missing_ttl),
        ValidationCode::MissingStrategyParameter,
        "steps[0].ttl",
    );

    let missing_split = COMPOSITE_FIXTURE.replace(
        "split_positions = [\"midsld\"]\ndisorder = true\nseqovl = 8",
        "disorder = true",
    );
    assert_issue(
        &composite_error(&missing_split),
        ValidationCode::MissingStrategyParameter,
        "steps[1].split_offset",
    );

    let both_splits = COMPOSITE_FIXTURE.replace(
        "split_positions = [\"midsld\"]",
        "split_positions = [\"midsld\"]\nsplit_offset = 1",
    );
    assert_issue(
        &composite_error(&both_splits),
        ValidationCode::InvalidStrategyParameter,
        "steps[1].split_positions",
    );

    let no_fake_sni = COMPOSITE_FIXTURE.replace("fake_host = \"www.google.com\"\n", "");
    assert_issue(
        &composite_error(&no_fake_sni),
        ValidationCode::MissingStrategyParameter,
        "steps[0].fake_host",
    );
}

#[test]
fn voice_section_requires_udp_and_a_complete_fake() {
    let udp_on = SERVICE.replace("udp = false", "udp = true");
    let valid = format!("{udp_on}\n[voice]\nenabled = true\n[voice.fake]\nttl = 3\nrepeats = 6\n");
    validate_bundle(&bundle_with_service(&valid)).expect("voice config must validate");

    // ttl = 0 keeps the captured TTL and is the default.
    let keep_ttl =
        format!("{udp_on}\n[voice]\nenabled = true\n[voice.fake]\nttl = 0\nrepeats = 6\n");
    validate_bundle(&bundle_with_service(&keep_ttl)).expect("ttl = 0 must validate");

    let missing_fake = format!("{udp_on}\n[voice]\nenabled = true\n");
    assert_issue(
        &validate_bundle(&bundle_with_service(&missing_fake)).unwrap_err(),
        ValidationCode::InvalidVoiceConfig,
        "service.voice.fake",
    );

    let no_udp =
        format!("{SERVICE}\n[voice]\nenabled = true\n[voice.fake]\nttl = 3\nrepeats = 6\n");
    assert_issue(
        &validate_bundle(&bundle_with_service(&no_udp)).unwrap_err(),
        ValidationCode::InvalidFilter,
        "service.filter.udp",
    );

    for (ttl, repeats) in [(256_u32, 6_u32), (3, 0), (3, 9)] {
        let text = format!(
            "{udp_on}\n[voice]\nenabled = true\n[voice.fake]\nttl = {ttl}\nrepeats = {repeats}\n"
        );
        assert_issue(
            &validate_bundle(&bundle_with_service(&text)).unwrap_err(),
            ValidationCode::InvalidVoiceConfig,
            "service.voice.fake",
        );
    }
}

#[test]
fn dns_pin_refresh_interval_is_parsed_and_bounded() {
    let refreshing = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = 600\n"
    );
    let bundle = bundle_with_service(&refreshing);
    assert_eq!(bundle.service.dns_pin.refresh_seconds, 600);
    validate_bundle(&bundle).expect("a ten-minute re-check validates");

    let too_long = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = {}\n",
        DNS_PIN_MAX_REFRESH_SECONDS + 1
    );
    assert_issue(
        &validate_bundle(&bundle_with_service(&too_long)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.refresh_seconds",
    );

    // The bound is checked even when the section is disabled.
    let disabled_too_long = format!(
        "{SERVICE}\n[dns_pin]\nenabled = false\nrefresh_seconds = {}\n",
        DNS_PIN_MAX_REFRESH_SECONDS + 1
    );
    assert_issue(
        &validate_bundle(&bundle_with_service(&disabled_too_long)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.refresh_seconds",
    );

    // A non-zero interval must survive the snapshot round trip, including a
    // disabled section, where only the interval keeps it non-default.
    let text = toml::to_string(&bundle.service).expect("service serializes");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("snapshot parses");
    assert_eq!(
        parsed.dns_pin.refresh_seconds, 600,
        "the re-check interval is persisted, not dropped with the default section"
    );

    let mut disabled = adpi_config::ServiceConfig::default();
    disabled.dns_pin.refresh_seconds = 600;
    assert!(
        !disabled.dns_pin.enabled,
        "the fixture keeps the section disabled"
    );
    let text = toml::to_string(&disabled).expect("service serializes");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("snapshot parses");
    assert_eq!(
        parsed.dns_pin.refresh_seconds, 600,
        "a disabled section with a non-zero interval is not dropped"
    );

    // Boundaries: exactly the maximum is accepted, below the minimum is not.
    let at_max = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = {DNS_PIN_MAX_REFRESH_SECONDS}\n"
    );
    validate_bundle(&bundle_with_service(&at_max)).expect("the maximum interval is accepted");
    let too_short = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = {}\n",
        DNS_PIN_MIN_REFRESH_SECONDS - 1
    );
    assert_issue(
        &validate_bundle(&bundle_with_service(&too_short)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.refresh_seconds",
    );
    let at_min = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = {DNS_PIN_MIN_REFRESH_SECONDS}\n"
    );
    validate_bundle(&bundle_with_service(&at_min)).expect("the minimum interval is accepted");
}
#[test]
fn dns_pin_verification_defaults_on_and_is_persisted_when_off() {
    assert!(adpi_config::DnsPinConfig::default().verify);
    let mut config = adpi_config::ServiceConfig::default();
    assert!(config.dns_pin.verify);
    // The default (true) is omitted so a build without the field still reads
    // a snapshot that only enabled pinning.
    config.dns_pin.enabled = true;
    config.dns_pin.hosts = vec!["yt3.ggpht.com".to_owned()];
    let text = toml::to_string(&config).expect("service serializes");
    assert!(!text.contains("verify ="), "the default stays out: {text}");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("snapshot parses");
    assert!(parsed.dns_pin.verify, "an omitted verify reads back as on");
    config.dns_pin.verify = false;
    let text = toml::to_string(&config).expect("service serializes");
    assert!(text.contains("verify = false"), "{text}");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("snapshot parses");
    assert!(!parsed.dns_pin.verify);
}

#[test]
fn a_default_pin_section_is_not_serialized() {
    let text = toml::to_string(&adpi_config::ServiceConfig::default()).expect("service serializes");
    assert!(
        !text.contains("dns_pin"),
        "an untouched section stays out of the snapshot: {text}"
    );
}
#[test]
fn auto_discovery_requires_verification_and_is_parsed() {
    let auto_ok = format!("{SERVICE}\n[dns_pin]\nenabled = true\nauto = true\n");
    let bundle = bundle_with_service(&auto_ok);
    assert!(bundle.service.dns_pin.auto);
    assert!(bundle.service.dns_pin.verify, "the default stays on");
    validate_bundle(&bundle).expect("auto with verification validates");

    let auto_unverified =
        format!("{SERVICE}\n[dns_pin]\nenabled = true\nauto = true\nverify = false\n");
    assert_issue(
        &validate_bundle(&bundle_with_service(&auto_unverified)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.verify",
    );
}
#[test]
fn a_disabled_auto_flag_is_not_serialized() {
    let mut config = adpi_config::ServiceConfig::default();
    config.dns_pin.enabled = true;
    config.dns_pin.hosts = vec!["yt3.ggpht.com".to_owned()];
    let text = toml::to_string(&config).expect("service serializes");
    assert!(!text.contains("auto ="), "auto stays out when off: {text}");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("snapshot parses");
    assert!(!parsed.dns_pin.auto, "an omitted auto reads back as off");
    config.dns_pin.auto = true;
    let text = toml::to_string(&config).expect("service serializes");
    assert!(text.contains("auto = true"), "{text}");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("snapshot parses");
    assert!(parsed.dns_pin.auto, "an explicit auto round trips");
}
#[test]
fn static_pin_mappings_parse_validate_and_round_trip() {
    let text = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nstatic_hosts = {{ \"chatgpt.com\" = \"144.31.159.147\" }}\n"
    );
    let bundle = bundle_with_service(&text);
    assert_eq!(
        bundle
            .service
            .dns_pin
            .static_hosts
            .get("chatgpt.com")
            .copied(),
        Some(std::net::Ipv4Addr::new(144, 31, 159, 147))
    );
    validate_bundle(&bundle).expect("a static mapping validates");

    let bad_name = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nstatic_hosts = {{ \"Bad_Name\" = \"1.1.1.1\" }}\n"
    );
    assert_issue(
        &validate_bundle(&bundle_with_service(&bad_name)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.static_hosts",
    );

    let mut many: Vec<String> = (0..DNS_PIN_MAX_HOSTS)
        .map(|index| format!("\"h{index}.example\""))
        .collect();
    many.push("\"chatgpt.com\"".to_owned());
    let union = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [{}]\nstatic_hosts = {{ \"chatgpt.com\" = \"1.1.1.1\" }}\n",
        many.join(", ")
    );
    assert_issue(
        &validate_bundle(&bundle_with_service(&union)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.static_hosts",
    );

    // An empty map stays out of the snapshot; a used map round trips.
    let mut config = adpi_config::ServiceConfig::default();
    config.dns_pin.enabled = true;
    let text = toml::to_string(&config).expect("service serializes");
    assert!(!text.contains("static_hosts"), "{text}");
    config.dns_pin.static_hosts.insert(
        "chatgpt.com".to_owned(),
        std::net::Ipv4Addr::new(144, 31, 159, 147),
    );
    let text = toml::to_string(&config).expect("service serializes");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&text).expect("snapshot parses");
    assert_eq!(
        parsed.dns_pin.static_hosts, config.dns_pin.static_hosts,
        "the mapping round trips"
    );
}
#[test]
fn a_name_cannot_be_both_doh_and_static() {
    let text = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nstatic_hosts = {{ \"yt3.ggpht.com\" = \"192.0.2.50\" }}\n"
    );
    assert_issue(
        &validate_bundle(&bundle_with_service(&text)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.static_hosts",
    );
}
#[test]
fn dns_pin_requires_hosts_and_plain_names() {
    let valid = format!("{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\n");
    validate_bundle(&bundle_with_service(&valid)).expect("dns pin config must validate");

    let missing = format!("{SERVICE}\n[dns_pin]\nenabled = true\n");
    assert_issue(
        &validate_bundle(&bundle_with_service(&missing)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.hosts",
    );

    let wildcard = format!("{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"*.ggpht.com\"]\n");
    assert_issue(
        &validate_bundle(&bundle_with_service(&wildcard)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.hosts[0]",
    );

    let upper = format!("{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"YT3.ggpht.com\"]\n");
    assert_issue(
        &validate_bundle(&bundle_with_service(&upper)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.hosts[0]",
    );

    let duplicate =
        format!("{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"a.example\", \"a.example\"]\n");
    assert_issue(
        &validate_bundle(&bundle_with_service(&duplicate)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.hosts[1]",
    );

    let many: Vec<String> = (0..=DNS_PIN_MAX_HOSTS)
        .map(|index| format!("\"h{index}.example\""))
        .collect();
    let too_many = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [{}]\n",
        many.join(", ")
    );
    assert_issue(
        &validate_bundle(&bundle_with_service(&too_many)).unwrap_err(),
        ValidationCode::InvalidDnsPin,
        "service.dns_pin.hosts",
    );

    let disabled = format!("{SERVICE}\n[dns_pin]\nenabled = false\n");
    validate_bundle(&bundle_with_service(&disabled)).expect("a disabled pin needs no hosts");
}

#[test]
fn voice_requires_ipv4_only_capture() {
    let udp_on = SERVICE.replace("udp = false", "udp = true");
    let text = format!("{udp_on}\n[voice]\nenabled = true\n[voice.fake]\nttl = 3\nrepeats = 6\n");
    let ipv6 = text.replace("ipv6 = false", "ipv6 = true");
    assert_issue(
        &validate_bundle(&bundle_with_service(&ipv6)).unwrap_err(),
        ValidationCode::InvalidFilter,
        "service.filter",
    );
}

#[test]
fn quic_drop_and_icmp_unreachable_validate_without_fake() {
    let udp_quic_on = SERVICE
        .replace("udp = false", "udp = true")
        .replace("quic = false", "quic = true");
    for mode in ["drop", "icmp_unreachable"] {
        let text = format!("{udp_quic_on}\n[quic]\nenabled = true\nmode = \"{mode}\"\n");
        let bundle = bundle_with_service(&text);
        validate_bundle(&bundle).expect("fast-reject mode must validate without [quic.fake]");
    }

    let fake_without_table = format!("{udp_quic_on}\n[quic]\nenabled = true\nmode = \"fake\"\n");
    assert_issue(
        &validate_bundle(&bundle_with_service(&fake_without_table)).unwrap_err(),
        ValidationCode::InvalidQuicConfig,
        "service.quic",
    );
}

#[test]
fn filter_drop_injected_rst_and_strategy_window_size_validate() {
    let service = SERVICE.replace("udp = false", "udp = false\ndrop_injected_rst = true");
    let strategies_ok = STRATEGIES.replace("cost = 10", "cost = 10\nwindow_size = 2");
    let bundle = ConfigBundle::from_toml_strs(&service, DOMAINS, &strategies_ok)
        .expect("parses drop_injected_rst and window_size");
    validate_bundle(&bundle).expect("validates drop_injected_rst and window_size");
    assert!(bundle.service.filter.drop_injected_rst);
    assert_eq!(bundle.strategies[0].window_size, Some(2));

    let strategies_zero = STRATEGIES.replace("cost = 10", "cost = 10\nwindow_size = 0");
    let bundle_zero =
        ConfigBundle::from_toml_strs(SERVICE, DOMAINS, &strategies_zero).expect("parses zero");
    assert_issue(
        &validate_bundle(&bundle_zero).unwrap_err(),
        ValidationCode::InvalidStrategyParameter,
        "strategies[0].window_size",
    );
}

#[test]
fn auto_ttl_parameters_validate_in_flat_and_typed_fake_profiles() {
    for valid_extra in [
        "auto_ttl_delta = 2\n",
        "auto_ttl_delta = 2\nauto_ttl_min = 3\nauto_ttl_max = 12\n",
        "auto_ttl_delta = 1\nauto_ttl_min = 16\n",
        "auto_ttl_delta = 16\nauto_ttl_max = 32\n",
        "auto_ttl_delta = 2\nauto_ttl_min = 1\nauto_ttl_max = 1\n",
    ] {
        let flat = single_strategy(
            "tls_fake_sni",
            &format!("fake_host = \"example.org\"\nttl = 3\n{valid_extra}"),
        );
        let bundle = ConfigBundle::from_toml_strs(SERVICE, &domains_for("tls_fake_sni"), &flat)
            .expect("flat auto_ttl fixture parses");
        validate_bundle(&bundle).expect("valid flat auto_ttl parameters must validate");

        let typed = COMPOSITE_FIXTURE.replace(
            "seq_offset = 1000\n",
            &format!("seq_offset = 1000\n{valid_extra}"),
        );
        let bundle =
            ConfigBundle::from_toml_strs(SERVICE, &domains_for("composite_shipped"), &typed)
                .expect("typed auto_ttl fixture parses");
        validate_bundle(&bundle).expect("valid typed auto_ttl parameters must validate");
    }

    for (invalid_extra, code, field) in [
        (
            "auto_ttl_min = 2\n",
            ValidationCode::MissingStrategyParameter,
            "auto_ttl_delta",
        ),
        (
            "auto_ttl_max = 16\n",
            ValidationCode::MissingStrategyParameter,
            "auto_ttl_delta",
        ),
        (
            "auto_ttl_delta = 2\nauto_ttl_min = 10\nauto_ttl_max = 5\n",
            ValidationCode::InvalidStrategyParameter,
            "auto_ttl_min",
        ),
        (
            "auto_ttl_delta = 2\nauto_ttl_max = 1\n",
            ValidationCode::InvalidStrategyParameter,
            "auto_ttl_max",
        ),
        (
            "auto_ttl_delta = 0\n",
            ValidationCode::InvalidStrategyParameter,
            "auto_ttl_delta",
        ),
        (
            "auto_ttl_delta = 17\n",
            ValidationCode::InvalidStrategyParameter,
            "auto_ttl_delta",
        ),
        (
            "auto_ttl_delta = 2\nauto_ttl_min = 0\n",
            ValidationCode::InvalidStrategyParameter,
            "auto_ttl_min",
        ),
        (
            "auto_ttl_delta = 2\nauto_ttl_min = 17\n",
            ValidationCode::InvalidStrategyParameter,
            "auto_ttl_min",
        ),
        (
            "auto_ttl_delta = 2\nauto_ttl_max = 0\n",
            ValidationCode::InvalidStrategyParameter,
            "auto_ttl_max",
        ),
        (
            "auto_ttl_delta = 2\nauto_ttl_max = 33\n",
            ValidationCode::InvalidStrategyParameter,
            "auto_ttl_max",
        ),
    ] {
        let error = validate_strategy(
            "tls_fake_sni",
            &format!("fake_host = \"example.org\"\nttl = 3\n{invalid_extra}"),
        );
        assert_issue(&error, code, field);

        let typed = COMPOSITE_FIXTURE.replace(
            "seq_offset = 1000\n",
            &format!("seq_offset = 1000\n{invalid_extra}"),
        );
        let error = composite_error(&typed);
        assert_issue(&error, code, field);
    }
}

#[test]
fn shipped_strategies_validate_and_include_orthogonal_and_autottl_profiles() {
    let strategies_path = workspace_root().join("config").join("strategies.toml");
    let raw = std::fs::read_to_string(&strategies_path).expect("shipped strategies.toml reads");
    let parsed: adpi_config::StrategiesFile =
        toml::from_str(&raw).expect("shipped strategies.toml parses");
    assert_eq!(parsed.version, SCHEMA_VERSION);

    let bundle =
        ConfigBundle::load(&workspace_root().join("config")).expect("shipped config loads");
    validate_bundle(&bundle).expect("shipped config validates");

    let autottl = bundle
        .strategies
        .iter()
        .find(|strategy| strategy.id.as_str() == "tls_fake_autottl")
        .expect("tls_fake_autottl must be shipped in v1.1.1+");
    assert!(autottl.enabled);
    assert_eq!(autottl.risk, adpi_config::RiskLevel::Medium);
    assert_eq!(autottl.cost, 25);
    let autottl_steps = autottl.steps.as_ref().expect("tls_fake_autottl uses steps");
    assert_eq!(autottl_steps.len(), 2);
    assert_eq!(autottl_steps[0].kind, "fake");
    assert_eq!(
        autottl_steps[0]
            .parameters
            .get("fake_host")
            .and_then(toml::Value::as_str),
        Some("www.google.com")
    );
    assert_eq!(
        autottl_steps[0]
            .parameters
            .get("ttl")
            .and_then(toml::Value::as_integer),
        Some(8)
    );
    assert_eq!(
        autottl_steps[0]
            .parameters
            .get("repeats")
            .and_then(toml::Value::as_integer),
        Some(2)
    );
    assert_eq!(
        autottl_steps[0]
            .parameters
            .get("seq_offset")
            .and_then(toml::Value::as_integer),
        Some(1000)
    );
    assert_eq!(
        autottl_steps[0]
            .parameters
            .get("auto_ttl_delta")
            .and_then(toml::Value::as_integer),
        Some(2)
    );
    assert_eq!(
        autottl_steps[0]
            .parameters
            .get("auto_ttl_min")
            .and_then(toml::Value::as_integer),
        Some(2)
    );
    assert_eq!(
        autottl_steps[0]
            .parameters
            .get("auto_ttl_max")
            .and_then(toml::Value::as_integer),
        Some(12)
    );
    assert_eq!(autottl_steps[1].kind, "split");
    let split_positions: Vec<&str> = autottl_steps[1]
        .parameters
        .get("split_positions")
        .and_then(toml::Value::as_array)
        .expect("tls_fake_autottl split step sets split_positions")
        .iter()
        .map(|value| value.as_str().expect("split_positions entries are strings"))
        .collect();
    assert_eq!(split_positions, vec!["sni", "midsld"]);

    let badsum = bundle
        .strategies
        .iter()
        .find(|strategy| strategy.id.as_str() == "tls_fake_badsum")
        .expect("tls_fake_badsum must be shipped");
    assert!(badsum.enabled);
    assert_eq!(badsum.risk, adpi_config::RiskLevel::Medium);
    assert_eq!(badsum.cost, 25);
    let badsum_steps = badsum.steps.as_ref().expect("tls_fake_badsum uses steps");
    assert_eq!(badsum_steps.len(), 2);
    assert_eq!(badsum_steps[0].kind, "fake");
    assert_eq!(
        badsum_steps[0]
            .parameters
            .get("badsum")
            .and_then(toml::Value::as_bool),
        Some(true)
    );
    assert_eq!(badsum_steps[1].kind, "split");

    let md5 = bundle
        .strategies
        .iter()
        .find(|strategy| strategy.id.as_str() == "tls_fake_md5")
        .expect("tls_fake_md5 must be shipped");
    assert!(md5.enabled);
    assert_eq!(md5.risk, adpi_config::RiskLevel::Medium);
    assert_eq!(md5.cost, 25);
    let md5_steps = md5.steps.as_ref().expect("tls_fake_md5 uses steps");
    assert_eq!(md5_steps.len(), 2);
    assert_eq!(md5_steps[0].kind, "fake");
    assert_eq!(
        md5_steps[0]
            .parameters
            .get("tcp_md5")
            .and_then(toml::Value::as_bool),
        Some(true)
    );
    assert_eq!(md5_steps[1].kind, "split");

    let wssize = bundle
        .strategies
        .iter()
        .find(|strategy| strategy.id.as_str() == "tls_split_wssize")
        .expect("tls_split_wssize must be shipped");
    assert!(wssize.enabled);
    assert_eq!(wssize.risk, adpi_config::RiskLevel::Low);
    assert_eq!(wssize.cost, 18);
    assert_eq!(wssize.window_size, Some(2));
    let wssize_steps = wssize.steps.as_ref().expect("tls_split_wssize uses steps");
    assert_eq!(wssize_steps.len(), 1);
    assert_eq!(wssize_steps[0].kind, "split");
    assert_eq!(
        wssize_steps[0]
            .parameters
            .get("disorder")
            .and_then(toml::Value::as_bool),
        Some(true)
    );
}

#[test]
fn shipped_domains_include_compact_additions_ru_excludes_and_no_broad_patterns() {
    let bundle =
        ConfigBundle::load(&workspace_root().join("config")).expect("shipped config loads");
    let warnings = validate_bundle(&bundle).expect("shipped config validates");
    assert!(
        warnings.is_empty(),
        "shipped config should validate with zero warnings: {warnings:?}"
    );

    let find_rule = |pattern: &str| {
        bundle
            .domains
            .iter()
            .find(|rule| rule.pattern == pattern)
            .unwrap_or_else(|| panic!("missing shipped rule for pattern `{pattern}`"))
    };

    let youtube_expected = [
        "youtu.be",
        "gvt1.com",
        "*.gvt1.com",
        "gstatic.com",
        "*.gstatic.com",
        "youtube-nocookie.com",
        "*.youtube-nocookie.com",
    ];
    for pattern in youtube_expected {
        let rule = find_rule(pattern);
        assert_eq!(rule.action, RuleAction::Allow);
        let ids: Vec<&str> = rule
            .strategy_candidates
            .iter()
            .map(adpi_model::StrategyId::as_str)
            .collect();
        assert_eq!(ids, vec!["tls_multidisorder", "tls_fake_sni"], "{pattern}");
    }

    let discord_cf_roblox_expected = [
        "dis.gd",
        "discordstatus.com",
        "*.discordstatus.com",
        "discordactivities.com",
        "*.discordactivities.com",
        "betterttv.net",
        "*.betterttv.net",
        "frankerfacez.com",
        "*.frankerfacez.com",
        "cloudflare-ech.com",
        "*.cloudflare-ech.com",
        "encryptedsni.com",
        "*.encryptedsni.com",
        "rblx.com",
        "*.rblx.com",
        "*.rbxinfra.net",
        "roblox.net",
        "*.roblox.net",
        "roblox.org",
        "*.roblox.org",
    ];
    for pattern in discord_cf_roblox_expected {
        let rule = find_rule(pattern);
        assert_eq!(rule.action, RuleAction::Allow);
        let ids: Vec<&str> = rule
            .strategy_candidates
            .iter()
            .map(adpi_model::StrategyId::as_str)
            .collect();
        assert_eq!(ids, vec!["tls_fake_sni", "tls_multidisorder"], "{pattern}");
    }

    let ru_excludes_expected = [
        "gosuslugi.ru",
        "*.gosuslugi.ru",
        "nalog.gov.ru",
        "*.nalog.gov.ru",
        "mos.ru",
        "*.mos.ru",
        "sberbank.ru",
        "*.sberbank.ru",
        "tbank.ru",
        "*.tbank.ru",
        "tinkoff.ru",
        "*.tinkoff.ru",
        "vtb.ru",
        "*.vtb.ru",
        "alfabank.ru",
        "*.alfabank.ru",
        "gazprombank.ru",
        "*.gazprombank.ru",
        "raiffeisen.ru",
        "*.raiffeisen.ru",
        "yandex.ru",
        "*.yandex.ru",
        "ya.ru",
        "*.ya.ru",
        "vk.com",
        "*.vk.com",
        "vk.ru",
        "*.vk.ru",
        "ozon.ru",
        "*.ozon.ru",
        "wildberries.ru",
        "*.wildberries.ru",
        "wb.ru",
        "*.wb.ru",
        "steampowered.com",
        "*.steampowered.com",
        "steamcommunity.com",
        "*.steamcommunity.com",
        "steamstatic.com",
        "*.steamstatic.com",
    ];
    for pattern in ru_excludes_expected {
        let rule = find_rule(pattern);
        assert_eq!(rule.action, RuleAction::Exclude, "{pattern}");
    }

    for rule in &bundle.domains {
        assert!(
            !rule.pattern.contains("amazonaws.com"),
            "broad amazonaws.com rule is forbidden: {}",
            rule.pattern
        );
        assert!(
            !rule.pattern.contains("akamai.net"),
            "broad akamai.net rule is forbidden: {}",
            rule.pattern
        );
        assert!(
            !rule.pattern.ends_with("/16"),
            "broad /16 CIDR rule is forbidden: {}",
            rule.pattern
        );
    }
}

#[test]
fn sniext_host_seqovl_pattern_and_hostfakesplit_validate() {
    let valid_strategies = r#"
version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10
[strategies.parameters]
split_positions = ["sniext+1", "host+3"]
seqovl = 568
seqovl_pattern = "google"

[[strategies]]
id = "tls_hostfakesplit"
enabled = true
risk = "medium"
cost = 20
[strategies.parameters]
fake_host = "www.google.com"
ttl = 3
midhost = "midsld"
disorder_after = true
altorder = 1
nofake2 = true
badsum = true
tcp_md5 = true
ip_id_zero = true
ack_offset = -5

[[strategies]]
id = "composed_hfs"
enabled = true
risk = "medium"
cost = 25
[[strategies.steps]]
kind = "hostfakesplit"
fake_host = "www.iana.org"
ttl = 4
"#;
    let hfs_domains = r#"
version = 1

[[rules]]
pattern = "example.com"
action = "allow"
strategy_candidates = ["tls_split", "tls_hostfakesplit", "composed_hfs"]
"#;
    let bundle = parse(SERVICE, hfs_domains, valid_strategies);
    validate_bundle(&bundle).expect("valid T2.1 strategies should pass validation");

    // seqovl_pattern != "real" without seqovl must fail.
    let bad_pattern = r#"
version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10
[strategies.parameters]
split_positions = ["sni"]
seqovl_pattern = "stun"
"#;
    let err = validate_bundle(&parse(SERVICE, DOMAINS, bad_pattern)).unwrap_err();
    assert_issue(
        &err,
        ValidationCode::InvalidStrategyParameter,
        "seqovl_pattern",
    );

    // Combining split and hostfakesplit steps must fail.
    let conflict_steps = r#"
version = 1

[[strategies]]
id = "bad_combo"
enabled = true
risk = "medium"
cost = 20
[[strategies.steps]]
kind = "split"
split_positions = ["sni"]
[[strategies.steps]]
kind = "hostfakesplit"
fake_host = "www.google.com"
ttl = 3
"#;
    let err = validate_bundle(&parse(SERVICE, DOMAINS, conflict_steps)).unwrap_err();
    assert_issue(&err, ValidationCode::InvalidStrategySteps, "steps[1].kind");

    // Combining fake and hostfakesplit steps must also fail (matches policy.rs).
    let fake_hfs_conflict = r#"
version = 1

[[strategies]]
id = "bad_fake_hfs"
enabled = true
risk = "medium"
cost = 25
[[strategies.steps]]
kind = "fake"
fake_host = "www.google.com"
ttl = 3
[[strategies.steps]]
kind = "hostfakesplit"
fake_host = "www.iana.org"
ttl = 4
"#;
    let err = validate_bundle(&parse(SERVICE, hfs_domains, fake_hfs_conflict)).unwrap_err();
    assert_issue(&err, ValidationCode::InvalidStrategySteps, "steps[1].kind");

    // Flat tls_fake_sni must reject seqovl_pattern until fake_tls.rs supports it.
    let fake_sni_pattern = r#"
version = 1

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20
[strategies.parameters]
fake_host = "www.google.com"
ttl = 3
split_positions = ["sni"]
seqovl = 480
seqovl_pattern = "google"
"#;
    let err = validate_bundle(&parse(SERVICE, hfs_domains, fake_sni_pattern)).unwrap_err();
    assert_issue(
        &err,
        ValidationCode::UnknownStrategyParameter,
        "seqovl_pattern",
    );
}

#[test]
fn domain_rule_group_and_no_direct_are_optional_and_validated() {
    assert_eq!(SCHEMA_VERSION, 1);
    let domains = r#"
version = 1

[[rules]]
pattern = "*.discord.media"
action = "allow"
strategy_candidates = ["tls_split"]
group = "discord.media"
no_direct = true

[[rules]]
pattern = "gateway.discord.gg"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let bundle = parse(SERVICE, domains, STRATEGIES);
    validate_bundle(&bundle).expect("valid group and no_direct fields");
    assert_eq!(bundle.domains[0].group.as_deref(), Some("discord.media"));
    assert!(bundle.domains[0].no_direct);
    assert_eq!(bundle.domains[1].group, None);
    assert!(!bundle.domains[1].no_direct);

    // Invalid group names (whitespace, empty, leading dot, underscore, >63-byte label) are rejected.
    let overlong_label = "a".repeat(64);
    for bad in [
        "",
        "bad group",
        ".leading.dot",
        "trailing.dot.",
        "a..b",
        "discord_voice",
        overlong_label.as_str(),
    ] {
        let bad_domains = format!(
            r#"
version = 1

[[rules]]
pattern = "*.discord.media"
action = "allow"
strategy_candidates = ["tls_split"]
group = "{bad}"
"#
        );
        let err = validate_bundle(&parse(SERVICE, &bad_domains, STRATEGIES)).unwrap_err();
        assert_issue(&err, ValidationCode::InvalidPattern, "domains[0].group");
    }
}

#[test]
fn quic_action_udplen_and_ipfrag_parse_validate_and_omit_when_absent() {
    let domains_with_quic_action = r#"
version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_split"]
quic_action = "drop"

[[rules]]
pattern = "example.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let bundle = parse(SERVICE, domains_with_quic_action, STRATEGIES);
    validate_bundle(&bundle).expect("valid per-domain quic_action");
    assert_eq!(
        bundle.domains[0].quic_action,
        Some(adpi_config::QuicAction::Drop)
    );
    assert_eq!(bundle.domains[1].quic_action, None);

    // Absent quic_action must not appear in serialized TOML.
    let serialized = toml::to_string(&bundle.domains[1]).expect("serialize rule");
    assert!(!serialized.contains("quic_action"), "{serialized}");

    // Exclude rule with quic_action is rejected.
    let bad_exclude = r#"
version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "excluded.example"
action = "exclude"
quic_action = "drop"
"#;
    let err = validate_bundle(&parse(SERVICE, bad_exclude, STRATEGIES)).unwrap_err();
    assert_issue(
        &err,
        ValidationCode::InvalidPattern,
        "domains[1].quic_action",
    );

    // VoiceConfig udplen_increment validation and omission when None.
    let default_service = toml::to_string(&adpi_config::ServiceConfig::default()).unwrap();
    assert!(!default_service.contains("udplen_increment"));
    let voice_base = SERVICE.replace("udp = false", "udp = true");
    let voice_ok = format!(
        "{voice_base}\n[voice]\nenabled = true\nudplen_increment = 8\n\n[voice.fake]\nttl = 0\nrepeats = 2\n"
    );
    let voice_bundle = bundle_with_service(&voice_ok);
    assert_eq!(voice_bundle.service.voice.udplen_increment, Some(8));
    let voice_bad = format!(
        "{voice_base}\n[voice]\nenabled = true\nudplen_increment = 1\n\n[voice.fake]\nttl = 0\nrepeats = 2\n"
    );
    let err = validate_bundle(&bundle_with_service(&voice_bad)).unwrap_err();
    assert_issue(
        &err,
        ValidationCode::InvalidVoiceConfig,
        "service.voice.udplen_increment",
    );

    // udplen and ipfrag steps validate properly.
    let strategies_with_udp = r#"
version = 1

[[strategies]]
id = "udp_pad"
enabled = true
risk = "low"
cost = 1

[[strategies.steps]]
kind = "udplen"
increment = 8
max_mtu = 1400

[[strategies]]
id = "ip_frag"
enabled = true
risk = "low"
cost = 1

[[strategies.steps]]
kind = "ipfrag"
pos_tcp = 32
pos_udp = 8
disorder = true
"#;
    let udp_domains = r#"
version = 1

[[rules]]
pattern = "example.com"
action = "allow"
strategy_candidates = ["udp_pad", "ip_frag"]
"#;
    validate_bundle(&parse(SERVICE, udp_domains, strategies_with_udp))
        .expect("udplen and ipfrag steps validate");

    // ipfrag without pos_tcp/pos_udp is rejected.
    let bad_ipfrag = r#"
version = 1

[[strategies]]
id = "ip_frag"
enabled = true
risk = "low"
cost = 1

[[strategies.steps]]
kind = "ipfrag"
disorder = true
"#;
    let err = validate_bundle(&parse(SERVICE, udp_domains, bad_ipfrag)).unwrap_err();
    assert_issue(
        &err,
        ValidationCode::InvalidStrategySteps,
        "strategies[0].steps",
    );
}
