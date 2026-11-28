//! Behavioural tests for the versioned TOML schema and its semantic validation.

use std::path::{Path, PathBuf};

use adpi_config::{
    migrate_service_toml, validate_bundle, ConfigBundle, ConfigError, ConfigWarning, RuleAction,
    StartMode, UpdateMode, UpdateSource, ValidationCode, ValidationError, SCHEMA_VERSION,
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
min_dwell_seconds = 60
handshake_budget_micros = 5000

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
strategy_candidates = ["tls_split", "tls_fake"]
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
repeat = 1

[[strategies]]
id = "tls_fake"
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
fn default_service_config_is_safe() {
    let parsed = valid_bundle();
    let service = adpi_config::ServiceConfig::default();
    assert_eq!(service.version, SCHEMA_VERSION);
    assert_eq!(service.limits.start_mode, StartMode::Demand);
    assert!(!service.limits.auto_switch);
    assert_eq!(service.limits.updates.mode, UpdateMode::Automatic);
    assert_eq!(service.limits.updates.source, UpdateSource::GitHubReleases);
    assert!(service.filter.ipv4);
    assert!(service.filter.tcp);
    assert!(!service.filter.ipv6);
    assert!(!service.filter.udp);
    assert!(!service.filter.quic);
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
    assert_eq!(parsed.limits.updates.mode, UpdateMode::Automatic);
    assert_eq!(parsed.limits.updates.source, UpdateSource::GitHubReleases);
    assert!(parsed.filter.ipv4);
    assert!(parsed.filter.tcp);
    assert!(!parsed.filter.ipv6);
    assert!(!parsed.filter.udp);
    assert!(!parsed.filter.quic);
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
    let service = SERVICE.replace("version = 1", "version = 2");
    let bundle = parse(&service, DOMAINS, STRATEGIES);
    let error = validate_bundle(&bundle).unwrap_err();
    assert_issue(
        &error,
        ValidationCode::UnsupportedVersion,
        "service.version",
    );

    let service = SERVICE.replace("version = 1", "version = 0");
    let bundle = parse(&service, DOMAINS, STRATEGIES);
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
        ("batch_size = 32", "batch_size = 0", "queue.batch_size"),
        ("batch_size = 32", "batch_size = 2048", "queue.batch_size"),
        (
            "max_wait_micros = 2000",
            "max_wait_micros = 0",
            "queue.max_wait_micros",
        ),
        (
            "max_switches_per_domain_per_hour = 6",
            "max_switches_per_domain_per_hour = 0",
            "limits.max_switches_per_domain_per_hour",
        ),
        (
            "min_dwell_seconds = 60",
            "min_dwell_seconds = 0",
            "limits.min_dwell_seconds",
        ),
        (
            "handshake_budget_micros = 5000",
            "handshake_budget_micros = 0",
            "limits.handshake_budget_micros",
        ),
        ("failures = 3", "failures = 0", "breaker.failures"),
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
        "\"tls_split\", \"tls_fake\"",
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
        "id = \"tls_fake\"\nenabled = true",
        "id = \"tls_fake\"\nenabled = false",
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
        ("udp = false", "udp = true"),
        ("quic = false", "quic = true"),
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

    let service = SERVICE.replace("mode = \"automatic\"", "mode = \"manual\"");
    let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
    assert_issue(&error, ValidationCode::UnsafeUpdatePolicy, "limits.updates");
}

#[test]
fn invalid_ports_are_rejected() {
    for ports in ["ports = []", "ports = [80, 8080]", "ports = [80, 80]"] {
        let service = SERVICE.replace("ports = [80, 443]", ports);
        let error = validate_bundle(&bundle_with_service(&service)).unwrap_err();
        assert_issue(&error, ValidationCode::InvalidFilter, "filter.ports");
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
                message.contains("domain pattern"),
                "error should name the domain pattern, got: {message}"
            ),
            other => panic!("expected a domain pattern parse error, got {other:?}"),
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
fn shipped_config_files_are_valid_and_keep_safe_defaults() {
    let bundle =
        ConfigBundle::load(&workspace_root().join("config")).expect("shipped config loads");
    validate_bundle(&bundle).expect("shipped config validates");

    let service = &bundle.service;
    assert_eq!(service.version, SCHEMA_VERSION);
    assert_eq!(service.limits.start_mode, StartMode::Demand);
    assert!(!service.limits.auto_switch);
    assert_eq!(service.limits.updates.mode, UpdateMode::Automatic);
    assert_eq!(service.limits.updates.source, UpdateSource::GitHubReleases);
    assert!(service.filter.ipv4);
    assert!(service.filter.tcp);
    assert!(!service.filter.ipv6);
    assert!(!service.filter.udp);
    assert!(!service.filter.quic);
    assert_eq!(service.filter.ports, vec![80, 443]);

    let allow: Vec<&str> = bundle
        .domains
        .iter()
        .filter(|rule| rule.action == RuleAction::Allow)
        .map(|rule| rule.pattern.as_str())
        .collect();
    for expected in ["discord.com", "youtube.com", "x.com", "github.com"] {
        assert!(
            allow.contains(&expected),
            "missing allow rule for {expected}"
        );
    }
    assert!(bundle.strategies.len() >= 3);
    assert!(bundle.strategies.iter().all(|strategy| strategy.enabled));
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
}
