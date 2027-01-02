use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;

use adpi_config::{
    read_user_domains, validate_bundle, DirectoryLock, ACTIVE_FILE_NAME, DOMAINS_FILE,
    DOMAINS_USER_FILE, SERVICE_FILE, STRATEGIES_FILE,
};
use adpi_win::doh::{HttpsBodyProbeOutcome, HttpsResponseOutcome};
use serde_json::json;

use super::apply::{patch_domains_toml, scan_rule_spans, sweep_completeness, TEMP_FILE_SEQ};
use super::probe::{
    build_tls_client_hello, calibrate_one_domain, classify_stage2_outcome, compute_completeness,
    compute_ws_accept, evaluate_discord_app_response, evaluate_discord_cdn_response,
    evaluate_youtube_cdn_204_response, evaluate_youtube_volume_response, extract_youtube_cdn_host,
    generate_ws_key, looks_like_block_notice, probe_ws_over_stream, validate_ws_upgrade_response,
    CalibrationCompleteness, ControlCheck, DeepProbeResult, Stage2Verdict, StrategyTrial,
    TargetCalibration, TargetResolution, TlsAttemptOutcome, YouTubeCdnCache, PNG_MAGIC,
    STAGE2_MAX_BODY_BYTES, YOUTUBE_CDN_MAX_DISCOVERY_ATTEMPTS,
};
use super::report::describe_tally;
use super::*;

const SAMPLE_SERVICE_TOML: &str = r#"version = 1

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

const SAMPLE_STRATEGIES_TOML: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10
[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = false

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10
[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20
[strategies.parameters]
fake_host = "www.google.com"
ttl = 8
repeats = 2
seq_offset = 1000
split_offset = 1

[[strategies]]
id = "http_host_split"
enabled = true
risk = "low"
cost = 15
[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_fake_badsum"
enabled = true
risk = "medium"
cost = 25
[[strategies.steps]]
kind = "fake"
fake_host = "www.google.com"
ttl = 8
repeats = 2
seq_offset = 1000
badsum = true
[[strategies.steps]]
kind = "split"
split_positions = ["sni", "midsld"]
"#;

enum MockApplyAction {
    None,
    HoldDirectoryLock,
    OverwriteDomains(String),
    PersistActiveSnapshot,
}

struct MockIpc {
    status_payload: Value,
    status_outcomes: VecDeque<Result<Value, CliFailure>>,
    status_action: Option<Box<dyn FnOnce()>>,
    events: Vec<String>,
    active_override: Option<String>,
    fail_set_override: bool,
    fail_end: bool,
    apply_error: Option<CliFailure>,
    apply_outcomes: VecDeque<Result<Value, CliFailure>>,
    apply_actions: VecDeque<MockApplyAction>,
    apply_calls: usize,
    applied_domains_snapshots: Vec<String>,
    held_lock: Option<DirectoryLock>,
}

impl MockIpc {
    fn new(enabled_strategies: Option<Vec<&str>>) -> Self {
        let mut status = json!({
            "service": "AdaptiveDPI",
            "state": "running",
            "paused": false,
            "pipeline": "attached",
            "fatal": false,
        });
        if let Some(strategies) = enabled_strategies {
            status["enabled_strategies"] = json!(strategies);
        }
        Self {
            status_payload: status,
            status_outcomes: VecDeque::new(),
            status_action: None,
            events: Vec::new(),
            active_override: None,
            fail_set_override: false,
            fail_end: false,
            apply_error: None,
            apply_outcomes: VecDeque::new(),
            apply_actions: VecDeque::new(),
            apply_calls: 0,
            applied_domains_snapshots: Vec::new(),
            held_lock: None,
        }
    }
}

impl CalibrateIpc for MockIpc {
    fn begin_calibration(&mut self) -> Result<(), CliFailure> {
        Ok(())
    }
    fn check_calibration(&mut self) -> Result<(), CliFailure> {
        Ok(())
    }
    fn end_calibration(&mut self) -> Result<(), CliFailure> {
        if self.fail_end {
            return Err(CliFailure::new(
                ExitCode::Runtime,
                "end_failed",
                "lease still held",
            ));
        }
        Ok(())
    }
    fn status(&mut self) -> Result<Value, CliFailure> {
        self.events.push("status".to_owned());
        if let Some(action) = self.status_action.take() {
            action();
        }
        if let Some(outcome) = self.status_outcomes.pop_front() {
            return outcome;
        }
        Ok(self.status_payload.clone())
    }

    fn set_test_override(
        &mut self,
        domain: &str,
        strategy: &str,
        ttl_secs: u64,
    ) -> Result<String, CliFailure> {
        self.events
            .push(format!("set:{domain}:{strategy}:{ttl_secs}"));
        if self.fail_set_override {
            return Err(CliFailure::new(
                ExitCode::Runtime,
                "access_denied",
                "access denied",
            ));
        }
        self.active_override = Some(strategy.to_owned());
        Ok("a".repeat(64))
    }

    fn clear_test_override(&mut self, _lease: &str) -> Result<(), CliFailure> {
        self.events.push("clear".to_owned());
        self.active_override = None;
        Ok(())
    }

    fn apply_config(&mut self, config_dir: &Path) -> Result<Value, CliFailure> {
        self.apply_calls += 1;
        self.events.push(format!("apply:{}", config_dir.display()));
        if let Ok(domains) = fs::read_to_string(config_dir.join(DOMAINS_FILE)) {
            self.applied_domains_snapshots.push(domains);
        }
        match self
            .apply_actions
            .pop_front()
            .unwrap_or(MockApplyAction::None)
        {
            MockApplyAction::None => {}
            MockApplyAction::HoldDirectoryLock => {
                let lock = DirectoryLock::acquire(config_dir).expect(
                    "apply_calibration_results must release DirectoryLock before ipc.apply_config",
                );
                self.held_lock = Some(lock);
            }
            MockApplyAction::PersistActiveSnapshot => {
                persist_concurrent_snapshot(config_dir);
            }
            MockApplyAction::OverwriteDomains(content) => {
                fs::write(config_dir.join(DOMAINS_FILE), content)
                    .expect("simulate concurrent domains.toml edit");
            }
        }
        if let Some(outcome) = self.apply_outcomes.pop_front() {
            return outcome;
        }
        if let Some(err) = &self.apply_error {
            return Err(CliFailure::new(
                err.code,
                &err.payload.code,
                err.payload.message.clone(),
            ));
        }
        Ok(json!({ "applied": true }))
    }
}

struct MockProber {
    resolutions: BTreeMap<String, TargetResolution>,
    outcomes: BTreeMap<String, VecDeque<TlsAttemptOutcome>>,
    stage2_outcomes: VecDeque<HttpsBodyProbeOutcome>,
    stage2_calls: Vec<(String, String, usize)>,
    default_ip: Ipv4Addr,
}

impl MockProber {
    fn new() -> Self {
        Self {
            resolutions: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            stage2_outcomes: VecDeque::new(),
            stage2_calls: Vec::new(),
            default_ip: Ipv4Addr::new(93, 184, 216, 34),
        }
    }

    fn push_stage2_outcomes(&mut self, list: Vec<HttpsBodyProbeOutcome>) {
        self.stage2_outcomes.extend(list);
    }

    fn with_control_ok(mut self) -> Self {
        self.resolutions.insert(
            CONTROL_DOMAIN.to_owned(),
            TargetResolution {
                domain: CONTROL_DOMAIN.to_owned(),
                dns_status: "match",
                system_addresses: vec!["93.184.216.34".to_owned()],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec!["93.184.216.34".to_owned()],
                doh_error: None,
                target_ip: Some(self.default_ip),
            },
        );
        self.outcomes.insert(
            format!("{CONTROL_DOMAIN}:direct"),
            VecDeque::from([TlsAttemptOutcome::Success { latency_ms: 25 }]),
        );
        self
    }

    fn set_domain_ip(&mut self, domain: &str, ip: Ipv4Addr) {
        self.resolutions.insert(
            domain.to_owned(),
            TargetResolution {
                domain: domain.to_owned(),
                dns_status: "match",
                system_addresses: vec![ip.to_string()],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec![ip.to_string()],
                doh_error: None,
                target_ip: Some(ip),
            },
        );
    }

    fn push_outcomes(&mut self, key: &str, list: Vec<TlsAttemptOutcome>) {
        self.outcomes
            .entry(key.to_owned())
            .or_default()
            .extend(list);
    }
}

// В run_with_deps `ipc` заимствован внутри OverrideGuard, поэтому
// пробы используют собственную очередь исходов по домену.
impl CalibrateProber for MockProber {
    fn resolve_target(&mut self, domain: &str) -> TargetResolution {
        self.resolutions
            .get(domain)
            .cloned()
            .unwrap_or_else(|| TargetResolution {
                domain: domain.to_owned(),
                dns_status: "match",
                system_addresses: vec![self.default_ip.to_string()],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec![self.default_ip.to_string()],
                doh_error: None,
                target_ip: Some(self.default_ip),
            })
    }

    fn probe_tls(&mut self, domain: &str, _ip: Ipv4Addr, _timeout: Duration) -> TlsAttemptOutcome {
        if let Some(queue) = self.outcomes.get_mut(&format!("{domain}:direct")) {
            if let Some(outcome) = queue.pop_front() {
                return outcome;
            }
        }
        if let Some(queue) = self.outcomes.get_mut(domain) {
            if let Some(outcome) = queue.pop_front() {
                return outcome;
            }
        }
        TlsAttemptOutcome::Failed {
            latency_ms: Some(100),
            reason: "mock timeout".to_owned(),
        }
    }

    fn probe_stage2(
        &mut self,
        host: &str,
        path: &str,
        _timeout: Duration,
        max_bytes: usize,
    ) -> HttpsBodyProbeOutcome {
        self.stage2_calls
            .push((host.to_owned(), path.to_owned(), max_bytes));
        self.stage2_outcomes
            .pop_front()
            .unwrap_or_else(|| HttpsBodyProbeOutcome::PreBodyError {
                reason: "mock no stage2 outcome".to_owned(),
            })
    }
}

fn temp_config_dir(tag: &str) -> PathBuf {
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "adpi-cli-calibrate-{tag}-{}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn candidate_order_follows_priority_and_includes_autottl_when_enabled() {
    let enabled = vec![
        "tls_split".to_owned(),
        "http_host_split".to_owned(),
        "tls_fake_autottl".to_owned(),
        "tls_fake_sni".to_owned(),
        "tls_multidisorder".to_owned(),
        "tls_custom_extra".to_owned(),
    ];
    assert_eq!(
        order_candidate_strategies(&enabled),
        vec![
            "tls_multidisorder",
            "tls_fake_sni",
            "tls_split",
            "tls_fake_autottl",
            "tls_custom_extra",
        ]
    );
}

#[test]
fn override_guard_sends_clear_on_drop_and_early_error() {
    let mut ipc = MockIpc::new(Some(vec!["tls_fake_sni"]));
    {
        let _guard =
            OverrideGuard::activate(&mut ipc, "youtube.com", "tls_fake_sni", 12).expect("set");
    }
    assert_eq!(ipc.active_override, None);
    assert_eq!(ipc.events, vec!["set:youtube.com:tls_fake_sni:12", "clear"]);

    let mut ipc_err = MockIpc::new(Some(vec!["tls_fake_sni"]));
    fn fallible_phase(ipc: &mut MockIpc) -> Result<(), &'static str> {
        let _guard =
            OverrideGuard::activate(ipc, "discord.com", "tls_fake_sni", 25).expect("activate");
        Err("simulated probe error")
    }
    assert_eq!(fallible_phase(&mut ipc_err), Err("simulated probe error"));
    assert_eq!(ipc_err.active_override, None);
    assert_eq!(
        ipc_err.events,
        vec!["set:discord.com:tls_fake_sni:15", "clear"]
    );

    let mut ipc_fail_set = MockIpc::new(Some(vec!["tls_fake_sni"]));
    ipc_fail_set.fail_set_override = true;
    assert!(OverrideGuard::activate(&mut ipc_fail_set, "x.com", "tls_fake_sni", 10).is_err());
    assert_eq!(ipc_fail_set.events, vec!["set:x.com:tls_fake_sni:10"]);
}

#[test]
fn direct_baseline_2_of_2_marks_accessible_without_strategy_enumeration() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
    prober.push_outcomes(
        "youtube.com:direct",
        vec![
            TlsAttemptOutcome::Success { latency_ms: 30 },
            TlsAttemptOutcome::Success { latency_ms: 50 },
        ],
    );

    let result = run_with_deps(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        ApplyMode::Apply,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
    assert_eq!(doc["targets"][0]["direct_accessible"], true);
    assert_eq!(doc["targets"][0]["application_status"], "not_checked");
    assert_eq!(doc["targets"][0]["application_checks"], 0);
    assert_eq!(
        doc["targets"][0].get("application_success_rate"),
        Some(&Value::Null)
    );
    assert_eq!(doc["targets"][0]["application_verified"], false);
    assert_eq!(doc["targets"][0]["winner"], "direct");
    assert_eq!(doc["targets"][0]["trials"].as_array().unwrap().len(), 0);
    assert_eq!(doc["apply"]["requested"], true);
    assert_eq!(doc["apply"]["applied"], false);
    assert!(doc["apply"]["error"].is_null());
    // Baseline tested direct under SetTestOverride + ClearTestOverride, no extra overrides.
    assert_eq!(
        ipc.events,
        vec!["status", "set:youtube.com:direct:12", "clear"]
    );
    assert_eq!(ipc.apply_calls, 0);
}

#[test]
fn ranking_rechecks_top_2_and_picks_reliable_fastest_winner() {
    // Тестируем ранжирование через последовательность исходов:
    // direct (2 fail), затем tls_multidisorder (2 ok: 120, 140), tls_fake_sni (2 ok: 80, 100),
    // tls_fake_badsum (1 ok, 1 fail), затем перепроверка топ-2:
    // #1 по первичному (tls_fake_sni 2/2 90ms) -> 2 fail (флуктуация!),
    // #2 по первичному (tls_multidisorder 2/2 130ms) -> 2 ok (110, 130)!
    let mut ipc = MockIpc::new(Some(vec![
        "tls_multidisorder",
        "tls_fake_sni",
        "tls_fake_badsum",
    ]));
    let mut prober = MockProber::new().with_control_ok();
    prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
    prober.push_outcomes(
        "youtube.com:direct",
        vec![
            TlsAttemptOutcome::Failed {
                latency_ms: Some(4000),
                reason: "timeout".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(4000),
                reason: "timeout".to_owned(),
            },
        ],
    );
    prober.push_outcomes(
        "youtube.com",
        vec![
            // tls_multidisorder initial: 2/2 (120, 140 -> 130)
            TlsAttemptOutcome::Success { latency_ms: 120 },
            TlsAttemptOutcome::Success { latency_ms: 140 },
            // tls_fake_sni initial: 2/2 (80, 100 -> 90)
            TlsAttemptOutcome::Success { latency_ms: 80 },
            TlsAttemptOutcome::Success { latency_ms: 100 },
            // tls_fake_badsum initial: 1/2
            TlsAttemptOutcome::Success { latency_ms: 70 },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
            // recheck #1: tls_fake_sni (was fastest 90ms) -> 0/2!
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
            // recheck #2: tls_multidisorder -> 2/2 (110, 130)
            TlsAttemptOutcome::Success { latency_ms: 110 },
            TlsAttemptOutcome::Success { latency_ms: 130 },
        ],
    );

    let result = run_with_deps(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        ApplyMode::DryRun,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
    assert_eq!(doc["targets"][0]["winner"], "tls_multidisorder");
    assert_eq!(doc["targets"][0]["winner_median_ms"], 125);
    assert_eq!(
        doc["targets"][0]["trials"][0]["strategy"],
        "tls_multidisorder"
    );
    assert_eq!(doc["targets"][0]["trials"][0]["total_successes"], 4);
}

#[test]
fn all_failed_strategies_recommend_no_change_and_apply_leaves_file_untouched() {
    let dir = temp_config_dir("all-failed");
    let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

    let mut ipc = MockIpc::new(None); // заодно проверяем fallback чтения из data_root!
    let mut prober = MockProber::new().with_control_ok();

    let result = run_with_deps(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        ApplyMode::Apply,
        OutputFormat::Text,
        Some(&dir),
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    assert!(result.stdout.contains("не изменяйте domains.toml"));
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        domains_original
    );
    assert_eq!(ipc.apply_calls, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn surgical_domains_patch_preserves_comments_single_and_multiline_and_skips_custom_tls_split() {
    let original = "\
# Главный комментарий файла
version = 1

# Комментарий перед YouTube
[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"] # inline note

[[rules]]
pattern = \"*.googlevideo.com\"
action = \"allow\"
strategy_candidates = [
  \"tls_fake_sni\",
  \"tls_multidisorder\",
]

# Специализированное правило с единственным tls_split должно сохраниться в групповом режиме
[[rules]]
pattern = \"*.c.youtube.com\"
action = \"allow\"
strategy_candidates = [\"tls_split\"]

# Исключение не трогается
[[rules]]
pattern = \"accounts.youtube.com\"
action = \"exclude\"

# Не-TLS правило для GitHub не трогается
[[rules]]
pattern = \"github.com\"
action = \"allow\"
strategy_candidates = [\"http_host_split\"]
";

    let target_res = TargetCalibration {
        service: Some(CalibrateService::YouTube),
        resolution: TargetResolution {
            domain: "youtube.com".to_owned(),
            dns_status: "match",
            system_addresses: vec!["142.250.74.14".to_owned()],
            system_sinkhole: false,
            system_error: None,
            doh_addresses: vec!["142.250.74.14".to_owned()],
            doh_error: None,
            target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
        },
        direct_trial: None,
        direct_accessible: false,
        strategy_trials: Vec::new(),
        stage2_url: None,
        stage2_schannel_inconclusive: false,
        deep_probes: Vec::new(),
        completeness: CalibrationCompleteness::Full,
        winner: Some("tls_fake_badsum".to_owned()),
        winner_median_ms: Some(90),
        note: "ok".to_owned(),
        current_configured: None,
    };

    let patched = patch_domains_toml(
        original,
        &CalibrateTarget::Service(CalibrateService::YouTube),
        &[target_res],
    )
    .expect("patch succeeds");

    assert!(patched.content.contains("# Главный комментарий файла"));
    assert!(patched.content.contains("# Комментарий перед YouTube"));
    assert!(patched.content.contains(
            "strategy_candidates = [\"tls_fake_badsum\", \"tls_fake_sni\", \"tls_multidisorder\"] # inline note"
        ));
    assert!(patched.content.contains(
            "strategy_candidates = [\n  \"tls_fake_badsum\",\n  \"tls_fake_sni\",\n  \"tls_multidisorder\",\n]"
        ));
    assert!(patched.content.contains(
        "pattern = \"*.c.youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]"
    ));
    assert!(patched.content.contains(
        "pattern = \"github.com\"\naction = \"allow\"\nstrategy_candidates = [\"http_host_split\"]"
    ));
    assert_eq!(
        patched.updated_patterns,
        vec!["youtube.com", "*.googlevideo.com"]
    );

    let bundle = ConfigBundle::from_toml_strs(
        SAMPLE_SERVICE_TOML,
        &patched.content,
        SAMPLE_STRATEGIES_TOML,
    )
    .expect("patched bundle parses");
    validate_bundle(&bundle).expect("patched bundle validates");
}

#[test]
fn apply_rolls_back_domains_toml_on_ipc_failure_and_rejects_invalid_bundle() {
    let dir = temp_config_dir("rollback");
    let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();

    // 1. Ошибка валидации до записи на диск (несуществующая стратегия "tls_unknown_bad").
    let bad_target = TargetCalibration {
        service: Some(CalibrateService::YouTube),
        resolution: TargetResolution {
            domain: "youtube.com".to_owned(),
            dns_status: "match",
            system_addresses: vec![],
            system_sinkhole: false,
            system_error: None,
            doh_addresses: vec![],
            doh_error: None,
            target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
        },
        direct_trial: None,
        direct_accessible: false,
        strategy_trials: vec![StrategyTrial {
            strategy: "tls_unknown_bad".to_owned(),
            order_index: 0,
            initial_successes: 2,
            initial_attempts: 2,
            recheck_successes: 2,
            recheck_attempts: 2,
            latencies_ms: vec![80],
            errors: vec![],
            stage2_verdict: Some(Stage2Verdict::Pass {
                bytes_read: 4096,
                content_length: Some(4096),
            }),
            deep_probes: Vec::new(),
            baseline_trial: false,
        }],
        stage2_url: CalibrateService::YouTube.stage2_url().map(str::to_owned),
        stage2_schannel_inconclusive: false,
        deep_probes: Vec::new(),
        completeness: CalibrationCompleteness::Full,
        winner: Some("tls_unknown_bad".to_owned()),
        winner_median_ms: Some(50),
        note: "ok".to_owned(),
        current_configured: None,
    };
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder"]));
    let summary_bad = apply_calibration_results(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        &[bad_target],
        Some(&dir),
        &mut ipc,
        Some(1),
        false,
    );
    assert!(!summary_bad.applied);
    assert!(summary_bad.error.is_some());
    assert_eq!(ipc.apply_calls, 0);
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        original
    );

    // 2. Ошибка IPC ConfigCommand::Apply -> файл откатывается к оригиналу.
    let good_target = TargetCalibration {
        service: Some(CalibrateService::YouTube),
        resolution: TargetResolution {
            domain: "youtube.com".to_owned(),
            dns_status: "match",
            system_addresses: vec![],
            system_sinkhole: false,
            system_error: None,
            doh_addresses: vec![],
            doh_error: None,
            target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
        },
        direct_trial: None,
        direct_accessible: false,
        strategy_trials: vec![StrategyTrial {
            strategy: "tls_multidisorder".to_owned(),
            order_index: 0,
            initial_successes: 2,
            initial_attempts: 2,
            recheck_successes: 2,
            recheck_attempts: 2,
            latencies_ms: vec![80],
            errors: vec![],
            stage2_verdict: Some(Stage2Verdict::Pass {
                bytes_read: 4096,
                content_length: Some(4096),
            }),
            deep_probes: Vec::new(),
            baseline_trial: false,
        }],
        stage2_url: CalibrateService::YouTube.stage2_url().map(str::to_owned),
        stage2_schannel_inconclusive: false,
        deep_probes: Vec::new(),
        completeness: CalibrationCompleteness::Full,
        winner: Some("tls_multidisorder".to_owned()),
        winner_median_ms: Some(80),
        note: "ok".to_owned(),
        current_configured: None,
    };
    ipc.apply_error = Some(CliFailure::new(
        ExitCode::Runtime,
        "config_apply_unavailable",
        "simulated apply failure",
    ));
    let summary_err = apply_calibration_results(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        &[good_target],
        Some(&dir),
        &mut ipc,
        Some(1),
        false,
    );
    assert!(!summary_err.applied);
    assert!(summary_err.error.as_deref().unwrap().contains("откачен"));
    assert_eq!(ipc.apply_calls, 1);
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        original
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn client_hello_has_valid_tls_record_and_sni_extension() {
    let hello = build_tls_client_hello("youtube.com");
    assert_eq!(hello[0], 0x16);
    assert_eq!(&hello[1..3], &[0x03, 0x01]);
    let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
    assert_eq!(record_len + 5, hello.len());
    assert_eq!(hello[5], 0x01);
    assert!(hello.windows(11).any(|w| w == b"youtube.com"));
}

#[test]
fn domain_mode_adds_new_allow_rule_when_missing_and_skips_exclude_rules() {
    let original = "\
version = 1

[[rules]]
pattern = \"blocked.example\"
action = \"exclude\"
";
    let target_new = TargetCalibration {
        service: None,
        resolution: TargetResolution {
            domain: "fresh.example".to_owned(),
            dns_status: "mismatch",
            system_addresses: vec!["10.0.0.1".to_owned()],
            system_sinkhole: false,
            system_error: None,
            doh_addresses: vec!["93.184.216.34".to_owned()],
            doh_error: None,
            target_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
        },
        direct_trial: None,
        direct_accessible: false,
        strategy_trials: vec![StrategyTrial {
            strategy: "tls_fake_sni".to_owned(),
            order_index: 0,
            initial_successes: 2,
            initial_attempts: 2,
            recheck_successes: 2,
            recheck_attempts: 2,
            latencies_ms: vec![45, 55],
            errors: Vec::new(),
            stage2_verdict: None,
            deep_probes: Vec::new(),
            baseline_trial: false,
        }],
        stage2_url: None,
        stage2_schannel_inconclusive: false,
        deep_probes: Vec::new(),
        completeness: CalibrationCompleteness::Full,
        winner: Some("tls_fake_sni".to_owned()),
        winner_median_ms: Some(50),
        note: "ok".to_owned(),
        current_configured: None,
    };

    let patched = patch_domains_toml(
        original,
        &CalibrateTarget::Domain("fresh.example".to_owned()),
        &[target_new],
    )
    .expect("patch new rule");
    assert_eq!(patched.added_patterns, vec!["fresh.example"]);
    assert!(patched.content.contains("pattern = \"fresh.example\""));
    assert!(patched
        .content
        .contains("strategy_candidates = [\"tls_fake_sni\"]"));
    let bundle = ConfigBundle::from_toml_strs(
        SAMPLE_SERVICE_TOML,
        &patched.content,
        SAMPLE_STRATEGIES_TOML,
    )
    .expect("bundle parses");
    validate_bundle(&bundle).expect("bundle validates");

    let target_excl = TargetCalibration {
        service: None,
        resolution: TargetResolution {
            domain: "blocked.example".to_owned(),
            dns_status: "match",
            system_addresses: vec![],
            system_sinkhole: false,
            system_error: None,
            doh_addresses: vec![],
            doh_error: None,
            target_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
        },
        direct_trial: None,
        direct_accessible: false,
        strategy_trials: Vec::new(),
        stage2_url: None,
        stage2_schannel_inconclusive: false,
        deep_probes: Vec::new(),
        completeness: CalibrationCompleteness::Full,
        winner: Some("tls_fake_sni".to_owned()),
        winner_median_ms: Some(50),
        note: "ok".to_owned(),
        current_configured: None,
    };
    let unchanged = patch_domains_toml(
        original,
        &CalibrateTarget::Domain("blocked.example".to_owned()),
        &[target_excl],
    )
    .expect("patch exclude skips");
    assert_eq!(unchanged.content, original);
    assert!(unchanged.notes[0].contains("exclude"));
}

#[test]
fn aborts_when_control_domain_is_unreachable_or_service_is_paused() {
    let mut ipc = MockIpc::new(Some(vec!["tls_fake_sni"]));
    let mut prober = MockProber::new(); // control domain fails
    let control_fail = run_with_deps(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        ApplyMode::DryRun,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(control_fail.code, ExitCode::Runtime);
    let doc: Value = serde_json::from_str(&control_fail.stderr).expect("json error");
    assert_eq!(doc["code"], "control_unreachable");

    ipc.status_payload["paused"] = json!(true);
    let paused_err = run_with_deps(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        ApplyMode::DryRun,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(paused_err.code, ExitCode::Runtime);
    let doc: Value = serde_json::from_str(&paused_err.stderr).expect("json error");
    assert_eq!(doc["code"], "service_paused");
}

#[test]
fn transport_ipc_sends_override_and_config_apply_wire_commands() {
    use adpi_ipc::transport::MemoryTransport;
    use adpi_ipc::{decode_frame, encode_frame, RecvFrame, Response};

    let (mut client, mut server) = MemoryTransport::pair();
    let handle = std::thread::spawn(move || {
        let mut commands = Vec::new();
        for _ in 0..8 {
            let RecvFrame::Frame(frame) = server
                .recv_frame_until(Instant::now() + Duration::from_secs(2))
                .unwrap()
            else {
                panic!("expected frame");
            };
            let req =
                Request::from_json(std::str::from_utf8(decode_frame(&frame).unwrap()).unwrap())
                    .unwrap();
            commands.push(req.command.clone());
            let resp = Response::success(
                req.request_id,
                json!({ "ok": true, "lease": "a".repeat(64), "session": "b".repeat(64), "version": 1 }),
            );
            let encoded = encode_frame(resp.to_json().unwrap().as_bytes()).unwrap();
            server.send_frame(&encoded).unwrap();
        }
        commands
    });

    let dir = temp_config_dir("wire");
    {
        let mut ipc = TransportIpc::new(&mut client, Duration::from_secs(2));
        ipc.begin_calibration().expect("begin calibration");
        ipc.status().expect("status");
        let lease = ipc
            .set_test_override("youtube.com", "tls_fake_sni", 12)
            .expect("set override");
        ipc.clear_test_override(&lease).expect("clear override");
        ipc.apply_config(&dir).expect("apply config");
        ipc.end_calibration().expect("end calibration");
    }
    let seen = handle.join().unwrap();
    assert_eq!(seen[0], Command::BeginCalibration);
    assert_eq!(seen[1], Command::Status);
    assert_eq!(
        seen[3],
        Command::SetSessionTestOverride {
            session: "b".repeat(64),
            domain: "youtube.com".to_owned(),
            strategy: "tls_fake_sni".to_owned(),
            ttl_secs: 12,
        }
    );
    assert_eq!(
        seen[4],
        Command::ClearLeasedTestOverride {
            lease: "a".repeat(64)
        }
    );
    assert!(matches!(seen[2], Command::CheckCalibration { .. }));
    assert!(matches!(seen[5], Command::CheckCalibration { .. }));
    assert!(matches!(
        seen[6],
        Command::Config(ConfigCommand::ApplyInCalibration {
            expected_version: 1,
            ..
        })
    ));
    assert_eq!(
        seen[7],
        Command::EndCalibration {
            session: "b".repeat(64)
        }
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ask_apply_confirms_with_y_and_cyrillic_da_without_recalibrating() {
    use std::io::Cursor;

    for (answer, mode, fail_end) in [
        ("y\n", ApplyMode::Ask, false),
        ("Да\n", ApplyMode::AskSetup, false),
        ("y\n", ApplyMode::AskSetup, true),
    ] {
        let dir = temp_config_dir("ask-confirm");
        let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        let mut prober = MockProber::new().with_control_ok();
        prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
        prober.push_outcomes(
            "youtube.com:direct",
            vec![
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(1000),
                    reason: "timeout".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(1000),
                    reason: "timeout".to_owned(),
                },
            ],
        );
        prober.push_outcomes(
            "youtube.com",
            vec![
                // tls_multidisorder initial: 0/2
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                // tls_fake_sni initial: 2/2
                TlsAttemptOutcome::Success { latency_ms: 40 },
                TlsAttemptOutcome::Success { latency_ms: 60 },
                // tls_fake_sni recheck: 2/2
                TlsAttemptOutcome::Success { latency_ms: 45 },
                TlsAttemptOutcome::Success { latency_ms: 55 },
            ],
        );

        prober.push_stage2_outcomes(vec![
            HttpsBodyProbeOutcome::Completed {
                status: 200,
                bytes_read: 4096,
                content_length: Some(4096),
                reached_cap: false,
            },
            // redirector.googlevideo.com discovery (no CDN host)
            HttpsBodyProbeOutcome::Completed {
                status: 204,
                bytes_read: 0,
                content_length: None,
                reached_cap: false,
            },
            // youtube-video-volume (32 KiB complete body)
            HttpsBodyProbeOutcome::Completed {
                status: 200,
                bytes_read: 32_768,
                content_length: Some(32_768),
                reached_cap: false,
            },
        ]);

        ipc.fail_end = fail_end;
        let mut reader = Cursor::new(answer.as_bytes());
        let mut writer = Vec::new();
        let result = run_with_interactive_deps(
            &CalibrateTarget::Service(CalibrateService::YouTube),
            mode,
            OutputFormat::Text,
            Some(&dir),
            &mut ipc,
            &mut prober,
            &mut reader,
            &mut writer,
        );

        if fail_end {
            assert_eq!(ipc.apply_calls, 1);
            assert_eq!(result.code, ExitCode::Runtime);
            assert!(result.stdout.is_empty());
            assert!(result.stderr.contains("lease still held"));
            fs::remove_dir_all(&dir).unwrap();
            continue;
        }
        assert_eq!(result.code, ExitCode::Ok);
        if mode == ApplyMode::AskSetup {
            let summary: Value = serde_json::from_str(&result.stdout).unwrap();
            assert_eq!(summary["saved"], true);
            assert_eq!(summary["state"], "active");
        } else {
            assert!(result.stdout.is_empty(), "{}", result.stdout);
        }
        assert!(result.stderr.is_empty(), "{}", result.stderr);
        assert_eq!(ipc.apply_calls, 1);

        let set_calls = ipc
            .events
            .iter()
            .filter(|ev| ev.starts_with("set:"))
            .count();
        assert_eq!(
            set_calls, 7,
            "calibration must run once (direct + 2 initial + 1 recheck + HTTPS + 2 YouTube deep probes): {:?}",
            ipc.events
        );
        assert!(
            ipc.events.last().is_some_and(|ev| ev.starts_with("apply:")),
            "{:?}",
            ipc.events
        );

        let out = String::from_utf8(writer).expect("utf-8 output");
        assert_eq!(
            out.matches("Автокалибровка стратегий AdaptiveDPI (calibrate)")
                .count(),
            1,
            "table must not be duplicated: {out}"
        );
        assert!(out.contains("Применить найденные стратегии? [y/N]: "));
        assert!(out.contains("Обновлены правила: youtube.com"));
        assert!(out.contains("правила доменов сохранены и действуют"));

        let updated_domains = fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap();
        assert!(updated_domains.contains("[\"tls_fake_sni\", \"tls_multidisorder\"]"));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn ask_apply_declined_with_n_or_empty_leaves_domains_toml_untouched() {
    use std::io::Cursor;

    for answer in ["n\n", "\n", ""] {
        let dir = temp_config_dir("ask-decline");
        let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        let mut prober = MockProber::new().with_control_ok();
        prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
        prober.push_outcomes(
            "youtube.com:direct",
            vec![
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(1000),
                    reason: "timeout".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(1000),
                    reason: "timeout".to_owned(),
                },
            ],
        );
        prober.push_outcomes(
            "youtube.com",
            vec![
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                TlsAttemptOutcome::Failed {
                    latency_ms: Some(500),
                    reason: "reset".to_owned(),
                },
                TlsAttemptOutcome::Success { latency_ms: 40 },
                TlsAttemptOutcome::Success { latency_ms: 60 },
                TlsAttemptOutcome::Success { latency_ms: 45 },
                TlsAttemptOutcome::Success { latency_ms: 55 },
            ],
        );

        prober.push_stage2_outcomes(vec![
            HttpsBodyProbeOutcome::Completed {
                status: 200,
                bytes_read: 4096,
                content_length: Some(4096),
                reached_cap: false,
            },
            // redirector.googlevideo.com discovery (no CDN host)
            HttpsBodyProbeOutcome::Completed {
                status: 204,
                bytes_read: 0,
                content_length: None,
                reached_cap: false,
            },
            // youtube-video-volume (32 KiB complete body)
            HttpsBodyProbeOutcome::Completed {
                status: 200,
                bytes_read: 32_768,
                content_length: Some(32_768),
                reached_cap: false,
            },
        ]);

        let mut reader = Cursor::new(answer.as_bytes());
        let mut writer = Vec::new();
        let result = run_with_interactive_deps(
            &CalibrateTarget::Service(CalibrateService::YouTube),
            ApplyMode::Ask,
            OutputFormat::Text,
            Some(&dir),
            &mut ipc,
            &mut prober,
            &mut reader,
            &mut writer,
        );

        assert_eq!(result.code, ExitCode::Ok);
        assert!(result.stdout.is_empty());
        assert_eq!(ipc.apply_calls, 0);
        assert_eq!(
            fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
            domains_original
        );
        let out = String::from_utf8(writer).expect("utf-8 output");
        assert!(out.contains("Применить найденные стратегии? [y/N]: "));
        assert!(out.contains("Изменения не применены.\n"));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn ask_apply_skips_prompt_when_no_applicable_winners() {
    use std::io::Cursor;

    // 1. Все стратегии провалились.
    let dir = temp_config_dir("ask-no-winner");
    let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

    let mut ipc = MockIpc::new(Some(vec!["tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    let mut reader = Cursor::new(b"y\n".as_slice());
    let mut writer = Vec::new();
    let result = run_with_interactive_deps(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        ApplyMode::Ask,
        OutputFormat::Text,
        Some(&dir),
        &mut ipc,
        &mut prober,
        &mut reader,
        &mut writer,
    );
    assert_eq!(result.code, ExitCode::Ok);
    assert!(result.stdout.is_empty());
    assert_eq!(ipc.apply_calls, 0);
    let out = String::from_utf8(writer).expect("utf-8");
    assert!(out.contains("Нет новых стратегий для применения — domains.toml не изменён.\n"));
    assert!(!out.contains("Применить найденные стратегии? [y/N]: "));
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        domains_original
    );
    let _ = fs::remove_dir_all(&dir);

    // 2. Доступен напрямую (direct 2/2).
    let mut ipc_direct = MockIpc::new(Some(vec!["tls_fake_sni"]));
    let mut prober_direct = MockProber::new().with_control_ok();
    prober_direct.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
    prober_direct.push_outcomes(
        "youtube.com:direct",
        vec![
            TlsAttemptOutcome::Success { latency_ms: 20 },
            TlsAttemptOutcome::Success { latency_ms: 30 },
        ],
    );
    let mut reader_direct = Cursor::new(b"y\n".as_slice());
    let mut writer_direct = Vec::new();
    let res_direct = run_with_interactive_deps(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        ApplyMode::Ask,
        OutputFormat::Text,
        None,
        &mut ipc_direct,
        &mut prober_direct,
        &mut reader_direct,
        &mut writer_direct,
    );
    assert_eq!(res_direct.code, ExitCode::Ok);
    assert_eq!(ipc_direct.apply_calls, 0);
    let out_direct = String::from_utf8(writer_direct).expect("utf-8");
    assert!(out_direct.contains("Нет новых стратегий для применения — domains.toml не изменён.\n"));
    assert!(!out_direct.contains("Применить найденные стратегии? [y/N]: "));
}

#[test]
fn ask_apply_returns_runtime_error_and_rolls_back_when_apply_config_fails() {
    use std::io::Cursor;

    let dir = temp_config_dir("ask-apply-fail");
    let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc.apply_error = Some(CliFailure::new(
        ExitCode::Runtime,
        "config_apply_unavailable",
        "simulated apply failure",
    ));
    let mut prober = MockProber::new().with_control_ok();
    prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
    prober.push_outcomes(
        "youtube.com:direct",
        vec![
            TlsAttemptOutcome::Failed {
                latency_ms: Some(1000),
                reason: "timeout".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(1000),
                reason: "timeout".to_owned(),
            },
        ],
    );
    prober.push_outcomes(
        "youtube.com",
        vec![
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
            TlsAttemptOutcome::Success { latency_ms: 40 },
            TlsAttemptOutcome::Success { latency_ms: 60 },
            TlsAttemptOutcome::Success { latency_ms: 45 },
            TlsAttemptOutcome::Success { latency_ms: 55 },
        ],
    );

    prober.push_stage2_outcomes(vec![
        HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 4096,
            content_length: Some(4096),
            reached_cap: false,
        },
        // redirector.googlevideo.com discovery (no CDN host)
        HttpsBodyProbeOutcome::Completed {
            status: 204,
            bytes_read: 0,
            content_length: None,
            reached_cap: false,
        },
        // youtube-video-volume (32 KiB complete body)
        HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 32_768,
            content_length: Some(32_768),
            reached_cap: false,
        },
    ]);

    let mut reader = Cursor::new(b"yes\n".as_slice());
    let mut writer = Vec::new();
    let result = run_with_interactive_deps(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        ApplyMode::Ask,
        OutputFormat::Text,
        Some(&dir),
        &mut ipc,
        &mut prober,
        &mut reader,
        &mut writer,
    );

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.is_empty());
    assert!(!result.stderr.is_empty());
    assert!(
        result.stderr.contains("simulated apply failure"),
        "{}",
        result.stderr
    );
    assert!(
        result.stderr.contains("откачены к резервной копии"),
        "{}",
        result.stderr
    );
    let out = String::from_utf8(writer).expect("utf-8 output");
    assert!(out.contains("Ошибка:"), "{out}");
    assert!(out.contains("simulated apply failure"), "{out}");
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        domains_original
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn both_top_leaders_failing_recheck_yields_no_winner_even_with_third_initial_success() {
    let dir = temp_config_dir("top2-recheck-fail");
    let domains_original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_fake_sni\", \"tls_fake_badsum\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), domains_original).unwrap();

    let mut ipc = MockIpc::new(Some(vec![
        "tls_multidisorder",
        "tls_fake_sni",
        "tls_fake_badsum",
    ]));
    let mut prober = MockProber::new().with_control_ok();
    prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
    prober.push_outcomes(
        "youtube.com:direct",
        vec![
            TlsAttemptOutcome::Failed {
                latency_ms: Some(4000),
                reason: "timeout".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(4000),
                reason: "timeout".to_owned(),
            },
        ],
    );
    prober.push_outcomes(
        "youtube.com",
        vec![
            // #1 tls_multidisorder initial: 2/2 (50, 60 -> 55ms)
            TlsAttemptOutcome::Success { latency_ms: 50 },
            TlsAttemptOutcome::Success { latency_ms: 60 },
            // #2 tls_fake_sni initial: 2/2 (80, 90 -> 85ms)
            TlsAttemptOutcome::Success { latency_ms: 80 },
            TlsAttemptOutcome::Success { latency_ms: 90 },
            // #3 tls_fake_badsum initial: 2/2 (200, 220 -> 210ms) -> не попадает в топ-2 перепроверки
            TlsAttemptOutcome::Success { latency_ms: 200 },
            TlsAttemptOutcome::Success { latency_ms: 220 },
            // recheck #1 (tls_multidisorder) -> 0/2
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
            // recheck #2 (tls_fake_sni) -> 0/2
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(500),
                reason: "reset".to_owned(),
            },
        ],
    );

    let result = run_with_deps(
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        ApplyMode::Apply,
        OutputFormat::Json,
        Some(&dir),
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
    assert!(
        doc["targets"][0]["winner"].is_null(),
        "un-rechecked #3 must not win: {}",
        result.stdout
    );
    assert_eq!(doc["apply"]["applied"], false);
    assert_eq!(ipc.apply_calls, 0);
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        domains_original
    );
    // Не-перепроверенная с initial > 0 (tier 2) ранжируется выше проваливших перепроверку (tier 3).
    assert_eq!(
        doc["targets"][0]["trials"][0]["strategy"],
        "tls_fake_badsum"
    );
    assert_eq!(doc["targets"][0]["trials"][0]["recheck_attempts"], 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multiline_candidates_patch_preserves_inner_leading_preceding_inline_and_trailing_comments() {
    let original = "\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [
  # header comment
  \"tls_multidisorder\", # keep primary comment
  # keep secondary comment
  \"tls_fake_sni\", # promote me
  # trailing comment
]
";
    let target_res = TargetCalibration {
        service: None,
        resolution: TargetResolution {
            domain: "youtube.com".to_owned(),
            dns_status: "match",
            system_addresses: vec!["142.250.74.14".to_owned()],
            system_sinkhole: false,
            system_error: None,
            doh_addresses: vec!["142.250.74.14".to_owned()],
            doh_error: None,
            target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
        },
        direct_trial: None,
        direct_accessible: false,
        strategy_trials: Vec::new(),
        stage2_url: None,
        stage2_schannel_inconclusive: false,
        deep_probes: Vec::new(),
        completeness: CalibrationCompleteness::Full,
        winner: Some("tls_fake_sni".to_owned()),
        winner_median_ms: Some(45),
        note: "ok".to_owned(),
        current_configured: None,
    };

    let patched = patch_domains_toml(
        original,
        &CalibrateTarget::Domain("youtube.com".to_owned()),
        &[target_res],
    )
    .expect("patch succeeds");

    let expected = "\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = [
  # header comment
  # keep secondary comment
  \"tls_fake_sni\", # promote me
  \"tls_multidisorder\", # keep primary comment
  # trailing comment
]
";
    assert_eq!(patched.content, expected);
    assert_eq!(patched.updated_patterns, vec!["youtube.com"]);

    let bundle = ConfigBundle::from_toml_strs(
        SAMPLE_SERVICE_TOML,
        &patched.content,
        SAMPLE_STRATEGIES_TOML,
    )
    .expect("patched bundle parses");
    validate_bundle(&bundle).expect("patched bundle validates");

    let malformed_comment_bracket = "\
version = 1

[[rules]]
pattern = \"youtube.com\"
action = \"allow\"
strategy_candidates = # [fake comment bracket]
[
  \"tls_fake_sni\",
]
";
    assert!(scan_rule_spans(malformed_comment_bracket).is_err());
}

fn list_domain_backups(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(&format!(".{DOMAINS_FILE}.")) && name.ends_with(".tmp")
                })
        })
        .collect()
}

fn sample_winning_target(domain: &str, winner: &str) -> TargetCalibration {
    TargetCalibration {
        service: Some(CalibrateService::YouTube),
        resolution: TargetResolution {
            domain: domain.to_owned(),
            dns_status: "match",
            system_addresses: vec![],
            system_sinkhole: false,
            system_error: None,
            doh_addresses: vec![],
            doh_error: None,
            target_ip: Some(Ipv4Addr::new(142, 250, 74, 14)),
        },
        direct_trial: None,
        direct_accessible: false,
        strategy_trials: vec![StrategyTrial {
            strategy: winner.to_owned(),
            order_index: 0,
            initial_successes: 2,
            initial_attempts: 2,
            recheck_successes: 2,
            recheck_attempts: 2,
            latencies_ms: vec![55],
            errors: vec![],
            stage2_verdict: Some(Stage2Verdict::Pass {
                bytes_read: 4096,
                content_length: Some(4096),
            }),
            deep_probes: Vec::new(),
            baseline_trial: false,
        }],
        stage2_url: CalibrateService::YouTube.stage2_url().map(str::to_owned),
        stage2_schannel_inconclusive: false,
        deep_probes: Vec::new(),
        completeness: CalibrationCompleteness::Full,
        winner: Some(winner.to_owned()),
        winner_median_ms: Some(55),
        note: "ok".to_owned(),
        current_configured: None,
    }
}

#[test]
fn apply_acquires_directory_lock_and_refuses_when_locked() {
    let dir = temp_config_dir("dir-lock");
    let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();

    let target = CalibrateTarget::Domain("youtube.com".to_owned());
    let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

    let held_lock = DirectoryLock::acquire(&dir).expect("acquire lock");
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let locked_summary =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);
    assert!(!locked_summary.applied);
    assert_eq!(ipc.apply_calls, 0);
    assert!(
        locked_summary
            .error
            .as_deref()
            .is_some_and(|err| err.contains("заблокирован")),
        "{:?}",
        locked_summary.error
    );
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        original
    );
    assert!(list_domain_backups(&dir).is_empty());

    drop(held_lock);
    let ok_summary =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);
    assert!(ok_summary.applied, "{:?}", ok_summary.error);
    assert!(ok_summary.error.is_none());
    assert_eq!(ipc.apply_calls, 1);
    assert!(list_domain_backups(&dir).is_empty());
    assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
        .unwrap()
        .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn calibration_patches_user_override_and_guards_unchanged_base() {
    let dir = temp_config_dir("user-override-cas");
    let base = "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"exclude\"\n";
    let user = "version = 1\n[[rules]]\npattern = \"YOUTUBE.COM.\" # local rule\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    let user_path = dir.join(DOMAINS_USER_FILE);
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), base).unwrap();
    fs::write(&user_path, user).unwrap();

    let target = CalibrateTarget::Domain("youtube.com".to_owned());
    let results = [sample_winning_target("youtube.com", "tls_multidisorder")];
    let reject = || CliFailure::new(ExitCode::Runtime, "invalid_config", "simulated rejection");

    let mut ipc = MockIpc::new(None);
    ipc.apply_outcomes.push_back(Err(reject()));
    let summary =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);
    assert_eq!(ipc.apply_calls, 1, "{:?}", summary.error);
    assert!(summary.error.unwrap().contains("откачен"));
    assert_eq!(fs::read_to_string(&user_path).unwrap(), user);

    let concurrent = format!("{base}# concurrent edit\n");
    ipc.apply_actions
        .push_back(MockApplyAction::OverwriteDomains(concurrent.clone()));
    ipc.apply_outcomes.push_back(Err(reject()));
    let summary =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);
    assert!(summary.error.unwrap().contains("конфликта"));
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        concurrent
    );
    let patched = fs::read_to_string(&user_path).unwrap();
    assert!(patched.contains("# local rule"));
    assert!(patched.contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn calibration_rejects_oversized_patch_before_ipc_or_disk_changes() {
    use adpi_config::schema::MAX_CONFIG_FILE_BYTES;

    let dir = temp_config_dir("user-source-cap");
    let base = "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\"]\n";
    let base_path = dir.join(DOMAINS_FILE);
    let user_path = dir.join(DOMAINS_USER_FILE);
    let mut user = "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\"]\n#".to_owned();
    user.push_str(&"x".repeat(MAX_CONFIG_FILE_BYTES as usize - user.len()));
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(&base_path, base).unwrap();
    fs::write(&user_path, &user).unwrap();
    assert_eq!(
        read_user_domains(&dir).unwrap().as_deref(),
        Some(user.as_str())
    );
    let entries = || {
        fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<BTreeSet<_>>()
    };
    let original_entries = entries();

    let target = CalibrateTarget::Domain("youtube.com".to_owned());
    let results = [sample_winning_target("youtube.com", "tls_multidisorder")];
    let mut ipc = MockIpc::new(None);
    let summary =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);

    assert_eq!(ipc.apply_calls, 0);
    let error = summary.error.expect("oversized patch must be rejected");
    assert!(error.contains(DOMAINS_USER_FILE), "{error}");
    assert!(
        error.contains(&MAX_CONFIG_FILE_BYTES.to_string()),
        "{error}"
    );
    assert_eq!(fs::read_to_string(&base_path).unwrap(), base);
    assert_eq!(fs::read_to_string(&user_path).unwrap(), user);
    assert_eq!(entries(), original_entries);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn calibration_edits_both_effective_sources_and_adds_to_existing_user_source() {
    let dir = temp_config_dir("both-sources");
    let base = "version = 1\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    let user = base.replace("youtube.com", "googlevideo.com");
    let base_path = dir.join(DOMAINS_FILE);
    let user_path = dir.join(DOMAINS_USER_FILE);
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(&base_path, base).unwrap();
    fs::write(&user_path, &user).unwrap();
    let target = CalibrateTarget::Service(CalibrateService::YouTube);
    let mut result = sample_winning_target("youtube.com", "tls_multidisorder");
    result.service = Some(CalibrateService::YouTube);
    let mut ipc = MockIpc::new(None);
    ipc.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "invalid_config",
        "reject",
    )));
    let rejected = apply_calibration_results(
        &target,
        std::slice::from_ref(&result),
        Some(&dir),
        &mut ipc,
        Some(1),
        false,
    );
    assert!(rejected.error.unwrap().contains("откачен"));
    assert_eq!(fs::read_to_string(&base_path).unwrap(), base);
    assert_eq!(fs::read_to_string(&user_path).unwrap(), user);
    let applied =
        apply_calibration_results(&target, &[result], Some(&dir), &mut ipc, Some(1), false);
    assert!(applied.applied, "{:?}", applied.error);
    assert_eq!(applied.updated_patterns, ["youtube.com", "googlevideo.com"]);
    let reordered = "[\"tls_multidisorder\", \"tls_fake_sni\"]";
    let base_after = fs::read_to_string(&base_path).unwrap();
    assert!(base_after.contains(reordered));
    assert!(fs::read_to_string(&user_path).unwrap().contains(reordered));

    let target = CalibrateTarget::Domain("new.example.com".to_owned());
    let results = [sample_winning_target(
        "new.example.com",
        "tls_multidisorder",
    )];
    let rejected =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);
    assert!(!rejected.applied);
    assert_eq!(fs::read_to_string(&base_path).unwrap(), base_after);
    assert!(fs::read_to_string(&user_path).unwrap().contains(reordered));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_rollback_refuses_to_clobber_concurrent_domains_edit() {
    let dir = temp_config_dir("cas-conflict");
    let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    let concurrent = "version = 1\n\n# external admin edit\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();

    let target = CalibrateTarget::Domain("youtube.com".to_owned());
    let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

    // 1. Другой процесс изменил domains.toml между записью и откатом.
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc.apply_actions
        .push_back(MockApplyAction::OverwriteDomains(concurrent.to_owned()));
    ipc.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "invalid_config",
        "simulated validation rejection",
    )));

    let summary =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);
    assert!(!summary.applied);
    let err = summary.error.expect("conflict error expected");
    assert!(err.contains("конфликта"), "{err}");
    assert!(err.contains("резервная копия сохранена"), "{err}");
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        concurrent
    );
    let backups = list_domain_backups(&dir);
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
    let _ = fs::remove_file(&backups[0]);

    // 2. Блокировка каталога занята во время отката (также проверяет drop(dir_lock) до apply_config).
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();
    let mut ipc_locked = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc_locked
        .apply_actions
        .push_back(MockApplyAction::HoldDirectoryLock);
    ipc_locked.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "config_locked",
        "simulated lock contention",
    )));

    let locked_summary = apply_calibration_results(
        &target,
        &results,
        Some(&dir),
        &mut ipc_locked,
        Some(1),
        false,
    );
    assert!(!locked_summary.applied);
    let locked_err = locked_summary.error.expect("lock conflict error expected");
    assert!(locked_err.contains("конфликта"), "{locked_err}");
    assert!(
        locked_err.contains("резервная копия сохранена"),
        "{locked_err}"
    );
    assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
        .unwrap()
        .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
    assert_eq!(list_domain_backups(&dir).len(), 1);

    drop(ipc_locked);
    let _ = fs::remove_dir_all(&dir);
}

fn persist_concurrent_snapshot(dir: &Path) {
    let _lock = DirectoryLock::acquire(dir).unwrap();
    fs::write(dir.join(ACTIVE_FILE_NAME), b"concurrent activation").unwrap();
}

#[test]
fn apply_rollback_keeps_patch_when_another_apply_persists_it() {
    for error_code in ["invalid_config", "ipc_transport_error"] {
        let dir = temp_config_dir(error_code);
        let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
        fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
        fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
        fs::write(dir.join(DOMAINS_FILE), original).unwrap();

        let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
        ipc.apply_outcomes.push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            error_code,
            "simulated apply failure",
        )));
        if error_code == "invalid_config" {
            ipc.apply_actions
                .push_back(MockApplyAction::PersistActiveSnapshot);
        } else {
            fs::write(dir.join(ACTIVE_FILE_NAME), b"initial snapshot").unwrap();
            ipc.status_payload["config"]["version"] = json!(1);
            let concurrent_dir = dir.clone();
            ipc.status_action = Some(Box::new(move || {
                persist_concurrent_snapshot(&concurrent_dir)
            }));
        }

        let target = CalibrateTarget::Domain("youtube.com".to_owned());
        let results = [sample_winning_target("youtube.com", "tls_multidisorder")];
        let summary =
            apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);
        let error = summary.error.expect("active snapshot conflict expected");
        assert!(error.contains("active.toml изменился"), "{error}");
        assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
            .unwrap()
            .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
        assert_eq!(
            fs::read(dir.join(ACTIVE_FILE_NAME)).unwrap(),
            b"concurrent activation"
        );
        let backups = list_domain_backups(&dir);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn apply_outcome_distinguishes_pipeline_from_full_activation() {
    for (response, state, effective, restart, message) in [
        (json!({"applied":true}), "active", true, false, "действуют"),
        (
            json!({"applied":true,"restart_required":false,"state":"active"}),
            "active",
            true,
            false,
            "действуют",
        ),
        (
            json!({"applied":false,"restart_required":false,"state":"pending"}),
            "pending",
            false,
            false,
            "ожидается",
        ),
        (
            json!({"applied":false,"restart_required":false,"state":"failed"}),
            "failed",
            false,
            false,
            "ошибка",
        ),
        (
            json!({"applied":true,"restart_required":true,"state":"requires_restart","new_version":3}),
            "requires_restart",
            false,
            true,
            "перезапуск",
        ),
        (
            json!({"applied":false,"restart_required":true}),
            "requires_restart",
            false,
            true,
            "перезапуск",
        ),
        (
            json!({"applied":true,"state":"requires_restart"}),
            "requires_restart",
            false,
            true,
            "перезапуск",
        ),
        (
            json!({"applied":true,"state":"pending"}),
            "pending",
            false,
            false,
            "ожидается",
        ),
        (
            json!({"applied":false,"state":"active"}),
            "pending",
            false,
            false,
            "ожидается",
        ),
        (
            json!({"applied":true,"restart_required":true,"state":"active"}),
            "requires_restart",
            false,
            true,
            "перезапуск",
        ),
    ] {
        let summary = ApplySummary::from_response(&response);
        let doc = report::apply_json(&summary);
        assert_eq!(doc["applied"], response["applied"]);
        assert_eq!(doc["saved"], true);
        assert_eq!(doc["effective"], effective);
        assert_eq!(doc["restart_required"], restart);
        assert_eq!(doc["state"], state);
        assert_eq!(doc["new_version"], response["new_version"]);
        let mut text = String::new();
        append_apply_summary(&mut text, &summary);
        assert!(text.contains("сохранены"), "{text}");
        assert!(text.contains(message), "{text}");
        assert_eq!(text.contains("действуют"), effective, "{text}");
    }
}

#[test]
fn apply_reports_applied_false_when_service_returns_applied_false() {
    let dir = temp_config_dir("applied-false");
    let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();

    let target = CalibrateTarget::Domain("youtube.com".to_owned());
    let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc.apply_outcomes.push_back(Ok(json!({
        "applied": false,
        "pipeline_attached": false,
    })));

    let summary =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc, Some(1), false);
    assert!(!summary.applied);
    assert!(summary.error.is_none());
    assert_eq!(summary.updated_patterns, vec!["youtube.com"]);
    assert!(
        summary
            .notes
            .iter()
            .any(|note| note.contains("applied = false")),
        "{:?}",
        summary.notes
    );
    assert!(list_domain_backups(&dir).is_empty());
    assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
        .unwrap()
        .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));

    let report = CalibrationReport {
        control: ControlCheck {
            domain: "example.com".to_owned(),
            ok: true,
            target_ip: None,
            latency_ms: Some(12),
            detail: "ok".to_owned(),
        },
        enabled_strategies: vec!["tls_multidisorder".to_owned(), "tls_fake_sni".to_owned()],
        targets: results.to_vec(),
        apply: summary,
    };
    let rendered = render_report(&report, OutputFormat::Text);
    assert!(!rendered.contains("domains.toml не изменён"), "{rendered}");
    assert!(rendered.contains("правила доменов сохранены"), "{rendered}");
    assert!(rendered.contains("Прикладные проверки: 1/1"), "{rendered}");
    let doc: Value = serde_json::from_str(&render_report(&report, OutputFormat::Json)).unwrap();
    assert_eq!(doc["targets"][0]["application_status"], "checked");
    assert_eq!(doc["targets"][0]["application_success_rate"], 1.0);
    assert_eq!(doc["apply"]["saved"], true);
    assert_eq!(doc["apply"]["effective"], false);
    assert_eq!(doc["apply"]["state"], "pending");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_handles_policy_apply_failed_with_compensating_resync() {
    let dir = temp_config_dir("policy-apply-failed");
    let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();

    let target = CalibrateTarget::Domain("youtube.com".to_owned());
    let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

    // 1. Компенсирующий apply_config успешен -> domains.toml и active.toml синхронизированы, backup удалён.
    let mut ipc_ok = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc_ok.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "policy_apply_failed",
        "live swap failed",
    )));
    ipc_ok
        .apply_outcomes
        .push_back(Ok(json!({ "applied": true })));

    let summary_ok =
        apply_calibration_results(&target, &results, Some(&dir), &mut ipc_ok, Some(1), false);
    assert!(!summary_ok.applied);
    assert_eq!(ipc_ok.apply_calls, 2);
    assert_eq!(ipc_ok.applied_domains_snapshots.len(), 2);
    assert!(
        ipc_ok.applied_domains_snapshots[0].contains("[\"tls_multidisorder\", \"tls_fake_sni\"]")
    );
    assert_eq!(ipc_ok.applied_domains_snapshots[1], original);
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        original
    );
    assert!(list_domain_backups(&dir).is_empty());
    let err_ok = summary_ok.error.expect("error expected");
    assert!(err_ok.contains("синхронизированы"), "{err_ok}");

    // 2. Компенсирующий apply_config также вернул policy_apply_failed -> active.toml уже откачен, backup удалён, есть предупреждение.
    let mut ipc_double = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc_double.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "policy_apply_failed",
        "first swap failed",
    )));
    ipc_double.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "policy_apply_failed",
        "second swap failed",
    )));

    let summary_double = apply_calibration_results(
        &target,
        &results,
        Some(&dir),
        &mut ipc_double,
        Some(2),
        false,
    );
    assert!(!summary_double.applied);
    assert_eq!(ipc_double.apply_calls, 2);
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        original
    );
    assert!(list_domain_backups(&dir).is_empty());
    let err_double = summary_double.error.expect("error expected");
    assert!(
        err_double.contains("active.toml возвращены"),
        "{err_double}"
    );
    assert!(err_double.contains("policy_apply_failed"), "{err_double}");

    // 3. Компенсирующий apply_config упал до сохранения -> backup сохранён, предупреждение о расхождении.
    let mut ipc_comp_err = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc_comp_err.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "policy_apply_failed",
        "first swap failed",
    )));
    ipc_comp_err.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "config_locked",
        "compensating apply blocked",
    )));

    let summary_comp_err = apply_calibration_results(
        &target,
        &results,
        Some(&dir),
        &mut ipc_comp_err,
        Some(3),
        false,
    );
    assert!(!summary_comp_err.applied);
    assert_eq!(ipc_comp_err.apply_calls, 2);
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        original
    );
    assert_eq!(list_domain_backups(&dir).len(), 1);
    let err_comp = summary_comp_err.error.expect("error expected");
    assert!(err_comp.contains("расхождение"), "{err_comp}");
    assert!(err_comp.contains("резервная копия сохранена"), "{err_comp}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_handles_indeterminate_ipc_error_by_checking_status_version() {
    let dir = temp_config_dir("indeterminate-ipc");
    let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();

    let target = CalibrateTarget::Domain("youtube.com".to_owned());
    let results = [sample_winning_target("youtube.com", "tls_multidisorder")];

    // 1. Store version не изменился -> подтверждено, что store не продвинулся -> CAS-откат и удаление backup.
    let mut ipc_unchanged = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc_unchanged.status_outcomes.push_back(Ok(json!({
        "config": { "storage": "file", "version": 3 }
    })));
    ipc_unchanged.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "transport_timeout",
        "timed out waiting for response",
    )));

    let summary_unchanged = apply_calibration_results(
        &target,
        &results,
        Some(&dir),
        &mut ipc_unchanged,
        Some(3),
        false,
    );
    assert!(!summary_unchanged.applied);
    let mut output = String::new();
    append_apply_summary(&mut output, &summary_unchanged);
    assert!(!output.contains("domains.toml не изменён"), "{output}");
    assert!(output.contains("откачен"), "{output}");
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        original
    );
    assert!(list_domain_backups(&dir).is_empty());
    let err_unchanged = summary_unchanged.error.expect("rollback error expected");
    assert!(err_unchanged.contains("откачен"), "{err_unchanged}");

    // 2. Store version продвинулся (3 -> 4) -> НЕ перезаписывать domains.toml, сохранить backup.
    let mut ipc_advanced = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc_advanced.status_outcomes.push_back(Ok(json!({
        "config": { "storage": "file", "version": 4 }
    })));
    ipc_advanced.apply_outcomes.push_back(Err(CliFailure::new(
        ExitCode::Runtime,
        "transport_timeout",
        "timed out waiting for response",
    )));

    let summary_advanced = apply_calibration_results(
        &target,
        &results,
        Some(&dir),
        &mut ipc_advanced,
        Some(3),
        false,
    );
    assert!(!summary_advanced.applied);
    let mut output = String::new();
    append_apply_summary(&mut output, &summary_advanced);
    assert!(!output.contains("domains.toml не изменён"), "{output}");
    assert!(output.contains("резервная копия сохранена"), "{output}");
    assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
        .unwrap()
        .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
    let backups_adv = list_domain_backups(&dir);
    assert_eq!(backups_adv.len(), 1);
    let err_adv = summary_advanced
        .error
        .expect("indeterminate error expected");
    assert!(err_adv.contains("adpi-cli status"), "{err_adv}");
    assert!(err_adv.contains("adpi-cli config apply"), "{err_adv}");
    assert!(err_adv.contains("резервная копия сохранена"), "{err_adv}");
    let _ = fs::remove_file(&backups_adv[0]);

    // 3. Status недоступен после транспортной ошибки -> НЕ перезаписывать domains.toml, сохранить backup.
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();
    let mut ipc_unreachable = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    ipc_unreachable
        .apply_outcomes
        .push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "transport_closed",
            "channel closed",
        )));
    ipc_unreachable
        .status_outcomes
        .push_back(Err(CliFailure::new(
            ExitCode::Runtime,
            "transport_closed",
            "service unreachable",
        )));

    let summary_unreachable = apply_calibration_results(
        &target,
        &results,
        Some(&dir),
        &mut ipc_unreachable,
        Some(3),
        false,
    );
    assert!(!summary_unreachable.applied);
    assert!(fs::read_to_string(dir.join(DOMAINS_FILE))
        .unwrap()
        .contains("[\"tls_multidisorder\", \"tls_fake_sni\"]"));
    assert_eq!(list_domain_backups(&dir).len(), 1);
    let err_unreach = summary_unreachable
        .error
        .expect("indeterminate error expected");
    assert!(err_unreach.contains("adpi-cli status"), "{err_unreach}");
    assert!(
        err_unreach.contains("резервная копия сохранена"),
        "{err_unreach}"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn setup_two_stage1_winners(prober: &mut MockProber, domain: &str) {
    prober.set_domain_ip(domain, Ipv4Addr::new(142, 250, 74, 14));
    prober.push_outcomes(
        &format!("{domain}:direct"),
        vec![
            TlsAttemptOutcome::Failed {
                latency_ms: Some(4000),
                reason: "timeout".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(4000),
                reason: "timeout".to_owned(),
            },
        ],
    );
    prober.push_outcomes(
        domain,
        vec![
            // tls_multidisorder initial: 2/2 (60, 80 -> 70ms, rank #1)
            TlsAttemptOutcome::Success { latency_ms: 60 },
            TlsAttemptOutcome::Success { latency_ms: 80 },
            // tls_fake_sni initial: 2/2 (100, 120 -> 110ms, rank #2)
            TlsAttemptOutcome::Success { latency_ms: 100 },
            TlsAttemptOutcome::Success { latency_ms: 120 },
            // recheck #1: tls_multidisorder -> 2/2
            TlsAttemptOutcome::Success { latency_ms: 70 },
            TlsAttemptOutcome::Success { latency_ms: 70 },
            // recheck #2: tls_fake_sni -> 2/2
            TlsAttemptOutcome::Success { latency_ms: 110 },
            TlsAttemptOutcome::Success { latency_ms: 110 },
        ],
    );
}

#[test]
fn stage2_requires_complete_successful_response() {
    assert_eq!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: STAGE2_MAX_BODY_BYTES,
            content_length: Some(120_000),
            reached_cap: true,
        }),
        Stage2Verdict::ReadLimitReached {
            bytes_read: STAGE2_MAX_BODY_BYTES,
            content_length: Some(120_000),
            cap_bytes: STAGE2_MAX_BODY_BYTES,
        }
    );
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 4_096,
            content_length: Some(4_096),
            reached_cap: false,
        }),
        Stage2Verdict::Pass { .. }
    ));
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 512,
            content_length: Some(4_096),
            reached_cap: false,
        }),
        Stage2Verdict::Fail { .. }
    ));
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::MidBodyTimeout {
            status: 200,
            bytes_read: 0,
            content_length: Some(0),
            reason: "timeout".to_owned(),
        }),
        Stage2Verdict::Fail { .. }
    ));
}

#[test]
fn stage2_rejects_mid_body_rst_and_selects_second_candidate() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober, "youtube.com");
    prober.push_stage2_outcomes(vec![
        // #1 tls_multidisorder: TSPU 16KB RST before Content-Length
        HttpsBodyProbeOutcome::MidBodyError {
            status: 200,
            bytes_read: 16_384,
            content_length: Some(80_000),
            reason: "connection reset".to_owned(),
        },
        // #2 tls_fake_sni: passes (>20 KB cap reached)
        HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 4096,
            content_length: Some(4096),
            reached_cap: false,
        },
    ]);

    let result = run_with_deps(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        ApplyMode::DryRun,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
    let target = &doc["targets"][0];
    assert_eq!(target["winner"], "tls_fake_sni");
    assert_eq!(target["stage2_schannel_inconclusive"], false);
    assert_eq!(target["trials"][0]["stage2"]["status"], "fail");
    assert_eq!(target["trials"][1]["stage2"]["status"], "pass");
    assert_eq!(target["application_successes"], 1);
    assert_eq!(target["application_checks"], 2);
    assert_eq!(target["application_success_rate"], 0.5);
    // In T1.1, application_verified also requires non-empty Full deep_probes.
    assert_eq!(target["application_verified"], false);
    assert_eq!(
        prober.stage2_calls,
        vec![
            (
                "www.youtube.com".to_owned(),
                "/".to_owned(),
                STAGE2_MAX_BODY_BYTES
            ),
            (
                "www.youtube.com".to_owned(),
                "/".to_owned(),
                STAGE2_MAX_BODY_BYTES
            ),
            (
                "redirector.googlevideo.com".to_owned(),
                "/".to_owned(),
                STAGE2_MAX_BODY_BYTES
            ),
            (
                "redirector.googlevideo.com".to_owned(),
                "/".to_owned(),
                super::probe::YOUTUBE_VOLUME_MAX_BODY_BYTES
            ),
        ]
    );
    // Carbon Minor 2: Stage 2 SetTestOverride targets exact Stage 2 host (`www.youtube.com`).
    assert!(ipc
        .events
        .contains(&"set:www.youtube.com:tls_multidisorder:12".to_owned()));
    assert!(ipc
        .events
        .contains(&"set:www.youtube.com:tls_fake_sni:12".to_owned()));
}

#[test]
fn stage2_text_report_shows_stage2_fail_status() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober, "youtube.com");
    prober.push_stage2_outcomes(vec![
        HttpsBodyProbeOutcome::MidBodyError {
            status: 200,
            bytes_read: 16_384,
            content_length: Some(80_000),
            reason: "connection reset".to_owned(),
        },
        HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 4096,
            content_length: Some(4096),
            reached_cap: false,
        },
    ]);

    let result = run_with_deps(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        ApplyMode::DryRun,
        OutputFormat::Text,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    let failed_row = result
        .stdout
        .lines()
        .find(|line| line.trim_start().starts_with("tls_multidisorder"))
        .expect("tls_multidisorder row present");
    assert!(
        failed_row.contains("Stage 2 отказ"),
        "expected Stage 2 failure label, got: {failed_row}"
    );
    assert!(
        !failed_row.contains("прошла"),
        "failed Stage 2 row must not claim passed: {failed_row}"
    );
}

#[test]
fn stage2_rejects_mid_body_timeout_when_content_length_absent_and_drops_all() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober, "youtube.com");
    prober.push_stage2_outcomes(vec![
        HttpsBodyProbeOutcome::MidBodyTimeout {
            status: 200,
            bytes_read: 16_000,
            content_length: None,
            reason: "WinHttpReadData failed: 12002".to_owned(),
        },
        HttpsBodyProbeOutcome::MidBodyError {
            status: 200,
            bytes_read: 15_500,
            content_length: None,
            reason: "WinHttpReadData failed: 12030".to_owned(),
        },
    ]);

    let result = run_with_deps(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        ApplyMode::DryRun,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
    let target = &doc["targets"][0];
    assert!(target["winner"].is_null());
    assert_eq!(target["stage2_schannel_inconclusive"], false);
    assert_eq!(target["trials"][0]["stage2"]["status"], "fail");
    assert_eq!(target["trials"][1]["stage2"]["status"], "fail");
    assert_eq!(target["application_status"], "checked");
    assert_eq!(target["application_success_rate"], 0.0);
}

#[test]
fn stage2_fail_open_on_schannel_pre_body_error_preserves_winner_and_warns() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober, "x.com");
    prober.push_stage2_outcomes(vec![
        HttpsBodyProbeOutcome::PreBodyError {
            reason: "WinHttpSendRequest failed (SChannel 000)".to_owned(),
        },
        HttpsBodyProbeOutcome::PreBodyError {
            reason: "WinHttpReceiveResponse failed (SChannel 000)".to_owned(),
        },
    ]);

    let json_result = run_with_deps(
        &CalibrateTarget::Service(CalibrateService::X),
        ApplyMode::DryRun,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(json_result.code, ExitCode::Ok);
    let doc: Value = serde_json::from_str(&json_result.stdout).expect("valid json");
    let target = &doc["targets"][0];
    assert_eq!(target["winner"], "tls_multidisorder");
    assert_eq!(target["stage2_schannel_inconclusive"], true);
    assert_eq!(target["trials"][0]["stage2"]["status"], "inconclusive");
    assert_eq!(target["trials"][1]["stage2"]["status"], "inconclusive");
    assert_eq!(target["application_status"], "not_checked");
    assert_eq!(target["application_checks"], 0);

    // Verify text report also includes explicit warning token.
    let mut ipc_text = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober_text = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober_text, "x.com");
    prober_text.push_stage2_outcomes(vec![
        HttpsBodyProbeOutcome::PreBodyError {
            reason: "SChannel error".to_owned(),
        },
        HttpsBodyProbeOutcome::PreBodyError {
            reason: "SChannel error".to_owned(),
        },
    ]);
    let text_result = run_with_deps(
        &CalibrateTarget::Service(CalibrateService::X),
        ApplyMode::DryRun,
        OutputFormat::Text,
        None,
        &mut ipc_text,
        &mut prober_text,
    );
    assert_eq!(text_result.code, ExitCode::Ok);
    assert!(
        text_result.stdout.contains("stage2_schannel_inconclusive"),
        "{}",
        text_result.stdout
    );
}

#[test]
fn stage2_override_targets_exact_cdn_host_distinct_from_stage1_domain() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder"]));
    let mut prober = MockProber::new();
    prober.set_domain_ip("youtube.com", Ipv4Addr::new(142, 250, 74, 14));
    prober.push_outcomes(
        "youtube.com:direct",
        vec![
            TlsAttemptOutcome::Failed {
                latency_ms: Some(1000),
                reason: "timeout".to_owned(),
            },
            TlsAttemptOutcome::Failed {
                latency_ms: Some(1000),
                reason: "timeout".to_owned(),
            },
        ],
    );
    prober.push_outcomes(
        "youtube.com",
        vec![
            TlsAttemptOutcome::Success { latency_ms: 50 },
            TlsAttemptOutcome::Success { latency_ms: 50 },
            TlsAttemptOutcome::Success { latency_ms: 50 },
            TlsAttemptOutcome::Success { latency_ms: 50 },
        ],
    );
    prober.push_stage2_outcomes(vec![HttpsBodyProbeOutcome::Completed {
        status: 200,
        bytes_read: 4096,
        content_length: Some(4096),
        reached_cap: false,
    }]);

    let res = calibrate_one_domain(
        Some(CalibrateService::YouTube),
        "youtube.com",
        Some("https://i.ytimg.com/vi/test/hqdefault.jpg"),
        &["tls_multidisorder".to_owned()],
        &mut ipc,
        &mut prober,
    )
    .expect("calibration ok");
    assert_eq!(res.winner.as_deref(), Some("tls_multidisorder"));
    assert_eq!(
        prober.stage2_calls,
        vec![
            (
                "i.ytimg.com".to_owned(),
                "/vi/test/hqdefault.jpg".to_owned(),
                STAGE2_MAX_BODY_BYTES
            ),
            (
                "redirector.googlevideo.com".to_owned(),
                "/".to_owned(),
                STAGE2_MAX_BODY_BYTES
            ),
            (
                "redirector.googlevideo.com".to_owned(),
                "/".to_owned(),
                super::probe::YOUTUBE_VOLUME_MAX_BODY_BYTES
            ),
        ]
    );
    assert!(
        ipc.events
            .contains(&"set:i.ytimg.com:tls_multidisorder:12".to_owned()),
        "events: {:?}",
        ipc.events
    );
}

#[test]
fn custom_domain_skips_stage2() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober, "custom.example");

    let result = run_with_deps(
        &CalibrateTarget::Domain("custom.example".to_owned()),
        ApplyMode::DryRun,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    assert!(prober.stage2_calls.is_empty());
    let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
    assert_eq!(doc["targets"][0]["winner"], "tls_multidisorder");
    assert_eq!(doc["targets"][0]["stage2_schannel_inconclusive"], false);
    assert!(doc["targets"][0]["stage2_url"].is_null());
}

#[test]
fn all_stage2_url_hosts_are_covered_by_default_domains_toml() {
    let domains_toml = include_str!("../../../../../config/domains.toml");
    let strategies_toml = include_str!("../../../../../config/strategies.toml");
    let bundle = ConfigBundle::from_toml_strs(SAMPLE_SERVICE_TOML, domains_toml, strategies_toml)
        .expect("default domains.toml parses");
    validate_bundle(&bundle).expect("default domains.toml validates");

    for svc in CalibrateService::All.targets() {
        let url = svc.stage2_url().expect("service has stage2 url");
        let (host, _) = super::probe::parse_https_url(url).expect("valid https url");
        let covered = bundle.domains.iter().any(|rule| {
            if rule.action != adpi_config::RuleAction::Allow {
                return false;
            }
            let pat = rule
                .pattern
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if let Some(suffix) = pat.strip_prefix("*.") {
                host.ends_with(&format!(".{suffix}"))
            } else {
                host == pat
            }
        });
        assert!(
            covered,
            "stage2 host {host} for service {} is not covered by allow rule in config/domains.toml",
            svc.as_str()
        );
    }
}

#[test]
fn stage2_treats_redirects_short_errors_and_empty_bodies_as_inconclusive() {
    // 301/302 with empty body -> Inconclusive (must NOT beat a 200 OK / 24 KB candidate).
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 301,
            bytes_read: 0,
            content_length: Some(0),
            reached_cap: false,
        }),
        Stage2Verdict::Inconclusive { .. }
    ));
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 302,
            bytes_read: 0,
            content_length: None,
            reached_cap: false,
        }),
        Stage2Verdict::Inconclusive { .. }
    ));

    for length in [1_200, 20 * 1024] {
        assert!(matches!(
            classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
                status: 403,
                bytes_read: length,
                content_length: Some(length as u64),
                reached_cap: false,
            }),
            Stage2Verdict::Inconclusive { .. }
        ));
    }

    // 204 or 200 with empty body -> Inconclusive.
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 204,
            bytes_read: 0,
            content_length: None,
            reached_cap: false,
        }),
        Stage2Verdict::Inconclusive { .. }
    ));
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 0,
            content_length: Some(0),
            reached_cap: false,
        }),
        Stage2Verdict::Inconclusive { .. }
    ));

    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::MidBodyError {
            status: 302,
            bytes_read: 512,
            content_length: Some(40_000),
            reason: "connection closed".to_owned(),
        }),
        Stage2Verdict::Inconclusive { .. }
    ));
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::MidBodyTimeout {
            status: 403,
            bytes_read: 512,
            content_length: None,
            reason: "timeout".to_owned(),
        }),
        Stage2Verdict::Inconclusive { .. }
    ));
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::MidBodyError {
            status: 200,
            bytes_read: 20 * 1024,
            content_length: Some(80_000),
            reason: "reset after 20KB".to_owned(),
        }),
        Stage2Verdict::Fail { .. }
    ));

    // End-to-end: candidate #1 returns 302 (empty body) -> Inconclusive; candidate #2 returns 200 OK / 24 KB -> winner!
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober, "youtube.com");
    prober.push_stage2_outcomes(vec![
        HttpsBodyProbeOutcome::Completed {
            status: 302,
            bytes_read: 0,
            content_length: Some(0),
            reached_cap: false,
        },
        HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 4096,
            content_length: Some(4096),
            reached_cap: false,
        },
    ]);
    let result = run_with_deps(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        ApplyMode::DryRun,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    assert_eq!(result.code, ExitCode::Ok);
    let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
    let target = &doc["targets"][0];
    assert_eq!(target["winner"], "tls_fake_sni");
    assert_eq!(target["trials"][0]["stage2"]["status"], "inconclusive");
    assert_eq!(target["trials"][1]["stage2"]["status"], "pass");
    assert_eq!(target["application_checks"], 1);
    assert_eq!(target["application_success_rate"], 1.0);
}

#[test]
fn transport_and_http_observations_do_not_authorize_apply() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober, "youtube.com");
    prober.push_stage2_outcomes(vec![
        HttpsBodyProbeOutcome::Completed {
            status: 503,
            bytes_read: 4096,
            content_length: Some(4096),
            reached_cap: false,
        },
        HttpsBodyProbeOutcome::PreBodyError {
            reason: "timeout".to_owned(),
        },
    ]);
    let result = run_with_deps(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        ApplyMode::Apply,
        OutputFormat::Json,
        None,
        &mut ipc,
        &mut prober,
    );
    let doc: Value = serde_json::from_str(&result.stdout).expect("valid json");
    assert_eq!(doc["targets"][0]["application_verified"], false);
    assert_eq!(doc["apply"]["applied"], false);
    assert!(!ipc.events.iter().any(|event| event.starts_with("apply:")));
}

#[test]
fn application_gate_rejects_missing_or_mismatched_https_evidence() {
    let valid = sample_winning_target("youtube.com", "tls_multidisorder");
    assert!(super::apply::has_applicable_winners(std::slice::from_ref(
        &valid
    )));
    let mut invalid = valid.clone();
    invalid.stage2_url = None;
    assert!(!super::apply::has_applicable_winners(std::slice::from_ref(
        &invalid
    )));
    invalid = valid.clone();
    invalid.stage2_url = Some("https://x.com/".to_owned());
    assert!(!super::apply::has_applicable_winners(std::slice::from_ref(
        &invalid
    )));
    invalid = valid.clone();
    invalid.resolution.domain = "other.example".to_owned();
    assert!(!super::apply::has_applicable_winners(std::slice::from_ref(
        &invalid
    )));
    invalid = valid.clone();
    invalid.strategy_trials[0].stage2_verdict = None;
    assert!(!super::apply::has_applicable_winners(std::slice::from_ref(
        &invalid
    )));
    invalid = valid.clone();
    invalid.strategy_trials[0].stage2_verdict = Some(Stage2Verdict::Pass {
        bytes_read: 4096,
        content_length: None,
    });
    assert!(!super::apply::has_applicable_winners(std::slice::from_ref(
        &invalid
    )));
    invalid = valid;
    invalid.winner = Some("other".to_owned());
    assert!(!super::apply::has_applicable_winners(std::slice::from_ref(
        &invalid
    )));
}

#[test]
fn partial_http_response_is_not_complete_evidence() {
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 206,
            bytes_read: 4096,
            content_length: Some(4096),
            reached_cap: false,
        }),
        Stage2Verdict::Inconclusive { .. }
    ));
}

#[test]
fn non_success_status_with_body_failure_remains_inconclusive() {
    for status in [403, 429, 503] {
        let outcomes = [
            HttpsBodyProbeOutcome::MidBodyError {
                status,
                bytes_read: 10,
                content_length: Some(100),
                reason: "reset".to_owned(),
            },
            HttpsBodyProbeOutcome::MidBodyTimeout {
                status,
                bytes_read: 0,
                content_length: None,
                reason: "timeout".to_owned(),
            },
        ];
        for outcome in outcomes {
            assert!(matches!(
                classify_stage2_outcome(&outcome),
                Stage2Verdict::Inconclusive { .. }
            ));
        }
    }
}

#[test]
fn ws_accept_matches_rfc6455_vector_and_validates_headers() {
    // RFC 6455 Section 4.2.2 test vector.
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let accept = compute_ws_accept(key);
    assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

    let generated = generate_ws_key();
    assert_eq!(generated.len(), 24);
    assert!(generated.ends_with("=="));

    assert!(validate_ws_upgrade_response(
        key,
        101,
        Some("WebSocket"),
        Some("keep-alive, Upgrade"),
        Some(&accept),
    )
    .is_ok());

    assert!(validate_ws_upgrade_response(
        key,
        200,
        Some("websocket"),
        Some("Upgrade"),
        Some(&accept),
    )
    .is_err());

    assert!(validate_ws_upgrade_response(
        key,
        101,
        Some("websocket"),
        Some("Upgrade"),
        Some("wrong=="),
    )
    .is_err());

    assert!(validate_ws_upgrade_response(key, 101, None, Some("Upgrade"), Some(&accept)).is_err());
    assert!(validate_ws_upgrade_response(
        key,
        101,
        Some("websocket"),
        Some("close"),
        Some(&accept)
    )
    .is_err());
    assert!(
        validate_ws_upgrade_response(key, 101, Some("websocket"), Some("Upgrade"), None).is_err()
    );
}

#[test]
fn ws_probe_over_mock_tcp_listener_accepts_valid_and_rejects_bad_accept() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    let run_case = |bad_accept: bool| -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ws");
        let addr = listener.local_addr().expect("local addr");
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 2048];
            let n = sock.read(&mut buf).expect("read request");
            let req = String::from_utf8_lossy(&buf[..n]);
            let key = req
                .lines()
                .find_map(|l| {
                    l.split_once(':').and_then(|(k, v)| {
                        k.trim()
                            .eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_owned())
                    })
                })
                .expect("Sec-WebSocket-Key header present");
            let accept = if bad_accept {
                "AAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned()
            } else {
                compute_ws_accept(&key)
            };
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).expect("write response");
            sock.flush().expect("flush");
        });

        let mut client = TcpStream::connect(addr).expect("connect mock ws");
        let key = generate_ws_key();
        let res = probe_ws_over_stream(
            "gateway.discord.gg",
            "/?v=10&encoding=json",
            &key,
            &mut client,
        );
        handle.join().expect("server thread");
        res
    };

    assert!(run_case(false).is_ok());
    assert!(run_case(true).is_err());
}

#[test]
fn block_notice_detector_checks_title_on_large_and_body_on_small() {
    let padding = "x".repeat(50_000);
    let large_title_en =
        format!("<html><head><title>Site Blocked</title></head><body>{padding}</body></html>");
    assert!(looks_like_block_notice(large_title_en.as_bytes()));

    let large_title_ru =
        format!("<html><head><title>Доступ ограничен</title></head><body>{padding}</body></html>");
    assert!(looks_like_block_notice(large_title_ru.as_bytes()));

    let large_body_only = format!("<html><head><title>Video Platform</title></head><body>blocked user comment заблокирован {padding}</body></html>");
    assert!(!looks_like_block_notice(large_body_only.as_bytes()));

    let large_fake_tag =
        format!("<html><head><titlefoo>blocked</titlefoo></head><body>{padding}</body></html>");
    assert!(!looks_like_block_notice(large_fake_tag.as_bytes()));

    let small_body = b"<html><body>This resource is blocked by your ISP</body></html>";
    assert!(looks_like_block_notice(small_body));

    let small_body_ru = "<html><body>Ресурс заблокирован</body></html>".as_bytes();
    assert!(looks_like_block_notice(small_body_ru));

    let small_clean = b"<html><head><title>OK</title></head><body>Hello world</body></html>";
    assert!(!looks_like_block_notice(small_clean));
}

#[test]
fn extract_youtube_cdn_host_respects_boundaries_and_cache_limit() {
    assert_eq!(
        extract_youtube_cdn_host("https://RR3---SN-4G5EDNSD.googlevideo.com/videoplayback?id=1"),
        Some("rr3---sn-4g5ednsd.googlevideo.com".to_owned())
    );
    assert_eq!(
        extract_youtube_cdn_host("Location: https://rr12---sn-a5mekn6r.googlevideo.com/"),
        Some("rr12---sn-a5mekn6r.googlevideo.com".to_owned())
    );
    // Negative boundaries: prefix/suffix hostname chars, 4 digits, trailing hyphen.
    assert_eq!(
        extract_youtube_cdn_host("foo_rr3---sn-4g5ednsd.googlevideo.com"),
        None
    );
    assert_eq!(
        extract_youtube_cdn_host("rr3---sn-4g5ednsd.googlevideo.com.evil"),
        None
    );
    assert_eq!(
        extract_youtube_cdn_host("rr1234---sn-4g5ednsd.googlevideo.com"),
        None
    );
    assert_eq!(
        extract_youtube_cdn_host("rr1---sn-abc-.googlevideo.com"),
        None
    );

    let mut cache = YouTubeCdnCache::new();
    for _ in 0..YOUTUBE_CDN_MAX_DISCOVERY_ATTEMPTS {
        assert!(cache.can_attempt_discovery());
        assert!(cache.record_discovery_response(None, b"no match").is_none());
    }
    assert_eq!(cache.attempts(), YOUTUBE_CDN_MAX_DISCOVERY_ATTEMPTS);
    assert!(!cache.can_attempt_discovery());
    // 4th attempt ignored.
    assert!(cache
        .record_discovery_response(Some("https://rr1---sn-abcde123.googlevideo.com/"), b"",)
        .is_none());

    let ok_204 = evaluate_youtube_cdn_204_response(
        "rr1---sn-abcde123.googlevideo.com",
        &HttpsResponseOutcome::Completed {
            status: 204,
            body: Vec::new(),
            content_length: None,
            reached_cap: false,
            location: None,
        },
    );
    assert!(ok_204.ok);

    let bad_200 = evaluate_youtube_cdn_204_response(
        "rr1---sn-abcde123.googlevideo.com",
        &HttpsResponseOutcome::Completed {
            status: 200,
            body: b"<html>blocked</html>".to_vec(),
            content_length: Some(20),
            reached_cap: false,
            location: None,
        },
    );
    assert!(!bad_200.ok);
}

#[test]
fn volume_and_discord_deep_probe_evaluators_check_body_and_magic() {
    let ok_vol = evaluate_youtube_volume_response(&HttpsResponseOutcome::Completed {
        status: 200,
        body: vec![b'a'; 32_768],
        content_length: Some(32_768),
        reached_cap: false,
        location: None,
    });
    assert!(ok_vol.ok);

    let mid_reset = evaluate_youtube_volume_response(&HttpsResponseOutcome::MidBodyError {
        status: 200,
        bytes_read: 16_384,
        content_length: Some(1_000_000),
        reason: "reset".to_owned(),
    });
    assert!(!mid_reset.ok);

    let empty_chunked = evaluate_youtube_volume_response(&HttpsResponseOutcome::Completed {
        status: 200,
        body: Vec::new(),
        content_length: None,
        reached_cap: false,
        location: None,
    });
    assert!(!empty_chunked.ok);

    let tiny_chunked = evaluate_youtube_volume_response(&HttpsResponseOutcome::Completed {
        status: 200,
        body: vec![b'a'; 1_024],
        content_length: None,
        reached_cap: false,
        location: None,
    });
    assert!(!tiny_chunked.ok);

    let app_ok = evaluate_discord_app_response(&HttpsResponseOutcome::Completed {
        status: 200,
        body: format!(
            "<html><head><title>Discord</title></head><body>GLOBAL_ENV = {{}}; {}</body></html>",
            "z".repeat(20_000)
        )
        .into_bytes(),
        content_length: None,
        reached_cap: false,
        location: None,
    });
    assert!(app_ok.ok);

    let app_missing_marker = evaluate_discord_app_response(&HttpsResponseOutcome::Completed {
        status: 200,
        body: vec![b'z'; 20_000],
        content_length: None,
        reached_cap: false,
        location: None,
    });
    assert!(!app_missing_marker.ok);

    let mut png_bytes = PNG_MAGIC.to_vec();
    png_bytes.extend_from_slice(&[0_u8; 64]);
    let cdn_ok = evaluate_discord_cdn_response(&HttpsResponseOutcome::Completed {
        status: 200,
        body: png_bytes,
        content_length: None,
        reached_cap: false,
        location: None,
    });
    assert!(cdn_ok.ok);

    let cdn_html = evaluate_discord_cdn_response(&HttpsResponseOutcome::Completed {
        status: 200,
        body: b"<html>not a png</html>".to_vec(),
        content_length: None,
        reached_cap: false,
        location: None,
    });
    assert!(!cdn_html.ok);
}

#[test]
fn partial_sweep_refuses_apply_unless_allow_partial_and_describes_tally() {
    let dir = temp_config_dir("partial-guard");
    let original = "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n\n[[rules]]\npattern = \"discord.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\", \"tls_multidisorder\"]\n";
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(dir.join(DOMAINS_FILE), original).unwrap();

    let full_yt = sample_winning_target("youtube.com", "tls_multidisorder");
    let mut partial_discord = sample_winning_target("discord.com", "tls_multidisorder");
    partial_discord.service = Some(CalibrateService::Discord);
    partial_discord.stage2_url = CalibrateService::Discord.stage2_url().map(str::to_owned);
    partial_discord.deep_probes = vec![
        DeepProbeResult {
            name: "discord-app",
            host: "discord.com".to_owned(),
            ok: true,
            required: true,
            status: Some(200),
            bytes_read: Some(20_000),
            detail: "ok".to_owned(),
        },
        DeepProbeResult {
            name: "discord-ws",
            host: "gateway.discord.gg".to_owned(),
            ok: false,
            required: true,
            status: Some(403),
            bytes_read: None,
            detail: "expected HTTP 101".to_owned(),
        },
    ];
    partial_discord.completeness = compute_completeness(&partial_discord.deep_probes);
    assert_eq!(
        partial_discord.completeness,
        CalibrationCompleteness::Partial
    );

    let results = vec![full_yt, partial_discord];
    assert_eq!(
        sweep_completeness(&results),
        CalibrationCompleteness::Partial
    );

    let tally = describe_tally(&results);
    assert!(tally.contains("пройдено=1"));
    assert!(tally.contains("частично=1"));
    assert!(tally.contains("discord-ws"));

    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let refused = apply_calibration_results(
        &CalibrateTarget::Service(CalibrateService::All),
        &results,
        Some(&dir),
        &mut ipc,
        Some(1),
        false,
    );
    assert!(!refused.applied);
    assert_eq!(ipc.apply_calls, 0);
    assert!(refused
        .notes
        .iter()
        .any(|n| n.contains("частичный результат") && n.contains("--allow-partial")));
    assert_eq!(
        fs::read_to_string(dir.join(DOMAINS_FILE)).unwrap(),
        original
    );

    // allow_partial = true applies strictly Full (youtube.com), never Partial (discord.com).
    let applied = apply_calibration_results(
        &CalibrateTarget::Service(CalibrateService::All),
        &results,
        Some(&dir),
        &mut ipc,
        Some(1),
        true,
    );
    assert!(applied.applied, "{:?}", applied.error);
    assert_eq!(applied.updated_patterns, vec!["youtube.com"]);

    // Deep-probe-Failed target after Stage 2 pass must NEVER be applied even without --allow-partial.
    let mut deep_failed_yt = sample_winning_target("youtube.com", "tls_multidisorder");
    deep_failed_yt.deep_probes = vec![DeepProbeResult {
        name: "youtube-video-volume",
        host: "redirector.googlevideo.com".to_owned(),
        ok: false,
        required: true,
        status: Some(200),
        bytes_read: Some(0),
        detail: "empty body".to_owned(),
    }];
    deep_failed_yt.completeness = compute_completeness(&deep_failed_yt.deep_probes);
    assert_eq!(deep_failed_yt.completeness, CalibrationCompleteness::Failed);

    let mut ipc2 = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let refused_deep_failed = apply_calibration_results(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        &[deep_failed_yt],
        Some(&dir),
        &mut ipc2,
        Some(1),
        false,
    );
    assert!(!refused_deep_failed.applied);
    assert_eq!(ipc2.apply_calls, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deep_probes_target_exact_sni_hosts_and_verify_ws_pass_and_fail() {
    use adpi_win::doh::{DohError, WsUpgradeResponse};

    struct DeepMockProber {
        http_responses: VecDeque<HttpsResponseOutcome>,
        ws_responses: VecDeque<Result<WsUpgradeResponse, DohError>>,
        http_calls: Vec<(String, Option<String>, String)>,
        ws_calls: Vec<(String, String)>,
    }

    impl CalibrateProber for DeepMockProber {
        fn resolve_target(&mut self, domain: &str) -> TargetResolution {
            TargetResolution {
                domain: domain.to_owned(),
                dns_status: "match",
                system_addresses: vec![],
                system_sinkhole: false,
                system_error: None,
                doh_addresses: vec![],
                doh_error: None,
                target_ip: None,
            }
        }
        fn probe_tls(&mut self, _: &str, _: Ipv4Addr, _: Duration) -> TlsAttemptOutcome {
            unreachable!("not used")
        }
        fn probe_stage2(
            &mut self,
            _: &str,
            _: &str,
            _: Duration,
            _: usize,
        ) -> HttpsBodyProbeOutcome {
            unreachable!("not used")
        }
        fn probe_http_response(
            &mut self,
            sni_host: &str,
            host_header_override: Option<&str>,
            path: &str,
            _: Duration,
            _: usize,
        ) -> HttpsResponseOutcome {
            self.http_calls.push((
                sni_host.to_owned(),
                host_header_override.map(ToOwned::to_owned),
                path.to_owned(),
            ));
            self.http_responses
                .pop_front()
                .expect("queued http response")
        }
        fn probe_ws_upgrade(
            &mut self,
            host: &str,
            path: &str,
            _: Duration,
        ) -> Result<WsUpgradeResponse, DohError> {
            self.ws_calls.push((host.to_owned(), path.to_owned()));
            self.ws_responses.pop_front().expect("queued ws response")
        }
    }

    // 1. YouTube deep probes: redirector discovery -> volume -> discovered CDN /generate_24
    let mut yt_ipc = MockIpc::new(Some(vec!["tls_fake_sni"]));
    let mut yt_cache = YouTubeCdnCache::new();
    let mut yt_prober = DeepMockProber {
        http_responses: VecDeque::from([
            HttpsResponseOutcome::Completed {
                status: 302,
                body: Vec::new(),
                content_length: None,
                reached_cap: false,
                location: Some("https://rr2---sn-4g5ednsd.googlevideo.com/".to_owned()),
            },
            HttpsResponseOutcome::Completed {
                status: 200,
                body: vec![b'v'; 32_768],
                content_length: Some(32_768),
                reached_cap: false,
                location: None,
            },
            HttpsResponseOutcome::Completed {
                status: 204,
                body: Vec::new(),
                content_length: None,
                reached_cap: false,
                location: None,
            },
        ]),
        ws_responses: VecDeque::new(),
        http_calls: Vec::new(),
        ws_calls: Vec::new(),
    };
    let yt_probes = super::probe::run_youtube_deep_probes(
        "tls_fake_sni",
        &mut yt_cache,
        &mut yt_ipc,
        &mut yt_prober,
    )
    .expect("yt deep probes");
    assert_eq!(yt_probes.len(), 2);
    assert!(yt_probes.iter().all(|p| p.ok));
    assert_eq!(
        yt_prober.http_calls,
        vec![
            (
                "redirector.googlevideo.com".to_owned(),
                None,
                "/".to_owned()
            ),
            (
                "redirector.googlevideo.com".to_owned(),
                Some("www.youtube.com".to_owned()),
                "/".to_owned(),
            ),
            (
                "rr2---sn-4g5ednsd.googlevideo.com".to_owned(),
                None,
                "/generate_24".to_owned(),
            ),
        ]
    );
    assert!(yt_ipc
        .events
        .contains(&"set:redirector.googlevideo.com:tls_fake_sni:12".to_owned()));
    assert!(yt_ipc
        .events
        .contains(&"set:rr2---sn-4g5ednsd.googlevideo.com:tls_fake_sni:12".to_owned()));

    // 2. Discord deep probes: all pass (native WinHTTP upgrade completed = true)
    let mut dc_ipc = MockIpc::new(Some(vec!["tls_fake_sni"]));
    let mut png = PNG_MAGIC.to_vec();
    png.extend_from_slice(&[0_u8; 32]);
    let mut dc_prober = DeepMockProber {
        http_responses: VecDeque::from([
            HttpsResponseOutcome::Completed {
                status: 200,
                body: format!(
                    "<html><head><title>Discord</title></head><body>GLOBAL_ENV {}</body></html>",
                    "x".repeat(20_000)
                )
                .into_bytes(),
                content_length: None,
                reached_cap: false,
                location: None,
            },
            HttpsResponseOutcome::Completed {
                status: 200,
                body: png.clone(),
                content_length: Some(png.len() as u64),
                reached_cap: false,
                location: None,
            },
        ]),
        ws_responses: VecDeque::from([Ok(WsUpgradeResponse {
            status: 101,
            completed: true,
            upgrade: Some("websocket".to_owned()),
            connection: Some("Upgrade".to_owned()),
            accept: Some("native".to_owned()),
        })]),
        http_calls: Vec::new(),
        ws_calls: Vec::new(),
    };
    let dc_probes =
        super::probe::run_discord_deep_probes("tls_fake_sni", &mut dc_ipc, &mut dc_prober)
            .expect("dc deep probes");
    assert_eq!(dc_probes.len(), 3);
    assert!(dc_probes.iter().all(|p| p.ok));
    assert_eq!(
        dc_prober.http_calls,
        vec![
            ("discord.com".to_owned(), None, "/app".to_owned()),
            (
                "cdn.discordapp.com".to_owned(),
                None,
                "/embed/avatars/0.png".to_owned(),
            ),
        ]
    );
    assert_eq!(
        dc_prober.ws_calls,
        vec![(
            "gateway.discord.gg".to_owned(),
            "/?v=10&encoding=json".to_owned(),
        )]
    );
    assert_eq!(
        compute_completeness(&dc_probes),
        CalibrationCompleteness::Full
    );
    assert!(dc_ipc
        .events
        .contains(&"set:discord.com:tls_fake_sni:12".to_owned()));
    assert!(dc_ipc
        .events
        .contains(&"set:cdn.discordapp.com:tls_fake_sni:12".to_owned()));
    assert!(dc_ipc
        .events
        .contains(&"set:gateway.discord.gg:tls_fake_sni:12".to_owned()));

    // 3. Discord WS failure produces Partial completeness.
    let mut dc_prober_fail = DeepMockProber {
        http_responses: VecDeque::from([
            HttpsResponseOutcome::Completed {
                status: 200,
                body: format!(
                    "<html><head><title>Discord</title></head><body>GLOBAL_ENV {}</body></html>",
                    "x".repeat(20_000)
                )
                .into_bytes(),
                content_length: None,
                reached_cap: false,
                location: None,
            },
            HttpsResponseOutcome::Completed {
                status: 200,
                body: png,
                content_length: None,
                reached_cap: false,
                location: None,
            },
        ]),
        ws_responses: VecDeque::from([Ok(WsUpgradeResponse {
            status: 403,
            completed: false,
            upgrade: None,
            connection: None,
            accept: None,
        })]),
        http_calls: Vec::new(),
        ws_calls: Vec::new(),
    };
    let dc_probes_fail =
        super::probe::run_discord_deep_probes("tls_fake_sni", &mut dc_ipc, &mut dc_prober_fail)
            .expect("dc deep probes fail");
    assert_eq!(
        compute_completeness(&dc_probes_fail),
        CalibrationCompleteness::Partial
    );
    assert!(!dc_probes_fail[2].ok);
}

#[test]
fn report_application_verified_requires_non_empty_full_deep_probes() {
    let mut target = sample_winning_target("youtube.com", "tls_multidisorder");
    target.deep_probes.clear();
    target.completeness = CalibrationCompleteness::Full;

    let report_empty = super::report::CalibrationReport {
        control: ControlCheck {
            domain: "example.com".to_owned(),
            ok: true,
            target_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
            latency_ms: Some(12),
            detail: "ok".to_owned(),
        },
        enabled_strategies: vec!["tls_multidisorder".to_owned()],
        targets: vec![target.clone()],
        apply: super::apply::ApplySummary::default(),
    };
    let json_empty: Value = serde_json::from_str(&super::report::render_report(
        &report_empty,
        OutputFormat::Json,
    ))
    .expect("valid json");
    assert_eq!(json_empty["targets"][0]["application_verified"], false);

    target.deep_probes.push(DeepProbeResult {
        name: "youtube-video-volume",
        host: "redirector.googlevideo.com".to_owned(),
        ok: true,
        required: true,
        status: Some(200),
        bytes_read: Some(32_768),
        detail: "ok".to_owned(),
    });
    let mut report_full = report_empty;
    report_full.targets = vec![target];
    let json_full: Value = serde_json::from_str(&super::report::render_report(
        &report_full,
        OutputFormat::Json,
    ))
    .expect("valid json");
    assert_eq!(json_full["targets"][0]["application_verified"], true);
}

#[test]
fn matches_rule_pattern_covers_all_shipped_service_allow_rules_and_excludes_others() {
    let domains_toml = include_str!("../../../../../config/domains.toml");
    let strategies_toml = include_str!("../../../../../config/strategies.toml");
    let bundle = ConfigBundle::from_toml_strs(SAMPLE_SERVICE_TOML, domains_toml, strategies_toml)
        .expect("default domains.toml parses");
    validate_bundle(&bundle).expect("default domains.toml validates");

    let non_service_allow = [
        "github.com",
        "objects.githubusercontent.com",
        "cloudflare-ech.com",
        "*.cloudflare-ech.com",
        "encryptedsni.com",
        "*.encryptedsni.com",
    ];

    for rule in &bundle.domains {
        match rule.action {
            adpi_config::RuleAction::Allow => {
                if non_service_allow.contains(&rule.pattern.as_str()) {
                    assert!(
                        !CalibrateService::All.matches_rule_pattern(&rule.pattern),
                        "non-service allow pattern {} must not match any CalibrateService",
                        rule.pattern
                    );
                } else {
                    assert!(
                        CalibrateService::All.matches_rule_pattern(&rule.pattern),
                        "shipped allow pattern {} must match its CalibrateService",
                        rule.pattern
                    );
                }
            }
            adpi_config::RuleAction::Exclude => {
                for svc in CalibrateService::All.targets() {
                    assert!(
                        !svc.matches_rule_pattern(&rule.pattern),
                        "exclude pattern {} must not match service {}",
                        rule.pattern,
                        svc.as_str()
                    );
                }
            }
        }
    }

    assert!(CalibrateService::YouTube.matches_rule_pattern("youtu.be"));
    assert!(CalibrateService::YouTube.matches_rule_pattern("*.gvt1.com"));
    assert!(CalibrateService::YouTube.matches_rule_pattern("gstatic.com"));
    assert!(CalibrateService::YouTube.matches_rule_pattern("*.youtube-nocookie.com"));

    assert!(CalibrateService::Discord.matches_rule_pattern("dis.gd"));
    assert!(CalibrateService::Discord.matches_rule_pattern("*.discordstatus.com"));
    assert!(CalibrateService::Discord.matches_rule_pattern("discordactivities.com"));
    assert!(CalibrateService::Discord.matches_rule_pattern("*.betterttv.net"));
    assert!(CalibrateService::Discord.matches_rule_pattern("frankerfacez.com"));

    assert!(CalibrateService::Roblox.matches_rule_pattern("rblx.com"));
    assert!(CalibrateService::Roblox.matches_rule_pattern("*.rbxinfra.net"));
    assert!(CalibrateService::Roblox.matches_rule_pattern("roblox.net"));
    assert!(CalibrateService::Roblox.matches_rule_pattern("*.roblox.org"));
}

#[test]
fn ask_setup_returns_valid_json_apply_summary_when_partial_blocked() {
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder", "tls_fake_sni"]));
    let mut prober = MockProber::new().with_control_ok();
    setup_two_stage1_winners(&mut prober, "youtube.com");
    // Inconclusive stage2 forces Partial completeness without allow_partial.
    prober.push_stage2_outcomes(vec![
        HttpsBodyProbeOutcome::PreBodyError {
            reason: "schannel handshake failed".to_owned(),
        },
        HttpsBodyProbeOutcome::PreBodyError {
            reason: "schannel handshake failed".to_owned(),
        },
    ]);

    let mut input = std::io::Cursor::new(b"y\n".as_slice());
    let mut prompt_out = Vec::new();
    let result = run_with_interactive_deps_opts(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        ApplyMode::AskSetup,
        false,
        OutputFormat::Text,
        None,
        &mut ipc,
        &mut prober,
        &mut input,
        &mut prompt_out,
    );
    assert_eq!(result.code, ExitCode::Ok);
    let doc: Value = serde_json::from_str(&result.stdout)
        .expect("AskSetup partial-blocked branch must emit valid apply JSON on stdout");
    assert_eq!(doc["requested"], false);
    assert_eq!(doc["saved"], false);
    assert_eq!(doc["applied"], false);
}

#[test]
fn calibrate_cli_parses_extended_flag_and_rejects_duplicate() {
    let args: Vec<String> = ["adpi", "calibrate", "--service", "youtube", "--extended"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let parsed = crate::commands::parse(&args).expect("parse --extended");
    match parsed.command {
        crate::commands::CliCommand::Calibrate {
            service,
            extended,
            allow_partial,
            ..
        } => {
            assert_eq!(service.as_deref(), Some("youtube"));
            assert!(extended);
            assert!(!allow_partial);
        }
        other => panic!("expected Calibrate, got {other:?}"),
    }

    let dup: Vec<String> = ["adpi", "calibrate", "--extended", "--extended"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert!(crate::commands::parse(&dup).is_err());
}

#[test]
fn extended_strategy_order_prioritizes_enabled_phase2_and_skips_disabled() {
    let enabled = vec![
        "tls_split".to_owned(),
        "tls_fake_md5".to_owned(),
        "tls_fake_autottl".to_owned(),
        "tls_fake_badsum".to_owned(),
        "tls_fake_sni".to_owned(),
        "tls_multidisorder".to_owned(),
        "tls_seqovl_681".to_owned(),
        "tls_hostfakesplit".to_owned(),
    ];
    let extended = super::probe::order_candidate_strategies_with_extended(&enabled, true);
    assert_eq!(
        extended,
        vec![
            "tls_multidisorder",
            "tls_fake_sni",
            "tls_fake_autottl",
            "tls_fake_badsum",
            "tls_fake_md5",
            "tls_hostfakesplit",
            "tls_seqovl_681",
            "tls_split",
        ]
    );

    // Disabled strategies absent from `enabled_strategies` are never injected
    // because SetTestOverride in adpi-win rejects disabled strategies.
    let v121_enabled = vec![
        "tls_split".to_owned(),
        "tls_multidisorder".to_owned(),
        "tls_fake_sni".to_owned(),
        "tls_fake_badsum".to_owned(),
        "tls_fake_md5".to_owned(),
        "tls_fake_autottl".to_owned(),
    ];
    let extended_v121 = super::probe::order_candidate_strategies_with_extended(&v121_enabled, true);
    assert!(!extended_v121.iter().any(|s| s == "tls_hostfakesplit"));
    assert!(!extended_v121.iter().any(|s| s == "tls_seqovl_681"));
    assert!(extended_v121.iter().any(|s| s == "tls_fake_autottl"));
}

#[test]
fn b06_stage2_boundary_cases_and_apply_gate() {
    // cap - 1 with matching Content-Length -> Pass
    assert_eq!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: STAGE2_MAX_BODY_BYTES - 1,
            content_length: Some((STAGE2_MAX_BODY_BYTES - 1) as u64),
            reached_cap: false,
        }),
        Stage2Verdict::Pass {
            bytes_read: STAGE2_MAX_BODY_BYTES - 1,
            content_length: Some((STAGE2_MAX_BODY_BYTES - 1) as u64),
        }
    );
    // == cap with clean EOF -> Pass
    assert_eq!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: STAGE2_MAX_BODY_BYTES,
            content_length: Some(STAGE2_MAX_BODY_BYTES as u64),
            reached_cap: false,
        }),
        Stage2Verdict::Pass {
            bytes_read: STAGE2_MAX_BODY_BYTES,
            content_length: Some(STAGE2_MAX_BODY_BYTES as u64),
        }
    );
    // == cap with reached_cap=true -> ReadLimitReached
    assert_eq!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: STAGE2_MAX_BODY_BYTES,
            content_length: Some(STAGE2_MAX_BODY_BYTES as u64 + 1024),
            reached_cap: true,
        }),
        Stage2Verdict::ReadLimitReached {
            bytes_read: STAGE2_MAX_BODY_BYTES,
            content_length: Some(STAGE2_MAX_BODY_BYTES as u64 + 1024),
            cap_bytes: STAGE2_MAX_BODY_BYTES,
        }
    );
    // Missing Content-Length with clean EOF -> Pass (but NOT auto-apply eligible)
    assert_eq!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 4096,
            content_length: None,
            reached_cap: false,
        }),
        Stage2Verdict::Pass {
            bytes_read: 4096,
            content_length: None,
        }
    );
    // Early EOF -> Fail
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
            status: 200,
            bytes_read: 1024,
            content_length: Some(4096),
            reached_cap: false,
        }),
        Stage2Verdict::Fail {
            bytes_read: 1024,
            content_length: Some(4096),
            ..
        }
    ));
    // 204 / 206 -> Inconclusive
    for status in [204, 206] {
        assert!(matches!(
            classify_stage2_outcome(&HttpsBodyProbeOutcome::Completed {
                status,
                bytes_read: 1024,
                content_length: Some(1024),
                reached_cap: false,
            }),
            Stage2Verdict::Inconclusive { .. }
        ));
    }
    // MidBodyTimeout -> Fail
    assert!(matches!(
        classify_stage2_outcome(&HttpsBodyProbeOutcome::MidBodyTimeout {
            status: 200,
            bytes_read: 512,
            content_length: Some(4096),
            reason: "timed out".to_owned(),
        }),
        Stage2Verdict::Fail {
            bytes_read: 512,
            content_length: Some(4096),
            ..
        }
    ));

    // Apply-gate MUST reject ReadLimitReached, and JSON must serialize local_read_limit.
    let mut read_limit_target = sample_winning_target("youtube.com", "tls_fake_sni");
    read_limit_target.strategy_trials[0].stage2_verdict = Some(Stage2Verdict::ReadLimitReached {
        bytes_read: STAGE2_MAX_BODY_BYTES,
        content_length: Some(100_000),
        cap_bytes: STAGE2_MAX_BODY_BYTES,
    });
    assert!(!super::apply::has_applicable_winners(std::slice::from_ref(
        &read_limit_target
    )));
    let json_text = render_report(
        &CalibrationReport {
            control: ControlCheck {
                domain: CONTROL_DOMAIN.to_owned(),
                ok: true,
                target_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
                latency_ms: Some(15),
                detail: "ok".to_owned(),
            },
            enabled_strategies: vec!["tls_fake_sni".to_owned()],
            targets: vec![read_limit_target],
            apply: ApplySummary::default(),
        },
        OutputFormat::Json,
    );
    let parsed: Value = serde_json::from_str(&json_text).expect("valid json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(
        parsed["targets"][0]["trials"][0]["stage2"]["status"],
        "local_read_limit"
    );
    assert_eq!(
        parsed["targets"][0]["trials"][0]["stage2"]["bytes_read"],
        STAGE2_MAX_BODY_BYTES
    );
    assert_eq!(
        parsed["targets"][0]["trials"][0]["stage2"]["cap_bytes"],
        STAGE2_MAX_BODY_BYTES
    );
    assert_eq!(
        parsed["targets"][0]["trials"][0]["stage2"]["content_length"],
        100_000
    );
}

#[test]
fn b04_paired_outcomes_json_schema_and_regression_apply_block() {
    use super::probe::{classify_paired_outcome, PairedOutcome};

    let make_trial =
        |strategy: &str, baseline: bool, stage2: Option<Stage2Verdict>, ok_s1: bool| {
            StrategyTrial {
                strategy: strategy.to_owned(),
                order_index: 0,
                initial_successes: if ok_s1 { 2 } else { 0 },
                initial_attempts: 2,
                recheck_successes: if ok_s1 { 2 } else { 0 },
                recheck_attempts: if ok_s1 { 2 } else { 0 },
                latencies_ms: vec![40],
                errors: vec![],
                stage2_verdict: stage2,
                deep_probes: Vec::new(),
                baseline_trial: baseline,
            }
        };
    let pass = || {
        Some(Stage2Verdict::Pass {
            bytes_read: 4096,
            content_length: Some(4096),
        })
    };
    let fail = || {
        Some(Stage2Verdict::Fail {
            bytes_read: 100,
            content_length: Some(4096),
            reason: "rst".to_owned(),
        })
    };

    // 1. Improved: baseline failed, winner passed
    let mut improved = sample_winning_target("youtube.com", "tls_fake_sni");
    improved.current_configured = Some("tls_multidisorder".to_owned());
    improved.strategy_trials = vec![
        make_trial("tls_multidisorder", true, fail(), true),
        make_trial("tls_fake_sni", false, pass(), true),
    ];
    assert_eq!(classify_paired_outcome(&improved), PairedOutcome::Improved);

    // 2. KeptOk: baseline passed, winner passed
    let mut kept_ok = sample_winning_target("youtube.com", "tls_multidisorder");
    kept_ok.current_configured = Some("tls_multidisorder".to_owned());
    kept_ok.strategy_trials[0].baseline_trial = true;
    assert_eq!(classify_paired_outcome(&kept_ok), PairedOutcome::KeptOk);

    // 3. Regressed: baseline passed, winner absent/failed
    let mut regressed = sample_winning_target("youtube.com", "tls_multidisorder");
    regressed.current_configured = Some("tls_multidisorder".to_owned());
    regressed.strategy_trials[0].baseline_trial = true;
    regressed.winner = None;
    regressed.completeness = CalibrationCompleteness::Failed;
    assert_eq!(
        classify_paired_outcome(&regressed),
        PairedOutcome::Regressed
    );

    // 4. StillFailed: baseline failed, winner absent
    let mut still_failed = sample_winning_target("youtube.com", "tls_multidisorder");
    still_failed.current_configured = Some("tls_multidisorder".to_owned());
    still_failed.strategy_trials = vec![make_trial("tls_multidisorder", true, fail(), false)];
    still_failed.winner = None;
    still_failed.completeness = CalibrationCompleteness::Failed;
    assert_eq!(
        classify_paired_outcome(&still_failed),
        PairedOutcome::StillFailed
    );

    // 5. DirectOk
    let mut direct_ok = sample_winning_target("youtube.com", "direct");
    direct_ok.direct_accessible = true;
    direct_ok.completeness = CalibrationCompleteness::Direct;
    assert_eq!(classify_paired_outcome(&direct_ok), PairedOutcome::DirectOk);

    // 6. Skipped: no baseline trial present
    let skipped = sample_winning_target("youtube.com", "tls_fake_sni");
    assert_eq!(classify_paired_outcome(&skipped), PairedOutcome::Skipped);

    // JSON includes schema_version=1 and comparison summary.
    let report = CalibrationReport {
        control: ControlCheck {
            domain: CONTROL_DOMAIN.to_owned(),
            ok: true,
            target_ip: Some(Ipv4Addr::new(93, 184, 216, 34)),
            latency_ms: Some(12),
            detail: "ok".to_owned(),
        },
        enabled_strategies: vec!["tls_multidisorder".to_owned(), "tls_fake_sni".to_owned()],
        targets: vec![
            improved,
            kept_ok,
            regressed.clone(),
            still_failed,
            direct_ok,
            skipped,
        ],
        apply: ApplySummary::default(),
    };
    let json_text = render_report(&report, OutputFormat::Json);
    let parsed: Value = serde_json::from_str(&json_text).expect("valid json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["comparison"]["improved"], 1);
    assert_eq!(parsed["comparison"]["kept_ok"], 1);
    assert_eq!(parsed["comparison"]["regressed"], 1);
    assert_eq!(parsed["comparison"]["still_failed"], 1);
    assert_eq!(parsed["comparison"]["direct_ok"], 1);
    assert_eq!(parsed["comparison"]["skipped"], 1);
    assert!(parsed["comparison"]["apply_blocked_reason"].is_string());

    // Text output contains comparison summary.
    let text = render_report(&report, OutputFormat::Text);
    assert!(
        text.contains("improved=1, kept_ok=1, regressed=1, still_failed=1, direct_ok=1, skipped=1")
    );
    assert!(text.contains("Блокировка автоприменения:"));

    // Apply-gate blocks on regression (even with allow_partial=true) and on !control.ok.
    let dir = temp_config_dir("b04-block");
    fs::write(dir.join(SERVICE_FILE), SAMPLE_SERVICE_TOML).unwrap();
    fs::write(dir.join(STRATEGIES_FILE), SAMPLE_STRATEGIES_TOML).unwrap();
    fs::write(
        dir.join(DOMAINS_FILE),
        "version = 1\n\n[[rules]]\npattern = \"youtube.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\"]\n",
    )
    .unwrap();
    let mut ipc = MockIpc::new(Some(vec!["tls_multidisorder"]));
    let blocked_regression = super::apply::apply_calibration_results_with_control(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        &[regressed],
        true,
        Some(&dir),
        &mut ipc,
        Some(1),
        true,
    );
    assert!(!blocked_regression.applied);
    assert!(!blocked_regression.saved);
    assert!(blocked_regression.apply_blocked_reason.is_some());
    assert_eq!(ipc.apply_calls, 0);

    let ok_target = sample_winning_target("youtube.com", "tls_fake_sni");
    let blocked_control = super::apply::apply_calibration_results_with_control(
        &CalibrateTarget::Service(CalibrateService::YouTube),
        &[ok_target],
        false,
        Some(&dir),
        &mut ipc,
        Some(1),
        true,
    );
    assert!(!blocked_control.applied);
    assert!(!blocked_control.saved);
    assert!(blocked_control.apply_blocked_reason.is_some());
    assert_eq!(ipc.apply_calls, 0);
}

#[test]
fn b04_baseline_outside_top_recheck_is_skipped_not_failed() {
    use super::probe::{classify_paired_outcome, PairedOutcome};

    let mut target = sample_winning_target("youtube.com", "tls_fake_sni");
    target.current_configured = Some("tls_split".to_owned());
    target.strategy_trials = vec![
        StrategyTrial {
            strategy: "tls_fake_sni".to_owned(),
            order_index: 0,
            initial_successes: 2,
            initial_attempts: 2,
            recheck_successes: 2,
            recheck_attempts: 2,
            latencies_ms: vec![30],
            errors: vec![],
            stage2_verdict: Some(Stage2Verdict::Pass {
                bytes_read: 4096,
                content_length: Some(4096),
            }),
            deep_probes: Vec::new(),
            baseline_trial: false,
        },
        StrategyTrial {
            strategy: "tls_multidisorder".to_owned(),
            order_index: 1,
            initial_successes: 2,
            initial_attempts: 2,
            recheck_successes: 2,
            recheck_attempts: 2,
            latencies_ms: vec![40],
            errors: vec![],
            stage2_verdict: Some(Stage2Verdict::Pass {
                bytes_read: 4096,
                content_length: Some(4096),
            }),
            deep_probes: Vec::new(),
            baseline_trial: false,
        },
        // Baseline passed initial Stage 1 but did not make TOP_RECHECK_COUNT=2.
        StrategyTrial {
            strategy: "tls_split".to_owned(),
            order_index: 2,
            initial_successes: 2,
            initial_attempts: 2,
            recheck_successes: 0,
            recheck_attempts: 0,
            latencies_ms: vec![90],
            errors: vec![],
            stage2_verdict: None,
            deep_probes: Vec::new(),
            baseline_trial: true,
        },
    ];
    assert_eq!(classify_paired_outcome(&target), PairedOutcome::Skipped);
}

#[test]
fn b04_partial_completeness_on_stage2_pass_is_kept_ok_not_regressed() {
    use super::probe::{classify_paired_outcome, PairedOutcome};

    let mut partial_target = sample_winning_target("youtube.com", "tls_multidisorder");
    partial_target.current_configured = Some("tls_multidisorder".to_owned());
    partial_target.strategy_trials[0].baseline_trial = true;
    partial_target.completeness = CalibrationCompleteness::Partial;

    assert_eq!(
        classify_paired_outcome(&partial_target),
        PairedOutcome::KeptOk
    );
    // With allow_partial=true, a Partial target whose winner still passed Stage 2
    // must NOT be treated as a regression blocking other Full targets.
    assert!(super::apply::check_apply_blocked_reason(true, &[partial_target], true).is_none());
}

#[test]
fn ask_setup_blocked_apply_emits_apply_blocked_reason_in_json() {
    let blocked_apply = ApplySummary {
        apply_blocked_reason: Some("regression_detected".to_owned()),
        ..Default::default()
    };
    let result = super::interactive_success(&blocked_apply, ApplyMode::AskSetup);
    assert_eq!(result.code, ExitCode::Ok);
    let parsed: serde_json::Value = serde_json::from_str(&result.stdout).expect("ask setup json");
    assert_eq!(parsed["saved"], false);
    assert_eq!(parsed["apply_blocked_reason"], "regression_detected");
}
