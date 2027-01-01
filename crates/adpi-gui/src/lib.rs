//! Native desktop GUI crate for AdaptiveDPI built on `egui`/`eframe` and `adpi-ipc`.
//!
//! All domain models, IPC protocol mapping, Verdict Board classification,
//! strategy Ladder sorting, tray state abstraction, and secret redaction live in
//! pure headless modules so they can be verified without a window or GPU.

pub mod app;
pub mod icon;
pub mod ipc_client;
pub mod model;
pub mod redact;
pub mod state;
pub mod theme;
pub mod tray;
pub mod views;

pub use app::AdaptiveDpiApp;
pub use model::{
    GuiMode, LadderEntry, PillStatus, SelectionEntry, ServiceSnapshot, StatusPill, VerdictEntry,
    VerdictKind,
};
pub use redact::{format_issue_report, redact_secrets};
pub use state::GuiState;
pub use tray::{NoopTrayController, TrayController, TrayMenuAction, TrayState, TrayStatusKind};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use adpi_ipc::proto::{Command, Response};
    use adpi_ipc::{encode_frame, MemoryTransport};
    use serde_json::json;

    use crate::ipc_client::{
        fetch_selection, fetch_status, CliAction, IpcClient, IpcClientError, TransportIpcClient,
    };
    use crate::model::{classify_verdict, GuiMode, PillStatus, SelectionEntry, VerdictKind};
    use crate::redact::{format_issue_report, redact_secrets};
    use crate::state::GuiState;
    use crate::tray::{NoopTrayController, TrayController, TrayStatusKind};

    fn response_frame(request_id: u64, ok: bool, data: Option<serde_json::Value>) -> Vec<u8> {
        let resp = if ok {
            Response::success(request_id, data.unwrap_or(serde_json::Value::Null))
        } else {
            Response::error(request_id, "service_fault", "boom")
        };
        encode_frame(resp.to_json().expect("serialize response").as_bytes()).expect("encode frame")
    }

    #[test]
    fn ipc_client_maps_status_and_selection_responses() {
        let (client_transport, mut server_transport) = MemoryTransport::pair();
        server_transport
            .send(response_frame(
                1,
                true,
                Some(json!({
                    "service": "AdaptiveDPI",
                    "version": "1.2.0",
                    "state": "running",
                    "paused": false,
                    "pipeline": "active",
                    "windivert": "open",
                    "dns_pin": {
                        "enabled": true,
                        "mode": "hosts",
                        "last": { "pinned": 4, "failed": 0 }
                    },
                    "selection": {
                        "auto_switch": true,
                        "domains": [
                            {
                                "domain": "youtube.com",
                                "active_strategy": "fake_split",
                                "last_switch_reason": "healthy",
                                "switches": 1
                            }
                        ]
                    }
                })),
            ))
            .expect("enqueue status response");

        server_transport
            .send(response_frame(
                2,
                true,
                Some(json!({
                    "total": 2,
                    "returned": 2,
                    "offset": 0,
                    "entries": [
                        {
                            "domain": "youtube.com",
                            "active_strategy": "fake_split",
                            "last_switch_reason": "ok",
                            "switches": 1,
                            "traffic": {
                                "server_bytes_after_hello": 4096,
                                "client_bytes_after_hello": 512,
                                "attribution": "exact"
                            }
                        },
                        {
                            "domain": "discord.com",
                            "active_strategy": "disorder",
                            "last_switch_reason": "timeout",
                            "switches": 3,
                            "traffic": {
                                "server_bytes_after_hello": 0,
                                "client_bytes_after_hello": 256,
                                "attribution": "exact"
                            }
                        }
                    ]
                })),
            ))
            .expect("enqueue selection response");

        let mut client =
            TransportIpcClient::new(client_transport).with_timeout(Duration::from_millis(200));
        let status_resp = fetch_status(&mut client).expect("status response");
        let sel_resp = fetch_selection(&mut client, 0, 64).expect("selection response");

        let mut state = GuiState::new();
        state.apply_status_response(&status_resp);
        state.apply_selection_response(&sel_resp);

        assert!(state.service_available);
        assert_eq!(state.primary_button_label(), "Приостановить защиту");
        assert_eq!(state.primary_action(), CliAction::Pause);
        assert_eq!(state.tray.status, TrayStatusKind::Active);

        let pills = state.status_pills();
        assert_eq!(pills[0].label, "Pipeline");
        assert_eq!(pills[0].status, PillStatus::Healthy);
        assert_eq!(pills[1].label, "Voice/Game");
        assert_eq!(pills[2].label, "DNS Pin");
        assert_eq!(pills[2].status, PillStatus::Healthy);
        assert_eq!(pills[3].label, "Clash Verge");

        assert_eq!(state.verdicts.len(), 2);
        assert_eq!(state.verdicts[0].domain, "discord.com");
        assert_eq!(state.verdicts[0].kind, VerdictKind::Error);
        assert_eq!(state.verdicts[1].domain, "youtube.com");
        assert_eq!(state.verdicts[1].kind, VerdictKind::Valid);
    }

    #[test]
    fn toggle_simple_and_expert_modes() {
        let mut state = GuiState::new();
        assert_eq!(state.mode, GuiMode::Simple);
        state.toggle_mode();
        assert_eq!(state.mode, GuiMode::Expert);
        state.set_mode(GuiMode::Simple);
        assert_eq!(state.mode, GuiMode::Simple);
    }

    #[test]
    fn verdict_board_classifies_all_four_kinds() {
        let valid = SelectionEntry {
            domain: "a.example".to_owned(),
            active_strategy: Some("s1".to_owned()),
            server_bytes_after_hello: Some(1200),
            ..SelectionEntry::default()
        };
        let testing = SelectionEntry {
            domain: "b.example".to_owned(),
            active_strategy: None,
            last_switch_reason: Some("probe".to_owned()),
            ..SelectionEntry::default()
        };
        let error = SelectionEntry {
            domain: "c.example".to_owned(),
            active_strategy: Some("s2".to_owned()),
            last_switch_reason: Some("tls_timeout".to_owned()),
            ..SelectionEntry::default()
        };
        let breaker = SelectionEntry {
            domain: "d.example".to_owned(),
            active_strategy: Some("s3".to_owned()),
            last_switch_reason: Some("breaker_cooldown".to_owned()),
            ..SelectionEntry::default()
        };

        assert_eq!(classify_verdict(&valid), VerdictKind::Valid);
        assert_eq!(classify_verdict(&testing), VerdictKind::Testing);
        assert_eq!(classify_verdict(&error), VerdictKind::Error);
        assert_eq!(classify_verdict(&breaker), VerdictKind::BreakerOpen);
    }

    #[test]
    fn ladder_sorts_by_score_then_goodput() {
        let mut state = GuiState::new();
        state.apply_selection_json(&json!({
            "entries": [
                {
                    "domain": "slow.example",
                    "active_strategy": "strat_low",
                    "verdict": "valid",
                    "score": 80,
                    "traffic": { "server_bytes_after_hello": 10000 }
                },
                {
                    "domain": "fast-a.example",
                    "active_strategy": "strat_tie_small",
                    "verdict": "valid",
                    "score": 120,
                    "traffic": { "server_bytes_after_hello": 2048 }
                },
                {
                    "domain": "fast-b.example",
                    "active_strategy": "strat_tie_big",
                    "verdict": "valid",
                    "score": 120,
                    "traffic": { "server_bytes_after_hello": 8192 }
                },
                {
                    "domain": "broken.example",
                    "active_strategy": "strat_broken",
                    "verdict": "breaker_open",
                    "score": -20,
                    "traffic": { "server_bytes_after_hello": 0 }
                }
            ]
        }));

        let names: Vec<&str> = state.ladder.iter().map(|e| e.strategy.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "strat_tie_big",
                "strat_tie_small",
                "strat_low",
                "strat_broken"
            ]
        );
    }

    #[test]
    fn issue_report_redacts_secrets_and_proxy_credentials() {
        let raw = "proxy=http://alice:hunter2@127.0.0.1:7890/api\n\
                   Authorization: Bearer sk_live_abc123\n\
                   token=my_secret_token_999\n\
                   {\"password\":\"s3cr3t!\",\"api_key\":\"key-xyz\"}\n\
                   domain=youtube.com strategy=fake_split";
        let redacted = redact_secrets(raw);
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("alice:"));
        assert!(!redacted.contains("sk_live_abc123"));
        assert!(!redacted.contains("my_secret_token_999"));
        assert!(!redacted.contains("s3cr3t!"));
        assert!(!redacted.contains("key-xyz"));
        assert!(redacted.contains("127.0.0.1:7890"));
        assert!(redacted.contains("domain=youtube.com strategy=fake_split"));

        let mut state = GuiState::new();
        state.apply_action_result("Диагностика", raw);
        let report = format_issue_report(&state);
        assert!(!report.contains("hunter2"));
        assert!(!report.contains("sk_live_abc123"));
        assert!(!report.contains("my_secret_token_999"));
        assert!(report.contains("[REDACTED]"));
        assert!(report.contains("AdaptiveDPI GUI Report"));
    }

    #[test]
    fn handles_unavailable_service_and_tray_sync() {
        let (client_transport, mut server_transport) = MemoryTransport::pair();
        server_transport.close();

        let mut client =
            TransportIpcClient::new(client_transport).with_timeout(Duration::from_millis(50));
        let err = client
            .request(Command::Status)
            .expect_err("closed pipe must fail");
        assert!(matches!(err, IpcClientError::Unavailable(_)));

        let mut state = GuiState::new();
        state.mark_unavailable(err.to_string());
        assert!(!state.service_available);
        assert_eq!(state.primary_button_label(), "Включить службу");
        assert_eq!(state.primary_action(), CliAction::StartService);
        assert_eq!(state.status_pills()[0].status, PillStatus::Offline);
        assert_eq!(state.tray.status, TrayStatusKind::Offline);

        let mut tray = NoopTrayController::new();
        tray.update(&state.tray);
        assert_eq!(tray.last_state(), Some(&state.tray));
        assert_eq!(tray.poll_action(), None);
    }

    #[test]
    fn cli_action_args_match_real_adpi_cli_contract() {
        assert_eq!(CliAction::Status.args(), &["status", "--json"]);
        assert_eq!(
            CliAction::ListSelection.args(),
            &["domains", "list", "--selection", "--json"]
        );
        assert_eq!(CliAction::StartService.args(), &["start", "--json"]);
        assert_eq!(CliAction::StopService.args(), &["stop", "--json"]);
        assert_eq!(CliAction::Pause.args(), &["pause", "--json"]);
        assert_eq!(CliAction::Resume.args(), &["resume", "--json"]);
        assert_eq!(
            CliAction::AutostartStatus.args(),
            &["autostart", "status", "--json"]
        );
        assert_eq!(
            CliAction::AutostartEnable.args(),
            &["autostart", "enable", "--json"]
        );
        assert_eq!(
            CliAction::AutostartDisable.args(),
            &["autostart", "disable", "--json"]
        );
        assert_eq!(
            CliAction::ClashStatus.args(),
            &["clash", "status", "--json"]
        );
        assert_eq!(CliAction::ClashSetup.args(), &["clash", "patch"]);
        assert_eq!(
            CliAction::Diagnose.args(),
            &["diagnose", "--suite", "--json"]
        );
        assert_eq!(
            CliAction::Calibrate.args(),
            &["calibrate", "--service", "all", "--json"]
        );
        assert_eq!(CliAction::DoctorIssue.args(), &["doctor", "--issue"]);
    }

    #[test]
    fn pipeline_pill_maps_real_service_states() {
        for (pipeline, expected) in [
            ("attached", PillStatus::Healthy),
            ("not_attached", PillStatus::Warning),
            ("control_only", PillStatus::Warning),
            ("closing", PillStatus::Warning),
        ] {
            let mut state = GuiState::new();
            state.apply_status_json(&json!({
                "service": "AdaptiveDPI",
                "state": "running",
                "paused": false,
                "pipeline": pipeline
            }));
            let pill = &state.status_pills()[0];
            assert_eq!(pill.value, pipeline);
            assert_eq!(pill.status, expected, "pipeline={pipeline}");
        }
    }

    #[test]
    fn verdict_distinguishes_breaker_recovery_from_quarantined() {
        let recovered = SelectionEntry {
            domain: "recovered.example".to_owned(),
            active_strategy: Some("fake_split".to_owned()),
            last_switch_reason: Some("breaker_recovery".to_owned()),
            quarantined: false,
            last_probe_outcome: Some("ok".to_owned()),
            ..SelectionEntry::default()
        };
        assert_eq!(classify_verdict(&recovered), VerdictKind::Valid);

        let quarantined = SelectionEntry {
            domain: "quarantined.example".to_owned(),
            active_strategy: Some("disorder".to_owned()),
            last_switch_reason: Some("breaker_failover".to_owned()),
            quarantined: true,
            ..SelectionEntry::default()
        };
        assert_eq!(classify_verdict(&quarantined), VerdictKind::BreakerOpen);

        let mut state = GuiState::new();
        state.apply_selection_json(&json!({
            "entries": [
                {
                    "domain": "q.example",
                    "active_strategy": "s1",
                    "last_switch_reason": "breaker_recovery",
                    "quarantined": [{ "strategy": "s1", "remaining_seconds": 30 }]
                }
            ]
        }));
        assert_eq!(state.verdicts[0].kind, VerdictKind::BreakerOpen);
    }

    #[test]
    fn redact_handles_auth_headers_multiple_bearers_unicode_and_quotes() {
        let input = "\u{00A0}Authorization: Basic dXNlcjpwYXNzMTIz\n\
                     \u{2003}Proxy-Authorization: Token tok_abc_111\n\
                     first Bearer secret_one second bearer secret_two\n\
                     {\"api-key\":\"esc\\\"aped_secret\",\"pwd\":\"unclosed_end\n\
                     x-api-key=header_key_999 cookie=sid=xyz123; private-key=pemdata";
        let out = redact_secrets(input);
        for leak in [
            "dXNlcjpwYXNzMTIz",
            "tok_abc_111",
            "secret_one",
            "secret_two",
            "esc\\\"aped_secret",
            "unclosed_end",
            "header_key_999",
            "xyz123",
            "pemdata",
        ] {
            assert!(!out.contains(leak), "leaked secret `{leak}` in: {out}");
        }
        assert!(out.contains("[REDACTED]"));

        // Long Cyrillic string must not panic.
        let long = format!("токен={} {}", "Ж".repeat(4096), "token=long_secret_val");
        let long_out = redact_secrets(&long);
        assert!(!long_out.contains("long_secret_val"));
    }

    #[test]
    fn ipc_client_reports_malformed_json_mismatch_and_service_error() {
        // Malformed JSON
        let (ct, mut st) = MemoryTransport::pair();
        st.send(encode_frame(b"{not-json").expect("frame"))
            .expect("send");
        let mut client = TransportIpcClient::new(ct).with_timeout(Duration::from_millis(100));
        assert!(matches!(
            client.request(Command::Status),
            Err(IpcClientError::Protocol(_))
        ));

        // RequestIdMismatch
        let (ct, mut st) = MemoryTransport::pair();
        st.send(response_frame(99, true, Some(json!({}))))
            .expect("send");
        let mut client = TransportIpcClient::new(ct).with_timeout(Duration::from_millis(100));
        assert!(matches!(
            client.request(Command::Status),
            Err(IpcClientError::RequestIdMismatch {
                expected: 1,
                actual: 99
            })
        ));

        // ServiceError
        let (ct, mut st) = MemoryTransport::pair();
        st.send(response_frame(1, false, None)).expect("send");
        let mut client = TransportIpcClient::new(ct).with_timeout(Duration::from_millis(100));
        assert!(matches!(
            client.request(Command::Status),
            Err(IpcClientError::ServiceError { .. })
        ));
    }

    #[test]
    fn app_refreshes_state_via_mock_cli_runner() {
        use std::sync::Arc;

        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};

        struct MockRunner;
        impl CliRunner for MockRunner {
            fn run(&self, action: CliAction) -> Result<CliOutput, String> {
                let body = match action {
                    CliAction::Status => json!({
                        "service": "AdaptiveDPI",
                        "version": "1.2.0",
                        "state": "running",
                        "paused": false,
                        "pipeline": "attached"
                    })
                    .to_string(),
                    CliAction::ListSelection => json!({
                        "entries": [{
                            "domain": "youtube.com",
                            "active_strategy": "fake_split",
                            "last_switch_reason": "breaker_recovery",
                            "last_probe_outcome": "ok",
                            "traffic": { "server_bytes_after_hello": 4096 }
                        }]
                    })
                    .to_string(),
                    CliAction::ClashStatus => json!({
                        "detected": true,
                        "patched": true,
                        "status": "ok"
                    })
                    .to_string(),
                    CliAction::AutostartStatus => json!({
                        "enabled": true,
                        "start_mode": "delayed_auto"
                    })
                    .to_string(),
                    _ => "{}".to_owned(),
                };
                Ok(CliOutput {
                    success: true,
                    stdout: body,
                    stderr: String::new(),
                })
            }
        }

        let mut app = AdaptiveDpiApp::with_runner(Arc::new(MockRunner));
        app.start_refresh();
        for _ in 0..50 {
            app.drain_events();
            if !app.state().busy {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(!app.state().busy);
        assert!(app.state().service_available);
        assert_eq!(app.state().autostart_enabled, Some(true));
        assert_eq!(
            app.state().autostart_start_mode.as_deref(),
            Some("delayed_auto")
        );
        assert_eq!(app.state().status_pills()[0].status, PillStatus::Healthy);
        assert_eq!(app.state().status_pills()[3].status, PillStatus::Healthy);
        assert_eq!(app.state().verdicts.len(), 1);
        assert_eq!(app.state().verdicts[0].kind, VerdictKind::Valid);
    }

    #[test]
    fn format_diagnose_and_calibrate_summaries_are_human_readable() {
        let diag = serde_json::json!({
            "summary": {
                "headline": "все проверенные сервисы доступны без признаков блокировки",
                "ok": 2,
                "total": 2,
                "blocked": 0
            },
            "entries": [
                {
                    "domain": "youtube.com",
                    "verdict": "ok",
                    "strategy": null,
                    "tcp": { "latency_ms": 68 },
                    "tls": { "latency_ms": 239 }
                },
                {
                    "domain": "discord.com",
                    "verdict": "ok",
                    "strategy": "tls_fake_sni",
                    "tcp": { "latency_ms": 80 },
                    "tls": { "latency_ms": 246 }
                }
            ]
        })
        .to_string();
        let diag_text = crate::model::format_diagnose_summary(&diag).expect("diagnose summary");
        assert!(diag_text.contains("2/2 OK"));
        assert!(diag_text.contains("youtube.com — OK (TCP 68 ms, TLS 239 ms)"));
        assert!(diag_text.contains("discord.com — OK [tls_fake_sni] (TCP 80 ms, TLS 246 ms)"));

        let cal = serde_json::json!({
            "tally": "1/1 ok",
            "apply": { "requested": false, "saved": false },
            "targets": [
                {
                    "service": "youtube",
                    "domain": "youtube.com",
                    "winner": "tls_fake_sni",
                    "winner_median_ms": 140,
                    "completeness": "complete"
                }
            ]
        })
        .to_string();
        let cal_text = crate::model::format_calibrate_summary(&cal).expect("calibrate summary");
        assert!(cal_text.contains("пробный прогон"));
        assert!(cal_text.contains("youtube: кандидат `tls_fake_sni` (140 ms)"));
    }

    #[test]
    fn clash_args_append_profile_path_when_provided() {
        assert_eq!(
            CliAction::ClashSetup.args_with_profile(Some(r"C:\profiles\my.yaml")),
            vec!["clash", "patch", "--profile", r"C:\profiles\my.yaml"]
        );
        assert_eq!(
            CliAction::ClashStatus.args_with_profile(Some("   ")),
            vec!["clash", "status", "--json"]
        );
        assert_eq!(
            CliAction::ClashRestore.args_with_profile(Some(r"C:\profiles\my.yaml")),
            vec!["clash", "restore", "--profile", r"C:\profiles\my.yaml"]
        );
        assert_eq!(
            CliAction::Diagnose.args_with_profile(Some(r"C:\profiles\my.yaml")),
            vec!["diagnose", "--suite", "--json"]
        );
        assert_eq!(
            CliAction::ClashSetup.args_with_clash_services(
                Some(r"C:\profiles\my.yaml"),
                crate::ipc_client::CalibrateTarget::All,
                Some("discord,roblox,x,github,other"),
            ),
            vec![
                "clash",
                "patch",
                "--profile",
                r"C:\profiles\my.yaml",
                "--services",
                "discord,roblox,x,github,other",
            ]
        );
        assert_eq!(
            CliAction::ClashStatus.args_with_clash_services(
                Some(r"C:\profiles\my.yaml"),
                crate::ipc_client::CalibrateTarget::All,
                Some("discord"),
            ),
            vec![
                "clash",
                "status",
                "--json",
                "--profile",
                r"C:\profiles\my.yaml"
            ]
        );
    }

    #[test]
    fn simple_status_headline_matches_service_state() {
        let mut state = GuiState::new();
        assert_eq!(state.service_status_headline(), "Служба не запущена");
        assert_eq!(state.primary_button_label(), "Включить службу");
        assert_eq!(state.primary_action(), CliAction::StartService);

        state.apply_status_json(&serde_json::json!({ "paused": false }));
        assert_eq!(state.service_status_headline(), "Работает");
        assert_eq!(state.primary_button_label(), "Приостановить защиту");
        assert_eq!(state.primary_action(), CliAction::Pause);

        state.apply_status_json(&serde_json::json!({ "paused": true }));
        assert_eq!(state.service_status_headline(), "Пауза вручную");
        assert_eq!(state.primary_button_label(), "Возобновить защиту");
        assert_eq!(state.primary_action(), CliAction::Resume);

        state
            .apply_status_json(&serde_json::json!({ "paused": false, "fatal": "WinDivert error" }));
        assert_eq!(state.service_status_headline(), "Отказ WinDivert");
    }

    #[test]
    fn discover_clash_profiles_excludes_index_and_helpers() {
        let dir =
            std::env::temp_dir().join(format!("adpi-gui-clash-discover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(dir.join("profiles.yaml"), "current: abc").expect("write index");
        std::fs::write(dir.join("Merge.yaml"), "").expect("write merge");
        std::fs::write(dir.join("Script.yaml"), "").expect("write script");
        std::fs::write(dir.join("script.yml"), "").expect("write script yml");
        std::fs::write(dir.join("R123.yaml"), "proxies: []").expect("write profile");
        std::fs::write(dir.join("notes.txt"), "ignore").expect("write txt");

        let found = crate::model::discover_clash_profiles_in(std::slice::from_ref(&dir));
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(found.len(), 1);
        assert!(found[0].ends_with("R123.yaml"), "unexpected: {found:?}");
    }

    #[test]
    fn format_diagnose_summary_handles_empty_and_invalid_json() {
        assert_eq!(crate::model::format_diagnose_summary("not json"), None);
        assert_eq!(
            crate::model::format_diagnose_summary(r#"{"entries":[]}"#),
            None
        );
        let tls_only = crate::model::format_diagnose_summary(
            r#"{"entries":[{"domain":"a.test","verdict":"inconclusive","tls":{"latency_ms":55}}]}"#,
        )
        .expect("tls-only summary");
        assert!(tls_only.contains("НЕОПРЕДЕЛЕНО"));
        assert!(tls_only.contains("TLS 55 ms"));
    }

    #[test]
    fn calibrate_target_args_and_cli_error_formatter() {
        use crate::ipc_client::CalibrateTarget;

        assert_eq!(
            CliAction::Calibrate.args_with_options(None, CalibrateTarget::YouTube),
            vec!["calibrate", "--service", "youtube", "--json"]
        );
        assert_eq!(
            CliAction::Calibrate.args_with_options(None, CalibrateTarget::All),
            vec!["calibrate", "--service", "all", "--json"]
        );

        let err = r#"{"code":"clash_profile_not_found","message":"could not auto-discover active Clash Verge profile; pass --profile <path>","status":"error"}"#;
        let pretty = crate::model::format_cli_error(err);
        assert!(pretty.contains("Выбрать файл..."), "got: {pretty}");

        let ctrl =
            r#"{"code":"control_unreachable","message":"example.com timeout","status":"error"}"#;
        assert!(crate::model::format_cli_error(ctrl).contains("example.com timeout"));
        assert_eq!(crate::model::format_cli_error("plain error"), "plain error");
    }

    #[test]
    fn run_cancellable_honors_pre_set_cancel_flag() {
        use crate::ipc_client::CliRunner;
        let runner = crate::ipc_client::ProcessCliRunner::new("nonexistent-adpi-cli.exe");
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let res = runner.run_cancellable(
            CliAction::Calibrate,
            None,
            crate::ipc_client::CalibrateTarget::All,
            &cancel,
        );
        assert!(res.unwrap_err().contains("отменена"));
    }

    #[test]
    fn format_clash_status_and_action_summaries() {
        let status = r#"{"backup_exists":false,"has_rules_section":true,"malformed_markers":false,"managed_rule_count":0,"patched":false,"profile":"C:\\p.yaml"}"#;
        let text = crate::model::format_clash_status_summary(status).expect("status summary");
        assert!(text.contains("ещё не добавлены"), "got: {text}");

        let restore_noop =
            "profile: C:\\p.yaml\nchanged: false\nremoved_rules: 0\nrestored_from_backup: false\n";
        let rtext = crate::model::format_clash_action_summary(true, restore_noop).expect("restore");
        assert!(rtext.contains("не было"), "got: {rtext}");

        let patched =
            "profile: C:\\p.yaml\nchanged: true\nmanaged_rules: 18\nbackup_created: true\n";
        let ptext = crate::model::format_clash_action_summary(false, patched).expect("patch");
        assert!(ptext.contains("18 DIRECT-правил"), "got: {ptext}");
        assert!(ptext.contains("Резервная копия"), "got: {ptext}");
        assert!(ptext.contains("ничего не скачивалось"), "got: {ptext}");

        let patched_no_backup =
            "profile: C:\\p.yaml\nchanged: true\nmanaged_rules: 5\nbackup_created: false\n";
        let ptext2 =
            crate::model::format_clash_action_summary(false, patched_no_backup).expect("patch2");
        assert!(ptext2.contains("5 DIRECT-правил"), "got: {ptext2}");
        assert!(!ptext2.contains("Резервная копия"), "got: {ptext2}");

        assert_eq!(
            crate::model::format_clash_action_summary(false, "changed: maybe\n"),
            None
        );

        let fallback_status = r#"{"backup_exists":true,"has_rules_section":true,"malformed_markers":false,"managed_rule_count":12,"patched":true,"profile":"C:\\p.yaml","has_adaptive_group":true,"fallback_group":"🚀 Proxy"}"#;
        let ftext =
            crate::model::format_clash_status_summary(fallback_status).expect("fallback summary");
        assert!(ftext.contains("AdaptiveDPI"), "got: {ftext}");
        assert!(ftext.contains("авторезерв: 🚀 Proxy"), "got: {ftext}");
        assert!(!ftext.contains('\u{FE0F}'), "must strip U+FE0F: {ftext}");

        let legacy_status = r#"{"backup_exists":true,"has_rules_section":true,"has_proxy_groups_section":true,"malformed_markers":false,"managed_rule_count":12,"patched":true,"profile":"C:\\p.yaml","has_adaptive_group":false,"fallback_group":"Proxy"}"#;
        let ltext =
            crate::model::format_clash_status_summary(legacy_status).expect("legacy summary");
        assert!(ltext.contains("старый DIRECT-патч"), "got: {ltext}");

        let no_groups_status = r#"{"backup_exists":true,"has_rules_section":true,"has_proxy_groups_section":false,"malformed_markers":false,"managed_rule_count":12,"patched":true,"profile":"C:\\p.yaml","has_adaptive_group":false,"fallback_group":null}"#;
        let ngtext =
            crate::model::format_clash_status_summary(no_groups_status).expect("no-groups summary");
        assert!(ngtext.contains("нет секции proxy-groups"), "got: {ngtext}");
        assert!(
            !ngtext.contains("старый DIRECT-патч"),
            "must not warn legacy when no proxy-groups: {ngtext}"
        );

        let fallback_patch = "profile: C:\\p.yaml\nchanged: true\nmanaged_rules: 12\nbackup_created: false\nhas_adaptive_group: true\nfallback_group: 🚀 Proxy\n";
        let fptext =
            crate::model::format_clash_action_summary(false, fallback_patch).expect("fb patch");
        assert!(fptext.contains("AdaptiveDPI"), "got: {fptext}");
        assert!(fptext.contains("авторезерв: 🚀 Proxy"), "got: {fptext}");
        assert!(!fptext.contains('\u{FE0F}'), "must strip U+FE0F: {fptext}");
    }

    #[test]
    fn theme_format_bytes_and_nav_tab_sync_and_explorer_guard() {
        assert_eq!(crate::theme::format_bytes_human(512), "512 Б");
        assert_eq!(crate::theme::format_bytes_human(2048), "2 КБ");
        assert_eq!(crate::theme::format_bytes_human(1_048_575), "1.0 МБ");
        assert_eq!(crate::theme::format_bytes_human(15_244_247), "14.5 МБ");
        assert_eq!(crate::theme::format_bytes_human(1_073_741_823), "1.00 ГБ");

        let mut state = GuiState::new();
        assert_eq!(state.active_tab, crate::model::NavTab::Overview);
        assert!(state.expert_only_active);
        state.set_tab(crate::model::NavTab::Expert);
        assert_eq!(state.mode, GuiMode::Expert);
        state.set_tab(crate::model::NavTab::ClashVerge);
        assert_eq!(state.mode, GuiMode::Simple);

        assert!(crate::ipc_client::reveal_file_in_explorer(r"\\server\share\a.yaml").is_err());
        assert!(crate::ipc_client::reveal_file_in_explorer("//server/share/a.yaml").is_err());
        let mixed1 = crate::ipc_client::reveal_file_in_explorer(r"\/server\share\a.yaml")
            .expect_err("mixed UNC prefix must fail");
        assert!(mixed1.contains("UNC"), "got: {mixed1}");
        let mixed2 = crate::ipc_client::reveal_file_in_explorer(r"/\server\share\a.yaml")
            .expect_err("mixed UNC prefix must fail");
        assert!(mixed2.contains("UNC"), "got: {mixed2}");
        assert!(crate::ipc_client::reveal_file_in_explorer("relative/a.yaml").is_err());
        assert!(
            crate::ipc_client::reveal_file_in_explorer(r"C:\definitely-missing-adpi.yaml").is_err()
        );
        assert!(!crate::ipc_client::CalibrateTarget::YouTube
            .label()
            .contains("30с"));
    }

    #[test]
    fn liquid_glass_geometry_bounds_and_mood_accents() {
        let rect = eframe::egui::Rect::from_min_size(
            eframe::egui::pos2(10.0_f32, 20.0_f32),
            eframe::egui::vec2(200.0_f32, 100.0_f32),
        );
        let pts = crate::theme::rounded_rect_perimeter_points(rect, 16.0_f32, 6);
        assert!(!pts.is_empty());
        for p in &pts {
            assert!(
                p.x >= rect.left() - 0.01_f32
                    && p.x <= rect.right() + 0.01_f32
                    && p.y >= rect.top() - 0.01_f32
                    && p.y <= rect.bottom() + 0.01_f32,
                "point out of bounds: {p:?} for {rect:?}"
            );
        }

        let zero_pts = crate::theme::rounded_rect_perimeter_points(rect, 0.0_f32, 6);
        assert_eq!(zero_pts.len(), 4);
        let huge_pts = crate::theme::rounded_rect_perimeter_points(rect, 999.0_f32, 4);
        assert!(!huge_pts.is_empty());
        assert!(crate::theme::rounded_rect_perimeter_points(
            eframe::egui::Rect::NOTHING,
            8.0_f32,
            4
        )
        .is_empty());

        let a = crate::theme::mood_accent(crate::theme::BackdropMood::Active);
        let p = crate::theme::mood_accent(crate::theme::BackdropMood::Paused);
        let o = crate::theme::mood_accent(crate::theme::BackdropMood::Offline);
        assert_ne!(a, p);
        assert_ne!(a, o);
        assert_ne!(p, o);
    }

    #[test]
    fn headless_static_layout_stays_within_window_bounds() {
        let ctx = eframe::egui::Context::default();
        let w = 1040.0_f32;
        let h = 680.0_f32;
        let mut base_state = GuiState::new();
        base_state.apply_clash_status_json(&serde_json::json!({
            "profile": r"C:\Users\Roman\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\profiles\LLrXjvcXBWvW.yaml",
            "patched": true,
            "managed_rule_count": 36,
            "backup_exists": true,
            "has_adaptive_group": true,
            "fallback_group": "🚀 Proxy",
            "active_services": ["discord", "roblox", "x", "github", "other"]
        }));
        base_state.ladder.push(crate::model::LadderEntry {
            strategy: "tls_fake_sni".to_owned(),
            score: 100,
            goodput_bytes: 15_096_051,
            domains_count: 15,
            state_label: "valid",
            is_active: true,
        });

        base_state.last_action_slot = Some(crate::model::ActionSlot::Clash);
        base_state.last_action_label = Some("Статус Clash Verge".to_owned());
        base_state.last_action_summary = Some(
            "Профиль уже настроен: добавлено 36 DIRECT-правил, резервная копия есть.".to_owned(),
        );
        base_state.last_action_output =
            Some(r#"{"patched":true,"managed_rule_count":36,"backup_exists":true}"#.to_owned());

        for tab in crate::model::NavTab::ALL {
            let input = eframe::egui::RawInput {
                screen_rect: Some(eframe::egui::Rect::from_min_size(
                    eframe::egui::pos2(0.0_f32, 0.0_f32),
                    eframe::egui::vec2(w, h),
                )),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| {
                let mut st = base_state.clone();
                st.set_tab(tab);
                eframe::egui::CentralPanel::default()
                    .frame(eframe::egui::Frame::NONE.inner_margin(eframe::egui::Margin::same(12)))
                    .show(ctx, |ui| {
                        crate::theme::paint_window_backdrop(
                            ui.painter(),
                            ctx.screen_rect(),
                            18.0_f32,
                            crate::theme::BackdropMood::Active,
                        );
                        let total = ui.max_rect();
                        let sidebar_w = 212.0_f32.min(total.width() * 0.34_f32);
                        let sidebar_rect = eframe::egui::Rect::from_min_max(
                            total.min,
                            eframe::egui::pos2(total.left() + sidebar_w, total.bottom()),
                        );
                        let content_rect = eframe::egui::Rect::from_min_max(
                            eframe::egui::pos2(sidebar_rect.right() + 14.0_f32, total.top()),
                            total.max,
                        );
                        let mut s_ui =
                            ui.new_child(eframe::egui::UiBuilder::new().max_rect(sidebar_rect));
                        let _ = crate::views::render_sidebar(
                            &mut s_ui,
                            &mut st,
                            crate::theme::BackdropMood::Active,
                        );
                        let mut c_ui =
                            ui.new_child(eframe::egui::UiBuilder::new().max_rect(content_rect));
                        crate::theme::render_titlebar_drag_strip(
                            &mut c_ui,
                            tab.label(),
                            Some(("Активна", crate::theme::ACCENT_GREEN)),
                        );
                        c_ui.add_space(6.0_f32);
                        eframe::egui::ScrollArea::vertical()
                            .id_salt(("test_scroll", tab.label()))
                            .auto_shrink([false, false])
                            .show(&mut c_ui, |ui| {
                                let _ = match tab {
                                    crate::model::NavTab::Overview => {
                                        crate::views::render_overview_tab(
                                            ui,
                                            &mut st,
                                            crate::theme::BackdropMood::Active,
                                        )
                                    }
                                    crate::model::NavTab::ClashVerge => {
                                        crate::views::render_clash_tab(ui, &mut st)
                                    }
                                    crate::model::NavTab::Calibrate => {
                                        crate::views::render_calibrate_tab(ui, &mut st)
                                    }
                                    crate::model::NavTab::Expert => {
                                        crate::views::render_expert_tab(ui, &mut st)
                                    }
                                    crate::model::NavTab::Settings => {
                                        crate::views::render_settings_tab(ui, &mut st)
                                    }
                                };
                            });
                    });
            });
            assert!(!output.shapes.is_empty(), "empty shapes for {tab:?}");
            let mut found_title_badge = false;
            let mut hero_title_min_y: Option<f32> = None;
            for clipped in &output.shapes {
                let raw = clipped.shape.visual_bounding_rect();
                if raw.is_positive() && tab != crate::model::NavTab::Expert {
                    assert!(
                        raw.max.x <= w + 2.0_f32,
                        "unclipped right-edge overflow on {tab:?}: {raw:?} > {w}"
                    );
                }
                if let eframe::egui::Shape::Text(t) = &clipped.shape {
                    if t.galley.text() == "Активна" {
                        found_title_badge = true;
                        assert!(
                            raw.min.x > w * 0.6_f32 && raw.max.x <= w,
                            "titlebar status badge misplaced on {tab:?}: {raw:?}"
                        );
                    }
                    if tab == crate::model::NavTab::Overview && t.galley.text() == "Защита активна"
                    {
                        hero_title_min_y =
                            Some(hero_title_min_y.map_or(raw.min.y, |prev| prev.min(raw.min.y)));
                    }
                    if tab == crate::model::NavTab::Overview
                        && matches!(t.galley.text(), "Приостановить защиту" | "Проверить сайты")
                    {
                        assert!(
                            raw.max.x > w - 70.0_f32 && raw.max.x <= w,
                            "right-aligned button drifted left on Overview: {} {:?}",
                            t.galley.text(),
                            raw
                        );
                    }
                    if tab == crate::model::NavTab::Overview
                        && matches!(t.galley.text(), "Включить" | "Выключить")
                    {
                        // Text is centered inside the 154px right-aligned button (~934px center).
                        assert!(
                            raw.max.x > w - 90.0_f32 && raw.max.x <= w,
                            "right-aligned autostart button drifted left on Overview: {} {:?}",
                            t.galley.text(),
                            raw
                        );
                    }
                    if tab == crate::model::NavTab::ClashVerge
                        && t.galley.text() == "Выбрать файл..."
                    {
                        assert!(
                            raw.max.x > w - 80.0_f32 && raw.max.x <= w,
                            "right-aligned picker button drifted left on ClashVerge: {raw:?}"
                        );
                    }
                }
            }
            assert!(found_title_badge, "titlebar badge not rendered on {tab:?}");
            if tab == crate::model::NavTab::Overview {
                let y = hero_title_min_y.expect("hero title rendered on Overview");
                assert!(
                    y < 105.0_f32,
                    "hero title shifted downward below orb midpoint: min.y={y}"
                );
            }
        }

        // Verify Overview and ClashVerge fit cleanly inside 1040x680 without vertical scrollbar
        // when no action feedback drawer is expanded.
        let mut clean_state = base_state.clone();
        clean_state.last_action_label = None;
        clean_state.last_action_summary = None;
        clean_state.last_action_output = None;
        for tab in [
            crate::model::NavTab::Overview,
            crate::model::NavTab::ClashVerge,
        ] {
            let input = eframe::egui::RawInput {
                screen_rect: Some(eframe::egui::Rect::from_min_size(
                    eframe::egui::pos2(0.0_f32, 0.0_f32),
                    eframe::egui::vec2(w, h),
                )),
                ..Default::default()
            };
            let mut max_content_y = 0.0_f32;
            let _ = ctx.run(input, |ctx| {
                let mut st = clean_state.clone();
                st.set_tab(tab);
                eframe::egui::CentralPanel::default()
                    .frame(eframe::egui::Frame::NONE.inner_margin(eframe::egui::Margin::same(12)))
                    .show(ctx, |ui| {
                        let total = ui.max_rect();
                        let sidebar_w = 212.0_f32.min(total.width() * 0.34_f32);
                        let content_rect = eframe::egui::Rect::from_min_max(
                            eframe::egui::pos2(total.left() + sidebar_w + 14.0_f32, total.top()),
                            total.max,
                        );
                        let mut c_ui =
                            ui.new_child(eframe::egui::UiBuilder::new().max_rect(content_rect));
                        crate::theme::render_titlebar_drag_strip(
                            &mut c_ui,
                            tab.label(),
                            Some(("Активна", crate::theme::ACCENT_GREEN)),
                        );
                        c_ui.add_space(6.0_f32);
                        let _ = match tab {
                            crate::model::NavTab::Overview => crate::views::render_overview_tab(
                                &mut c_ui,
                                &mut st,
                                crate::theme::BackdropMood::Active,
                            ),
                            crate::model::NavTab::ClashVerge => {
                                crate::views::render_clash_tab(&mut c_ui, &mut st)
                            }
                            _ => None,
                        };
                        max_content_y = c_ui.min_rect().bottom();
                    });
            });
            assert!(
                max_content_y <= h - 22.0_f32,
                "vertical overflow (would show scrollbar) on {tab:?}: max_y={max_content_y} > {}",
                h - 22.0_f32
            );
        }
    }

    #[test]
    fn clash_snapshot_stores_profile_rules_and_backup_and_effective_path() {
        let mut state = GuiState::new();
        assert_eq!(state.effective_clash_profile_path(), None);

        state.apply_clash_status_json(&serde_json::json!({
            "profile": r"C:\Users\Roman\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\profiles\abc.yaml",
            "patched": true,
            "managed_rule_count": 36,
            "backup_exists": true
        }));
        assert!(state.clash.patched);
        assert_eq!(state.clash.managed_rule_count, 36);
        assert!(state.clash.backup_exists);
        assert_eq!(
            state.effective_clash_profile_path(),
            Some(
                r"C:\Users\Roman\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\profiles\abc.yaml"
            )
        );

        state.clash_profile_path = r"C:\manual.yaml".to_owned();
        assert_eq!(
            state.effective_clash_profile_path(),
            Some(r"C:\manual.yaml")
        );

        let default_sel = crate::model::ClashServiceSelection::default();
        assert!(default_sel.is_recommended_default());
        assert!(!default_sel.youtube);
        assert_eq!(
            default_sel.as_cli_csv().as_deref(),
            Some("discord,roblox,x,github,other")
        );

        // Syncs active services from clash status when not edited yet.
        let mut sync_state = GuiState::new();
        sync_state.apply_clash_status_json(&serde_json::json!({
            "profile": r"C:\a.yaml",
            "patched": true,
            "has_adaptive_group": true,
            "fallback_group": "Proxy",
            "active_services": ["discord", "youtube"]
        }));
        assert!(sync_state.clash_services.discord);
        assert!(sync_state.clash_services.youtube);
        assert!(!sync_state.clash_services.roblox);
        assert!(!sync_state.clash_services.is_recommended_default());

        // Preserves manual edits across refreshes.
        sync_state.clash_services.youtube = false;
        sync_state.clash_services_edited = true;
        sync_state.apply_clash_status_json(&serde_json::json!({
            "profile": r"C:\a.yaml",
            "patched": true,
            "active_services": ["discord", "youtube"]
        }));
        assert!(!sync_state.clash_services.youtube);

        let empty_sel = crate::model::ClashServiceSelection::from_service_names(&[]);
        assert!(!empty_sel.any_selected());
        assert_eq!(empty_sel.as_cli_csv(), None);

        // Default summary reflects fallback vs DIRECT and stores has_proxy_groups_section.
        let mut no_groups_state = GuiState::new();
        no_groups_state.apply_clash_status_json(&serde_json::json!({
            "profile": r"C:\ng.yaml",
            "patched": true,
            "has_proxy_groups_section": false,
            "has_adaptive_group": false,
            "fallback_group": null
        }));
        assert!(!no_groups_state.clash.has_proxy_groups_section);
        assert_eq!(no_groups_state.clash.summary, "DIRECT rules active");

        let mut fb_state = GuiState::new();
        fb_state.apply_clash_status_json(&serde_json::json!({
            "profile": r"C:\fb.yaml",
            "patched": true,
            "has_proxy_groups_section": true,
            "has_adaptive_group": true,
            "fallback_group": "Proxy"
        }));
        assert!(fb_state.clash.has_proxy_groups_section);
        assert_eq!(fb_state.clash.summary, "AdaptiveDPI fallback active");
    }

    #[test]
    fn app_window_icon_loads_from_repo_logo_ico() {
        let icon = crate::icon::load_app_icon().expect("docs/assets/logo.ico must decode");
        assert_eq!(icon.width, 128);
        assert_eq!(icon.height, 128);
        assert_eq!(icon.rgba.len(), 128 * 128 * 4);
        assert!(
            icon.rgba.as_chunks::<4>().0.iter().any(|px| px[3] > 200),
            "decoded icon must contain opaque pixels"
        );
    }

    #[test]
    fn extract_ico_png_handles_malformed_and_fallback() {
        assert_eq!(crate::icon::extract_ico_png(&[], 128), None);
        assert_eq!(crate::icon::extract_ico_png(&[0, 0, 2, 0, 1, 0], 128), None);
        assert_eq!(crate::icon::extract_ico_png(&[0, 0, 1, 0, 0, 0], 128), None);
        assert_eq!(
            crate::icon::extract_ico_png(&[0, 0, 1, 0, 1, 0, 0, 0], 128),
            None
        );

        // Overflowing offset + size must return None without panicking.
        let mut overflow_ico = vec![0u8; 22];
        overflow_ico[..6].copy_from_slice(&[0, 0, 1, 0, 1, 0]);
        overflow_ico[14..18].copy_from_slice(&u32::MAX.to_le_bytes());
        overflow_ico[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(crate::icon::extract_ico_png(&overflow_ico, 128), None);

        // Synthetic 2-entry ICO (16x16 and 256x256 encoded as 0x0): fallback picks 256x256.
        let small_png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1];
        let large_png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 2, 3];
        let header_and_dir = 6 + 16 * 2;
        let off_small = header_and_dir as u32;
        let off_large = off_small + small_png.len() as u32;
        let mut ico = Vec::new();
        ico.extend_from_slice(&[0, 0, 1, 0, 2, 0]);
        // Entry 0: 16x16
        ico.extend_from_slice(&[16, 16, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&(small_png.len() as u32).to_le_bytes());
        ico.extend_from_slice(&off_small.to_le_bytes());
        // Entry 1: 256x256 (0x0)
        ico.extend_from_slice(&[0, 0, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&(large_png.len() as u32).to_le_bytes());
        ico.extend_from_slice(&off_large.to_le_bytes());
        ico.extend_from_slice(&small_png);
        ico.extend_from_slice(&large_png);

        assert_eq!(
            crate::icon::extract_ico_png(&ico, 128),
            Some(large_png.as_slice())
        );
        assert_eq!(
            crate::icon::extract_ico_png(&ico, 16),
            Some(small_png.as_slice())
        );
    }

    #[test]
    fn elevated_verb_allowlist_and_arg_parser() {
        use crate::ipc_client::parse_elevated_action_args;

        for (action, verb) in [
            (CliAction::StartService, "start"),
            (CliAction::StopService, "stop"),
            (CliAction::Pause, "pause"),
            (CliAction::Resume, "resume"),
            (CliAction::AutostartEnable, "autostart-enable"),
            (CliAction::AutostartDisable, "autostart-disable"),
            (CliAction::VoiceEnable, "voice-enable"),
            (CliAction::VoiceDisable, "voice-disable"),
            (CliAction::UpdateApply, "update"),
        ] {
            assert_eq!(action.elevated_verb(), Some(verb));
            assert_eq!(CliAction::from_elevated_verb(verb), Some(action));
            let args = vec!["--elevated-action".to_owned(), verb.to_owned()];
            assert_eq!(parse_elevated_action_args(&args), Ok(Some(action)));
        }

        for non_elevated in [
            CliAction::Status,
            CliAction::ListSelection,
            CliAction::AutostartStatus,
            CliAction::ClashStatus,
            CliAction::ClashSetup,
            CliAction::ClashRestore,
            CliAction::Diagnose,
            CliAction::Calibrate,
            CliAction::DoctorIssue,
            CliAction::UpdateCheck,
        ] {
            assert_eq!(non_elevated.elevated_verb(), None);
        }

        assert_eq!(CliAction::from_elevated_verb("status"), None);
        assert_eq!(CliAction::from_elevated_verb("uninstall"), None);
        assert_eq!(CliAction::from_elevated_verb("voice-enable-extra"), None);
        assert_eq!(parse_elevated_action_args(&[]), Ok(None));
        assert!(parse_elevated_action_args(&["--elevated-action".to_owned()]).is_err());
        assert!(parse_elevated_action_args(&[
            "--elevated-action".to_owned(),
            "start".to_owned(),
            "--extra".to_owned(),
        ])
        .is_err());
        assert!(parse_elevated_action_args(&[
            "--elevated-action".to_owned(),
            "clash-patch".to_owned(),
        ])
        .is_err());
        assert!(parse_elevated_action_args(&["--unknown".to_owned(), "start".to_owned()]).is_err());
    }

    #[test]
    fn output_requires_admin_detects_structured_and_text_errors() {
        use crate::ipc_client::{output_requires_admin, CliOutput};

        let make = |stdout: &str, stderr: &str| CliOutput {
            success: false,
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        };

        assert!(output_requires_admin(&make(
            "",
            r#"{"code":"admin_required","message":"elevation needed","status":"error"}"#
        )));
        assert!(output_requires_admin(&make(
            r#"{"code":"access_denied","message":"denied","status":"error"}"#,
            ""
        )));
        assert!(output_requires_admin(&make(
            "",
            "This operation requires Administrator Rights."
        )));
        assert!(output_requires_admin(&make("error: admin_required", "")));

        assert!(!output_requires_admin(&make(
            "",
            r#"{"code":"transport_closed","message":"pipe closed","status":"error"}"#
        )));
        assert!(output_requires_admin(&make(
            "",
            r#"{"code":"update_failed","message":"Access is denied. (os error 5)","status":"error"}"#
        )));
        assert!(!output_requires_admin(&make("all ok", "")));
    }

    #[test]
    fn format_cli_error_handles_service_and_uac_codes() {
        use crate::model::format_cli_error;

        assert!(format_cli_error(
            r#"{"code":"transport_closed","message":"pipe closed","status":"error"}"#
        )
        .contains("Включить службу"));
        assert!(format_cli_error(
            r#"{"code":"uac_cancelled","message":"cancelled","status":"error"}"#
        )
        .contains("UAC"));
        assert!(format_cli_error(
            r#"{"code":"admin_required","message":"need admin","status":"error"}"#
        )
        .contains("права администратора"));
        assert!(format_cli_error(
            r#"{"code":"access_denied","message":"denied","status":"error"}"#
        )
        .contains("права администратора"));
        assert!(format_cli_error(
            r#"{"code":"service_not_installed","message":"missing","status":"error"}"#
        )
        .contains("AdaptiveDPI-Setup.exe"));
    }

    #[test]
    fn autostart_state_json_and_toggle_action() {
        let mut state = GuiState::new();
        assert_eq!(state.autostart_enabled, None);
        assert_eq!(state.autostart_start_mode, None);
        assert_eq!(state.autostart_toggle_action(), CliAction::AutostartEnable);

        state.apply_autostart_status_json(&json!({
            "enabled": true,
            "start_mode": "delayed_auto"
        }));
        assert_eq!(state.autostart_enabled, Some(true));
        assert_eq!(state.autostart_start_mode.as_deref(), Some("delayed_auto"));
        assert_eq!(state.autostart_toggle_action(), CliAction::AutostartDisable);

        state.apply_autostart_status_json(&json!({
            "enabled": false,
            "start_mode": "demand"
        }));
        assert_eq!(state.autostart_enabled, Some(false));
        assert_eq!(state.autostart_start_mode.as_deref(), Some("demand"));
        assert_eq!(state.autostart_toggle_action(), CliAction::AutostartEnable);
    }

    #[test]
    fn offline_primary_toggle_starts_service_and_retries_status() {
        use std::sync::{Arc, Mutex};

        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};

        struct StartMockRunner {
            calls: Mutex<Vec<CliAction>>,
            started: Mutex<bool>,
        }
        impl CliRunner for StartMockRunner {
            fn run(&self, action: CliAction) -> Result<CliOutput, String> {
                self.calls.lock().expect("lock").push(action);
                match action {
                    CliAction::StartService => {
                        *self.started.lock().expect("lock") = true;
                        Ok(CliOutput {
                            success: true,
                            stdout: r#"{"status":"running"}"#.to_owned(),
                            stderr: String::new(),
                        })
                    }
                    CliAction::Status => {
                        if *self.started.lock().expect("lock") {
                            Ok(CliOutput {
                                success: true,
                                stdout: json!({
                                    "service": "AdaptiveDPI",
                                    "state": "running",
                                    "paused": false,
                                    "pipeline": "attached"
                                })
                                .to_string(),
                                stderr: String::new(),
                            })
                        } else {
                            Ok(CliOutput {
                                success: false,
                                stdout: String::new(),
                                stderr: r#"{"code":"transport_closed","message":"pipe closed","status":"error"}"#.to_owned(),
                            })
                        }
                    }
                    CliAction::AutostartStatus => Ok(CliOutput {
                        success: true,
                        stdout: json!({
                            "enabled": false,
                            "start_mode": "demand"
                        })
                        .to_string(),
                        stderr: String::new(),
                    }),
                    _ => Ok(CliOutput {
                        success: true,
                        stdout: "{}".to_owned(),
                        stderr: String::new(),
                    }),
                }
            }
        }

        let runner = Arc::new(StartMockRunner {
            calls: Mutex::new(Vec::new()),
            started: Mutex::new(false),
        });
        let mut app = AdaptiveDpiApp::with_runner(runner.clone());
        assert!(!app.state().service_available);
        assert_eq!(app.state().primary_action(), CliAction::StartService);

        app.start_refresh();
        for _ in 0..50 {
            app.drain_events();
            if !app.state().busy {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!app.state().service_available);
        assert!(app
            .state()
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("Включить службу")));
        assert_eq!(app.state().autostart_enabled, Some(false));

        // Simulate clicking the «Включить службу» button through handle_action.
        let ctx = eframe::egui::Context::default();
        let screen = eframe::egui::Rect::from_min_size(
            eframe::egui::pos2(0.0_f32, 0.0_f32),
            eframe::egui::vec2(1040.0_f32, 680.0_f32),
        );
        let mut button_pos = None;
        let mut seen_enable_service = false;
        let output = ctx.run(
            eframe::egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                eframe::egui::CentralPanel::default().show(ctx, |ui| {
                    let _ = crate::views::render_overview_tab(
                        ui,
                        app.state_mut(),
                        crate::theme::BackdropMood::Offline,
                    );
                });
            },
        );
        for clipped in &output.shapes {
            if let eframe::egui::Shape::Text(t) = &clipped.shape {
                if t.galley.text() == "Включить службу" {
                    seen_enable_service = true;
                    button_pos = Some(clipped.shape.visual_bounding_rect().center());
                }
            }
        }
        assert!(seen_enable_service);
        let click_pos = button_pos.expect("button position");

        let _ = ctx.run(
            eframe::egui::RawInput {
                screen_rect: Some(screen),
                events: vec![
                    eframe::egui::Event::PointerMoved(click_pos),
                    eframe::egui::Event::PointerButton {
                        pos: click_pos,
                        button: eframe::egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: eframe::egui::Modifiers::NONE,
                    },
                ],
                ..Default::default()
            },
            |ctx| {
                eframe::egui::CentralPanel::default().show(ctx, |ui| {
                    let _ = crate::views::render_overview_tab(
                        ui,
                        app.state_mut(),
                        crate::theme::BackdropMood::Offline,
                    );
                });
            },
        );
        let mut triggered = None;
        let _ = ctx.run(
            eframe::egui::RawInput {
                screen_rect: Some(screen),
                events: vec![eframe::egui::Event::PointerButton {
                    pos: click_pos,
                    button: eframe::egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: eframe::egui::Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                eframe::egui::CentralPanel::default().show(ctx, |ui| {
                    triggered = crate::views::render_overview_tab(
                        ui,
                        app.state_mut(),
                        crate::theme::BackdropMood::Offline,
                    );
                });
            },
        );
        assert_eq!(triggered, Some(crate::views::UiAction::PrimaryToggle));

        app.trigger_ui_action(&ctx, crate::views::UiAction::PrimaryToggle);
        for _ in 0..100 {
            app.drain_events();
            if !app.state().busy
                && runner
                    .calls
                    .lock()
                    .expect("lock")
                    .iter()
                    .filter(|c| **c == CliAction::Status)
                    .count()
                    >= 2
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let calls = runner.calls.lock().expect("lock").clone();
        assert!(
            calls.contains(&CliAction::StartService),
            "expected StartService call, got {calls:?}"
        );
        assert!(
            app.state().service_available,
            "service should become available after StartService + refresh"
        );
    }

    #[test]
    fn elevated_exit_code_classification_and_mapping() {
        use crate::ipc_client::{classify_elevated_helper_exit_code, elevated_exit_code_to_output};

        assert_eq!(
            classify_elevated_helper_exit_code(CliAction::StartService, true, "{}", ""),
            0
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::UpdateApply,
                true,
                r#"{"update":{"status":"up_to_date"}}"#,
                ""
            ),
            10
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::StartService,
                false,
                "",
                r#"{"code":"service_not_installed","message":"missing"}"#
            ),
            20
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::StartService,
                false,
                "",
                r#"{"code":"admin_required","message":"denied"}"#
            ),
            21
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::UpdateApply,
                false,
                r#"{"update":{"status":"rolled_back"}}"#,
                ""
            ),
            25
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::UpdateApply,
                false,
                r#"{"update":{"status":"rollback_failed"}}"#,
                ""
            ),
            26
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::UpdateApply,
                false,
                "",
                r#"{"code":"update_failed","message":"signature attestation failed"}"#
            ),
            27
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::UpdateApply,
                false,
                "",
                r#"{"code":"update_failed","message":"network download error"}"#
            ),
            28
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::UpdateApply,
                false,
                "",
                r#"{"code":"update_failed","message":"unexpected error"}"#
            ),
            29
        );

        let ok_update = elevated_exit_code_to_output(CliAction::UpdateApply, 0, "");
        assert!(ok_update.success);
        assert!(crate::model::format_update_apply_summary(&ok_update.stdout)
            .is_some_and(|s| s.contains("Обновление службы выполнено")));

        let up_to_date = elevated_exit_code_to_output(CliAction::UpdateApply, 10, "");
        assert!(up_to_date.success);
        assert!(
            crate::model::format_update_apply_summary(&up_to_date.stdout)
                .is_some_and(|s| s.contains("актуальная"))
        );

        let rolled_back = elevated_exit_code_to_output(CliAction::UpdateApply, 25, "");
        assert!(!rolled_back.success);
        assert!(crate::model::format_cli_error(&rolled_back.stderr).contains("откат"));

        let cancelled = elevated_exit_code_to_output(CliAction::StartService, 1223, "");
        assert!(!cancelled.success);
        assert!(crate::model::format_cli_error(&cancelled.stderr).contains("UAC"));
    }

    #[test]
    fn build_verdict_board_merges_selection_and_embedded_keeping_richer_entry() {
        let mut snapshot = crate::ServiceSnapshot::default();
        snapshot.embedded_selection.push(SelectionEntry {
            domain: "youtube.com".to_owned(),
            active_strategy: Some("tls_fake_sni".to_owned()),
            server_bytes_after_hello: Some(12_345),
            switches: 2,
            last_probe_outcome: Some("ok".to_owned()),
            ..SelectionEntry::default()
        });
        snapshot.embedded_selection.push(SelectionEntry {
            domain: "discord.com".to_owned(),
            active_strategy: Some("disorder".to_owned()),
            ..SelectionEntry::default()
        });

        // Explicit selection has an idle entry for youtube.com and a wildcard rule.
        let selection = vec![
            SelectionEntry {
                domain: "youtube.com".to_owned(),
                ..SelectionEntry::default()
            },
            SelectionEntry {
                domain: "*.example.test".to_owned(),
                ..SelectionEntry::default()
            },
        ];

        let board = crate::model::build_verdict_board(&snapshot, &selection);
        assert_eq!(board.len(), 3);
        let yt = board
            .iter()
            .find(|r| r.domain == "youtube.com")
            .expect("youtube.com present");
        assert_eq!(yt.active_strategy, "tls_fake_sni");
        assert_eq!(yt.server_bytes_after_hello, Some(12_345));
        assert!(board.iter().any(|r| r.domain == "discord.com"));
        assert!(board.iter().any(|r| r.domain == "*.example.test"));
    }

    #[test]
    fn parse_update_check_and_apply_summary_and_version_mismatch() {
        let available = crate::model::parse_update_check(
            r#"{"check_only":true,"available":"1.2.0","update":null}"#,
        )
        .expect("available update");
        assert!(available.checked);
        assert!(!available.up_to_date);
        assert_eq!(available.available_version.as_deref(), Some("1.2.0"));
        assert!(available.summary.contains("v1.2.0"));

        let up_to_date = crate::model::parse_update_check(
            r#"{"check_only":true,"available":"1.1.4","update":{"status":"up_to_date","installed_version":"1.1.4"}}"#,
        )
        .expect("up to date");
        assert!(up_to_date.up_to_date);
        assert!(up_to_date.summary.contains("актуальная"));

        let applied = crate::model::format_update_apply_summary(
            r#"{"check_only":false,"available":"1.2.0","update":{"status":"installed","installed_version":"1.2.0","previous_version":"1.1.4"}}"#,
        )
        .expect("applied summary");
        assert!(applied.contains("v1.1.4"));
        assert!(applied.contains("v1.2.0"));

        let mut state = GuiState::new();
        assert_eq!(state.version_mismatch(), None);
        state.apply_status_json(&json!({ "version": "9.9.9", "paused": false }));
        assert_eq!(
            state.version_mismatch(),
            Some((state.gui_version(), "9.9.9"))
        );
        state.apply_status_json(&json!({ "version": state.gui_version(), "paused": false }));
        assert_eq!(state.version_mismatch(), None);
    }

    #[test]
    fn available_update_version_and_setup_update_parsing() {
        use crate::model::{parse_setup_update_result, SetupUpdateResult, UpdateCheckSnapshot};

        let mut snap = UpdateCheckSnapshot::default();
        assert_eq!(snap.available_update_version("1.2.0", Some("1.2.0")), None);

        snap.checked = true;
        snap.up_to_date = true;
        snap.available_version = Some("1.2.0".to_owned());
        assert_eq!(snap.available_update_version("1.2.0", Some("1.2.0")), None);

        // Even if service is already on 1.3.0, GUI on 1.2.0 should see the update.
        snap.available_version = Some("1.3.0".to_owned());
        assert_eq!(
            snap.available_update_version("1.2.0", Some("1.3.0")),
            Some("1.3.0")
        );

        // Even with up_to_date = false, do not offer an equal or older release when both versions are known.
        snap.up_to_date = false;
        assert_eq!(snap.available_update_version("1.3.0", Some("1.3.0")), None);
        assert_eq!(snap.available_update_version("1.4.0", Some("1.4.0")), None);
        assert_eq!(snap.available_update_version("1.3.0", None), Some("1.3.0"));

        // Uppercase 'V' prefix is recognized as newer.
        snap.available_version = Some("V1.4.0".to_owned());
        assert_eq!(
            snap.available_update_version("1.3.0", Some("1.3.0")),
            Some("V1.4.0")
        );

        assert_eq!(
            parse_setup_update_result(
                r#"{"status":"downloaded","version":"1.3.0","setup_path":"C:\\Users\\a\\AppData\\Local\\AdaptiveDPI\\updates\\AdaptiveDPI-Setup-v1.3.0.exe"}"#
            ),
            Some(SetupUpdateResult::Downloaded {
                version: "1.3.0".to_owned(),
                setup_path:
                    r"C:\Users\a\AppData\Local\AdaptiveDPI\updates\AdaptiveDPI-Setup-v1.3.0.exe"
                        .to_owned(),
            })
        );
        assert_eq!(
            parse_setup_update_result(r#"{"status":"up_to_date","version":"1.3.0"}"#),
            Some(SetupUpdateResult::UpToDate {
                version: "1.3.0".to_owned(),
            })
        );
        assert_eq!(parse_setup_update_result(r#"{"status":"unknown"}"#), None);
    }

    #[test]
    fn validate_downloaded_setup_path_enforces_directory_and_filename() {
        use crate::ipc_client::validate_downloaded_setup_path;

        let base =
            std::env::temp_dir().join(format!("adpi-gui-setup-guard-{}", std::process::id()));
        let updates_dir = base.join("updates");
        let other_dir = base.join("other");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&updates_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();

        let valid = updates_dir.join("AdaptiveDPI-Setup-v1.3.0.exe");
        std::fs::write(&valid, b"MZ").unwrap();
        let validated =
            validate_downloaded_setup_path(&valid.to_string_lossy(), &updates_dir).unwrap();
        assert!(
            !validated.to_string_lossy().starts_with(r"\\?\"),
            "validated path must not use verbatim prefix: {}",
            validated.display()
        );

        let no_dash = updates_dir.join("AdaptiveDPI-Setup.exe");
        std::fs::write(&no_dash, b"MZ").unwrap();
        assert!(validate_downloaded_setup_path(&no_dash.to_string_lossy(), &updates_dir).is_err());

        let wrong_name = updates_dir.join("evil.exe");
        std::fs::write(&wrong_name, b"MZ").unwrap();
        assert!(
            validate_downloaded_setup_path(&wrong_name.to_string_lossy(), &updates_dir).is_err()
        );

        let outside = other_dir.join("AdaptiveDPI-Setup-v1.3.0.exe");
        std::fs::write(&outside, b"MZ").unwrap();
        assert!(validate_downloaded_setup_path(&outside.to_string_lossy(), &updates_dir).is_err());

        assert!(validate_downloaded_setup_path(
            r"\\server\share\AdaptiveDPI-Setup-v1.3.0.exe",
            &updates_dir
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn format_cli_error_omits_code_suffix_for_known_update_codes() {
        use crate::ipc_client::classify_elevated_helper_exit_code;
        use crate::model::format_cli_error;

        for code in [
            "rolled_back",
            "rollback_failed",
            "signature_invalid",
            "network_error",
            "update_failed",
            "timeout",
            "invalid_state",
            "invalid_action",
            "cli_not_found",
            "setup_manifest_unavailable",
        ] {
            let formatted = format_cli_error(&format!(
                r#"{{"code":"{code}","message":"человекочитаемая ошибка","status":"error"}}"#
            ));
            assert_eq!(formatted, "человекочитаемая ошибка", "code={code}");
        }

        // Minor #1: 27/28 only apply to UpdateApply, not unrelated actions.
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::StartService,
                false,
                "",
                r#"{"code":"runtime","message":"signature check or network connect failed"}"#
            ),
            1
        );
        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::UpdateApply,
                false,
                "",
                r#"{"code":"update_failed","message":"failed to connect to api.github.com"}"#
            ),
            28
        );
    }

    #[test]
    fn silent_refresh_on_tab_switch_does_not_set_busy() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};
        use std::sync::Arc;

        struct SilentMockRunner;
        impl CliRunner for SilentMockRunner {
            fn run(&self, action: CliAction) -> Result<CliOutput, String> {
                self.run_with_profile(action, None)
            }
            fn run_with_profile(
                &self,
                action: CliAction,
                _profile_path: Option<&str>,
            ) -> Result<CliOutput, String> {
                let stdout = match action {
                    CliAction::Status => r#"{"version":"1.2.0","paused":false}"#,
                    CliAction::ListSelection => r#"{"domains":[]}"#,
                    CliAction::AutostartStatus => r#"{"enabled":false,"start_mode":"demand"}"#,
                    _ => r#"{}"#,
                };
                Ok(CliOutput {
                    success: true,
                    stdout: stdout.to_owned(),
                    stderr: String::new(),
                })
            }
        }

        let mut app = AdaptiveDpiApp::with_runner(Arc::new(SilentMockRunner));
        let ctx = eframe::egui::Context::default();
        app.trigger_ui_action(
            &ctx,
            crate::views::UiAction::SelectTab(crate::model::NavTab::Expert),
        );
        assert!(!app.state().busy, "silent refresh must not set busy flag");
        // Wait briefly for the spawned mock thread to complete.
        for _ in 0..50 {
            app.drain_events();
            if app.state().service_available {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(app.state().service_available);
        assert!(!app.state().busy);
    }

    #[test]
    fn sidebar_update_button_renders_within_bounds_when_update_available() {
        let ctx = eframe::egui::Context::default();
        let w = 1040.0_f32;
        let h = 680.0_f32;
        let mut st = GuiState::new();
        st.apply_update_check_json(r#"{"check_only":true,"available":"9.9.9","up_to_date":false}"#);
        assert_eq!(st.available_update_version(), Some("9.9.9"));

        let input = eframe::egui::RawInput {
            screen_rect: Some(eframe::egui::Rect::from_min_size(
                eframe::egui::pos2(0.0_f32, 0.0_f32),
                eframe::egui::vec2(w, h),
            )),
            ..Default::default()
        };
        let mut rendered_update_text = false;
        let output = ctx.run(input, |ctx| {
            eframe::egui::CentralPanel::default()
                .frame(eframe::egui::Frame::NONE.inner_margin(eframe::egui::Margin::same(12)))
                .show(ctx, |ui| {
                    let total = ui.max_rect();
                    let sidebar_w = 212.0_f32.min(total.width() * 0.34_f32);
                    let sidebar_rect = eframe::egui::Rect::from_min_max(
                        total.min,
                        eframe::egui::pos2(total.left() + sidebar_w, total.bottom()),
                    );
                    let mut s_ui =
                        ui.new_child(eframe::egui::UiBuilder::new().max_rect(sidebar_rect));
                    let _ = crate::views::render_sidebar(
                        &mut s_ui,
                        &mut st,
                        crate::theme::BackdropMood::Active,
                    );
                    rendered_update_text = true;
                });
        });
        assert!(rendered_update_text);
        let mut found_update_button = false;
        for clipped in &output.shapes {
            if let eframe::egui::Shape::Text(text) = &clipped.shape {
                if text.galley.text().contains("Обновить до v9.9.9") {
                    let raw = clipped.shape.visual_bounding_rect();
                    assert!(
                        raw.max.x <= 212.0 + 14.0,
                        "update button exceeds sidebar width: max.x={}",
                        raw.max.x
                    );
                    assert!(
                        raw.max.y <= h,
                        "update button exceeds window height: max.y={}",
                        raw.max.y
                    );
                    found_update_button = true;
                }
            }
        }
        assert!(
            found_update_button,
            "sidebar update button text was not rendered"
        );
    }

    #[test]
    fn resolve_install_root_for_cli_prefers_env_then_service_parent_then_program_files() {
        use std::ffi::OsStr;
        use std::path::{Path, PathBuf};

        let service_cli = Path::new(r"C:\Program Files\AdaptiveDPI\service\adpi-cli.exe");
        let custom_env = OsStr::new(r"D:\CustomRoot");
        let program_files = OsStr::new(r"C:\Program Files");

        // 1. Existing ADPI_INSTALL_ROOT wins over service parent and ProgramFiles.
        assert_eq!(
            crate::ipc_client::resolve_install_root_for_cli(
                service_cli,
                Some(custom_env),
                Some(program_files),
            ),
            Some(PathBuf::from(r"D:\CustomRoot"))
        );

        // 2. Empty existing env falls through to service parent directory (case-insensitive).
        assert_eq!(
            crate::ipc_client::resolve_install_root_for_cli(
                Path::new(r"C:\Apps\AdaptiveDPI\SERVICE\adpi-cli.exe"),
                Some(OsStr::new("")),
                Some(program_files),
            ),
            Some(PathBuf::from(r"C:\Apps\AdaptiveDPI"))
        );

        // 3. Non-service directory falls back to ProgramFiles\AdaptiveDPI.
        assert_eq!(
            crate::ipc_client::resolve_install_root_for_cli(
                Path::new(r"C:\Temp\adpi-cli.exe"),
                None,
                Some(program_files),
            ),
            Some(PathBuf::from(r"C:\Program Files\AdaptiveDPI"))
        );

        // 4. None when neither service dir nor ProgramFiles is available.
        assert_eq!(
            crate::ipc_client::resolve_install_root_for_cli(
                Path::new(r"C:\Temp\adpi-cli.exe"),
                None,
                None,
            ),
            None
        );

        // 5. Rejects relative/UNC/NUL env overrides and falls back to service parent.
        assert_eq!(
            crate::ipc_client::resolve_install_root_for_cli(
                service_cli,
                Some(OsStr::new(r"\\attacker\share")),
                Some(program_files),
            ),
            Some(PathBuf::from(r"C:\Program Files\AdaptiveDPI"))
        );
    }

    #[test]
    fn resolve_elevated_install_root_requires_existing_service_parent() {
        use std::path::PathBuf;

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("adpi_elev_root_{}_{stamp}", std::process::id()));
        let service_dir = root.join("service");
        std::fs::create_dir_all(&service_dir).expect("create temp service dir");

        let cli_in_service = service_dir.join("adpi-cli.exe");
        assert_eq!(
            crate::ipc_client::resolve_elevated_install_root(&cli_in_service),
            Some(root.clone())
        );

        // Non-service parent directory must be rejected.
        let cli_elsewhere = root.join("adpi-cli.exe");
        assert_eq!(
            crate::ipc_client::resolve_elevated_install_root(&cli_elsewhere),
            None
        );

        // Non-existent install root must be rejected.
        let missing = PathBuf::from(r"C:\__nonexistent_adpi_root__\service\adpi-cli.exe");
        assert_eq!(
            crate::ipc_client::resolve_elevated_install_root(&missing),
            None
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_status_snapshot_handles_boolean_fatal_and_detached_pill() {
        use crate::model::{build_pills, parse_status_snapshot, ClashSnapshot, PillStatus};

        let fatal_bool = parse_status_snapshot(&serde_json::json!({
            "state": "running",
            "fatal": true,
            "pipeline": "detached"
        }));
        assert!(fatal_bool.fatal.is_some());
        let pills = build_pills(&fatal_bool, &ClashSnapshot::default(), true);
        assert_eq!(pills[0].status, PillStatus::Offline);
        assert_eq!(pills[0].value, "Fault");

        let detached = parse_status_snapshot(&serde_json::json!({
            "state": "running",
            "fatal": false,
            "pipeline": "detached"
        }));
        assert!(detached.fatal.is_none());
        let pills = build_pills(&detached, &ClashSnapshot::default(), true);
        assert_eq!(pills[0].status, PillStatus::Warning);
        assert_eq!(pills[0].value, "detached");
    }

    #[test]
    fn not_installed_code_is_classified_and_formatted() {
        use crate::ipc_client::classify_elevated_helper_exit_code;
        use crate::model::format_cli_error;

        assert_eq!(
            classify_elevated_helper_exit_code(
                CliAction::StartService,
                false,
                "",
                r#"{"code":"not_installed","message":"missing"}"#
            ),
            20
        );
        assert!(
            format_cli_error(r#"{"code":"not_installed","message":"missing"}"#)
                .contains("не установлена")
        );
    }

    #[test]
    fn sanitize_ui_emoji_converts_flags_and_strips_zwj_modifiers() {
        use crate::model::sanitize_ui_emoji;

        let raw = "🇺🇸\u{FE0F} US\u{200D}Node \u{1F3FB}\u{FE0E}\u{20E3}";
        assert_eq!(sanitize_ui_emoji(raw), "[US] USNode");
    }

    #[test]
    fn clash_status_distinguishes_no_groups_from_no_fallback_and_keeps_malformed_flag() {
        use crate::model::{format_clash_status_summary, parse_clash_status};

        let no_fallback = serde_json::json!({
            "profile": "C:\\p.yaml",
            "has_rules_section": true,
            "has_proxy_groups_section": true,
            "has_adaptive_group": false,
            "patched": true,
            "managed_rule_count": 3,
            "backup_exists": true,
            "malformed_markers": false
        });
        let summary = format_clash_status_summary(&no_fallback.to_string()).unwrap();
        assert!(summary.contains("не найдена подходящая резервная группа"));

        let no_section = serde_json::json!({
            "profile": "C:\\p.yaml",
            "has_rules_section": true,
            "has_proxy_groups_section": false,
            "has_adaptive_group": false,
            "patched": true,
            "managed_rule_count": 3,
            "backup_exists": true,
            "malformed_markers": true
        });
        let parsed = parse_clash_status(&no_section);
        assert!(parsed.malformed_markers);
        assert!(parsed.backup_exists);
        assert_eq!(
            CliAction::ClashRestoreFromBackup.args(),
            &["clash", "restore", "--from-backup"]
        );
    }

    #[test]
    fn full_app_update_switches_to_settings_tab() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};
        use crate::model::NavTab;
        use crate::views::UiAction;
        use std::sync::Arc;

        struct NoopRunner;
        impl CliRunner for NoopRunner {
            fn run(&self, _action: CliAction) -> Result<CliOutput, String> {
                Ok(CliOutput {
                    success: true,
                    stdout: r#"{"status":"up_to_date","version":"1.0.0"}"#.to_owned(),
                    stderr: String::new(),
                })
            }
            fn run_with_profile(
                &self,
                action: CliAction,
                _profile_path: Option<&str>,
            ) -> Result<CliOutput, String> {
                self.run(action)
            }
        }

        let ctx = eframe::egui::Context::default();
        let mut app = AdaptiveDpiApp::with_runner(Arc::new(NoopRunner));
        app.trigger_ui_action(&ctx, UiAction::SelectTab(NavTab::Overview));
        app.trigger_ui_action(&ctx, UiAction::FullAppUpdate);
        assert_eq!(app.state().active_tab, NavTab::Settings);
    }

    #[test]
    fn cli_action_timeout_disables_kill_for_update_apply_and_extends_update_setup() {
        use std::time::Duration;

        assert_eq!(
            crate::ipc_client::cli_action_timeout(CliAction::UpdateApply),
            None,
            "UpdateApply must never be killed mid-replacement or rollback"
        );
        let setup_timeout = crate::ipc_client::cli_action_timeout(CliAction::UpdateSetup)
            .expect("UpdateSetup should keep a finite timeout");
        assert!(
            setup_timeout >= Duration::from_secs(300),
            "UpdateSetup timeout must cover sequential manifest and download requests: {setup_timeout:?}"
        );
        assert_eq!(setup_timeout, Duration::from_secs(360));
    }

    #[test]
    fn format_diagnose_summary_supports_legacy_new_codes_and_ipv6_leak() {
        let suite = serde_json::json!({
            "schema_version": 1,
            "summary": {
                "headline": "контрольный сайт доступен",
                "ok": 1,
                "total": 4,
                "failed": 3,
                "likely_blocked": 1,
                "blocked": 1
            },
            "entries": [
                { "domain": "example.com", "verdict": "ok", "ipv6_bypass_leak": false },
                { "domain": "a.example.org", "verdict": "tcp_refused", "ipv6_bypass_leak": true },
                { "domain": "b.example.org", "verdict": "tls_failed", "ipv6_bypass_leak": false },
                { "domain": "c.example.org", "verdict": "sni_blocked", "ipv6_bypass_leak": false }
            ]
        })
        .to_string();
        let out = crate::model::format_diagnose_summary(&suite).expect("summary");
        assert!(out.contains("сбоев: 3"), "{out}");
        assert!(out.contains("вероятных блокировок: 1"), "{out}");
        assert!(out.contains("TCP ОТКЛОНЁН (443)"), "{out}");
        assert!(out.contains("СБОЙ TLS/SNI"), "{out}");
        assert!(out.contains("БЛОКИРОВКА SNI"), "{out}");
        assert!(out.contains("Утечка IPv6"), "{out}");

        // Legacy single-domain JSON with ip_blocked / dns_blocked.
        let single = r#"{"domain":"foo.test","verdict":"ip_blocked","tcp":{"latency_ms":120}}"#;
        let single_out = crate::model::format_diagnose_summary(single).expect("single");
        assert!(single_out.contains("БЛОКИРОВКА IP"), "{single_out}");
    }

    #[test]
    fn issue_report_strict_public_redaction_and_preview_cancel_flow() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};
        use crate::views::UiAction;
        use std::sync::Arc;

        struct StubRunner;
        impl CliRunner for StubRunner {
            fn run(&self, _action: CliAction) -> Result<CliOutput, String> {
                Ok(CliOutput {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let ctx = eframe::egui::Context::default();
        let mut app = AdaptiveDpiApp::with_runner(Arc::new(StubRunner));
        app.state_mut().mark_unavailable(
            r"connect C:\Users\Имя\err token=topsecret999 host=youtube.com ip=203.0.113.10",
        );
        app.state_mut().apply_action_result(
            "Диагностика",
            "peer=198.51.100.7 domain=discord.com ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        );

        let report = format_issue_report(app.state());
        for leak in [
            "Имя",
            "topsecret999",
            "youtube.com",
            "203.0.113.10",
            "198.51.100.7",
            "discord.com",
            "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        ] {
            assert!(!report.contains(leak), "leaked `{leak}` in:\n{report}");
        }
        assert!(report.contains("<DOMAIN-"), "{report}");
        assert!(report.contains("<IP-"), "{report}");
        assert!(report.contains("[REDACTED]"), "{report}");

        // Opening preview must NOT mark copied or touch clipboard.
        app.trigger_ui_action(&ctx, UiAction::CopyIssueReport);
        assert_eq!(
            app.state().issue_report_preview.as_deref(),
            Some(report.as_str())
        );
        assert!(!app.state().issue_report_copied);

        // Cancelling preview must keep copied=false and clear preview.
        app.trigger_ui_action(&ctx, UiAction::CancelIssueReportPreview);
        assert!(app.state().issue_report_preview.is_none());
        assert!(!app.state().issue_report_copied);
    }

    #[test]
    fn single_domain_validation_and_action() {
        assert_eq!(
            GuiState::validate_diagnose_domain("  Example.COM  "),
            Ok("example.com".to_owned())
        );
        assert!(GuiState::validate_diagnose_domain("").is_err());
        assert!(GuiState::validate_diagnose_domain("bad domain.com").is_err());
        assert!(GuiState::validate_diagnose_domain("https://example.com").is_err());
        assert!(GuiState::validate_diagnose_domain("localhost").is_err());
        assert!(GuiState::validate_diagnose_domain("--foo.bar").is_err());
        assert!(GuiState::validate_diagnose_domain("-h.com").is_err());
        assert!(GuiState::validate_diagnose_domain("--config=evil.toml").is_err());
        assert!(GuiState::validate_diagnose_domain("user:pass@example.com").is_err());
        assert!(GuiState::validate_diagnose_domain("a-.com").is_err());
        assert!(GuiState::validate_diagnose_domain("1.1.1.1").is_err());
    }

    #[test]
    fn layout_renders_all_tabs_at_840x560_and_1040x680() {
        use crate::model::{ActionSlot, NavTab};
        use eframe::egui;

        for (w, h) in [(840.0_f32, 560.0_f32), (1040.0_f32, 680.0_f32)] {
            let ctx = egui::Context::default();
            crate::theme::apply_macos_theme(&ctx);
            for tab in NavTab::ALL {
                let mut state = GuiState::new();
                state.set_tab(tab);
                state.apply_action_result_in_slot(
                    ActionSlot::Calibrate,
                    "Произвольный заголовок",
                    "готово",
                );
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::pos2(0.0, 0.0),
                        egui::vec2(w, h),
                    )),
                    ..Default::default()
                };
                let _ = ctx.run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let _ = match tab {
                            NavTab::Overview => crate::views::render_overview_tab(
                                ui,
                                &mut state,
                                crate::theme::BackdropMood::Offline,
                            ),
                            NavTab::ClashVerge => crate::views::render_clash_tab(ui, &mut state),
                            NavTab::Calibrate => crate::views::render_calibrate_tab(ui, &mut state),
                            NavTab::Expert => crate::views::render_expert_tab(ui, &mut state),
                            NavTab::Settings => crate::views::render_settings_tab(ui, &mut state),
                        };
                    });
                });
            }
        }
    }

    #[test]
    fn action_slot_routes_feedback_and_escape_closes_modals() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};
        use crate::model::{ActionSlot, NavTab};
        use eframe::egui;
        use std::sync::Arc;

        struct StubRunner;
        impl CliRunner for StubRunner {
            fn run(&self, _action: CliAction) -> Result<CliOutput, String> {
                Ok(CliOutput {
                    success: true,
                    stdout: "{}".to_owned(),
                    stderr: String::new(),
                })
            }
        }

        let ctx = egui::Context::default();
        crate::theme::apply_macos_theme(&ctx);

        // MINOR #5: Feedback tagged with ActionSlot::Calibrate must render in Calibrate,
        // NOT in Overview or ClashVerge, even when the label has no "Калибровка" prefix.
        let needle = "UNIQUE_CALIBRATE_SLOT_BANNER_42";
        let render_tab_text = |tab: NavTab| -> String {
            let mut state = GuiState::new();
            state.set_tab(tab);
            state.apply_action_result_in_slot(
                ActionSlot::Calibrate,
                "Custom label without prefix",
                needle,
            );
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1040.0, 680.0),
                )),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let _ = match tab {
                        NavTab::Overview => crate::views::render_overview_tab(
                            ui,
                            &mut state,
                            crate::theme::BackdropMood::Offline,
                        ),
                        NavTab::ClashVerge => crate::views::render_clash_tab(ui, &mut state),
                        NavTab::Calibrate => crate::views::render_calibrate_tab(ui, &mut state),
                        NavTab::Expert => crate::views::render_expert_tab(ui, &mut state),
                        NavTab::Settings => crate::views::render_settings_tab(ui, &mut state),
                    };
                });
            });
            let mut collected = String::new();
            for clipped in output.shapes {
                if let egui::Shape::Text(text_shape) = clipped.shape {
                    collected.push_str(&text_shape.galley.job.text);
                    collected.push('\n');
                }
            }
            collected
        };
        assert!(render_tab_text(NavTab::Calibrate).contains(needle));
        assert!(!render_tab_text(NavTab::Overview).contains(needle));
        assert!(!render_tab_text(NavTab::ClashVerge).contains(needle));

        // Call production `handle_escape_key` directly.
        let mut app = AdaptiveDpiApp::with_runner(Arc::new(StubRunner));
        app.state_mut().issue_report_preview = Some("preview".to_owned());
        app.state_mut().confirm_uninstall = true;

        let esc_input = || egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };
        let _ = ctx.run(esc_input(), |ctx| {
            app.handle_escape_key(ctx);
        });
        assert!(app.state().issue_report_preview.is_none());
        assert!(app.state().confirm_uninstall);

        let _ = ctx.run(esc_input(), |ctx| {
            app.handle_escape_key(ctx);
        });
        assert!(!app.state().confirm_uninstall);
    }

    #[test]
    fn auto_poll_pauses_when_viewport_is_minimized() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};
        use eframe::egui;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingRunner(AtomicUsize);
        impl CliRunner for CountingRunner {
            fn run(&self, _action: CliAction) -> Result<CliOutput, String> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(CliOutput {
                    success: true,
                    stdout: r#"{"state":"running","paused":false}"#.to_owned(),
                    stderr: String::new(),
                })
            }
        }

        let runner = Arc::new(CountingRunner(AtomicUsize::new(0)));
        let mut app = AdaptiveDpiApp::with_runner(runner.clone());
        app.set_auto_poll_enabled(true);

        let ctx = egui::Context::default();
        let make_input = |minimized: bool| {
            let mut viewports = egui::ViewportIdMap::default();
            viewports.insert(
                egui::ViewportId::ROOT,
                egui::ViewportInfo {
                    minimized: Some(minimized),
                    ..Default::default()
                },
            );
            egui::RawInput {
                viewports,
                ..Default::default()
            }
        };

        // Call production `poll_if_due` directly while minimized.
        let mut minimized_delay = None;
        let _ = ctx.run(make_input(true), |ctx| {
            minimized_delay = app.poll_if_due(ctx);
        });
        assert!(minimized_delay.is_none());
        assert!(!app.has_pending_silent_refresh());
        assert_eq!(runner.0.load(Ordering::Relaxed), 0);

        // When restored (not minimized), `poll_if_due` starts a silent refresh.
        let mut active_delay = None;
        let _ = ctx.run(make_input(false), |ctx| {
            active_delay = app.poll_if_due(ctx);
        });
        assert!(active_delay.is_some());
        assert!(app.has_pending_silent_refresh());
    }

    #[test]
    fn autostart_rx_ignored_when_busy_and_cleared_on_new_action() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};
        use std::sync::{mpsc, Arc};

        struct StubRunner;
        impl CliRunner for StubRunner {
            fn run(&self, _action: CliAction) -> Result<CliOutput, String> {
                Ok(CliOutput {
                    success: true,
                    stdout: "{}".to_owned(),
                    stderr: String::new(),
                })
            }
        }

        // 1. Late autostart result arriving while `busy` must be ignored.
        let mut app = AdaptiveDpiApp::with_runner(Arc::new(StubRunner));
        app.state_mut().autostart_enabled = Some(false);
        app.state_mut().busy = true;
        let (tx, rx) = mpsc::channel();
        app.inject_autostart_rx(rx);
        tx.send(Some(json!({
            "enabled": true,
            "start_mode": "delayed_auto"
        })))
        .expect("send stale autostart");
        app.drain_events();
        assert_eq!(app.state().autostart_enabled, Some(false));
        assert!(!app.has_pending_autostart_refresh());

        // 2. Starting a new refresh must clear any pending `autostart_rx`.
        let mut app2 = AdaptiveDpiApp::with_runner(Arc::new(StubRunner));
        let (_tx2, rx2) = mpsc::channel();
        app2.inject_autostart_rx(rx2);
        assert!(app2.has_pending_autostart_refresh());
        app2.start_refresh();
        assert!(!app2.has_pending_autostart_refresh());
    }

    #[test]
    fn direct_ipc_poller_updates_state_and_handles_offline_without_spawning_cli() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{
            poll_status_and_selection, CliOutput, CliRunner, DirectIpcPoller, DirectPollResult,
        };
        use adpi_ipc::{IpcTransport, MemoryTransport};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // 1. Test TransportIpcClient happy path via poll_status_and_selection.
        let (ct, st) = MemoryTransport::pair();
        let handle = std::thread::spawn(move || {
            let mut st = st;
            let _ = st.recv_frame_until(std::time::Instant::now() + Duration::from_secs(1));
            let _ = st.send_frame(&response_frame(
                1,
                true,
                Some(json!({
                    "service": "running",
                    "paused": false,
                    "version": "1.2.3"
                })),
            ));
            let _ = st.recv_frame_until(std::time::Instant::now() + Duration::from_secs(1));
            let _ = st.send_frame(&response_frame(
                2,
                true,
                Some(json!({
                    "entries": []
                })),
            ));
        });
        let mut client = TransportIpcClient::new(ct).with_timeout(Duration::from_millis(300));
        let ok_res = poll_status_and_selection(&mut client);
        handle.join().expect("server thread finishes");
        assert!(ok_res.status.is_ok());
        assert!(ok_res.selection.is_some());

        // 2. Test TransportIpcClient offline fallback (server closes immediately).
        let (ct_closed, mut st_closed) = MemoryTransport::pair();
        st_closed.close();
        let mut offline_client =
            TransportIpcClient::new(ct_closed).with_timeout(Duration::from_millis(100));
        let err_res = poll_status_and_selection(&mut offline_client);
        assert!(err_res.status.is_err());
        assert!(err_res.selection.is_none());

        // 3. Verify AdaptiveDpiApp uses direct poller without calling CliRunner.
        struct FailIfCalledRunner(AtomicUsize);
        impl CliRunner for FailIfCalledRunner {
            fn run(&self, _action: CliAction) -> Result<CliOutput, String> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Err("CliRunner must not be invoked during direct IPC silent poll".to_owned())
            }
        }
        struct StaticPoller(AtomicUsize);
        impl DirectIpcPoller for StaticPoller {
            fn poll(&self) -> DirectPollResult {
                self.0.fetch_add(1, Ordering::Relaxed);
                DirectPollResult {
                    status: Ok(json!({
                        "service": "running",
                        "paused": true,
                        "version": "9.9.9"
                    })),
                    selection: Some(json!({ "entries": [] })),
                }
            }
        }

        let runner = Arc::new(FailIfCalledRunner(AtomicUsize::new(0)));
        let poller = Arc::new(StaticPoller(AtomicUsize::new(0)));
        let mut app = AdaptiveDpiApp::with_runner_and_poller(runner.clone(), poller.clone());
        app.start_silent_refresh();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while app.has_pending_silent_refresh() && std::time::Instant::now() < deadline {
            app.drain_events();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(poller.0.load(Ordering::Relaxed), 1);
        assert_eq!(runner.0.load(Ordering::Relaxed), 0);
        assert!(app.state().service_available);
        assert!(app.state().snapshot.paused);
    }

    #[test]
    fn b07_status_parses_pause_origin_driver_handle_state_seq_and_legacy_fallback() {
        let mut state = GuiState::new();
        assert_eq!(state.service_status_headline(), "Служба не запущена");
        assert!(state.last_snapshot_at.is_none());

        // Legacy service payload without new B07 fields.
        state.apply_status_json(&json!({
            "service": "AdaptiveDPI",
            "version": "1.0.0",
            "state": "paused",
            "paused": true
        }));
        assert_eq!(state.snapshot.pause_origin, None);
        assert_eq!(state.snapshot.driver_handle, None);
        assert_eq!(state.snapshot.state_seq, None);
        assert!(!state.is_vpn_auto_paused());
        assert_eq!(state.service_status_headline(), "Пауза вручную");
        assert!(state.last_snapshot_at.is_some());

        // VPN auto-pause payload.
        state.apply_status_json(&json!({
            "service": "AdaptiveDPI",
            "version": "1.0.0",
            "state": "paused",
            "paused": true,
            "pause_origin": "vpn_auto",
            "driver_handle": "open_paused_direct",
            "state_seq": 42,
            "vpn_auto_pause": {
                "enabled": true,
                "auto_paused": true,
                "vpn_detected": true
            }
        }));
        assert_eq!(state.snapshot.pause_origin.as_deref(), Some("vpn_auto"));
        assert_eq!(
            state.snapshot.driver_handle.as_deref(),
            Some("open_paused_direct")
        );
        assert_eq!(state.snapshot.state_seq, Some(42));
        assert_eq!(state.snapshot.vpn_auto_pause_enabled, Some(true));
        assert!(state.snapshot.vpn_auto_paused);
        assert_eq!(state.snapshot.vpn_detected, Some(true));
        assert!(state.is_vpn_auto_paused());
        assert_eq!(state.service_status_headline(), "Автопауза (обнаружен VPN)");
        assert!(state.tray.tooltip.contains("VPN"));

        // WinDivert leaked/failed state.
        state.apply_status_json(&json!({
            "service": "AdaptiveDPI",
            "version": "1.0.0",
            "state": "running",
            "paused": false,
            "driver_handle": "failed_leaked",
            "state_seq": 43
        }));
        assert!(state.is_windivert_failed());
        assert_eq!(state.service_status_headline(), "Отказ WinDivert");
        assert_eq!(
            crate::app::backdrop_mood(&state),
            crate::theme::BackdropMood::Offline
        );

        // Not installed error message.
        state.mark_unavailable("Service AdaptiveDPI is not installed (1060)");
        assert!(state.is_service_not_installed());
        assert_eq!(state.service_status_headline(), "Не установлена");
    }

    #[test]
    fn close_confirm_modal_flow_cancels_and_confirms() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};
        use crate::views::UiAction;
        use eframe::egui::{self, ViewportCommand, ViewportEvent, ViewportId};
        use std::sync::Arc;

        struct OkRunner;
        impl CliRunner for OkRunner {
            fn run(&self, _action: CliAction) -> Result<CliOutput, String> {
                Ok(CliOutput {
                    success: true,
                    stdout: "{}".to_owned(),
                    stderr: String::new(),
                })
            }
        }

        let make_close_input = || {
            let mut input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1040.0, 680.0),
                )),
                ..Default::default()
            };
            input
                .viewports
                .entry(ViewportId::ROOT)
                .or_default()
                .events
                .push(ViewportEvent::Close);
            input
        };
        let has_cancel_close = |output: &egui::FullOutput| {
            output
                .viewport_output
                .get(&ViewportId::ROOT)
                .is_some_and(|vp| vp.commands.contains(&ViewportCommand::CancelClose))
        };

        let mut app = AdaptiveDpiApp::with_runner(Arc::new(OkRunner));
        let ctx = egui::Context::default();

        // 1. Unconfirmed close request must emit CancelClose and show close_notice.
        let out_first = ctx.run(make_close_input(), |ctx| {
            app.handle_close_request(ctx);
            let _ = crate::views::render_close_confirm_modal(ctx, app.state());
        });
        assert!(has_cancel_close(&out_first));
        assert!(app.state().close_notice.is_some());
        assert!(!app.close_confirmed());

        // 2. Canceling keeps close_confirmed false and clears the notice.
        app.trigger_ui_action(&ctx, UiAction::CancelCloseWindow);
        assert!(app.state().close_notice.is_none());
        assert!(!app.close_confirmed());

        // 3. Confirming marks close_confirmed and pending_close true.
        app.trigger_ui_action(&ctx, UiAction::ConfirmCloseWindow);
        assert!(app.state().close_notice.is_none());
        assert!(app.close_confirmed());
        assert!(app.pending_close());

        // 4. Subsequent close request after confirmation must NOT emit CancelClose.
        let out_confirmed = ctx.run(make_close_input(), |ctx| {
            app.handle_close_request(ctx);
        });
        assert!(!has_cancel_close(&out_confirmed));
    }

    #[test]
    fn b02_diagnose_summary_formats_http_status_and_tls_error_kind() {
        let http_raw = json!({
            "domain": "example.com",
            "verdict": "ok",
            "tls": { "latency_ms": 120, "http_status": 403, "error_kind": null }
        })
        .to_string();
        let http_summary = crate::model::format_diagnose_summary(&http_raw).expect("summary");
        assert!(http_summary.contains("HTTP 403"), "got: {http_summary}");

        for (kind, expected_ru) in [
            ("timeout", "таймаут"),
            ("cert_error", "ошибка сертификата"),
            ("reset", "сброс соединения"),
        ] {
            let err_raw = json!({
                "domain": "blocked.example",
                "verdict": "tls_failed",
                "tls": { "latency_ms": 500, "http_status": null, "error_kind": kind }
            })
            .to_string();
            let summary = crate::model::format_diagnose_summary(&err_raw).expect("summary");
            assert!(
                summary.contains(expected_ru),
                "expected '{expected_ru}' in '{summary}'"
            );
        }
    }

    #[test]
    fn b04_b06_calibrate_comparison_parses_all_outcomes_local_read_limit_and_apply_gate() {
        let regressed_json = json!({
            "schema_version": 1,
            "tally": "пройдено=1, напрямую=1, частично=0, ошибок=1 из 3",
            "comparison": {
                "improved": 2,
                "kept_ok": 1,
                "regressed": 1,
                "still_failed": 1,
                "direct_ok": 1,
                "skipped": 2,
                "apply_blocked_reason": null
            },
            "targets": [
                {
                    "service": "youtube",
                    "trials": [
                        {
                            "strategy": "s1",
                            "stage2": { "status": "local_read_limit", "bytes_read": 65536, "cap_bytes": 65536 }
                        }
                    ]
                }
            ]
        })
        .to_string();

        let comp = crate::model::parse_calibrate_comparison(&regressed_json).expect("comparison");
        assert_eq!(comp.schema_version, Some(1));
        assert_eq!(comp.improved, 2);
        assert_eq!(comp.kept_ok, 1);
        assert_eq!(comp.regressed, 1);
        assert_eq!(comp.still_failed, 1);
        assert_eq!(comp.direct_ok, 1);
        assert_eq!(comp.skipped, 2);
        assert!(comp.has_local_read_limit);
        assert!(!comp.can_apply(), "regression must block apply");

        let summary = crate::model::format_calibrate_summary(&regressed_json).expect("summary");
        assert!(summary.contains("local_read_limit"));
        assert!(summary.contains("регрессии=1"));

        let blocked_json = json!({
            "schema_version": 1,
            "comparison": {
                "improved": 1,
                "kept_ok": 0,
                "regressed": 0,
                "still_failed": 0,
                "direct_ok": 0,
                "skipped": 1,
                "apply_blocked_reason": "control_failed"
            },
            "targets": []
        })
        .to_string();
        let blocked = crate::model::parse_calibrate_comparison(&blocked_json).expect("blocked");
        assert!(
            !blocked.can_apply(),
            "apply_blocked_reason must block apply"
        );

        let allowed_json = json!({
            "schema_version": 1,
            "comparison": {
                "improved": 1,
                "kept_ok": 1,
                "regressed": 0,
                "still_failed": 0,
                "direct_ok": 0,
                "skipped": 0,
                "apply_blocked_reason": null
            },
            "targets": []
        })
        .to_string();
        let allowed = crate::model::parse_calibrate_comparison(&allowed_json).expect("allowed");
        assert!(allowed.can_apply());
    }

    #[test]
    fn b05_selection_entry_parses_hold_reason_quarantine_and_strategies_and_renders_in_expert() {
        let mut state = GuiState::new();
        state.apply_status_json(&json!({
            "service": "AdaptiveDPI",
            "version": "1.0.0",
            "state": "running",
            "paused": false
        }));
        state.apply_selection_json(&json!({
            "entries": [{
                "domain": "youtube.com",
                "active_strategy": "split2",
                "last_switch_reason": "verdict",
                "switches": 2,
                "probe_budget_remaining": 3,
                "switch_budget_remaining": 4,
                "dwell_remaining_secs": 18,
                "success_guard_active": true,
                "sweep_backoff_remaining_secs": 10,
                "quarantined": [{ "strategy": "fake1", "remaining_seconds": 45 }],
                "would_switch": {
                    "candidate": "disorder2",
                    "reason": "verdict",
                    "evidence": "tls_failing",
                    "budget_remaining": 4,
                    "age_seconds": 2
                },
                "switch_hold_reason": {
                    "reason": "dwell_active",
                    "remaining_secs": 18
                },
                "strategies": [{
                    "strategy": "split2",
                    "attempts": 10,
                    "successes": 9,
                    "success_ppm": 900000,
                    "ttfb_micros": 12500
                }]
            }]
        }));
        assert_eq!(state.selection.len(), 1);
        let entry = &state.selection[0];
        assert_eq!(entry.probe_budget_remaining, Some(3));
        assert_eq!(entry.switch_budget_remaining, Some(4));
        assert_eq!(entry.dwell_remaining_secs, Some(18));
        assert!(entry.success_guard_active);
        assert_eq!(entry.sweep_backoff_remaining_secs, Some(10));
        assert_eq!(entry.quarantined_strategies.len(), 1);
        assert_eq!(entry.quarantined_strategies[0].remaining_seconds, 45);
        assert_eq!(
            entry.would_switch.as_ref().map(|w| w.candidate.as_str()),
            Some("disorder2")
        );
        assert_eq!(
            entry.switch_hold_reason.as_ref().map(|h| h.reason.as_str()),
            Some("dwell_active")
        );
        assert_eq!(entry.strategies.len(), 1);
        assert_eq!(entry.strategies[0].success_ppm, Some(900_000));
        assert_eq!(entry.strategies[0].ttfb_micros, Some(12_500));

        // Expand row and render Expert tab without panicking.
        state.expanded_verdict_domain = Some("youtube.com".to_owned());
        state.set_tab(crate::model::NavTab::Expert);
        let ctx = eframe::egui::Context::default();
        let input = eframe::egui::RawInput {
            screen_rect: Some(eframe::egui::Rect::from_min_size(
                eframe::egui::Pos2::ZERO,
                eframe::egui::vec2(1040.0, 680.0),
            )),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            eframe::egui::CentralPanel::default().show(ctx, |ui| {
                let _ = crate::views::render_expert_tab(ui, &mut state);
            });
        });
    }

    #[test]
    fn u02_user_domain_validation_rejects_trailing_dot_ip_and_flags() {
        assert_eq!(
            GuiState::validate_user_domain("example.com"),
            Ok("example.com".to_owned())
        );
        assert_eq!(
            GuiState::validate_user_domain("  Sub.Example.ORG  "),
            Ok("sub.example.org".to_owned())
        );
        assert!(GuiState::validate_user_domain("").is_err());
        assert!(GuiState::validate_user_domain("--flag.com").is_err());
        assert!(GuiState::validate_user_domain("1.1.1.1").is_err());
        assert!(GuiState::validate_user_domain("1.1.1.1.").is_err());
        assert!(GuiState::validate_user_domain("127.0.0.1.").is_err());
        assert!(GuiState::validate_user_domain("::1").is_err());
        assert!(GuiState::validate_user_domain("https://example.com").is_err());
        assert!(GuiState::validate_user_domain("localhost").is_err());

        // Verify strict elevated allowlist for CalibrateApply targets.
        for target in crate::ipc_client::CalibrateTarget::ALL {
            let verb = CliAction::CalibrateApply
                .elevated_verb_with_target(target)
                .expect("calibrate-apply verb");
            let parsed = crate::ipc_client::parse_elevated_invocation(&[
                "--elevated-action".to_owned(),
                verb.to_owned(),
            ])
            .expect("valid invocation");
            assert_eq!(parsed, Some((CliAction::CalibrateApply, target)));
        }
        assert!(crate::ipc_client::parse_elevated_invocation(&[
            "--elevated-action".to_owned(),
            "calibrate-apply-evil".to_owned(),
        ])
        .is_err());
    }

    #[test]
    fn u02_tray_actions_dispatch_via_mock_controller() {
        use crate::app::AdaptiveDpiApp;
        use crate::ipc_client::{CliOutput, CliRunner};
        use crate::tray::{TrayController, TrayMenuAction, TrayState};
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};

        struct MockTray {
            queue: VecDeque<TrayMenuAction>,
            updates: Arc<Mutex<Vec<TrayState>>>,
        }
        impl TrayController for MockTray {
            fn update(&mut self, state: &TrayState) {
                self.updates.lock().expect("lock").push(state.clone());
            }
            fn poll_action(&mut self) -> Option<TrayMenuAction> {
                self.queue.pop_front()
            }
        }
        struct OkRunner;
        impl CliRunner for OkRunner {
            fn run(&self, _action: CliAction) -> Result<CliOutput, String> {
                Ok(CliOutput {
                    success: true,
                    stdout: "{}".to_owned(),
                    stderr: String::new(),
                })
            }
        }

        let updates = Arc::new(Mutex::new(Vec::new()));
        let mock = MockTray {
            queue: VecDeque::from([TrayMenuAction::OpenExpert, TrayMenuAction::CopyIssueReport]),
            updates,
        };
        let mut app = AdaptiveDpiApp::with_runner(Arc::new(OkRunner));
        app.set_tray(Box::new(mock));
        let ctx = eframe::egui::Context::default();
        let input = eframe::egui::RawInput {
            screen_rect: Some(eframe::egui::Rect::from_min_size(
                eframe::egui::Pos2::ZERO,
                eframe::egui::vec2(1040.0, 680.0),
            )),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            app.poll_tray_actions_for_test(ctx);
        });
        assert_eq!(app.state().active_tab, crate::model::NavTab::Expert);
        assert!(app.state().issue_report_preview.is_some());
    }

    #[test]
    fn wave2d_layout_renders_cleanly_at_840x560_and_1040x680() {
        let mut state = GuiState::new();
        state.apply_status_json(&json!({
            "service": "AdaptiveDPI",
            "version": "1.0.0",
            "state": "paused",
            "paused": true,
            "pause_origin": "vpn_auto",
            "driver_handle": "open_paused_direct",
            "state_seq": 7,
            "vpn_auto_pause": { "enabled": true, "auto_paused": true, "vpn_detected": true }
        }));
        state.last_calibrate_comparison = Some(crate::model::CalibrationComparison {
            schema_version: Some(1),
            improved: 1,
            kept_ok: 1,
            regressed: 0,
            still_failed: 0,
            direct_ok: 1,
            skipped: 0,
            apply_blocked_reason: None,
            has_local_read_limit: true,
        });
        state.autostart_enabled = Some(false);

        for (w, h) in [(840.0_f32, 560.0_f32), (1040.0_f32, 680.0_f32)] {
            let ctx = eframe::egui::Context::default();
            let input = eframe::egui::RawInput {
                screen_rect: Some(eframe::egui::Rect::from_min_size(
                    eframe::egui::Pos2::ZERO,
                    eframe::egui::vec2(w, h),
                )),
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                eframe::egui::CentralPanel::default().show(ctx, |ui| {
                    let _ = crate::views::render_overview_tab(
                        ui,
                        &mut state,
                        crate::theme::BackdropMood::Paused,
                    );
                    let _ = crate::views::render_calibrate_tab(ui, &mut state);
                    let _ = crate::views::render_settings_tab(ui, &mut state);
                    let _ = crate::views::render_expert_tab(ui, &mut state);
                });
            });
        }
    }

    #[test]
    fn voice_toggle_action_and_elevated_verbs() {
        let mut state = GuiState::new();
        assert_eq!(state.voice_enabled(), None);
        assert_eq!(state.voice_toggle_action(), CliAction::VoiceEnable);

        state.apply_status_json(&serde_json::json!({
            "service": "AdaptiveDPI",
            "voice_game": "healthy",
            "voice_enabled": false,
        }));
        assert_eq!(state.voice_enabled(), Some(false));
        assert_eq!(state.voice_toggle_action(), CliAction::VoiceEnable);

        state.apply_status_json(&serde_json::json!({
            "service": "AdaptiveDPI",
            "voice_enabled": true,
        }));
        assert_eq!(state.voice_enabled(), Some(true));
        assert_eq!(state.voice_toggle_action(), CliAction::VoiceDisable);

        state.apply_status_json(&serde_json::json!({
            "service": "AdaptiveDPI",
            "voice_game": "healthy",
            "voice_enabled": null,
        }));
        assert_eq!(state.voice_enabled(), None);
        assert_eq!(state.voice_toggle_action(), CliAction::VoiceEnable);

        assert_eq!(
            CliAction::VoiceEnable.args(),
            &["voice", "enable", "--json"]
        );
        assert_eq!(
            CliAction::VoiceDisable.args(),
            &["voice", "disable", "--json"]
        );
        assert_eq!(CliAction::VoiceEnable.elevated_verb(), Some("voice-enable"));
        assert_eq!(
            CliAction::VoiceDisable.elevated_verb(),
            Some("voice-disable")
        );
        assert_eq!(
            CliAction::from_elevated_verb("voice-enable"),
            Some(CliAction::VoiceEnable)
        );
        assert_eq!(
            CliAction::from_elevated_verb("voice-disable"),
            Some(CliAction::VoiceDisable)
        );
        assert_eq!(CliAction::from_elevated_verb("voice-enable-bad"), None);
    }

    #[test]
    fn settings_voice_toggle_renders_and_pill_symbols_are_non_empty() {
        use crate::model::PillStatus;
        use crate::views::pill_symbol;

        let symbols = [
            pill_symbol(PillStatus::Healthy),
            pill_symbol(PillStatus::Warning),
            pill_symbol(PillStatus::Offline),
            pill_symbol(PillStatus::Unknown),
        ];
        assert!(symbols.iter().all(|s| !s.is_empty() && s.is_ascii()));
        assert_ne!(symbols[0], symbols[1]);
        assert_ne!(symbols[0], symbols[2]);
        assert_ne!(symbols[1], symbols[2]);
        assert_ne!(symbols[0], symbols[3]);

        let mut state = GuiState::new();
        state.snapshot.voice_enabled = Some(true);
        let ctx = eframe::egui::Context::default();
        let input = eframe::egui::RawInput {
            screen_rect: Some(eframe::egui::Rect::from_min_size(
                eframe::egui::Pos2::ZERO,
                eframe::egui::vec2(960.0_f32, 720.0_f32),
            )),
            ..Default::default()
        };
        let output = ctx.run(input, |ctx| {
            eframe::egui::CentralPanel::default().show(ctx, |ui| {
                let _ = crate::views::render_settings_tab(ui, &mut state);
            });
        });
        let rendered_text: String = output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                eframe::egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        assert!(rendered_text.contains("[voice]"));
        assert!(rendered_text.contains("Выключить [voice]"));
    }
}
