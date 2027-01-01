//! CLI parser contract tests.

use adpi_cli::{parse, render_help, CliCommand};

fn has_command(text: &str, command: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_start();
        line == command
            || line
                .strip_prefix(command)
                .is_some_and(|rest| rest.starts_with(' '))
    })
}

#[test]
fn help_lists_available_commands() {
    let help = render_help();
    let available = help.as_str();

    for command in [
        "status",
        "doctor",
        "doctor --local",
        "config validate",
        "config apply",
        "domains add",
        "pause",
        "resume",
        "log-tail",
        "shutdown",
        "install",
        "start",
        "stop",
        "uninstall",
        "diagnose --suite",
        "calibrate",
    ] {
        assert!(
            has_command(available, command),
            "missing available command {command}"
        );
    }

    assert!(has_command(available, "update"), "missing update command");
    assert!(has_command(available, "update --check"), "{available}");
    assert!(has_command(available, "update --setup"), "{available}");
    assert!(!has_command(available, "probe"), "{help}");
    assert!(!help.contains("start-service"));
    assert!(help.contains("--selection"), "{help}");
    assert!(help.contains("--json"));
    assert!(help.contains("exit codes"));
}

#[test]
fn help_rejects_extra_arguments_like_any_other_command() {
    for args in [
        vec!["adpi", "help", "status"],
        vec!["adpi", "--help", "extra"],
        vec!["adpi", "-h", "status", "garbage"],
    ] {
        assert!(
            parse(args.clone()).is_err(),
            "{args:?} must be a usage error"
        );
    }
    assert!(parse(["adpi", "help"]).is_ok());
}

#[test]
fn update_setup_flag_parses_with_and_without_json() {
    let parsed = parse(["adpi", "update", "--setup"]).unwrap();
    assert_eq!(parsed.command, CliCommand::UpdateSetup);
    assert!(!parsed.json);
    assert!(parsed.to_request().is_err());

    let parsed_json = parse(["adpi", "update", "--setup", "--json"]).unwrap();
    assert_eq!(parsed_json.command, CliCommand::UpdateSetup);
    assert!(parsed_json.json);
    assert!(parsed_json.to_request().is_err());

    assert!(parse(["adpi", "update", "--setup", "--check"]).is_err());
}

#[test]
fn help_states_output_channels_and_command_contracts() {
    let help = render_help();

    assert!(help.contains("stdout"), "{help}");
    assert!(help.contains("stderr"), "{help}");
    assert!(help.contains("code"), "{help}");
    assert!(help.contains("doctor --local"), "{help}");

    assert!(help.contains("config apply"), "{help}");
    assert!(help.contains("installed service"), "{help}");
    assert!(!help.contains("config_apply_unavailable"), "{help}");
    assert!(!help.contains("domains list, probe"), "{help}");
    assert!(!help.contains("probe_unavailable"), "{help}");
    assert!(help.contains("update --check"), "{help}");
    assert!(
        help.contains("update --check             verify the signed release"),
        "{help}"
    );
    assert!(
        help.contains("update                     install the signed release from GitHub"),
        "{help}"
    );
    assert!(help.contains("verify the signed release"), "{help}");
}

#[test]
fn help_describes_installed_config_and_package_contracts() {
    let help = render_help();

    assert!(help.contains("FileConfigStore"), "{help}");
    assert!(help.contains("config_store_authoritative"), "{help}");
    assert!(
        help.contains("Edit the TOML configs and run config apply"),
        "{help}"
    );
    assert!(!help.contains("memory_only"), "{help}");

    assert!(help.contains("portable package directory"), "{help}");
    assert!(help.contains("adpi-service.exe"), "{help}");
    for file in ["service.toml", "domains.toml", "strategies.toml"] {
        assert!(help.contains(file), "missing package file {file}: {help}");
    }
}

#[test]
fn parses_read_only_and_mutating_commands() {
    let cases = vec![
        ("status", CliCommand::Status),
        ("doctor", CliCommand::Doctor),
        ("pause", CliCommand::Pause),
        ("resume", CliCommand::Resume),
        ("shutdown", CliCommand::Shutdown),
        ("install", CliCommand::Install),
        ("start", CliCommand::Start),
        ("stop", CliCommand::Stop),
        ("uninstall", CliCommand::Uninstall),
    ];
    for (args, expected) in cases {
        assert_eq!(parse(["adpi", args]).unwrap().command, expected);
    }
    assert_eq!(
        parse(["adpi", "config", "validate", "config"])
            .unwrap()
            .command,
        CliCommand::ConfigValidate("config".to_owned())
    );
    assert_eq!(
        parse(["adpi", "domains", "add", "example.com"])
            .unwrap()
            .command,
        CliCommand::DomainsAdd("example.com".to_owned())
    );
    assert_eq!(
        parse(["adpi", "dns", "check", "example.com"])
            .unwrap()
            .command,
        CliCommand::DnsCheck("example.com".to_owned())
    );
    assert_eq!(
        parse(["adpi", "probe", "example.com"]).unwrap().command,
        CliCommand::Probe("example.com".to_owned())
    );
}

#[test]
fn selection_export_arguments_are_parsed_and_validated() {
    assert_eq!(
        parse(["adpi", "domains", "list"]).unwrap().command,
        CliCommand::DomainsList
    );
    assert_eq!(
        parse(["adpi", "domains", "list", "--selection"])
            .unwrap()
            .command,
        CliCommand::DomainsListSelection {
            offset: 0,
            limit: 64
        }
    );
    assert_eq!(
        parse([
            "adpi",
            "domains",
            "list",
            "--selection",
            "--offset",
            "14",
            "--limit",
            "7"
        ])
        .unwrap()
        .command,
        CliCommand::DomainsListSelection {
            offset: 14,
            limit: 7
        }
    );
    // Offsets and limits belong to the selection export only.
    assert!(parse(["adpi", "domains", "list", "--offset", "1"]).is_err());
    assert!(parse(["adpi", "domains", "list", "--selection", "--limit", "0"]).is_err());
    assert!(parse(["adpi", "domains", "list", "--selection", "--limit", "65"]).is_err());
    assert!(parse(["adpi", "domains", "list", "--selection", "--limit", "x"]).is_err());
}

#[test]
fn selection_export_builds_the_ipc_request() {
    let request = parse([
        "adpi",
        "domains",
        "list",
        "--selection",
        "--offset",
        "3",
        "--limit",
        "5",
    ])
    .unwrap()
    .to_request()
    .unwrap();
    assert_eq!(
        request.command,
        adpi_ipc::Command::Domains(adpi_ipc::DomainCommand::ListSelection {
            offset: 3,
            limit: 5
        })
    );
}

#[test]
fn malformed_arguments_are_usage_errors() {
    assert!(parse(["adpi", "unknown"]).is_err());
    assert!(parse(["adpi", "config"]).is_err());
    assert!(parse(["adpi", "domains", "add"]).is_err());
    assert!(parse(["adpi", "dns"]).is_err());
    assert!(parse(["adpi", "dns", "check"]).is_err());
    assert!(parse(["adpi", "dns", "check", "*.example.com"]).is_err());
    assert!(parse(["adpi", "dns", "check", "1.1.1.1"]).is_err());
    assert!(parse(["adpi", "log-tail", "not-a-number"]).is_err());
    assert!(parse(["adpi", "start", "extra"]).is_err());
    assert!(parse(["adpi", "stop", "extra"]).is_err());
}

#[test]
fn rejects_empty_domains_and_oversized_log_tail() {
    assert!(parse(["adpi", "domains", "add", ""]).is_err());
    assert!(parse(["adpi", "probe", ""]).is_err());
    assert!(parse(["adpi", "probe", "*.example.com"]).is_err());
    assert!(parse(["adpi", "log-tail", "0"]).is_err());
    assert!(parse(["adpi", "log-tail", "10001"]).is_err());
}

#[test]
fn json_flag_is_accepted_between_command_arguments() {
    let cli = parse(["adpi", "config", "validate", "--json", "config"]).unwrap();
    assert!(cli.json);
    assert_eq!(cli.command, CliCommand::ConfigValidate("config".to_owned()));
}

#[test]
fn wildcard_domain_patterns_are_canonicalized() {
    assert_eq!(
        parse(["adpi", "domains", "add", "*.Example.COM."])
            .unwrap()
            .command,
        CliCommand::DomainsAdd("*.example.com".to_owned())
    );
    assert_eq!(
        parse(["adpi", "domains", "remove", "*.Example.COM"])
            .unwrap()
            .command,
        CliCommand::DomainsRemove("*.example.com".to_owned())
    );
    assert!(parse(["adpi", "domains", "add", "Example.*"]).is_err());
    assert!(parse(["adpi", "domains", "add", "*."]).is_err());
    assert!(parse(["adpi", "domains", "add", "a.*.example.com"]).is_err());
}

#[test]
fn doctor_uses_ipc_by_default_and_local_only_when_requested() {
    let remote = parse(["adpi", "doctor"]).unwrap();
    assert!(!remote.local);
    assert_eq!(
        remote.to_request().unwrap().command,
        adpi_ipc::Command::Doctor
    );

    let local = parse(["adpi", "doctor", "--local"]).unwrap();
    assert!(local.local);
    assert_eq!(
        local.to_request().unwrap().command,
        adpi_ipc::Command::Doctor
    );

    let both = parse(["adpi", "doctor", "--json", "--local"]).unwrap();
    assert!(both.local && both.json);

    assert!(parse(["adpi", "status", "--local"]).is_err());
    assert!(parse(["adpi", "doctor", "--local", "--local"]).is_err());
    assert!(render_help().contains("doctor --local"));
}

#[test]
fn diagnose_suite_parsing_accepts_json_in_any_order_and_rejects_domain() {
    let plain = parse(["adpi", "diagnose", "--suite"]).expect("suite parses");
    assert_eq!(plain.command, CliCommand::DiagnoseSuite);
    assert!(!plain.json);

    let suite_json = parse(["adpi", "diagnose", "--suite", "--json"]).expect("suite --json parses");
    assert_eq!(suite_json.command, CliCommand::DiagnoseSuite);
    assert!(suite_json.json);

    let json_suite =
        parse(["adpi", "diagnose", "--json", "--suite"]).expect("--json --suite parses");
    assert_eq!(json_suite.command, CliCommand::DiagnoseSuite);
    assert!(json_suite.json);

    assert!(parse(["adpi", "diagnose", "example.com", "--suite"]).is_err());
    assert!(parse(["adpi", "diagnose", "--suite", "example.com"]).is_err());
    assert!(parse(["adpi", "diagnose", "--suite", "--suite"]).is_err());
    assert!(parse(["adpi", "diagnose", "--suite", "--local"]).is_err());
    assert!(plain.to_request().is_err());
}

#[test]
fn calibrate_arguments_are_parsed_and_conflicts_rejected() {
    let default_cmd = parse(["adpi", "calibrate"]).expect("default calibrate parses");
    let CliCommand::Calibrate {
        service: None,
        domain: None,
        apply_mode: dry_mode,
        allow_partial: false,
        extended: false,
    } = default_cmd.command
    else {
        panic!(
            "unexpected default calibrate command: {:?}",
            default_cmd.command
        );
    };
    assert_eq!(format!("{dry_mode:?}"), "DryRun");
    assert!(!default_cmd.json);
    assert!(default_cmd.to_request().is_err());

    let service_apply_json = parse([
        "adpi",
        "calibrate",
        "--service",
        "YouTube",
        "--apply",
        "--json",
    ])
    .expect("service calibrate parses");
    assert!(service_apply_json.json);
    let CliCommand::Calibrate {
        service: Some(ref svc),
        domain: None,
        apply_mode: apply_only,
        allow_partial: false,
        extended: false,
    } = service_apply_json.command
    else {
        panic!(
            "unexpected service calibrate command: {:?}",
            service_apply_json.command
        );
    };
    assert_eq!(svc, "youtube");
    assert_eq!(format!("{apply_only:?}"), "Apply");
    assert_ne!(apply_only, dry_mode);

    let ask_cmd = parse(["adpi", "calibrate", "--ask-apply"]).expect("ask-apply parses");
    assert!(!ask_cmd.json);
    let CliCommand::Calibrate {
        service: None,
        domain: None,
        apply_mode: ask_mode,
        allow_partial: false,
        extended: false,
    } = ask_cmd.command
    else {
        panic!("unexpected ask calibrate command: {:?}", ask_cmd.command);
    };
    assert_eq!(format!("{ask_mode:?}"), "Ask");
    assert_ne!(ask_mode, dry_mode);
    assert_ne!(ask_mode, apply_only);

    let domain_cmd =
        parse(["adpi", "calibrate", "--json", "--domain", "Example.COM."]).expect("domain parses");
    assert!(domain_cmd.json);
    let CliCommand::Calibrate {
        service: None,
        domain: Some(ref host),
        apply_mode: domain_mode,
        allow_partial: false,
        extended: false,
    } = domain_cmd.command
    else {
        panic!(
            "unexpected domain calibrate command: {:?}",
            domain_cmd.command
        );
    };
    assert_eq!(host, "example.com");
    assert_eq!(domain_mode, dry_mode);

    let partial_cmd =
        parse(["adpi", "calibrate", "--apply", "--allow-partial"]).expect("allow-partial parses");
    assert!(matches!(
        partial_cmd.command,
        CliCommand::Calibrate {
            service: None,
            domain: None,
            apply_mode,
            allow_partial: true,
            extended: false,
        } if apply_mode == apply_only
    ));

    for bad in [
        vec![
            "adpi",
            "calibrate",
            "--service",
            "youtube",
            "--domain",
            "youtube.com",
        ],
        vec!["adpi", "calibrate", "--service", "unknown"],
        vec!["adpi", "calibrate", "--service"],
        vec!["adpi", "calibrate", "--domain"],
        vec!["adpi", "calibrate", "--domain", "1.1.1.1"],
        vec!["adpi", "calibrate", "--domain", "*.youtube.com"],
        vec![
            "adpi",
            "calibrate",
            "--service",
            "x",
            "--service",
            "discord",
        ],
        vec![
            "adpi",
            "calibrate",
            "--domain",
            "a.com",
            "--domain",
            "b.com",
        ],
        vec!["adpi", "calibrate", "--apply", "--apply"],
        vec!["adpi", "calibrate", "--allow-partial", "--allow-partial"],
        vec!["adpi", "calibrate", "--ask-apply", "--ask-apply"],
        vec!["adpi", "calibrate", "--apply", "--ask-apply"],
        vec!["adpi", "calibrate", "--ask-apply", "--apply"],
        vec!["adpi", "calibrate", "--json", "--ask-apply"],
        vec!["adpi", "calibrate", "--ask-apply", "--json"],
        vec!["adpi", "calibrate", "--local"],
        vec!["adpi", "calibrate", "youtube.com"],
    ] {
        assert!(parse(bad.clone()).is_err(), "{bad:?} must fail parsing");
    }

    let apply_ask_err = parse(["adpi", "calibrate", "--apply", "--ask-apply"]).unwrap_err();
    assert!(
        apply_ask_err
            .to_string()
            .contains("--apply and --ask-apply cannot be combined"),
        "{apply_ask_err}"
    );
    let ask_json_err = parse(["adpi", "calibrate", "--json", "--ask-apply"]).unwrap_err();
    assert!(
        ask_json_err
            .to_string()
            .contains("--ask-apply cannot be combined with --json"),
        "{ask_json_err}"
    );

    let help = render_help();
    assert!(help.contains("calibrate"), "{help}");
    assert!(help.contains("--ask-apply"), "{help}");
}

#[test]
fn autostart_commands_accept_json_and_have_no_ipc_request() {
    for verb in ["status", "enable", "disable"] {
        let cli = adpi_cli::parse(["adpi", "autostart", verb, "--json"]).unwrap();
        assert!(cli.json);
        assert!(cli.to_request().is_err());
    }
    assert!(adpi_cli::parse(["adpi", "autostart"]).is_err());
    assert!(adpi_cli::parse(["adpi", "autostart", "status", "extra"]).is_err());
}

#[test]
fn doctor_issue_flag_and_redaction_work() {
    let remote = parse(["adpi", "doctor", "--issue"]).unwrap();
    assert_eq!(remote.command, CliCommand::DoctorIssue);
    assert!(!remote.local);
    assert!(remote.to_request().is_ok());

    let local = parse(["adpi", "doctor", "--local", "--issue"]).unwrap();
    assert_eq!(local.command, CliCommand::DoctorIssue);
    assert!(local.local);

    assert!(parse(["adpi", "doctor", "--issue", "extra"]).is_err());
    let issue_json = parse(["adpi", "doctor", "--issue", "--json"]).unwrap_err();
    assert!(
        issue_json
            .to_string()
            .contains("--issue cannot be combined with --json"),
        "{issue_json}"
    );

    let redacted = adpi_cli::doctor::redact_user_paths(
        r"paths C:\Users\Alice\AdaptiveDPI, D:\Users\Carol\test, E:/Users/Dave/x and /home/bob/test",
    );
    assert!(!redacted.contains("Alice"), "{redacted}");
    assert!(!redacted.contains("Carol"), "{redacted}");
    assert!(!redacted.contains("Dave"), "{redacted}");
    assert!(!redacted.contains("bob"), "{redacted}");
    assert!(redacted.contains("%USERPROFILE%"), "{redacted}");
    assert!(redacted.contains('~'), "{redacted}");

    let report_json = r#"{
        "service": { "state": "stopped" },
        "driver": { "state": "ready", "major": 2, "minor": 2 },
        "config": { "state": "valid" },
        "conflicts": {
            "checked": true,
            "zapret_service": null,
            "standalone_winws": null,
            "windivert_service": null
        },
        "fail_open": { "state": "ready", "queue_capacity": 4096 },
        "environment": {
            "path_issues": [{ "kind": "one_drive" }],
            "motw_files": ["WinDivert64.sys"]
        },
        "event_log": {
            "available": true,
            "scm_events": [
                {
                    "event_id": 7000,
                    "system_time": "2026-12-27T01:02:03.999Z",
                    "service_name": "AdaptiveDPI",
                    "raw_code": "1058",
                    "decoded_error": {
                        "code": 1058,
                        "name": "ERROR_SERVICE_DISABLED",
                        "explanation": "disabled"
                    }
                }
            ],
            "defender_events": [
                {
                    "event_id": 1116,
                    "system_time": "2026-12-27T01:02:04.888Z",
                    "threat_name": "SecretThreatName",
                    "matched_path": "C:\\Users\\Alice\\AdaptiveDPI\\WinDivert64.sys"
                }
            ]
        },
        "selection": {
            "auto_switch": true,
            "domains": [
                {
                    "domain": "secret.example.test",
                    "active_strategy": "strat-a",
                    "last_switch_reason": "timeout",
                    "switches": 2
                }
            ]
        }
    }"#;
    let parsed = adpi_cli::doctor::parse_json(report_json).unwrap();
    let issue_md = adpi_cli::doctor::render_issue_report(&parsed);
    assert!(
        issue_md.contains("## AdaptiveDPI Doctor Report"),
        "{issue_md}"
    );
    assert!(issue_md.contains("verdict: failed"), "{issue_md}");
    assert!(
        issue_md.contains("motw_files: WinDivert64.sys"),
        "{issue_md}"
    );
    assert!(
        issue_md.contains("path_issues: path_in_onedrive"),
        "{issue_md}"
    );
    assert!(
        issue_md.contains("scm_events: 7000(ERROR_SERVICE_DISABLED)"),
        "{issue_md}"
    );
    assert!(issue_md.contains("defender_events: 1116"), "{issue_md}");
    assert!(!issue_md.contains("SecretThreatName"), "{issue_md}");
    assert!(!issue_md.contains("Alice"), "{issue_md}");
    assert!(!issue_md.contains("2026-12-27T01:02:03.999Z"), "{issue_md}");
    assert!(!issue_md.contains("2026-12-27T01:02:04.888Z"), "{issue_md}");
    assert!(!issue_md.contains("secret.example.test"), "{issue_md}");
    assert!(issue_md.contains("tracked_domains=1"), "{issue_md}");
}

#[test]
fn clash_patch_accepts_services_without_profile_and_with_profile() {
    use adpi_cli::ClashAction;
    use adpi_config::clash_verge::ClashServiceGroup;

    let without_profile = parse([
        "adpi",
        "clash",
        "patch",
        "--services",
        "discord,roblox,x,github,other",
    ])
    .expect("clash patch --services without --profile must parse");
    assert_eq!(
        without_profile.command,
        CliCommand::Clash(ClashAction::Patch {
            profile: None,
            config_dir: None,
            services: Some(vec![
                ClashServiceGroup::Discord,
                ClashServiceGroup::Roblox,
                ClashServiceGroup::X,
                ClashServiceGroup::Github,
                ClashServiceGroup::Other,
            ]),
        })
    );

    let with_profile = parse([
        "adpi",
        "clash",
        "patch",
        "--profile",
        "profile.yaml",
        "--services",
        "discord,roblox",
    ])
    .expect("clash patch --profile --services must parse");
    assert_eq!(
        with_profile.command,
        CliCommand::Clash(ClashAction::Patch {
            profile: Some("profile.yaml".to_owned()),
            config_dir: None,
            services: Some(vec![ClashServiceGroup::Discord, ClashServiceGroup::Roblox,]),
        })
    );
}
