//! CLI parser contract tests.

use adpi_cli::{parse, render_help, CliCommand};

#[test]
fn help_lists_only_implemented_commands() {
    let help = render_help();
    for command in [
        "status",
        "doctor",
        "config",
        "domains",
        "pause",
        "resume",
        "probe",
        "log-tail",
        "shutdown",
        "install",
        "uninstall",
    ] {
        assert!(help.contains(command), "missing {command}");
    }
    assert!(help.contains("Not implemented"));
    assert!(help.contains("install"));
    assert!(help.contains("uninstall"));
    assert!(!help.contains("start-service"));
    assert!(help.contains("--json"));
    assert!(help.contains("exit codes"));
}

#[test]
fn help_states_output_channels_and_unavailable_commands() {
    let help = render_help();

    assert!(help.contains("stdout"), "{help}");
    assert!(help.contains("stderr"), "{help}");
    assert!(help.contains("code"), "{help}");
    assert!(help.contains("doctor --local"), "{help}");

    // Unimplemented or wire-blocked commands must say so instead of implying
    // that a build can apply config, probe or update.
    assert!(help.contains("config apply"), "{help}");
    assert!(help.contains("config_apply_unavailable"), "{help}");
    assert!(help.contains("probe"), "{help}");
    assert!(help.contains("probe_unavailable"), "{help}");
    assert!(help.contains("update [--check]"), "{help}");
    assert!(help.contains("pinned release transport"), "{help}");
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
        parse(["adpi", "probe", "example.com"]).unwrap().command,
        CliCommand::Probe("example.com".to_owned())
    );
}

#[test]
fn malformed_arguments_are_usage_errors() {
    assert!(parse(["adpi", "unknown"]).is_err());
    assert!(parse(["adpi", "config"]).is_err());
    assert!(parse(["adpi", "domains", "add"]).is_err());
    assert!(parse(["adpi", "log-tail", "not-a-number"]).is_err());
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
