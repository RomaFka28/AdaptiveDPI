//! CLI entrypoint with a real Windows named-pipe transport.

use std::io::Write;
use std::process::ExitCode;

#[cfg(windows)]
use adpi_cli::{
    parse, render_help, run_service_command, run_with_streams, Cli, CliCommand,
    ExitCode as CliExitCode, RunResult, WindowsServiceRunner,
};
use adpi_ipc::transport::MemoryTransport;

/// Writes to a stream and ignores a closed pipe: a reader that exits early
/// must not turn a completed command into a panic and a 101 exit.
fn write_stream(mut stream: impl Write, text: &str) {
    let _ = stream.write_all(text.as_bytes());
    let _ = stream.flush();
}

fn main() -> ExitCode {
    let raw: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // Setup probes the installed CLI before reserving stdout for calibration results.
    if raw.len() == 2 && raw[1] == "--setup-capabilities" {
        write_stream(std::io::stdout(), "calibration-result-v1\n");
        return ExitCode::SUCCESS;
    }
    // Usage errors happen before a Cli exists, so the requested output mode is
    // read here to keep the JSON error contract true for bad arguments too.
    let json_requested = raw.iter().any(|arg| arg == "--json");
    let args: Vec<String> = match raw
        .into_iter()
        .map(|arg| arg.into_string())
        .collect::<Result<_, _>>()
    {
        Ok(args) => args,
        Err(_) => {
            let message = "an argument is not valid Unicode";
            if json_requested {
                write_stream(
                    std::io::stderr(),
                    &format!(
                        "{}\n",
                        serde_json::json!({
                            "status": "error",
                            "code": "usage",
                            "message": message,
                        })
                    ),
                );
            } else {
                write_stream(std::io::stderr(), &format!("{message}\n"));
            }
            return ExitCode::from(CliExitCode::Usage.code() as u8);
        }
    };
    let cli = match parse(args) {
        Ok(cli) => cli,
        Err(error) => {
            if json_requested {
                write_stream(
                    std::io::stderr(),
                    &format!(
                        "{}\n",
                        serde_json::json!({
                            "status": "error",
                            "code": "usage",
                            "message": error.to_string(),
                        })
                    ),
                );
            } else {
                write_stream(std::io::stderr(), &format!("{error}\n"));
            }
            return ExitCode::from(CliExitCode::Usage.code() as u8);
        }
    };

    if matches!(cli.command, adpi_cli::CliCommand::Help) {
        // The --json contract is one JSON document per run, help included.
        if cli.json {
            write_stream(
                std::io::stdout(),
                &format!(
                    "{}\n",
                    serde_json::json!({ "status": "ok", "help": render_help() })
                ),
            );
        } else {
            write_stream(std::io::stdout(), &render_help());
        }
        return ExitCode::from(0);
    }

    // Контракт потоков: результат (включая отчёт doctor с любым вердиктом)
    // идёт в stdout, а ошибки, предупреждения и подсказки — в stderr. Каждый поток
    // завершается ровно одним переводом строки.
    let local_doctor = cli.local && matches!(&cli.command, adpi_cli::CliCommand::Doctor);
    let result = run_cli(&cli);

    if !result.stdout.is_empty() {
        let text = if result.stdout.ends_with('\n') {
            result.stdout.clone()
        } else {
            format!("{}\n", result.stdout)
        };
        write_stream(std::io::stdout(), &text);
    }
    if !result.stderr.is_empty() {
        let text = if result.stderr.ends_with('\n') {
            result.stderr.clone()
        } else {
            format!("{}\n", result.stderr)
        };
        write_stream(std::io::stderr(), &text);
    }

    // The hint is plain text: never append it to a JSON error document.
    if !local_doctor
        && !cli.json
        && matches!(&cli.command, adpi_cli::CliCommand::Doctor)
        && !result.stderr.is_empty()
        && !result.stderr.contains("doctor --local")
    {
        write_stream(
            std::io::stderr(),
            "hint: run 'adpi doctor --local' for read-only diagnostics without the service\n",
        );
    }
    ExitCode::from(result.code.code() as u8)
}

fn requires_ipc(cli: &Cli) -> bool {
    !cli.local
        && !matches!(
            &cli.command,
            CliCommand::Help
                | CliCommand::ConfigValidate(_)
                | CliCommand::DnsCheck(_)
                | CliCommand::Diagnose(_)
                | CliCommand::DiagnoseSuite
                | CliCommand::Autostart(_)
                | CliCommand::Voice { .. }
                | CliCommand::Install
                | CliCommand::Start
                | CliCommand::Stop
                | CliCommand::Uninstall
                | CliCommand::Update { .. }
                | CliCommand::UpdateRecover
                | CliCommand::UpdateApplyStaged(_)
        )
}

fn run_cli(cli: &Cli) -> RunResult {
    if matches!(
        &cli.command,
        CliCommand::Install | CliCommand::Start | CliCommand::Stop | CliCommand::Uninstall
    ) {
        #[cfg(windows)]
        {
            return run_service_command(cli, &WindowsServiceRunner);
        }
        #[cfg(not(windows))]
        {
            return adpi_cli::failure(
                cli.json,
                "service_unavailable",
                "service commands are available only on Windows",
            );
        }
    }

    if matches!(&cli.command, CliCommand::DiagnoseSuite) {
        #[cfg(windows)]
        {
            let program_data = std::env::var_os("ProgramData").map(std::path::PathBuf::from);
            let explicit = std::env::var(adpi_service::owner::OWNER_SID_ENV).ok();
            if let Ok(mut transport) =
                adpi_cli::owner_transport(program_data.as_deref(), explicit.as_deref())
            {
                return run_with_streams(cli, &mut transport);
            }
        }
        let (mut transport, _server) = MemoryTransport::pair();
        transport.close();
        return run_with_streams(cli, &mut transport);
    }

    if requires_ipc(cli) {
        #[cfg(windows)]
        {
            // The CLI resolves and validates the same owner SID the service
            // uses before it opens the lazy transport: a present-but-untrusted
            // owner.sid must fail, not silently fall back to the process token.
            let program_data = std::env::var_os("ProgramData").map(std::path::PathBuf::from);
            let explicit = std::env::var(adpi_service::owner::OWNER_SID_ENV).ok();
            let mut transport =
                match adpi_cli::owner_transport(program_data.as_deref(), explicit.as_deref()) {
                    Ok(transport) => transport,
                    Err(error) => {
                        return adpi_cli::failure(cli.json, "owner_sid", error.to_string());
                    }
                };
            let result = run_with_streams(cli, &mut transport);
            if transport.missing_pipe_on_connect() {
                if let CliCommand::ConfigApply(path) = &cli.command {
                    if let Some(result) = apply_stopped_config(cli, path.as_ref()) {
                        return result;
                    }
                }
            }
            return result;
        }
        #[cfg(not(windows))]
        {
            // JSON stays machine-readable on every platform: scripts parse the
            // error code, not the plain text of one host.
            return adpi_cli::platform_unavailable(cli.json);
        }
    }

    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    run_with_streams(cli, &mut transport)
}

#[cfg(windows)]
fn offline_config_directory(supplied: &std::path::Path) -> Option<std::path::PathBuf> {
    use adpi_win::installer_windows::{
        system_program_data_directory, validate_local_filesystem_path,
    };
    let supplied = std::env::current_dir().ok()?.join(supplied);
    let installed = system_program_data_directory()?.join("AdaptiveDPI");
    validate_local_filesystem_path(&supplied, "config apply path").ok()?;
    validate_local_filesystem_path(&installed, "installed data root").ok()?;
    let installed = std::fs::canonicalize(installed).ok()?;
    (std::fs::canonicalize(supplied).ok()? == installed).then_some(installed)
}

#[cfg(windows)]
fn apply_stopped_config(cli: &Cli, supplied: &std::path::Path) -> Option<RunResult> {
    use adpi_config::{
        schema::validate_local_config_path, FileConfigStore, SystemClock, ACTIVE_FILE_NAME,
        LOCK_FILE_NAME,
    };
    use adpi_win::{
        installer_windows::validate_ancestor_path, service_manager_windows::WindowsScm, Scm,
        ServiceControl, ServiceState,
    };
    use std::sync::Arc;

    let installed = offline_config_directory(supplied)?;
    let scm = WindowsScm::new().ok()?;
    let service = ServiceControl::new(&scm);
    if !matches!(service.status(), Ok(ServiceState::Stopped)) {
        return None;
    }
    if !matches!(scm.is_elevated(), Ok(true)) {
        return Some(adpi_cli::failure(
            cli.json,
            "access_denied",
            "applying configuration while the service is stopped requires elevation",
        ));
    }

    let apply = || -> Result<_, String> {
        validate_ancestor_path(&installed).map_err(|error| error.to_string())?;
        for file in [ACTIVE_FILE_NAME, LOCK_FILE_NAME] {
            validate_local_config_path(&installed.join(file)).map_err(|error| error.to_string())?;
        }
        let store = FileConfigStore::open(&installed, Arc::new(SystemClock::new()))
            .map_err(|error| error.to_string())?;
        store.reload_from_sources_checked(
            |candidate| {
                adpi_win::build_runtime_policy(candidate).map_err(|error| error.to_string())?;
                if matches!(service.status(), Ok(ServiceState::Stopped)) {
                    Ok(())
                } else {
                    Err("the service is no longer confirmed stopped".to_owned())
                }
            },
            |error| error.to_string(),
        )
    };
    let report = match apply() {
        Ok(report) => report,
        Err(error) => return Some(adpi_cli::failure(cli.json, "config_apply_failed", error)),
    };
    let old_version = report.old_version.get();
    let new_version = report.new_version.get();
    let mut result = if cli.json {
        RunResult::ok(
            CliExitCode::Ok,
            serde_json::json!({
                "scope": "offline",
                "pipeline_attached": false,
                "old_version": old_version,
                "new_version": new_version,
                "store_version": new_version,
                "warnings": report.warnings,
                "applied": false,
            })
            .to_string(),
        )
    } else {
        RunResult::ok(
            CliExitCode::Ok,
            format!("Configuration staged for service start (version {old_version} -> {new_version}).\n"),
        )
    };
    if !cli.json {
        for warning in report.warnings {
            use std::fmt::Write as _;
            let _ = writeln!(result.stderr, "{}: {}", warning.code, warning.message);
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::requires_ipc;
    use adpi_cli::parse;

    #[cfg(windows)]
    #[test]
    fn offline_config_rejects_spoofed_program_data() {
        const CHILD: &str = "ADPI_TEST_SPOOFED_PROGRAM_DATA";
        if std::env::var_os(CHILD).is_some() {
            let spoofed = std::path::PathBuf::from(std::env::var_os("ProgramData").unwrap())
                .join("AdaptiveDPI");
            assert!(spoofed.is_dir());
            assert_ne!(
                adpi_win::installer_windows::system_program_data_directory()
                    .expect("Windows resolves the shared ProgramData folder")
                    .join("AdaptiveDPI"),
                spoofed
            );
            assert!(super::offline_config_directory(&spoofed).is_none());
            return;
        }

        let fake_program_data =
            std::env::temp_dir().join(format!("adpi-program-data-{}", std::process::id()));
        std::fs::create_dir(&fake_program_data).unwrap();
        let spoofed = fake_program_data.join("AdaptiveDPI");
        std::fs::create_dir(&spoofed).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::offline_config_rejects_spoofed_program_data",
            ])
            .env(CHILD, "1")
            .env("ProgramData", &fake_program_data)
            .output();
        std::fs::remove_dir(&spoofed).unwrap();
        std::fs::remove_dir(&fake_program_data).unwrap();
        let output = output.unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn remote_commands_require_the_named_pipe() {
        for args in [
            vec!["adpi", "status"],
            vec!["adpi", "doctor"],
            vec!["adpi", "config", "apply", "config"],
            vec!["adpi", "domains", "list"],
            vec!["adpi", "pause"],
            vec!["adpi", "resume"],
            vec!["adpi", "probe", "example.com"],
            vec!["adpi", "calibrate"],
            vec!["adpi", "calibrate", "--service", "youtube", "--apply"],
            vec!["adpi", "calibrate", "--ask-apply"],
            vec!["adpi", "log-tail"],
            vec!["adpi", "shutdown"],
        ] {
            let cli = parse(args).expect("command parses");
            assert!(requires_ipc(&cli), "{:?} must use IPC", cli.command);
        }
    }

    #[test]
    fn local_commands_do_not_require_the_named_pipe() {
        for args in [
            vec!["adpi", "help"],
            vec!["adpi", "config", "validate", "config"],
            vec!["adpi", "install"],
            vec!["adpi", "start"],
            vec!["adpi", "stop"],
            vec!["adpi", "uninstall"],
            vec!["adpi", "doctor", "--local"],
            vec!["adpi", "diagnose", "example.com"],
            vec!["adpi", "diagnose", "--suite"],
            vec!["adpi", "diagnose", "--suite", "--json"],
        ] {
            let cli = parse(args).expect("command parses");
            assert!(!requires_ipc(&cli), "{:?} must stay local", cli.command);
        }
    }
}
