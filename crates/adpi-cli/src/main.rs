//! CLI entrypoint with a real Windows named-pipe transport.

use std::process::ExitCode;

#[cfg(windows)]
use adpi_cli::{
    parse, render_help, run_service_command, run_with_streams, Cli, CliCommand,
    ExitCode as CliExitCode, RunResult, WindowsServiceRunner,
};
use adpi_ipc::transport::MemoryTransport;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    // Usage errors happen before a Cli exists, so the requested output mode is
    // read here to keep the JSON error contract true for bad arguments too.
    let json_requested = args.iter().any(|arg| arg == "--json");
    let cli = match parse(args) {
        Ok(cli) => cli,
        Err(error) => {
            if json_requested {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "status": "error",
                        "code": "usage",
                        "message": error.to_string(),
                    })
                );
            } else {
                eprintln!("{error}");
            }
            return ExitCode::from(CliExitCode::Usage.code() as u8);
        }
    };

    if matches!(cli.command, adpi_cli::CliCommand::Help) {
        print!("{}", render_help());
        return ExitCode::from(0);
    }

    // Контракт потоков: результат (включая отчёт doctor с любым вердиктом)
    // идёт в stdout, а ошибки, предупреждения и подсказки — в stderr. Каждый поток
    // завершается ровно одним переводом строки.
    let local_doctor = cli.local && matches!(&cli.command, adpi_cli::CliCommand::Doctor);
    let result = run_cli(&cli);

    if !result.stdout.is_empty() {
        print!("{}", result.stdout);
        if !result.stdout.ends_with('\n') {
            println!();
        }
    }
    if !result.stderr.is_empty() {
        eprint!("{}", result.stderr);
        if !result.stderr.ends_with('\n') {
            eprintln!();
        }
    }

    // The hint is plain text: never append it to a JSON error document.
    if !local_doctor
        && !cli.json
        && matches!(&cli.command, adpi_cli::CliCommand::Doctor)
        && !result.stderr.is_empty()
        && !result.stderr.contains("doctor --local")
    {
        eprintln!("hint: run 'adpi doctor --local' for read-only diagnostics without the service");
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
                | CliCommand::Install
                | CliCommand::Start
                | CliCommand::Stop
                | CliCommand::Uninstall
                | CliCommand::Update { .. }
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
            return run_with_streams(cli, &mut transport);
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

#[cfg(test)]
mod tests {
    use super::requires_ipc;
    use adpi_cli::parse;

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
        ] {
            let cli = parse(args).expect("command parses");
            assert!(!requires_ipc(&cli), "{:?} must stay local", cli.command);
        }
    }
}
