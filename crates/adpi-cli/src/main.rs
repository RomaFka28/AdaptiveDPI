//! Минимальный CLI entrypoint; Windows named pipe transport подключается в Task 11.

use std::process::ExitCode;

use adpi_cli::{parse, render_help, run_with_streams, ExitCode as CliExitCode};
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
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let result = run_with_streams(&cli, &mut transport);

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

    if !local_doctor
        && matches!(&cli.command, adpi_cli::CliCommand::Doctor)
        && !result.stderr.is_empty()
        && !result.stderr.contains("doctor --local")
    {
        eprintln!("hint: run 'adpi doctor --local' for read-only diagnostics without the service");
    }
    ExitCode::from(result.code.code() as u8)
}
