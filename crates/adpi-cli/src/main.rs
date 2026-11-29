//! Точка входа CLI: разбирает аргументы, выполняет одну команду через
//! настроенный транспорт и раскладывает результат в stdout, а ошибки в stderr.
//!
//! Named pipe транспорт ещё не влит в эту ветку, поэтому бинарь подключает
//! закрытый in-memory транспорт: команды сервиса честно сообщают
//! `IPC transport is closed`, а не делают вид, что опросили службу.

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
