//! Минимальный CLI entrypoint; Windows named pipe transport подключается в Task 11.

use std::process::ExitCode;

use adpi_cli::{parse, render_help, run_with_output, ExitCode as CliExitCode};
use adpi_ipc::transport::MemoryTransport;

fn main() -> ExitCode {
    let cli = match parse(std::env::args()) {
        Ok(cli) => cli,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(CliExitCode::Usage.code() as u8);
        }
    };

    if matches!(cli.command, adpi_cli::CliCommand::Help) {
        print!("{}", render_help());
        return ExitCode::from(0);
    }

    let doctor = matches!(&cli.command, adpi_cli::CliCommand::Doctor);
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let (code, output) = run_with_output(&cli, &mut transport);
    let report_output = doctor && adpi_cli::doctor::is_report_output(&output, cli.json);

    if report_output {
        // Отчёт doctor — это результат, а не ошибка: он уходит в stdout при
        // любом вердикте. Transport/usage-ошибки остаются в stderr ниже.
        print!("{output}");
        if !output.ends_with('\n') {
            println!();
        }
    } else if code == CliExitCode::Ok {
        println!("{output}");
    } else {
        eprintln!("{output}");
    }

    if doctor && !report_output && code != CliExitCode::Ok {
        eprintln!("hint: run 'adpi doctor --local' for read-only diagnostics without the service");
    }
    ExitCode::from(code.code() as u8)
}
