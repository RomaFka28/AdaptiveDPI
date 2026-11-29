//! Минимальный CLI entrypoint; Windows named pipe transport подключается в Task 11.

use std::process::ExitCode;

use adpi_cli::{parse, render_help, run_with_output, ExitCode as CliExitCode};
use adpi_ipc::transport::MemoryTransport;
use adpi_win::doctor::SystemProbes;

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

    if cli.local && matches!(cli.command, adpi_cli::CliCommand::Doctor) {
        return run_doctor(cli.json);
    }

    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let (code, output) = run_with_output(&cli, &mut transport);
    if code == CliExitCode::Ok {
        println!("{output}");
    } else {
        eprintln!("{output}");
    }
    ExitCode::from(code.code() as u8)
}

fn run_doctor(json: bool) -> ExitCode {
    let probes = SystemProbes::discover();
    match adpi_cli::doctor::run(&probes, json) {
        Ok((code, report)) => {
            print!("{report}");
            if !report.ends_with('\n') {
                println!();
            }
            ExitCode::from(code.code() as u8)
        }
        Err(error) => {
            eprintln!("doctor report failed: {error}");
            ExitCode::from(CliExitCode::Runtime.code() as u8)
        }
    }
}
