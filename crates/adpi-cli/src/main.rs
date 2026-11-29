//! Минимальный CLI entrypoint; Windows named pipe transport подключается в Task 11.

use std::process::ExitCode;

use adpi_cli::{parse, render_help, CliCommand, CliError, ExitCode as CliExitCode};

fn main() -> ExitCode {
    let cli = match parse(std::env::args()) {
        Ok(cli) => cli,
        Err(CliError::Help) => {
            print!("{}", render_help());
            return ExitCode::from(0);
        }
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(CliExitCode::Usage.code() as u8);
        }
    };

    match cli.command {
        CliCommand::Help => {
            print!("{}", render_help());
            ExitCode::from(0)
        }
        CliCommand::Install | CliCommand::Uninstall => {
            eprintln!("install/uninstall execution is not available in the pure CLI build");
            ExitCode::from(CliExitCode::Usage.code() as u8)
        }
        _ => {
            eprintln!("named pipe transport is not available in the pure CLI build");
            ExitCode::from(CliExitCode::Runtime.code() as u8)
        }
    }
}
