//! CLI entrypoint with a real Windows named-pipe transport.

use std::process::ExitCode;

#[cfg(windows)]
use adpi_cli::PipeTransport;
use adpi_cli::{parse, render_help, run_with_output, Cli, CliCommand, ExitCode as CliExitCode};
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

    let local_doctor = cli.local && matches!(&cli.command, adpi_cli::CliCommand::Doctor);
    let (code, output) = run_cli(&cli);

    if local_doctor {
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

    if !cli.local && matches!(&cli.command, adpi_cli::CliCommand::Doctor) && code != CliExitCode::Ok
    {
        eprintln!("hint: run 'adpi doctor --local' for read-only diagnostics without the service");
    }
    ExitCode::from(code.code() as u8)
}

fn requires_ipc(cli: &Cli) -> bool {
    !cli.local
        && !matches!(
            &cli.command,
            CliCommand::Help
                | CliCommand::ConfigValidate(_)
                | CliCommand::Install
                | CliCommand::Uninstall
                | CliCommand::Update { .. }
        )
}

fn run_cli(cli: &Cli) -> (CliExitCode, String) {
    if requires_ipc(cli) {
        #[cfg(windows)]
        {
            let mut transport = PipeTransport::for_current_user();
            return run_with_output(cli, &mut transport);
        }
        #[cfg(not(windows))]
        {
            return (
                CliExitCode::Runtime,
                "named-pipe IPC is available only on Windows".to_owned(),
            );
        }
    }

    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    run_with_output(cli, &mut transport)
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
            vec!["adpi", "uninstall"],
            vec!["adpi", "doctor", "--local"],
        ] {
            let cli = parse(args).expect("command parses");
            assert!(!requires_ipc(&cli), "{:?} must stay local", cli.command);
        }
    }
}
