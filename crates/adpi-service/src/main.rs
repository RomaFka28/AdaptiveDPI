//! Точка входа Windows-службы AdaptiveDPI.
//!
//! Бинарник обслуживает SCM, named pipe и Event Log и запускает production data
//! path из WinDivert.dll/WinDivert64.sys рядом с собой. Он не устанавливает и не
//! удаляет службы и не открывает сетевых сокетов. Если файлов WinDivert нет, старт
//! службы завершается ошибкой. Запуск из консоли ожидаемо завершается ошибкой:
//! служба создаётся demand start установщиком. Вся Windows-обвязка живёт в
//! `adpi_service::windows`, поэтому порядок старта проверяется тестами
//! библиотеки.

use std::process::ExitCode;

#[cfg(windows)]
fn main() -> ExitCode {
    windows::main()
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("AdaptiveDPI service is a Windows-only binary");
    ExitCode::from(1)
}

#[cfg(windows)]
mod windows {
    use std::process::ExitCode;

    use adpi_win::service::{self, ServiceRunError, SERVICE_NAME};

    pub(super) fn main() -> ExitCode {
        match service::start_dispatcher(SERVICE_NAME, adpi_service::windows::service_body) {
            Ok(()) if adpi_service::windows::service_failed() => ExitCode::from(1),
            Ok(()) => ExitCode::SUCCESS,
            Err(ServiceRunError::NotStartedByScm) => {
                eprintln!(
                    "AdaptiveDPI service binary: start it through the Windows service manager (demand start)."
                );
                ExitCode::from(1)
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(1)
            }
        }
    }
}
