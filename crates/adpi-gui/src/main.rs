//! Binary entry point for the AdaptiveDPI native desktop GUI (Silk CPU renderer).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use adpi_gui::AdaptiveDpiApp;

fn main() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    match adpi_gui::ipc_client::parse_elevated_invocation(&args) {
        Ok(None) => {}
        Ok(Some((action, target))) => {
            std::process::exit(adpi_gui::ipc_client::run_elevated_helper_with_target(
                action, target,
            ));
        }
        Err(_) => std::process::exit(2),
    }

    #[cfg(windows)]
    let _single_instance_guard =
        match adpi_win::SingleInstanceGuard::try_acquire(r"Local\AdaptiveDPI.Gui.SingleInstance") {
            Ok(Some(guard)) => Some(guard),
            Ok(None) => return,
            Err(err) => {
                eprintln!("warning: single-instance guard unavailable: {err}");
                None
            }
        };

    #[cfg(windows)]
    if let Err(err) = adpi_gui::renderer::run(AdaptiveDpiApp::new_live()) {
        eprintln!("AdaptiveDPI GUI error: {err}");
        std::process::exit(1);
    }

    #[cfg(not(windows))]
    {
        let _ = AdaptiveDpiApp::new_live();
        eprintln!("AdaptiveDPI Silk GUI currently targets Windows.");
    }
}
