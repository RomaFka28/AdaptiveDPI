//! Binary entry point for the AdaptiveDPI native desktop GUI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use adpi_gui::AdaptiveDpiApp;
use eframe::egui;

fn main() -> eframe::Result<()> {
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
            Ok(None) => return Ok(()),
            Err(err) => {
                eprintln!("warning: single-instance guard unavailable: {err}");
                None
            }
        };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("AdaptiveDPI")
        .with_decorations(false)
        .with_transparent(true)
        .with_resizable(true)
        .with_min_inner_size([840.0, 560.0])
        .with_maximize_button(true)
        .with_inner_size([1040.0, 680.0]);
    if let Some(icon) = adpi_gui::icon::load_app_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..eframe::NativeOptions::default()
    };

    eframe::run_native(
        "AdaptiveDPI",
        options,
        Box::new(|cc| {
            adpi_gui::theme::apply_macos_theme(&cc.egui_ctx);
            Ok(Box::new(AdaptiveDpiApp::new_live()))
        }),
    )
}
