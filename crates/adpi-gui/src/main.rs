//! Binary entry point for the AdaptiveDPI native desktop GUI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use adpi_gui::AdaptiveDpiApp;
use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AdaptiveDPI")
            .with_decorations(false)
            .with_transparent(true)
            .with_resizable(false)
            .with_maximize_button(false)
            .with_inner_size([1040.0, 680.0]),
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
