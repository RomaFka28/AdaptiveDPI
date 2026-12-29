//! Binary entry point for the AdaptiveDPI native desktop GUI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use adpi_gui::AdaptiveDpiApp;
use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AdaptiveDPI")
            .with_inner_size([920.0, 680.0])
            .with_min_inner_size([700.0, 520.0]),
        ..eframe::NativeOptions::default()
    };

    eframe::run_native(
        "AdaptiveDPI",
        options,
        Box::new(|_cc| Ok(Box::new(AdaptiveDpiApp::new_live()))),
    )
}
