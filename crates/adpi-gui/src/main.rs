//! Binary entry point for the AdaptiveDPI native desktop GUI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use adpi_gui::AdaptiveDpiApp;
use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AdaptiveDPI")
            .with_inner_size([760.0, 560.0])
            .with_min_inner_size([520.0, 420.0]),
        ..eframe::NativeOptions::default()
    };

    eframe::run_native(
        "AdaptiveDPI",
        options,
        Box::new(|_cc| Ok(Box::new(AdaptiveDpiApp::new_live()))),
    )
}
