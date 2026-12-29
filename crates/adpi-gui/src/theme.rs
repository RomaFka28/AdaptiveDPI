//! macOS / Apple HIG inspired dark theme, typography, and card helpers for `egui`.

use std::path::PathBuf;

use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke};

/// Primary window background (`#121418`).
pub const BG_WINDOW: Color32 = Color32::from_rgb(18, 20, 24);
/// Sidebar surface (`#161920`).
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(22, 25, 32);
/// Elevated card surface (`#1C2028`).
pub const BG_CARD: Color32 = Color32::from_rgb(28, 32, 40);
/// Subtle recessed control background (`#232833`).
pub const BG_CONTROL: Color32 = Color32::from_rgb(35, 40, 51);
/// Subtle hover background (`#2A303D`).
pub const BG_CONTROL_HOVER: Color32 = Color32::from_rgb(42, 48, 61);
/// Soft hairline card border (`#2B303B`).
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(43, 48, 59);
/// Primary label text (`#F2F4F8`).
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(242, 244, 248);
/// Secondary muted text (`#8E95A2`).
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(142, 149, 162);

/// Apple Blue accent (`#0A84FF`).
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(10, 132, 255);
/// Apple Green (`#30D158`).
pub const ACCENT_GREEN: Color32 = Color32::from_rgb(48, 209, 88);
/// Apple Amber / Orange (`#FF9F0A`).
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(255, 159, 10);
/// Apple Red (`#FF453A`).
pub const ACCENT_RED: Color32 = Color32::from_rgb(255, 69, 58);

/// Installs the macOS-inspired dark theme and loads Windows `Segoe UI` font when available.
pub fn apply_macos_theme(ctx: &egui::Context) {
    load_system_font(ctx);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.window_margin = egui::Margin::same(16);

    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_WINDOW;
    visuals.panel_fill = BG_WINDOW;
    visuals.extreme_bg_color = BG_SIDEBAR;
    visuals.faint_bg_color = Color32::from_rgb(24, 27, 34);
    visuals.window_corner_radius = CornerRadius::same(14);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.selection.bg_fill = ACCENT_BLUE.linear_multiply(0.32);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.override_text_color = Some(TEXT_PRIMARY);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(10);

    visuals.widgets.inactive.bg_fill = BG_CONTROL;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(52, 58, 70));
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = BG_CONTROL_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(76, 86, 106));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = ACCENT_BLUE.linear_multiply(0.8);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    style.visuals = visuals;
    ctx.set_style(style);
}

fn load_system_font(ctx: &egui::Context) {
    let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
    else {
        return;
    };
    let root_path = PathBuf::from(sys_root);
    if !root_path.is_absolute() {
        return;
    }
    let font_path = root_path.join("Fonts").join("segoeui.ttf");
    if !font_path.is_file() {
        return;
    }
    let Ok(bytes) = std::fs::read(&font_path) else {
        return;
    };
    let mut fonts = FontDefinitions::default();
    fonts
        .font_data
        .insert("segoe_ui".to_owned(), FontData::from_owned(bytes).into());
    if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
        family.insert(0, "segoe_ui".to_owned());
    }
    ctx.set_fonts(fonts);
}

/// Returns a rounded Apple-style card frame with a subtle hairline border.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(egui::Margin::same(16))
}

/// Renders a soft rounded status badge with a colored dot and short text.
pub fn status_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 34);
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 90),
        ))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (rect, _) = ui.allocate_exact_size(egui::vec2(7.0, 7.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 3.5, color);
                ui.label(egui::RichText::new(text).color(color).size(12.0).strong());
            });
        });
}

/// Renders a prominent Apple-style accent button.
pub fn accent_button(
    ui: &mut egui::Ui,
    enabled: bool,
    text: &str,
    fill: Color32,
    min_size: egui::Vec2,
) -> egui::Response {
    let btn = egui::Button::new(
        egui::RichText::new(text)
            .color(if enabled {
                Color32::WHITE
            } else {
                TEXT_SECONDARY
            })
            .size(14.0)
            .strong(),
    )
    .fill(if enabled { fill } else { BG_CONTROL })
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(10))
    .min_size(min_size);
    ui.add_enabled(enabled, btn)
}

/// Renders a calm secondary rounded button.
pub fn secondary_button(ui: &mut egui::Ui, enabled: bool, text: &str) -> egui::Response {
    let btn = egui::Button::new(egui::RichText::new(text).size(13.0))
        .fill(BG_CONTROL)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(56, 62, 76)))
        .corner_radius(CornerRadius::same(9))
        .min_size(egui::vec2(0.0, 32.0));
    ui.add_enabled(enabled, btn)
}

/// Formats a byte count into a human-readable Russian string (`14.5 МБ`, `320 КБ`, `850 Б`).
#[must_use]
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} ГБ", b / GIB)
    } else if b >= MIB {
        format!("{:.1} МБ", b / MIB)
    } else if b >= KIB {
        format!("{:.0} КБ", b / KIB)
    } else {
        format!("{bytes} Б")
    }
}
