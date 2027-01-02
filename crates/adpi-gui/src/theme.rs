//! Aurora Silk visual design system optimized for the Silk CPU software renderer.
//!
//! Uses crisp single-rect translucent cards, 1px specular borders, Segoe UI fonts
//! loaded on demand (`preload_font_glyphs = false`), and 24-unit vector icons.

use egui::epaint::Shape;
use egui::{
    pos2, vec2, Align2, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily,
    FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2,
};

use crate::model::NavTab;

// ---------------------------------------------------------------------------
// Silk color palette
// ---------------------------------------------------------------------------

/// Primary Silk teal accent (healthy / active).
pub const TEAL: Color32 = Color32::from_rgb(77, 220, 207);
/// Bright Silk mint highlight.
pub const MINT: Color32 = Color32::from_rgb(103, 242, 221);

/// Primary crisp light text.
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 249, 255);
/// Muted teal-tinted secondary text.
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(158, 191, 195);

/// Active/running accent (mapped to Silk teal).
pub const ACCENT_GREEN: Color32 = TEAL;
/// Informational/testing accent (mapped to Silk mint).
pub const ACCENT_BLUE: Color32 = MINT;
/// Paused / warning amber accent.
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(255, 195, 96);
/// Offline / error coral-red accent.
pub const ACCENT_RED: Color32 = Color32::from_rgb(255, 114, 128);

/// Premultiplied `Color32` const constructor helper.
const fn rgba_const(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    let af = a as u16;
    let pr = ((r as u16) * af + 127) / 255;
    let pg = ((g as u16) * af + 127) / 255;
    let pb = ((b as u16) * af + 127) / 255;
    Color32::from_rgba_premultiplied(pr as u8, pg as u8, pb as u8, a)
}

/// Translucent Silk card fill (single rect over the live aurora backdrop).
pub const SILK_CARD_FILL: Color32 = rgba_const(6, 14, 19, 152);
/// Slightly deeper fill for nested panels and feedback boxes.
pub const SILK_SUBPANEL_FILL: Color32 = rgba_const(4, 10, 14, 168);
/// Sidebar translucent tint over the aurora backdrop.
pub const SILK_SIDEBAR_FILL: Color32 = rgba_const(1, 5, 7, 68);
/// Subtle 1px inner border.
pub const BORDER_SUBTLE: Color32 = rgba_const(255, 255, 255, 18);
/// Slightly brighter border on hover / active elements.
pub const BORDER_HOVER: Color32 = rgba_const(255, 255, 255, 34);

const CARD_RADIUS: u8 = 12;
const SUBPANEL_RADIUS: u8 = 9;
const BUTTON_RADIUS: u8 = 7;

/// Visual state driving the aurora backdrop color and accent synchronization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackdropMood {
    /// Service running and protecting traffic (teal/mint aurora).
    Active,
    /// Protection manually paused (amber aurora).
    Paused,
    /// Service unavailable or WinDivert failed (coral-red aurora).
    Offline,
}

/// Vector icon variants for compact metric tiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricIcon {
    /// Traffic pipeline status.
    Network,
    /// Voice & game packet protection.
    VoiceGame,
    /// DNS pinning status.
    DnsLock,
    /// Clash Verge integration status.
    ClashLayers,
}

/// Returns the synchronized Silk accent color for the current [`BackdropMood`].
#[must_use]
pub const fn mood_accent(mood: BackdropMood) -> Color32 {
    match mood {
        BackdropMood::Active => TEAL,
        BackdropMood::Paused => ACCENT_AMBER,
        BackdropMood::Offline => ACCENT_RED,
    }
}

/// Returns the numeric aurora tone parameter (`0.0` active, `1.0` paused, `2.0` offline).
#[must_use]
pub const fn mood_tone(mood: BackdropMood) -> f32 {
    match mood {
        BackdropMood::Active => 0.0,
        BackdropMood::Paused => 1.0,
        BackdropMood::Offline => 2.0,
    }
}

/// Stores the active [`BackdropMood`] accent in `ctx` so every button, badge, and highlight
/// across all 5 tabs stays strictly synchronized (teal / orange / red).
pub fn set_active_mood(ctx: &egui::Context, mood: BackdropMood) {
    let accent = mood_accent(mood);
    ctx.data_mut(|d| {
        d.insert_temp(egui::Id::new("silk_active_mood"), mood);
        d.insert_temp(egui::Id::new("silk_active_accent"), accent);
    });
    let mut visuals = ctx.style().visuals.clone();
    visuals.selection.bg_fill =
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 64);
    visuals.selection.stroke = Stroke::new(1.0_f32, accent);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, accent);
    ctx.set_visuals(visuals);
}

/// Returns the active mood accent stored in `ctx` (defaults to [`TEAL`]).
#[must_use]
pub fn active_accent(ctx: &egui::Context) -> Color32 {
    ctx.data(|d| d.get_temp::<Color32>(egui::Id::new("silk_active_accent")))
        .unwrap_or(TEAL)
}

/// Maps a semantic color to the active mood accent when in `Paused` or `Offline` mode so
/// the entire UI reads cohesively (all orange on pause, all red on offline).
#[must_use]
pub fn synced_color(ctx: &egui::Context, color: Color32) -> Color32 {
    let mood = ctx
        .data(|d| d.get_temp::<BackdropMood>(egui::Id::new("silk_active_mood")))
        .unwrap_or(BackdropMood::Active);
    match mood {
        BackdropMood::Active => color,
        BackdropMood::Paused => {
            if color == TEXT_SECONDARY || color == TEXT_PRIMARY || color == ACCENT_RED {
                color
            } else {
                ACCENT_AMBER
            }
        }
        BackdropMood::Offline => {
            if color == TEXT_SECONDARY || color == TEXT_PRIMARY {
                color
            } else {
                ACCENT_RED
            }
        }
    }
}

/// Configures `egui` with the Silk dark visuals and Windows Segoe UI fonts.
///
/// Sets `preload_font_glyphs = false` so the glyph atlas stays compact in software mode.
pub fn apply_silk_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    #[cfg(windows)]
    {
        let windir = std::env::var_os("WINDIR").unwrap_or_default();
        let dir = std::path::PathBuf::from(windir).join("Fonts");
        for (name, file) in [("body", "segoeui.ttf"), ("bold", "seguisb.ttf")] {
            let mut list = fonts.families[&FontFamily::Proportional].clone();
            if let Ok(data) = std::fs::read(dir.join(file)) {
                fonts
                    .font_data
                    .insert(name.into(), FontData::from_owned(data).into());
                list.insert(0, name.into());
            }
            fonts
                .families
                .insert(FontFamily::Name(name.into()), list.clone());
            if name == "body" {
                fonts.families.insert(FontFamily::Proportional, list);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let list = fonts.families[&FontFamily::Proportional].clone();
        fonts
            .families
            .insert(FontFamily::Name("body".into()), list.clone());
        fonts.families.insert(FontFamily::Name("bold".into()), list);
    }
    ctx.options_mut(|o| o.preload_font_glyphs = false);
    ctx.set_fonts(fonts);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.window_fill = Color32::from_rgba_unmultiplied(8, 16, 22, 240);
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(TEAL.r(), TEAL.g(), TEAL.b(), 64);
    visuals.selection.stroke = Stroke::new(1.0_f32, TEAL);
    visuals.widgets.noninteractive.bg_fill = SILK_CARD_FILL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(BUTTON_RADIUS);

    visuals.widgets.inactive.bg_fill = Color32::from_white_alpha(12);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_white_alpha(12);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_white_alpha(24));
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(BUTTON_RADIUS);

    visuals.widgets.hovered.bg_fill = Color32::from_white_alpha(24);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_white_alpha(24);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_HOVER);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(BUTTON_RADIUS);

    visuals.widgets.active.bg_fill = Color32::from_white_alpha(34);
    visuals.widgets.active.weak_bg_fill = Color32::from_white_alpha(34);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, TEAL);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(BUTTON_RADIUS);

    visuals.extreme_bg_color = Color32::from_rgba_unmultiplied(3, 8, 12, 210);
    visuals.window_corner_radius = CornerRadius::same(CARD_RADIUS);
    visuals.menu_corner_radius = CornerRadius::same(SUBPANEL_RADIUS);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = vec2(8.0_f32, 8.0_f32);
    style.spacing.button_padding = vec2(12.0_f32, 6.0_f32);
    ctx.set_style(style);
}

/// Returns the bold font family when registered in `ctx`, falling back to proportional.
#[must_use]
pub fn bold_font(ctx: &egui::Context, size: f32) -> FontId {
    let bold_family = FontFamily::Name("bold".into());
    let has_bold = ctx.fonts(|f| f.families().contains(&bold_family));
    FontId::new(
        size,
        if has_bold {
            bold_family
        } else {
            FontFamily::Proportional
        },
    )
}

/// Renders a translucent Silk card container (`18px` padding).
pub fn glass_card<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    glass_card_with_margin(ui, egui::Margin::same(16), add_contents)
}

/// Renders a compact Silk card container (`16px` horizontal, `12px` vertical).
pub fn glass_card_compact<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    glass_card_with_margin(ui, egui::Margin::symmetric(16, 12), add_contents)
}

/// Renders a Silk card container with an explicit inner margin.
pub fn glass_card_with_margin<R>(
    ui: &mut egui::Ui,
    inner_margin: egui::Margin,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let bg_idx = ui.painter().add(Shape::Noop);
    let inner = egui::Frame::new()
        .fill(Color32::TRANSPARENT)
        .inner_margin(inner_margin)
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            add_contents(ui)
        });
    let rect = inner.response.rect;
    let cr = CornerRadius::same(CARD_RADIUS);
    ui.painter()
        .set(bg_idx, Shape::rect_filled(rect, cr, SILK_CARD_FILL));
    ui.painter().rect_stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        StrokeKind::Inside,
    );
    inner
}

/// Renders a recessed Silk subpanel (for profile rows and feedback boxes).
pub fn glass_subpanel<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let bg_idx = ui.painter().add(Shape::Noop);
    let inner = egui::Frame::new()
        .fill(Color32::TRANSPARENT)
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            add_contents(ui)
        });
    let rect = inner.response.rect;
    let cr = CornerRadius::same(SUBPANEL_RADIUS);
    ui.painter()
        .set(bg_idx, Shape::rect_filled(rect, cr, SILK_SUBPANEL_FILL));
    ui.painter().rect_stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        StrokeKind::Inside,
    );
    inner
}

/// Renders a crisp Silk checkbox with vector checkmark (no tofu Unicode glyphs).
pub fn glass_checkbox(ui: &mut egui::Ui, checked: &mut bool, label: &str) -> egui::Response {
    let text_galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        FontId::proportional(13.0_f32),
        TEXT_PRIMARY,
    );
    let box_size = 16.0_f32;
    let gap = 8.0_f32;
    let desired = vec2(box_size + gap + text_galley.size().x, 22.0_f32);
    let (rect, mut resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.clicked() {
        *checked = !*checked;
        resp.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let box_rect = Rect::from_center_size(
            pos2(rect.left() + box_size * 0.5_f32, rect.center().y),
            vec2(box_size, box_size),
        );
        let cr = CornerRadius::same(4);
        let (fill, stroke) = if *checked {
            let acc = active_accent(ui.ctx());
            (acc, Stroke::new(1.0_f32, acc))
        } else if hovered {
            (
                Color32::from_white_alpha(20),
                Stroke::new(1.0_f32, BORDER_HOVER),
            )
        } else {
            (
                Color32::from_white_alpha(10),
                Stroke::new(1.0_f32, BORDER_SUBTLE),
            )
        };
        ui.painter()
            .rect(box_rect, cr, fill, stroke, StrokeKind::Inside);
        if *checked {
            let p1 = pos2(box_rect.left() + 3.6_f32, box_rect.center().y + 0.3_f32);
            let p2 = pos2(box_rect.left() + 6.6_f32, box_rect.bottom() - 4.0_f32);
            let p3 = pos2(box_rect.right() - 3.4_f32, box_rect.top() + 4.2_f32);
            ui.painter()
                .line_segment([p1, p2], Stroke::new(1.8_f32, Color32::BLACK));
            ui.painter()
                .line_segment([p2, p3], Stroke::new(1.8_f32, Color32::BLACK));
        }
        ui.painter().galley(
            pos2(
                box_rect.right() + gap,
                rect.center().y - text_galley.size().y * 0.5_f32,
            ),
            text_galley,
            TEXT_PRIMARY,
        );
    }
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// Renders a compact tinted Silk status badge with a crisp indicator dot.
pub fn status_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let color = synced_color(ui.ctx(), color);
    let galley =
        ui.painter()
            .layout_no_wrap(text.to_owned(), FontId::proportional(11.5_f32), color);
    let pad_x = 9.0_f32;
    let dot_d = 6.0_f32;
    let gap = 6.0_f32;
    let size = vec2(pad_x * 2.0_f32 + dot_d + gap + galley.size().x, 22.0_f32);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    if ui.is_rect_visible(rect) {
        let cr = CornerRadius::same(11);
        ui.painter().rect(
            rect,
            cr,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26),
            Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 68),
            ),
            StrokeKind::Inside,
        );
        ui.painter().circle_filled(
            pos2(rect.left() + pad_x + dot_d * 0.5_f32, rect.center().y),
            dot_d * 0.5_f32,
            color,
        );
        ui.painter().galley(
            pos2(
                rect.left() + pad_x + dot_d + gap,
                rect.center().y - galley.size().y * 0.5_f32,
            ),
            galley,
            color,
        );
    }
}

/// Renders a crisp primary Silk accent button with dark bold text.
pub fn accent_button(
    ui: &mut egui::Ui,
    enabled: bool,
    text: &str,
    fill: Color32,
    min_size: Vec2,
) -> egui::Response {
    let fill = synced_color(ui.ctx(), fill);
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        bold_font(ui.ctx(), 13.5_f32),
        if enabled {
            Color32::BLACK
        } else {
            TEXT_SECONDARY
        },
    );
    let desired = vec2(
        min_size.x.max(galley.size().x + 28.0_f32),
        min_size.y.max(34.0_f32),
    );
    let (rect, resp) = ui.allocate_exact_size(
        desired,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    if ui.is_rect_visible(rect) {
        let hover = if enabled {
            ui.ctx()
                .animate_bool_with_time(resp.id, resp.hovered() || resp.has_focus(), 0.13)
        } else {
            0.0
        };
        let draw_rect = if enabled && resp.is_pointer_button_down_on() {
            rect.shrink(1.0_f32)
        } else {
            rect
        };
        let bg = if enabled {
            fill.linear_multiply(0.90 + hover * 0.10)
        } else {
            Color32::from_white_alpha(14)
        };
        ui.painter().rect(
            draw_rect,
            CornerRadius::same(BUTTON_RADIUS),
            bg,
            Stroke::new(
                1.0_f32,
                Color32::from_white_alpha(if enabled { 30 } else { 14 }),
            ),
            StrokeKind::Inside,
        );
        let text_color = if enabled {
            Color32::BLACK
        } else {
            TEXT_SECONDARY
        };
        ui.painter().galley(
            pos2(
                draw_rect.center().x - galley.size().x * 0.5_f32,
                draw_rect.center().y - galley.size().y * 0.5_f32,
            ),
            galley,
            text_color,
        );
    }
    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Renders a non-clickable tinted Silk pill for completed states (e.g., patched Clash).
pub fn liquid_completed_pill(
    ui: &mut egui::Ui,
    text: &str,
    color: Color32,
    min_size: Vec2,
) -> egui::Response {
    let color = synced_color(ui.ctx(), color);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), bold_font(ui.ctx(), 13.0_f32), color);
    let desired = vec2(
        min_size.x.max(galley.size().x + 28.0_f32),
        min_size.y.max(32.0_f32),
    );
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().rect(
            rect,
            CornerRadius::same(BUTTON_RADIUS),
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28),
            Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 88),
            ),
            StrokeKind::Inside,
        );
        ui.painter().galley(
            pos2(
                rect.center().x - galley.size().x * 0.5_f32,
                rect.center().y - galley.size().y * 0.5_f32,
            ),
            galley,
            color,
        );
    }
    resp
}

/// Renders a secondary translucent Silk button with an optional minimum size.
pub fn secondary_button_sized(
    ui: &mut egui::Ui,
    enabled: bool,
    text: &str,
    min_size: Vec2,
) -> egui::Response {
    let text_color = if enabled {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };
    let galley =
        ui.painter()
            .layout_no_wrap(text.to_owned(), FontId::proportional(13.0_f32), text_color);
    let desired = vec2(
        min_size.x.max(galley.size().x + 24.0_f32),
        min_size.y.max(32.0_f32),
    );
    let (rect, resp) = ui.allocate_exact_size(
        desired,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    if ui.is_rect_visible(rect) {
        let hover = if enabled {
            ui.ctx()
                .animate_bool_with_time(resp.id, resp.hovered() || resp.has_focus(), 0.13)
        } else {
            0.0
        };
        let draw_rect = if enabled && resp.is_pointer_button_down_on() {
            rect.shrink(1.0_f32)
        } else {
            rect
        };
        let alpha = if enabled {
            (8.0 + hover * 16.0) as u8
        } else {
            5
        };
        ui.painter().rect(
            draw_rect,
            CornerRadius::same(BUTTON_RADIUS),
            Color32::from_white_alpha(alpha),
            Stroke::new(
                1.0_f32,
                Color32::from_white_alpha(if enabled { 26 } else { 12 }),
            ),
            StrokeKind::Inside,
        );
        ui.painter().galley(
            pos2(
                draw_rect.center().x - galley.size().x * 0.5_f32,
                draw_rect.center().y - galley.size().y * 0.5_f32,
            ),
            galley,
            text_color,
        );
    }
    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Renders a secondary translucent Silk button.
pub fn secondary_button(ui: &mut egui::Ui, enabled: bool, text: &str) -> egui::Response {
    secondary_button_sized(ui, enabled, text, vec2(0.0_f32, 32.0_f32))
}

/// Paints the compact Silk shield/pulse emblem centered in `rect`.
pub fn paint_app_emblem(painter: &egui::Painter, rect: Rect, accent: Color32) {
    let center = rect.center();
    let r = rect.width().min(rect.height()) * 0.44_f32;
    painter.circle_filled(
        center,
        r,
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 30),
    );
    painter.circle_stroke(
        center,
        r,
        Stroke::new(
            1.4_f32,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 150),
        ),
    );
    paint_symbol(painter, center, r * 1.15_f32, 0, accent);
}

/// Paints a crisp 24-unit Silk vector navigation icon.
pub fn paint_nav_icon(painter: &egui::Painter, rect: Rect, tab: NavTab, color: Color32) {
    let kind = match tab {
        NavTab::Overview => 5,
        NavTab::ClashVerge => 4,
        NavTab::Calibrate => 6,
        NavTab::Expert => 7,
        NavTab::Settings => 8,
    };
    let size = rect.width().min(rect.height());
    paint_symbol(painter, rect.center(), size, kind, color);
}

/// Paints a compact 24-unit Silk vector icon inside a subtle `34×34` rounded tile.
pub fn paint_metric_icon(painter: &egui::Painter, center: Pos2, icon: MetricIcon, color: Color32) {
    let color = synced_color(painter.ctx(), color);
    let tile = Rect::from_center_size(center, vec2(34.0_f32, 34.0_f32));
    painter.rect(
        tile,
        CornerRadius::same(9),
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 22),
        Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 52),
        ),
        StrokeKind::Inside,
    );
    let kind = match icon {
        MetricIcon::Network => 1,
        MetricIcon::VoiceGame => 2,
        MetricIcon::DnsLock => 3,
        MetricIcon::ClashLayers => 4,
    };
    paint_symbol(painter, center, 18.0_f32, kind, color);
}

/// Paints a crisp right-pointing vector chevron centered at `center`.
pub fn paint_chevron_right(painter: &egui::Painter, center: Pos2, size: f32, color: Color32) {
    let half_w = size * 0.28_f32;
    let half_h = size * 0.50_f32;
    let stroke = Stroke::new((size * 0.14_f32).clamp(1.4_f32, 2.2_f32), color);
    painter.add(Shape::line(
        vec![
            pos2(center.x - half_w, center.y - half_h),
            pos2(center.x + half_w, center.y),
            pos2(center.x - half_w, center.y + half_h),
        ],
        stroke,
    ));
}

/// Paints a crisp 3-bar hamburger menu icon centered at `center`.
pub fn paint_hamburger(painter: &egui::Painter, center: Pos2, color: Color32) {
    let half_w = 8.0_f32;
    let stroke = Stroke::new(1.6_f32, color);
    for dy in [-5.0_f32, 0.0_f32, 5.0_f32] {
        painter.hline(
            (center.x - half_w)..=(center.x + half_w),
            center.y + dy,
            stroke,
        );
    }
}

/// Paints the crisp Silk hero status orb on the Overview tab.
pub fn paint_hero_orb(painter: &egui::Painter, center: Pos2, radius: f32, mood: BackdropMood) {
    let accent = mood_accent(mood);
    painter.circle_filled(
        center,
        radius * 1.25_f32,
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 20),
    );
    painter.circle_filled(
        center,
        radius,
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 34),
    );
    painter.circle_stroke(
        center,
        radius,
        Stroke::new(
            1.6_f32,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 170),
        ),
    );
    paint_symbol(painter, center, radius * 1.05_f32, 0, accent);
}

/// Shared 24-unit viewbox vector icons matching the Aurora Silk prototype.
fn paint_symbol(painter: &egui::Painter, center: Pos2, size: f32, kind: usize, color: Color32) {
    let point = |x: f32, y: f32| center + vec2(x - 12.0_f32, y - 12.0_f32) * (size / 24.0_f32);
    let stroke = Stroke::new((size * 0.072_f32).clamp(1.4_f32, 2.8_f32), color);
    let path = |pts: &[(f32, f32)]| {
        painter.add(Shape::line(
            pts.iter().map(|&(x, y)| point(x, y)).collect(),
            stroke,
        ));
    };
    match kind {
        // Shield emblem
        0 => path(&[
            (12.0, 3.0),
            (19.0, 6.0),
            (18.5, 13.5),
            (12.0, 20.5),
            (5.5, 13.5),
            (5.0, 6.0),
            (12.0, 3.0),
        ]),
        // Pipeline pulse
        1 => path(&[
            (2.0, 12.0),
            (6.0, 12.0),
            (9.0, 5.0),
            (13.0, 19.0),
            (16.0, 12.0),
            (22.0, 12.0),
        ]),
        // Voice/Game waves
        2 => {
            path(&[(3.0, 10.0), (3.0, 14.0)]);
            path(&[(7.0, 6.0), (7.0, 18.0)]);
            path(&[(11.0, 4.0), (11.0, 20.0)]);
            path(&[(15.0, 7.0), (15.0, 17.0)]);
            path(&[(19.0, 10.0), (19.0, 14.0)]);
        }
        // DNS globe
        3 => {
            painter.circle_stroke(center, size * 0.36_f32, stroke);
            path(&[(4.0, 12.0), (20.0, 12.0)]);
            path(&[(12.0, 3.5), (15.0, 12.0), (12.0, 20.5)]);
            path(&[(12.0, 3.5), (9.0, 12.0), (12.0, 20.5)]);
        }
        // Clash Verge stacked routing layers
        4 => {
            path(&[
                (12.0, 4.0),
                (20.0, 8.5),
                (12.0, 13.0),
                (4.0, 8.5),
                (12.0, 4.0),
            ]);
            path(&[(4.0, 13.5), (12.0, 18.0), (20.0, 13.5)]);
            path(&[(6.0, 17.5), (12.0, 21.0), (18.0, 17.5)]);
        }
        // Overview grid
        5 => {
            let s = size * 0.25_f32;
            for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                painter.rect_stroke(
                    Rect::from_center_size(
                        center + vec2(dx * s * 0.85_f32, dy * s * 0.85_f32),
                        vec2(s * 1.15_f32, s * 1.15_f32),
                    ),
                    2.0_f32,
                    stroke,
                    StrokeKind::Inside,
                );
            }
        }
        // Calibrate sliders
        6 => {
            for (y, x) in [(7.0, 9.0), (12.0, 15.0), (17.0, 11.0)] {
                path(&[(4.0, y), (20.0, y)]);
                painter.circle_filled(point(x, y), size * 0.11_f32, color);
            }
        }
        // Expert terminal
        7 => {
            painter.rect_stroke(
                Rect::from_min_max(point(3.5, 5.0), point(20.5, 19.0)),
                2.5_f32,
                stroke,
                StrokeKind::Inside,
            );
            path(&[(7.0, 9.5), (10.5, 12.0), (7.0, 14.5)]);
            path(&[(12.5, 14.5), (17.0, 14.5)]);
        }
        // Settings 8-tooth gear
        _ => {
            painter.circle_stroke(center, size * 0.14_f32, stroke);
            painter.circle_stroke(center, size * 0.27_f32, stroke);
            let r_in = size * 0.27_f32;
            let r_out = size * 0.39_f32;
            let tooth_stroke =
                Stroke::new((stroke.width * 1.15_f32).clamp(1.6_f32, 3.0_f32), color);
            for i in 0..8 {
                let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
                let (s, c) = angle.sin_cos();
                painter.line_segment(
                    [
                        pos2(center.x + c * r_in, center.y + s * r_in),
                        pos2(center.x + c * r_out, center.y + s * r_out),
                    ],
                    tooth_stroke,
                );
            }
        }
    }
}

/// Draws the Silk page header bar (tab title + vertically centered mood status pill).
pub fn render_silk_header(ui: &mut egui::Ui, title: &str, status_pill: Option<(&str, Color32)>) {
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 32.0_f32),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.label(
                egui::RichText::new(title)
                    .font(bold_font(ui.ctx(), 22.0_f32))
                    .color(TEXT_PRIMARY),
            );
            if let Some((text, color)) = status_pill {
                ui.add_space(10.0_f32);
                status_badge(ui, text, color);
            }
            let drag_w = ui.available_width().max(16.0_f32);
            let (_, resp) = ui.allocate_exact_size(vec2(drag_w, 32.0_f32), Sense::click_and_drag());
            if resp.drag_started_by(egui::PointerButton::Primary) {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
        },
    );
}

/// Draws a left-aligned label at exact position (used by compact Silk layouts).
pub fn silk_label(
    painter: &egui::Painter,
    pos: Pos2,
    text: &str,
    size: f32,
    color: Color32,
    bold: bool,
) {
    let font = if bold {
        bold_font(painter.ctx(), size)
    } else {
        FontId::new(size, FontFamily::Proportional)
    };
    painter.text(pos, Align2::LEFT_CENTER, text, font, color);
}

/// Renders a sleek phone-style floating toast pill anchored bottom-center.
///
/// `alpha` is in `0.0..=1.0`, controlling both fade opacity and a subtle vertical slide-up.
pub fn render_toast(ctx: &egui::Context, message: &str, color: Color32, alpha: f32) {
    let a = alpha.clamp(0.0_f32, 1.0_f32);
    if a <= 0.01_f32 {
        return;
    }
    let slide_y = -24.0_f32 - (a * 6.0_f32);
    egui::Area::new(egui::Id::new("silk_toast_area"))
        .anchor(Align2::CENTER_BOTTOM, vec2(0.0_f32, slide_y))
        .order(egui::Order::Foreground)
        .interactable(false)
        .show(ctx, |ui| {
            let fg_text = TEXT_PRIMARY.linear_multiply(a);
            let dot_col = color.linear_multiply(a);
            let galley =
                ui.painter()
                    .layout_no_wrap(message.to_owned(), bold_font(ctx, 13.0_f32), fg_text);
            let pad_x = 16.0_f32;
            let dot_d = 8.0_f32;
            let gap = 9.0_f32;
            let w = (pad_x * 2.0_f32 + dot_d + gap + galley.size().x).max(160.0_f32);
            let h = 38.0_f32;
            let (rect, _) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
            let cr = CornerRadius::same(19);
            let bg = Color32::from_rgba_unmultiplied(10, 18, 24, (238.0_f32 * a) as u8);
            let border = Color32::from_rgba_unmultiplied(
                color.r(),
                color.g(),
                color.b(),
                (165.0_f32 * a) as u8,
            );
            ui.painter().rect(
                rect,
                cr,
                bg,
                Stroke::new(1.2_f32, border),
                StrokeKind::Inside,
            );
            ui.painter().circle_filled(
                pos2(rect.left() + pad_x + dot_d * 0.5_f32, rect.center().y),
                dot_d * 0.5_f32,
                dot_col,
            );
            ui.painter().galley(
                pos2(
                    rect.left() + pad_x + dot_d + gap,
                    rect.center().y - galley.size().y * 0.5_f32,
                ),
                galley,
                fg_text,
            );
        });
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
        let mib = b / MIB;
        if (mib * 10.0).round() / 10.0 >= 1024.0 {
            format!("{:.2} ГБ", b / GIB)
        } else {
            format!("{mib:.1} МБ")
        }
    } else if b >= KIB {
        let kib = (b / KIB).round();
        if kib >= 1024.0 {
            format!("{:.1} МБ", b / MIB)
        } else {
            format!("{kib:.0} КБ")
        }
    } else {
        format!("{bytes} Б")
    }
}
