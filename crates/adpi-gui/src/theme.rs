//! macOS Tahoe (macOS 26) Liquid Glass theme, geometry, vector icons, and window chrome.

use std::f32::consts::{FRAC_PI_2, PI};
use std::path::PathBuf;

use eframe::egui::epaint::{RectShape, Vertex};
use eframe::egui::{
    self, pos2, vec2, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily,
    Mesh, Pos2, Rect, Sense, Shape, Stroke, StrokeKind, Vec2, ViewportCommand,
};

use crate::model::NavTab;

/// Deep obsidian-indigo top backdrop color (`#080C18`).
pub const BG_BACKDROP_TOP: Color32 = Color32::from_rgb(8, 12, 24);
/// Deep sapphire bottom backdrop color (`#0D1528`).
pub const BG_BACKDROP_BOTTOM: Color32 = Color32::from_rgb(13, 21, 40);
/// Legacy window background alias kept for compatibility.
pub const BG_WINDOW: Color32 = BG_BACKDROP_TOP;
const fn rgba_const(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    let a16 = a as u16;
    Color32::from_rgba_premultiplied(
        ((r as u16 * a16 + 127) / 255) as u8,
        ((g as u16 * a16 + 127) / 255) as u8,
        ((b as u16 * a16 + 127) / 255) as u8,
        a,
    )
}

/// Frosted glass sidebar top gradient fill.
pub const GLASS_SIDEBAR_TOP: Color32 = rgba_const(26, 35, 56, 178);
/// Frosted glass sidebar bottom gradient fill.
pub const GLASS_SIDEBAR_BOTTOM: Color32 = rgba_const(16, 22, 38, 196);
/// Frosted glass card top gradient fill.
pub const GLASS_CARD_TOP: Color32 = rgba_const(34, 45, 70, 148);
/// Frosted glass card bottom gradient fill.
pub const GLASS_CARD_BOTTOM: Color32 = rgba_const(18, 24, 40, 168);
/// Recessed inner glass panel fill.
pub const GLASS_SUBPANEL_FILL: Color32 = rgba_const(10, 15, 28, 130);
/// Soft hairline glass rim border.
pub const BORDER_SUBTLE: Color32 = rgba_const(255, 255, 255, 36);
/// Hovered glass rim border.
pub const BORDER_HOVER: Color32 = rgba_const(255, 255, 255, 64);
/// Bright top specular bevel highlight.
pub const SPECULAR_TOP: Color32 = rgba_const(255, 255, 255, 96);
/// Brighter hovered top specular bevel highlight.
pub const SPECULAR_TOP_HOVER: Color32 = rgba_const(255, 255, 255, 135);
/// Subtle bottom refraction tint.
pub const SPECULAR_BOTTOM: Color32 = rgba_const(130, 195, 255, 26);

/// Primary label text (`#F5F7FC`).
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(245, 247, 252);
/// Secondary muted text (`#A6B2C8`).
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(166, 178, 200);

/// Apple Blue accent (`#0A84FF`).
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(10, 132, 255);
/// Lighter Apple Blue top stop (`#369EFF`).
pub const ACCENT_BLUE_TOP: Color32 = Color32::from_rgb(54, 158, 255);
/// Apple Cyan accent (`#5AC8FA`).
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(90, 200, 250);
/// Apple Green (`#30D158`).
pub const ACCENT_GREEN: Color32 = Color32::from_rgb(48, 209, 88);
/// Lighter Apple Green top stop (`#48E570`).
pub const ACCENT_GREEN_TOP: Color32 = Color32::from_rgb(72, 229, 112);
/// Apple Amber / Orange (`#FF9F0A`).
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(255, 159, 10);
/// Apple Red (`#FF453A`).
pub const ACCENT_RED: Color32 = Color32::from_rgb(255, 69, 58);
/// Apple Indigo (`#5E5CE6`).
pub const ACCENT_INDIGO: Color32 = Color32::from_rgb(94, 92, 230);

/// macOS traffic light red (Close).
pub const TRAFFIC_RED: Color32 = Color32::from_rgb(255, 95, 87);
/// macOS traffic light yellow (Minimize).
pub const TRAFFIC_YELLOW: Color32 = Color32::from_rgb(254, 188, 46);
/// macOS traffic light green (Maximize / Restore).
pub const TRAFFIC_GREEN: Color32 = Color32::from_rgb(40, 200, 64);

const MAX_FONT_BYTES: u64 = 16 * 1024 * 1024;
const CARD_RADIUS: f32 = 16.0_f32;
const SIDEBAR_RADIUS: f32 = 16.0_f32;
const SUBPANEL_RADIUS: f32 = 12.0_f32;

/// Ambient aurora backdrop mood reflecting overall protection status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackdropMood {
    /// Protection is attached and healthy.
    Active,
    /// Protection is paused in direct passthrough mode.
    Paused,
    /// Service is unavailable or reported a fatal error.
    Offline,
}

/// Vector icon type displayed inside Overview metric cards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricIcon {
    /// Network pipeline shield/nodes icon.
    Network,
    /// Voice and game waveform/controller icon.
    VoiceGame,
    /// DNS lock icon.
    DnsLock,
    /// Clash Verge stacked routing layers icon.
    ClashLayers,
}

/// Returns the ambient accent color corresponding to a backdrop mood.
#[must_use]
pub fn mood_accent(mood: BackdropMood) -> Color32 {
    match mood {
        BackdropMood::Active => Color32::from_rgb(40, 212, 168),
        BackdropMood::Paused => ACCENT_AMBER,
        BackdropMood::Offline => ACCENT_RED,
    }
}

/// Installs the Liquid Glass dark visuals and loads Windows `Segoe UI Variable` / `Segoe UI`.
pub fn apply_macos_theme(ctx: &egui::Context) {
    load_system_font(ctx);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = vec2(10.0_f32, 8.0_f32);
    style.spacing.button_padding = vec2(14.0_f32, 7.0_f32);
    style.spacing.window_margin = egui::Margin::same(14);
    style.spacing.combo_height = 220.0_f32;

    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = Color32::from_rgba_unmultiplied(16, 22, 38, 232);
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.extreme_bg_color = Color32::from_rgba_unmultiplied(10, 14, 24, 180);
    visuals.faint_bg_color = Color32::from_rgba_unmultiplied(255, 255, 255, 10);
    visuals.window_corner_radius = CornerRadius::same(14);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.selection.bg_fill =
        Color32::from_rgba_unmultiplied(ACCENT_BLUE.r(), ACCENT_BLUE.g(), ACCENT_BLUE.b(), 84);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_CYAN);
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: [0, 10],
        blur: 24,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, 120),
    };

    visuals.widgets.noninteractive.bg_fill = Color32::from_rgba_unmultiplied(28, 36, 56, 150);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(10);

    visuals.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 18);
    visuals.widgets.inactive.bg_stroke =
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 42));
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(10);

    visuals.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 34);
    visuals.widgets.hovered.bg_stroke =
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 78));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(10);

    visuals.widgets.active.bg_fill =
        Color32::from_rgba_unmultiplied(ACCENT_BLUE.r(), ACCENT_BLUE.g(), ACCENT_BLUE.b(), 196);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_CYAN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(10);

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
    let fonts_dir = root_path.join("Fonts");
    let candidates = [
        fonts_dir.join("SegUIVar.ttf"),
        fonts_dir.join("segoeui.ttf"),
    ];
    let Some(bytes) = candidates.into_iter().find_map(read_safe_font_file) else {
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

fn read_safe_font_file(path: PathBuf) -> Option<Vec<u8>> {
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() || meta.len() > MAX_FONT_BYTES {
        return None;
    }
    std::fs::read(path).ok()
}

/// Linearly interpolates between two premultiplied `Color32` values.
fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0_f32, 1.0_f32);
    let mix = |x: u8, y: u8| -> u8 {
        let xf = f32::from(x);
        let yf = f32::from(y);
        (xf + (yf - xf) * t).round().clamp(0.0_f32, 255.0_f32) as u8
    };
    Color32::from_rgba_premultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    let [r, g, b, _] = color.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, alpha)
}

/// Emits smooth clockwise perimeter points for a rounded rectangle.
#[must_use]
pub fn rounded_rect_perimeter_points(
    rect: Rect,
    radius: f32,
    segments_per_corner: usize,
) -> Vec<Pos2> {
    if !rect.is_positive() {
        return Vec::new();
    }
    let r = radius.clamp(0.0_f32, rect.width().min(rect.height()) * 0.5_f32);
    let segs = segments_per_corner.max(1);
    let mut pts = Vec::with_capacity((segs + 1) * 4);

    if r <= 0.01_f32 {
        pts.push(rect.left_top());
        pts.push(rect.right_top());
        pts.push(rect.right_bottom());
        pts.push(rect.left_bottom());
        return pts;
    }

    let corners = [
        (pos2(rect.right() - r, rect.top() + r), -FRAC_PI_2),
        (pos2(rect.right() - r, rect.bottom() - r), 0.0_f32),
        (pos2(rect.left() + r, rect.bottom() - r), FRAC_PI_2),
        (pos2(rect.left() + r, rect.top() + r), PI),
    ];

    for (center, start_angle) in corners {
        for i in 0..=segs {
            let angle = start_angle + FRAC_PI_2 * (i as f32 / segs as f32);
            pts.push(pos2(center.x + r * angle.cos(), center.y + r * angle.sin()));
        }
    }
    pts
}

fn rounded_rect_gradient_shape(
    rect: Rect,
    radius: f32,
    top: Color32,
    bottom: Color32,
    segments: usize,
) -> Shape {
    let pts = rounded_rect_perimeter_points(rect, radius, segments);
    if pts.len() < 3 {
        return Shape::Noop;
    }
    let height = rect.height().max(1.0_f32);
    let center = rect.center();
    let center_t = ((center.y - rect.top()) / height).clamp(0.0_f32, 1.0_f32);
    let mut mesh = Mesh::default();
    mesh.vertices.push(Vertex {
        pos: center,
        uv: egui::epaint::WHITE_UV,
        color: lerp_color(top, bottom, center_t),
    });
    for p in &pts {
        let t = ((p.y - rect.top()) / height).clamp(0.0_f32, 1.0_f32);
        mesh.vertices.push(Vertex {
            pos: *p,
            uv: egui::epaint::WHITE_UV,
            color: lerp_color(top, bottom, t),
        });
    }
    let count = pts.len() as u32;
    for i in 0..count {
        let next = (i + 1) % count;
        mesh.indices.push(0);
        mesh.indices.push(1 + i);
        mesh.indices.push(1 + next);
    }
    Shape::mesh(mesh)
}

fn rounded_top_sheen_shape(
    rect: Rect,
    radius: f32,
    height_frac: f32,
    top: Color32,
    bottom: Color32,
    segments: usize,
) -> Shape {
    if !rect.is_positive() {
        return Shape::Noop;
    }
    let r = radius.clamp(0.0_f32, rect.width().min(rect.height()) * 0.5_f32);
    let sheen_h = (rect.height() * height_frac.clamp(0.05_f32, 1.0_f32))
        .max(r + 1.0_f32)
        .min(rect.height());
    let sheen_bottom = rect.top() + sheen_h;
    let segs = segments.max(1);
    let mut pts = Vec::with_capacity((segs + 1) * 2 + 2);
    // Bottom-right -> bottom-left -> top-left arc -> top-right arc (clockwise).
    pts.push(pos2(rect.right(), sheen_bottom));
    pts.push(pos2(rect.left(), sheen_bottom));
    if r <= 0.01_f32 {
        pts.push(rect.left_top());
        pts.push(rect.right_top());
    } else {
        let tl_center = pos2(rect.left() + r, rect.top() + r);
        for i in 0..=segs {
            let angle = PI + FRAC_PI_2 * (i as f32 / segs as f32);
            pts.push(pos2(
                tl_center.x + r * angle.cos(),
                tl_center.y + r * angle.sin(),
            ));
        }
        let tr_center = pos2(rect.right() - r, rect.top() + r);
        for i in 0..=segs {
            let angle = -FRAC_PI_2 + FRAC_PI_2 * (i as f32 / segs as f32);
            pts.push(pos2(
                tr_center.x + r * angle.cos(),
                tr_center.y + r * angle.sin(),
            ));
        }
    }
    if pts.len() < 3 {
        return Shape::Noop;
    }
    let center = pos2(rect.center().x, (rect.top() + sheen_bottom) * 0.5_f32);
    let height = (sheen_bottom - rect.top()).max(1.0_f32);
    let center_t = ((center.y - rect.top()) / height).clamp(0.0_f32, 1.0_f32);
    let mut mesh = Mesh::default();
    mesh.vertices.push(Vertex {
        pos: center,
        uv: egui::epaint::WHITE_UV,
        color: lerp_color(top, bottom, center_t),
    });
    for p in &pts {
        let t = ((p.y - rect.top()) / height).clamp(0.0_f32, 1.0_f32);
        mesh.vertices.push(Vertex {
            pos: *p,
            uv: egui::epaint::WHITE_UV,
            color: lerp_color(top, bottom, t),
        });
    }
    let count = pts.len() as u32;
    for i in 0..count {
        let next = (i + 1) % count;
        mesh.indices.push(0);
        mesh.indices.push(1 + i);
        mesh.indices.push(1 + next);
    }
    Shape::mesh(mesh)
}

/// Paints a smooth vertical RGBA gradient inside a rounded rectangle.
pub fn paint_rounded_vertical_gradient(
    painter: &egui::Painter,
    rect: Rect,
    radius: f32,
    top: Color32,
    bottom: Color32,
) {
    painter.add(rounded_rect_gradient_shape(rect, radius, top, bottom, 7));
}

fn smooth_radial_glow_shape(
    center: Pos2,
    max_radius: f32,
    color: Color32,
    peak_alpha: u8,
    segments: usize,
) -> Shape {
    if !max_radius.is_finite() || max_radius <= 1.0_f32 || peak_alpha == 0 {
        return Shape::Noop;
    }
    let segs = segments.max(12);
    let mid_r = max_radius * 0.42_f32;
    let mid_alpha = (f32::from(peak_alpha) * 0.34_f32)
        .round()
        .clamp(0.0_f32, 255.0_f32) as u8;
    let mut mesh = Mesh::default();
    mesh.vertices.reserve(1 + segs * 2);
    mesh.indices.reserve(segs * 9);

    mesh.vertices.push(Vertex {
        pos: center,
        uv: egui::epaint::WHITE_UV,
        color: with_alpha(color, peak_alpha),
    });

    let tau = PI * 2.0_f32;
    for i in 0..segs {
        let angle = tau * (i as f32 / segs as f32);
        let dir = vec2(angle.cos(), angle.sin());
        mesh.vertices.push(Vertex {
            pos: center + dir * mid_r,
            uv: egui::epaint::WHITE_UV,
            color: with_alpha(color, mid_alpha),
        });
    }
    for i in 0..segs {
        let angle = tau * (i as f32 / segs as f32);
        let dir = vec2(angle.cos(), angle.sin());
        mesh.vertices.push(Vertex {
            pos: center + dir * max_radius,
            uv: egui::epaint::WHITE_UV,
            color: with_alpha(color, 0),
        });
    }

    let segs_u32 = segs as u32;
    for i in 0..segs_u32 {
        let next = (i + 1) % segs_u32;
        let inner_a = 1 + i;
        let inner_b = 1 + next;
        let outer_a = 1 + segs_u32 + i;
        let outer_b = 1 + segs_u32 + next;

        mesh.indices.push(0);
        mesh.indices.push(inner_a);
        mesh.indices.push(inner_b);

        mesh.indices.push(inner_a);
        mesh.indices.push(outer_a);
        mesh.indices.push(outer_b);

        mesh.indices.push(inner_a);
        mesh.indices.push(outer_b);
        mesh.indices.push(inner_b);
    }

    Shape::mesh(mesh)
}

/// Paints a smooth GPU-interpolated radial ambient glow orb without concentric rings.
///
/// `rings` is treated as angular mesh segments (minimum 16) for smooth radial interpolation.
pub fn paint_soft_radial_orb(
    painter: &egui::Painter,
    center: Pos2,
    max_radius: f32,
    color: Color32,
    peak_alpha: u8,
    rings: usize,
) {
    painter.add(smooth_radial_glow_shape(
        center,
        max_radius,
        color,
        peak_alpha,
        rings.max(16),
    ));
}

fn clamped_orb_radius(rect: Rect, center: Pos2, desired: f32, margin: f32) -> f32 {
    let dx = (center.x - rect.left()).min(rect.right() - center.x);
    let dy = (center.y - rect.top()).min(rect.bottom() - center.y);
    desired.min((dx.min(dy) - margin).max(0.0_f32))
}

/// Paints the full frameless rounded macOS Tahoe atmospheric glass window backdrop.
pub fn paint_window_backdrop(
    painter: &egui::Painter,
    rect: Rect,
    corner_radius: f32,
    mood: BackdropMood,
) {
    let r_u8 = corner_radius.round().clamp(0.0_f32, 48.0_f32) as u8;
    let cr = CornerRadius::same(r_u8);
    let mut shapes = Vec::with_capacity(48);

    // Base deep obsidian-sapphire vertical gradient.
    shapes.push(rounded_rect_gradient_shape(
        rect,
        corner_radius,
        BG_BACKDROP_TOP,
        BG_BACKDROP_BOTTOM,
        8,
    ));

    // Bounded smooth GPU-interpolated ambient aurora orbs (zero banding, zero corner bleed).
    let margin = (corner_radius * 0.55_f32).max(6.0_f32);
    let orb1_center = pos2(
        rect.left() + rect.width() * 0.24_f32,
        rect.top() + rect.height() * 0.30_f32,
    );
    let orb1_r = clamped_orb_radius(rect, orb1_center, rect.height() * 0.42_f32, margin);
    shapes.push(smooth_radial_glow_shape(
        orb1_center,
        orb1_r,
        ACCENT_INDIGO,
        48,
        28,
    ));

    let orb2_center = pos2(
        rect.left() + rect.width() * 0.72_f32,
        rect.top() + rect.height() * 0.30_f32,
    );
    let orb2_r = clamped_orb_radius(rect, orb2_center, rect.height() * 0.44_f32, margin);
    shapes.push(smooth_radial_glow_shape(
        orb2_center,
        orb2_r,
        mood_accent(mood),
        38,
        28,
    ));

    let orb3_center = pos2(
        rect.left() + rect.width() * 0.68_f32,
        rect.top() + rect.height() * 0.72_f32,
    );
    let orb3_r = clamped_orb_radius(rect, orb3_center, rect.height() * 0.38_f32, margin);
    shapes.push(smooth_radial_glow_shape(
        orb3_center,
        orb3_r,
        ACCENT_BLUE,
        34,
        28,
    ));

    // Crisp outer glass bezel + top specular highlight hairline.
    shapes.push(Shape::Rect(RectShape::stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 42)),
        StrokeKind::Inside,
    )));
    let inset = corner_radius.max(8.0_f32);
    if rect.width() > inset * 2.2_f32 {
        shapes.push(Shape::line_segment(
            [
                pos2(rect.left() + inset, rect.top() + 1.0_f32),
                pos2(rect.right() - inset, rect.top() + 1.0_f32),
            ],
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 76)),
        ));
    }

    painter.add(Shape::Vec(shapes));
}

fn glass_surface_shapes(
    rect: Rect,
    radius: f32,
    top_fill: Color32,
    bottom_fill: Color32,
    pointer_pos: Option<Pos2>,
    with_shadow: bool,
) -> Vec<Shape> {
    let r_u8 = radius.round().clamp(0.0_f32, 32.0_f32) as u8;
    let cr = CornerRadius::same(r_u8);
    let hovered = pointer_pos.is_some_and(|p| rect.contains(p));
    let mut shapes = Vec::with_capacity(14);

    if with_shadow {
        let shadow1 = rect.translate(vec2(0.0_f32, 2.0_f32));
        let shadow2 = rect.translate(vec2(0.0_f32, 6.0_f32));
        shapes.push(Shape::rect_filled(
            shadow2,
            cr,
            Color32::from_rgba_unmultiplied(0, 0, 0, 22),
        ));
        shapes.push(Shape::rect_filled(
            shadow1,
            cr,
            Color32::from_rgba_unmultiplied(0, 0, 0, 34),
        ));
    }

    // Translucent frosted glass vertical gradient.
    shapes.push(rounded_rect_gradient_shape(
        rect,
        radius,
        top_fill,
        bottom_fill,
        6,
    ));

    // Upper specular glass sheen band (exact top corner radius, flat bottom edge).
    shapes.push(rounded_top_sheen_shape(
        rect,
        radius,
        0.44_f32,
        Color32::from_rgba_unmultiplied(255, 255, 255, if hovered { 24 } else { 17 }),
        Color32::from_rgba_unmultiplied(255, 255, 255, 0),
        6,
    ));

    // Cursor-reactive hover sheen bloom strictly inside the card perimeter.
    if let Some(pos) = pointer_pos.filter(|p| rect.contains(*p)) {
        let pad = (radius + 6.0_f32)
            .min(rect.width() * 0.35_f32)
            .min(rect.height() * 0.35_f32);
        let cx = pos.x.clamp(rect.left() + pad, rect.right() - pad);
        let cy = pos.y.clamp(rect.top() + pad, rect.bottom() - pad);
        let center = pos2(cx, cy);
        let max_r = clamped_orb_radius(rect, center, 92.0_f32, 4.0_f32);
        shapes.push(smooth_radial_glow_shape(
            center,
            max_r,
            Color32::from_rgb(190, 225, 255),
            24,
            20,
        ));
    }

    // Perimeter 1px glass edge highlight.
    shapes.push(Shape::Rect(RectShape::stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, if hovered { BORDER_HOVER } else { BORDER_SUBTLE }),
        StrokeKind::Inside,
    )));

    // Crisp top specular bevel and subtle bottom caustic reflection.
    let inset = (radius + 2.0_f32).min(rect.width() * 0.25_f32);
    if rect.width() > inset * 2.2_f32 {
        shapes.push(Shape::line_segment(
            [
                pos2(rect.left() + inset, rect.top() + 1.0_f32),
                pos2(rect.right() - inset, rect.top() + 1.0_f32),
            ],
            Stroke::new(
                1.0_f32,
                if hovered {
                    SPECULAR_TOP_HOVER
                } else {
                    SPECULAR_TOP
                },
            ),
        ));
        shapes.push(Shape::line_segment(
            [
                pos2(rect.left() + inset, rect.bottom() - 1.0_f32),
                pos2(rect.right() - inset, rect.bottom() - 1.0_f32),
            ],
            Stroke::new(1.0_f32, SPECULAR_BOTTOM),
        ));
    }

    shapes
}

/// Paints the floating Liquid Glass sidebar surface at the supplied `ShapeIdx`.
pub fn set_glass_sidebar_backdrop(ui: &egui::Ui, bg_idx: egui::layers::ShapeIdx, rect: Rect) {
    let shapes = glass_surface_shapes(
        rect,
        SIDEBAR_RADIUS,
        GLASS_SIDEBAR_TOP,
        GLASS_SIDEBAR_BOTTOM,
        None,
        true,
    );
    ui.painter().set(bg_idx, Shape::Vec(shapes));
}

/// Renders a translucent macOS Tahoe Liquid Glass card container with specular rims and hover bloom.
pub fn glass_card<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    glass_card_with_margin(ui, egui::Margin::same(18), add_contents)
}

/// Renders a vertically compact Liquid Glass card container (`18px` horizontal, `12px` vertical).
pub fn glass_card_compact<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    glass_card_with_margin(ui, egui::Margin::symmetric(18, 12), add_contents)
}

/// Renders a Liquid Glass card container with an explicit inner margin.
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
    let pointer = if ui.rect_contains_pointer(inner.response.rect) {
        ui.ctx().pointer_hover_pos()
    } else {
        None
    };
    let shapes = glass_surface_shapes(
        inner.response.rect,
        CARD_RADIUS,
        GLASS_CARD_TOP,
        GLASS_CARD_BOTTOM,
        pointer,
        true,
    );
    ui.painter().set(bg_idx, Shape::Vec(shapes));
    inner
}

/// Renders a crisp rounded-square Liquid Glass checkbox without `glow` circle tessellation artifacts.
pub fn glass_checkbox(ui: &mut egui::Ui, checked: &mut bool, label: &str) -> egui::Response {
    let box_size = 18.0_f32;
    let gap = 8.0_f32;
    let font_id = egui::FontId::proportional(13.0_f32);
    let enabled = ui.is_enabled();
    let text_color = if enabled {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };
    let text_max_w = (ui.available_width() - box_size - gap).max(40.0_f32);
    let galley = ui
        .painter()
        .layout(label.to_owned(), font_id, text_color, text_max_w);
    let row_h = box_size.max(galley.size().y + 4.0_f32);
    let desired_w =
        (box_size + gap + galley.size().x + 2.0_f32).min(ui.available_width().max(box_size));
    let (row_rect, mut resp) = ui.allocate_exact_size(vec2(desired_w, row_h), Sense::click());
    if enabled && resp.clicked() {
        *checked = !*checked;
        resp.mark_changed();
    }
    if enabled {
        resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    }

    let box_rect = Rect::from_min_size(
        pos2(row_rect.left(), row_rect.center().y - box_size * 0.5_f32),
        vec2(box_size, box_size),
    );
    let cr = CornerRadius::same(5);
    let (fill, stroke) = if *checked {
        (ACCENT_BLUE, Stroke::new(1.0_f32, ACCENT_CYAN))
    } else if resp.hovered() {
        (
            Color32::from_rgba_unmultiplied(255, 255, 255, 26),
            Stroke::new(1.0_f32, BORDER_HOVER),
        )
    } else {
        (
            Color32::from_rgba_unmultiplied(255, 255, 255, 16),
            Stroke::new(1.0_f32, BORDER_SUBTLE),
        )
    };
    ui.painter().rect_filled(box_rect, cr, fill);
    ui.painter()
        .rect_stroke(box_rect, cr, stroke, StrokeKind::Inside);

    if *checked {
        let p0 = pos2(box_rect.left() + 4.2_f32, box_rect.top() + 9.2_f32);
        let p1 = pos2(box_rect.left() + 7.6_f32, box_rect.top() + 12.8_f32);
        let p2 = pos2(box_rect.left() + 13.8_f32, box_rect.top() + 5.6_f32);
        let check_stroke = Stroke::new(2.0_f32, Color32::WHITE);
        ui.painter().line_segment([p0, p1], check_stroke);
        ui.painter().line_segment([p1, p2], check_stroke);
    }

    let text_pos = pos2(
        box_rect.right() + gap,
        row_rect.center().y - galley.size().y * 0.5_f32,
    );
    ui.painter().galley(text_pos, galley, text_color);
    resp
}

/// Renders a recessed translucent inner glass subpanel (for profile rows and feedback boxes).
pub fn glass_subpanel<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let bg_idx = ui.painter().add(Shape::Noop);
    let inner = egui::Frame::new()
        .fill(Color32::TRANSPARENT)
        .inner_margin(egui::Margin::symmetric(14, 11))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            add_contents(ui)
        });
    let rect = inner.response.rect;
    let cr = CornerRadius::same(SUBPANEL_RADIUS as u8);
    let mut shapes = Vec::with_capacity(4);
    shapes.push(Shape::rect_filled(rect, cr, GLASS_SUBPANEL_FILL));
    shapes.push(Shape::Rect(RectShape::stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 26)),
        StrokeKind::Inside,
    )));
    let inset = 12.0_f32.min(rect.width() * 0.2_f32);
    if rect.width() > inset * 2.2_f32 {
        shapes.push(Shape::line_segment(
            [
                pos2(rect.left() + inset, rect.top() + 1.0_f32),
                pos2(rect.right() - inset, rect.top() + 1.0_f32),
            ],
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 42)),
        ));
    }
    ui.painter().set(bg_idx, Shape::Vec(shapes));
    inner
}

/// Legacy card frame helper kept for callers outside this crate.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(GLASS_CARD_BOTTOM)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(CARD_RADIUS as u8))
        .inner_margin(egui::Margin::same(18))
}

/// Renders a luminous frosted glass status badge pill with a glowing dot on the left.
///
/// Paints directly using `allocate_exact_size` so dot/text order and pill width stay
/// invariant inside both left-to-right and right-to-left containers.
pub fn status_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = with_alpha(color, 36);
    let border = with_alpha(color, 118);
    let text_color = lerp_color(color, Color32::WHITE, 0.35_f32);
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        egui::FontId::proportional(12.0_f32),
        text_color,
    );
    let pad_x = 11.0_f32;
    let dot_slot = 8.0_f32;
    let gap = 6.0_f32;
    let desired = vec2(
        pad_x * 2.0_f32 + dot_slot + gap + galley.size().x,
        (galley.size().y + 10.0_f32).max(24.0_f32),
    );
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    if ui.is_rect_visible(rect) {
        let cr = CornerRadius::same(99);
        ui.painter().rect_filled(rect, cr, bg);
        ui.painter()
            .rect_stroke(rect, cr, Stroke::new(1.0_f32, border), StrokeKind::Inside);
        let dot_center = pos2(rect.left() + pad_x + dot_slot * 0.5_f32, rect.center().y);
        ui.painter()
            .circle_filled(dot_center, 4.5_f32, with_alpha(color, 65));
        ui.painter().circle_filled(dot_center, 2.8_f32, color);
        let text_pos = pos2(
            dot_center.x + dot_slot * 0.5_f32 + gap,
            rect.center().y - galley.size().y * 0.5_f32,
        );
        ui.painter().galley(text_pos, galley, text_color);
    }
}

fn lighter_top(fill: Color32) -> Color32 {
    if fill == ACCENT_BLUE {
        ACCENT_BLUE_TOP
    } else if fill == ACCENT_GREEN {
        ACCENT_GREEN_TOP
    } else {
        lerp_color(fill, Color32::WHITE, 0.22_f32)
    }
}

/// Renders a glossy gradient Liquid Glass accent button.
pub fn accent_button(
    ui: &mut egui::Ui,
    enabled: bool,
    text: &str,
    fill: Color32,
    min_size: Vec2,
) -> egui::Response {
    let font_id = egui::FontId::proportional(13.5_f32);
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        font_id,
        if enabled {
            Color32::WHITE
        } else {
            TEXT_SECONDARY
        },
    );
    let desired = vec2(
        min_size.x.max(galley.size().x + 32.0_f32),
        min_size.y.max(galley.size().y + 14.0_f32),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    let radius = 11.0_f32;
    let cr = CornerRadius::same(radius as u8);

    if ui.is_rect_visible(rect) {
        let hovered = enabled && response.hovered();
        let active = enabled && response.is_pointer_button_down_on();
        let mut shapes = Vec::with_capacity(7);

        if enabled {
            // Soft outer colored glow halo.
            shapes.push(Shape::rect_filled(
                rect.expand(if hovered { 3.0_f32 } else { 2.0_f32 }),
                CornerRadius::same(13),
                with_alpha(fill, if hovered { 54 } else { 32 }),
            ));
            let base_top = if active {
                lerp_color(fill, Color32::BLACK, 0.08_f32)
            } else if hovered {
                lerp_color(lighter_top(fill), Color32::WHITE, 0.12_f32)
            } else {
                lighter_top(fill)
            };
            let base_bot = if active {
                lerp_color(fill, Color32::BLACK, 0.18_f32)
            } else if hovered {
                lerp_color(fill, Color32::WHITE, 0.06_f32)
            } else {
                lerp_color(fill, Color32::BLACK, 0.10_f32)
            };
            shapes.push(rounded_rect_gradient_shape(
                rect, radius, base_top, base_bot, 6,
            ));
            // Upper glass specular shine (exact top corner radius, no bleed).
            shapes.push(rounded_top_sheen_shape(
                rect,
                radius,
                0.48_f32,
                Color32::from_rgba_unmultiplied(255, 255, 255, if hovered { 56 } else { 40 }),
                Color32::from_rgba_unmultiplied(255, 255, 255, 0),
                5,
            ));
            shapes.push(Shape::Rect(RectShape::stroke(
                rect,
                cr,
                Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(255, 255, 255, if hovered { 140 } else { 96 }),
                ),
                StrokeKind::Inside,
            )));
            shapes.push(Shape::line_segment(
                [
                    pos2(rect.left() + 12.0_f32, rect.top() + 1.0_f32),
                    pos2(rect.right() - 12.0_f32, rect.top() + 1.0_f32),
                ],
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 138)),
            ));
        } else {
            shapes.push(rounded_rect_gradient_shape(
                rect,
                radius,
                Color32::from_rgba_unmultiplied(255, 255, 255, 20),
                Color32::from_rgba_unmultiplied(255, 255, 255, 10),
                6,
            ));
            shapes.push(Shape::Rect(RectShape::stroke(
                rect,
                cr,
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 28)),
                StrokeKind::Inside,
            )));
        }

        ui.painter().add(Shape::Vec(shapes));
        let text_pos = pos2(
            rect.center().x - galley.size().x * 0.5_f32,
            rect.center().y - galley.size().y * 0.5_f32,
        );
        ui.painter().galley(text_pos, galley, Color32::WHITE);
    }

    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

/// Renders a crisp, non-clickable luminous tinted glass pill for completed states (e.g. patched Clash).
pub fn liquid_completed_pill(
    ui: &mut egui::Ui,
    text: &str,
    color: Color32,
    min_size: Vec2,
) -> egui::Response {
    let text_color = lerp_color(color, Color32::WHITE, 0.72_f32);
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        egui::FontId::proportional(13.5_f32),
        text_color,
    );
    let desired = vec2(
        min_size.x.max(galley.size().x + 48.0_f32),
        min_size.y.max(galley.size().y + 14.0_f32),
    );
    let (rect, response) = ui.allocate_exact_size(desired, Sense::hover());
    let radius = 11.0_f32;
    let cr = CornerRadius::same(radius as u8);

    if ui.is_rect_visible(rect) {
        let mut shapes = Vec::with_capacity(8);
        shapes.push(Shape::rect_filled(
            rect.expand(1.5_f32),
            CornerRadius::same(13),
            with_alpha(color, 28),
        ));
        shapes.push(rounded_rect_gradient_shape(
            rect,
            radius,
            with_alpha(color, 52),
            with_alpha(lerp_color(color, Color32::BLACK, 0.35_f32), 64),
            6,
        ));
        shapes.push(rounded_top_sheen_shape(
            rect,
            radius,
            0.45_f32,
            Color32::from_rgba_unmultiplied(255, 255, 255, 26),
            Color32::from_rgba_unmultiplied(255, 255, 255, 0),
            5,
        ));
        shapes.push(Shape::Rect(RectShape::stroke(
            rect,
            cr,
            Stroke::new(
                1.0_f32,
                with_alpha(lerp_color(color, Color32::WHITE, 0.3_f32), 132),
            ),
            StrokeKind::Inside,
        )));
        shapes.push(Shape::line_segment(
            [
                pos2(rect.left() + 12.0_f32, rect.top() + 1.0_f32),
                pos2(rect.right() - 12.0_f32, rect.top() + 1.0_f32),
            ],
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 92)),
        ));

        // Glowing checkmark dot on the left.
        let icon_center = pos2(rect.left() + 18.0_f32, rect.center().y);
        shapes.push(Shape::circle_filled(
            icon_center,
            8.0_f32,
            with_alpha(color, 85),
        ));
        let s = Stroke::new(1.8_f32, text_color);
        shapes.push(Shape::line_segment(
            [
                pos2(icon_center.x - 3.5_f32, icon_center.y + 0.3_f32),
                pos2(icon_center.x - 0.8_f32, icon_center.y + 3.0_f32),
            ],
            s,
        ));
        shapes.push(Shape::line_segment(
            [
                pos2(icon_center.x - 0.8_f32, icon_center.y + 3.0_f32),
                pos2(icon_center.x + 3.8_f32, icon_center.y - 2.6_f32),
            ],
            s,
        ));

        ui.painter().add(Shape::Vec(shapes));
        let text_pos = pos2(
            icon_center.x + 15.0_f32,
            rect.center().y - galley.size().y * 0.5_f32,
        );
        ui.painter().galley(text_pos, galley, text_color);
    }

    response
}

/// Renders a calm frosted Liquid Glass secondary button.
pub fn secondary_button(ui: &mut egui::Ui, enabled: bool, text: &str) -> egui::Response {
    let text_color = if enabled {
        TEXT_PRIMARY
    } else {
        with_alpha(TEXT_SECONDARY, 145)
    };
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        egui::FontId::proportional(13.0_f32),
        text_color,
    );
    let desired = vec2(galley.size().x + 26.0_f32, 34.0_f32);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    let radius = 10.0_f32;
    let cr = CornerRadius::same(radius as u8);

    if ui.is_rect_visible(rect) {
        let hovered = enabled && response.hovered();
        let active = enabled && response.is_pointer_button_down_on();
        let (top_a, bot_a, rim_a) = if !enabled {
            (12, 8, 22)
        } else if active {
            (46, 32, 92)
        } else if hovered {
            (42, 26, 84)
        } else {
            (26, 14, 46)
        };
        let mut shapes = Vec::with_capacity(4);
        shapes.push(rounded_rect_gradient_shape(
            rect,
            radius,
            Color32::from_rgba_unmultiplied(255, 255, 255, top_a),
            Color32::from_rgba_unmultiplied(255, 255, 255, bot_a),
            5,
        ));
        shapes.push(Shape::Rect(RectShape::stroke(
            rect,
            cr,
            Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(255, 255, 255, rim_a),
            ),
            StrokeKind::Inside,
        )));
        if rect.width() > 24.0_f32 {
            shapes.push(Shape::line_segment(
                [
                    pos2(rect.left() + 10.0_f32, rect.top() + 1.0_f32),
                    pos2(rect.right() - 10.0_f32, rect.top() + 1.0_f32),
                ],
                Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(255, 255, 255, if hovered { 92 } else { 54 }),
                ),
            ));
        }
        ui.painter().add(Shape::Vec(shapes));
        let text_pos = pos2(
            rect.center().x - galley.size().x * 0.5_f32,
            rect.center().y - galley.size().y * 0.5_f32,
        );
        ui.painter().galley(text_pos, galley, text_color);
    }

    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

/// Paints the squircle Liquid Glass AdaptiveDPI emblem with a shield chevron.
pub fn paint_app_emblem(painter: &egui::Painter, rect: Rect, accent: Color32) {
    let r = rect.width().min(rect.height()) * 0.28_f32;
    let cr = CornerRadius::same(r.round().clamp(4.0_f32, 16.0_f32) as u8);
    let mut shapes = Vec::with_capacity(6);
    shapes.push(Shape::rect_filled(
        rect.expand(2.0_f32),
        cr,
        with_alpha(accent, 42),
    ));
    shapes.push(rounded_rect_gradient_shape(
        rect,
        r,
        lerp_color(accent, Color32::WHITE, 0.24_f32),
        lerp_color(ACCENT_INDIGO, accent, 0.45_f32),
        5,
    ));
    shapes.push(Shape::Rect(RectShape::stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 118)),
        StrokeKind::Inside,
    )));
    let c = rect.center();
    let s = rect.width().min(rect.height()) * 0.26_f32;
    let shield = vec![
        pos2(c.x, c.y - s * 1.15_f32),
        pos2(c.x + s, c.y - s * 0.65_f32),
        pos2(c.x + s * 0.85_f32, c.y + s * 0.35_f32),
        pos2(c.x, c.y + s * 1.15_f32),
        pos2(c.x - s * 0.85_f32, c.y + s * 0.35_f32),
        pos2(c.x - s, c.y - s * 0.65_f32),
    ];
    shapes.push(Shape::closed_line(
        shield,
        Stroke::new(1.7_f32, Color32::WHITE),
    ));
    shapes.push(Shape::line_segment(
        [
            pos2(c.x - s * 0.36_f32, c.y + s * 0.05_f32),
            pos2(c.x - s * 0.08_f32, c.y + s * 0.35_f32),
        ],
        Stroke::new(1.7_f32, Color32::WHITE),
    ));
    shapes.push(Shape::line_segment(
        [
            pos2(c.x - s * 0.08_f32, c.y + s * 0.35_f32),
            pos2(c.x + s * 0.42_f32, c.y - s * 0.28_f32),
        ],
        Stroke::new(1.7_f32, Color32::WHITE),
    ));
    painter.add(Shape::Vec(shapes));
}

/// Paints a crisp minimalist vector navigation icon for a sidebar tab.
pub fn paint_nav_icon(painter: &egui::Painter, rect: Rect, tab: NavTab, color: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.40_f32;
    let stroke = Stroke::new(1.6_f32, color);

    match tab {
        NavTab::Overview => {
            let pts = vec![
                pos2(c.x, c.y - r),
                pos2(c.x + r * 0.85_f32, c.y - r * 0.55_f32),
                pos2(c.x + r * 0.72_f32, c.y + r * 0.30_f32),
                pos2(c.x, c.y + r),
                pos2(c.x - r * 0.72_f32, c.y + r * 0.30_f32),
                pos2(c.x - r * 0.85_f32, c.y - r * 0.55_f32),
            ];
            painter.add(Shape::closed_line(pts, stroke));
            painter.line_segment(
                [
                    pos2(c.x - r * 0.32_f32, c.y + 0.5_f32),
                    pos2(c.x - r * 0.05_f32, c.y + r * 0.32_f32),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    pos2(c.x - r * 0.05_f32, c.y + r * 0.32_f32),
                    pos2(c.x + r * 0.38_f32, c.y - r * 0.25_f32),
                ],
                stroke,
            );
        }
        NavTab::ClashVerge => {
            let top = vec![
                pos2(c.x, c.y - r * 0.90_f32),
                pos2(c.x + r, c.y - r * 0.25_f32),
                pos2(c.x, c.y + r * 0.35_f32),
                pos2(c.x - r, c.y - r * 0.25_f32),
            ];
            painter.add(Shape::closed_line(top, stroke));
            painter.add(Shape::line(
                vec![
                    pos2(c.x - r, c.y + r * 0.28_f32),
                    pos2(c.x, c.y + r * 0.88_f32),
                    pos2(c.x + r, c.y + r * 0.28_f32),
                ],
                stroke,
            ));
        }
        NavTab::Calibrate => {
            let ys = [c.y - r * 0.65_f32, c.y, c.y + r * 0.65_f32];
            let knobs = [c.x - r * 0.32_f32, c.x + r * 0.38_f32, c.x - r * 0.08_f32];
            for (y, kx) in ys.into_iter().zip(knobs) {
                painter.line_segment([pos2(c.x - r, y), pos2(c.x + r, y)], stroke);
                painter.circle_filled(pos2(kx, y), 2.6_f32, color);
            }
        }
        NavTab::Expert => {
            let wave = vec![
                pos2(c.x - r, c.y + r * 0.15_f32),
                pos2(c.x - r * 0.45_f32, c.y + r * 0.15_f32),
                pos2(c.x - r * 0.18_f32, c.y - r * 0.72_f32),
                pos2(c.x + r * 0.20_f32, c.y + r * 0.72_f32),
                pos2(c.x + r * 0.48_f32, c.y + r * 0.15_f32),
                pos2(c.x + r, c.y + r * 0.15_f32),
            ];
            painter.add(Shape::line(wave, stroke));
        }
        NavTab::Settings => {
            // Minimalist vector gear: outer teeth + inner ring.
            painter.circle_stroke(c, r * 0.42_f32, stroke);
            let outer = r * 0.96_f32;
            let inner = r * 0.68_f32;
            for i in 0..8 {
                let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
                let (sin, cos) = angle.sin_cos();
                painter.line_segment(
                    [
                        pos2(c.x + cos * inner, c.y + sin * inner),
                        pos2(c.x + cos * outer, c.y + sin * outer),
                    ],
                    stroke,
                );
            }
            painter.circle_stroke(c, r * 0.70_f32, stroke);
        }
    }
}

/// Paints a circular frosted glass icon badge for Overview status cards.
pub fn paint_metric_icon(painter: &egui::Painter, center: Pos2, icon: MetricIcon, color: Color32) {
    let badge_r = 16.0_f32;
    painter.circle_filled(center, badge_r, with_alpha(color, 34));
    painter.circle_stroke(center, badge_r, Stroke::new(1.0_f32, with_alpha(color, 92)));
    let s = Stroke::new(1.6_f32, lerp_color(color, Color32::WHITE, 0.25_f32));

    match icon {
        MetricIcon::Network => {
            painter.circle_stroke(center, 7.0_f32, s);
            painter.line_segment(
                [
                    pos2(center.x - 7.0_f32, center.y),
                    pos2(center.x + 7.0_f32, center.y),
                ],
                s,
            );
            painter.line_segment(
                [
                    pos2(center.x, center.y - 7.0_f32),
                    pos2(center.x, center.y + 7.0_f32),
                ],
                s,
            );
        }
        MetricIcon::VoiceGame => {
            let xs = [-6.0_f32, -2.0_f32, 2.0_f32, 6.0_f32];
            let hs = [3.5_f32, 7.0_f32, 5.0_f32, 3.0_f32];
            for (dx, h) in xs.into_iter().zip(hs) {
                painter.line_segment(
                    [
                        pos2(center.x + dx, center.y - h),
                        pos2(center.x + dx, center.y + h),
                    ],
                    Stroke::new(2.0_f32, lerp_color(color, Color32::WHITE, 0.25_f32)),
                );
            }
        }
        MetricIcon::DnsLock => {
            let body =
                Rect::from_center_size(pos2(center.x, center.y + 2.5_f32), vec2(11.0_f32, 8.5_f32));
            painter.rect_stroke(body, CornerRadius::same(2), s, StrokeKind::Inside);
            painter.add(Shape::line(
                vec![
                    pos2(center.x - 3.5_f32, center.y - 1.5_f32),
                    pos2(center.x - 3.5_f32, center.y - 5.5_f32),
                    pos2(center.x, center.y - 7.2_f32),
                    pos2(center.x + 3.5_f32, center.y - 5.5_f32),
                    pos2(center.x + 3.5_f32, center.y - 1.5_f32),
                ],
                s,
            ));
        }
        MetricIcon::ClashLayers => {
            let top = vec![
                pos2(center.x, center.y - 7.0_f32),
                pos2(center.x + 8.0_f32, center.y - 2.0_f32),
                pos2(center.x, center.y + 2.5_f32),
                pos2(center.x - 8.0_f32, center.y - 2.0_f32),
            ];
            painter.add(Shape::closed_line(top, s));
            painter.add(Shape::line(
                vec![
                    pos2(center.x - 8.0_f32, center.y + 2.5_f32),
                    pos2(center.x, center.y + 7.2_f32),
                    pos2(center.x + 8.0_f32, center.y + 2.5_f32),
                ],
                s,
            ));
        }
    }
}

/// Paints the luminous Hero Protection Orb reflecting the active protection mood.
pub fn paint_hero_orb(painter: &egui::Painter, center: Pos2, radius: f32, mood: BackdropMood) {
    let accent = mood_accent(mood);
    let mut shapes = Vec::with_capacity(18);
    shapes.push(smooth_radial_glow_shape(
        center,
        radius * 1.65_f32,
        accent,
        66,
        24,
    ));
    shapes.push(Shape::circle_filled(
        center,
        radius,
        Color32::from_rgba_unmultiplied(16, 24, 40, 210),
    ));
    let orb_rect = Rect::from_center_size(center, vec2(radius * 2.0_f32, radius * 2.0_f32));
    shapes.push(rounded_rect_gradient_shape(
        orb_rect,
        radius,
        with_alpha(lerp_color(accent, Color32::WHITE, 0.14_f32), 62),
        with_alpha(lerp_color(accent, Color32::BLACK, 0.28_f32), 78),
        10,
    ));
    shapes.push(Shape::circle_stroke(
        center,
        radius,
        Stroke::new(
            1.5_f32,
            with_alpha(lerp_color(accent, Color32::WHITE, 0.3_f32), 165),
        ),
    ));

    let glyph = Color32::from_rgb(245, 252, 250);
    let gs = Stroke::new(2.4_f32, glyph);
    match mood {
        BackdropMood::Active => {
            let s = radius * 0.46_f32;
            let shield = vec![
                pos2(center.x, center.y - s),
                pos2(center.x + s * 0.85_f32, center.y - s * 0.55_f32),
                pos2(center.x + s * 0.72_f32, center.y + s * 0.32_f32),
                pos2(center.x, center.y + s),
                pos2(center.x - s * 0.72_f32, center.y + s * 0.32_f32),
                pos2(center.x - s * 0.85_f32, center.y - s * 0.55_f32),
            ];
            shapes.push(Shape::closed_line(shield, Stroke::new(2.0_f32, glyph)));
            shapes.push(Shape::line_segment(
                [
                    pos2(center.x - s * 0.32_f32, center.y + s * 0.04_f32),
                    pos2(center.x - s * 0.05_f32, center.y + s * 0.32_f32),
                ],
                gs,
            ));
            shapes.push(Shape::line_segment(
                [
                    pos2(center.x - s * 0.05_f32, center.y + s * 0.32_f32),
                    pos2(center.x + s * 0.38_f32, center.y - s * 0.24_f32),
                ],
                gs,
            ));
        }
        BackdropMood::Paused => {
            let h = radius * 0.34_f32;
            shapes.push(Shape::line_segment(
                [
                    pos2(center.x - 5.5_f32, center.y - h),
                    pos2(center.x - 5.5_f32, center.y + h),
                ],
                Stroke::new(3.2_f32, glyph),
            ));
            shapes.push(Shape::line_segment(
                [
                    pos2(center.x + 5.5_f32, center.y - h),
                    pos2(center.x + 5.5_f32, center.y + h),
                ],
                Stroke::new(3.2_f32, glyph),
            ));
        }
        BackdropMood::Offline => {
            let h = radius * 0.36_f32;
            shapes.push(Shape::line_segment(
                [
                    pos2(center.x, center.y - h),
                    pos2(center.x, center.y + h * 0.25_f32),
                ],
                Stroke::new(3.0_f32, glyph),
            ));
            shapes.push(Shape::circle_filled(
                pos2(center.x, center.y + h * 0.85_f32),
                2.2_f32,
                glyph,
            ));
        }
    }

    painter.add(Shape::Vec(shapes));
}

/// Renders macOS traffic-light controls for a fixed-size window (Close, Minimize, inactive Maximize).
pub fn render_traffic_lights(ui: &mut egui::Ui) {
    let diameter = 12.0_f32;
    let spacing = 8.0_f32;
    let total_w = diameter * 3.0_f32 + spacing * 2.0_f32;
    let (group_rect, _) = ui.allocate_exact_size(vec2(total_w, diameter + 4.0_f32), Sense::hover());
    let group_hovered = ui
        .ctx()
        .pointer_hover_pos()
        .is_some_and(|p| group_rect.expand(4.0_f32).contains(p));

    let glyph_stroke = Stroke::new(1.3_f32, Color32::from_rgba_unmultiplied(45, 25, 10, 210));
    let active_specs = [(0, TRAFFIC_RED, "Закрыть"), (1, TRAFFIC_YELLOW, "Свернуть")];

    for (idx, color, tooltip) in active_specs {
        let x = group_rect.left() + diameter * 0.5_f32 + idx as f32 * (diameter + spacing);
        let center = pos2(x, group_rect.center().y);
        let hit_rect = Rect::from_center_size(center, vec2(diameter + 4.0_f32, diameter + 4.0_f32));
        let resp = ui.interact(
            hit_rect,
            ui.id().with(("traffic_light", idx)),
            Sense::click(),
        );
        ui.painter()
            .circle_filled(center, diameter * 0.5_f32, color);
        ui.painter().circle_stroke(
            center,
            diameter * 0.5_f32,
            Stroke::new(0.6_f32, Color32::from_rgba_unmultiplied(0, 0, 0, 68)),
        );
        if group_hovered {
            if idx == 0 {
                let s = 2.6_f32;
                ui.painter().line_segment(
                    [
                        pos2(center.x - s, center.y - s),
                        pos2(center.x + s, center.y + s),
                    ],
                    glyph_stroke,
                );
                ui.painter().line_segment(
                    [
                        pos2(center.x + s, center.y - s),
                        pos2(center.x - s, center.y + s),
                    ],
                    glyph_stroke,
                );
            } else {
                ui.painter().line_segment(
                    [
                        pos2(center.x - 3.0_f32, center.y),
                        pos2(center.x + 3.0_f32, center.y),
                    ],
                    glyph_stroke,
                );
            }
        }
        if resp
            .on_hover_cursor(CursorIcon::PointingHand)
            .on_hover_text(tooltip)
            .clicked()
        {
            if idx == 0 {
                ui.ctx().send_viewport_cmd(ViewportCommand::Close);
            } else {
                ui.ctx().send_viewport_cmd(ViewportCommand::Minimized(true));
            }
        }
    }

    // Fixed-size window: render inactive muted green macOS glass dot.
    let gx = group_rect.left() + diameter * 0.5_f32 + 2.0_f32 * (diameter + spacing);
    let gcenter = pos2(gx, group_rect.center().y);
    ui.painter().circle_filled(
        gcenter,
        diameter * 0.5_f32,
        Color32::from_rgba_unmultiplied(255, 255, 255, 28),
    );
    ui.painter().circle_stroke(
        gcenter,
        diameter * 0.5_f32,
        Stroke::new(0.8_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 42)),
    );
}

/// Renders a drag-enabled frameless header strip with title and optional status pill.
pub fn render_titlebar_drag_strip(
    ui: &mut egui::Ui,
    title: &str,
    status_pill: Option<(&str, Color32)>,
) {
    let (rect, response) = ui.allocate_exact_size(
        vec2(ui.available_width(), 38.0_f32),
        Sense::click_and_drag(),
    );
    if response.drag_started_by(egui::PointerButton::Primary) {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    }

    let galley = ui.painter().layout_no_wrap(
        title.to_owned(),
        egui::FontId::proportional(20.0_f32),
        TEXT_PRIMARY,
    );
    let title_pos = pos2(
        rect.left() + 2.0_f32,
        rect.center().y - galley.size().y * 0.5_f32,
    );
    ui.painter().galley(title_pos, galley, TEXT_PRIMARY);

    if let Some((pill_text, color)) = status_pill {
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect)
                .layout(egui::Layout::right_to_left(egui::Align::Center)),
        );
        status_badge(&mut child, pill_text, color);
    }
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
