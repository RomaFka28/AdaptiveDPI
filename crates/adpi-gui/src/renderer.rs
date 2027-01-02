//! Silk CPU software renderer (`winit` + `egui-winit` + Win32 GDI + Windows Mica).
//!
//! Renders the entire AdaptiveDPI interface and animated aurora backdrop in software
//! using premultiplied BGRA buffers, caching the static `egui` mesh layer so only
//! changed frames re-rasterize UI primitives. Works identically on NVIDIA, AMD, Intel,
//! virtual machines, RDP, and PCs without hardware acceleration (~32 MiB RAM, 0% GPU).

use egui::epaint::{ClippedPrimitive, Primitive, Vertex};

#[cfg(windows)]
use crate::app::AdaptiveDpiApp;

/// Runs the native Windows Silk CPU desktop window loop.
#[cfg(windows)]
pub fn run(app: AdaptiveDpiApp) -> Result<(), String> {
    win_host::run(app)
}

#[cfg(windows)]
mod win_host {
    use std::time::{Duration, Instant};

    use egui::{Context, ViewportCommand, ViewportId};
    use winit::{
        application::ApplicationHandler,
        dpi::LogicalSize,
        event::WindowEvent,
        event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
        window::{Window, WindowId},
    };

    use super::Canvas;
    use crate::app::AdaptiveDpiApp;
    use crate::{icon, theme};

    pub(super) fn run(app: AdaptiveDpiApp) -> Result<(), String> {
        let events = EventLoop::new().map_err(|e| format!("event loop init failed: {e}"))?;
        let mut handler = AppHandler {
            app: Some(app),
            view: None,
            error: None,
        };
        events
            .run_app(&mut handler)
            .map_err(|e| format!("event loop run failed: {e}"))?;
        if let Some(err) = handler.error {
            return Err(format!("window creation failed: {err}"));
        }
        Ok(())
    }

    struct AppHandler {
        app: Option<AdaptiveDpiApp>,
        view: Option<View>,
        error: Option<winit::error::OsError>,
    }

    struct View {
        window: Window,
        ctx: Context,
        state: egui_winit::State,
        app: AdaptiveDpiApp,
        canvas: Canvas,
        next: Option<Instant>,
        retrying: bool,
    }

    impl ApplicationHandler for AppHandler {
        fn resumed(&mut self, events: &ActiveEventLoop) {
            if self.view.is_some() {
                return;
            }
            let Some(app) = self.app.take() else {
                return;
            };
            let window_icon = icon::load_app_icon()
                .and_then(|i| winit::window::Icon::from_rgba(i.rgba, i.width, i.height).ok());
            let attrs = Window::default_attributes()
                .with_title("AdaptiveDPI")
                .with_window_icon(window_icon)
                .with_decorations(true)
                .with_resizable(true)
                .with_inner_size(LogicalSize::new(1080.0_f64, 688.0_f64))
                .with_min_inner_size(LogicalSize::new(820.0_f64, 580.0_f64))
                .with_visible(false);
            let window = match events.create_window(attrs) {
                Ok(w) => w,
                Err(e) => {
                    self.error = Some(e);
                    events.exit();
                    return;
                }
            };
            let _mica = mica(&window);
            let ctx = Context::default();
            theme::apply_silk_theme(&ctx);
            let state = egui_winit::State::new(
                ctx.clone(),
                ViewportId::ROOT,
                &window,
                Some(window.scale_factor() as f32),
                window.theme(),
                Some(2048),
            );
            window.set_visible(true);
            window.request_redraw();
            self.view = Some(View {
                window,
                ctx,
                state,
                app,
                canvas: Canvas::default(),
                next: None,
                retrying: false,
            });
        }

        fn window_event(&mut self, events: &ActiveEventLoop, _: WindowId, event: WindowEvent) {
            let Some(v) = &mut self.view else { return };
            match event {
                WindowEvent::CloseRequested | WindowEvent::Destroyed => events.exit(),
                WindowEvent::RedrawRequested => {
                    if v.redraw() {
                        events.exit();
                    }
                }
                _ => {
                    if v.state.on_window_event(&v.window, &event).repaint {
                        v.window.request_redraw();
                    }
                }
            }
        }

        fn about_to_wait(&mut self, events: &ActiveEventLoop) {
            let Some(v) = &mut self.view else { return };
            if let Some(next) = v.next {
                if next <= Instant::now() {
                    v.next = None;
                    v.window.request_redraw();
                    events.set_control_flow(ControlFlow::Wait);
                } else {
                    events.set_control_flow(ControlFlow::WaitUntil(next));
                }
            } else {
                events.set_control_flow(ControlFlow::Wait);
            }
        }
    }

    impl View {
        fn redraw(&mut self) -> bool {
            self.next = None;
            let size = self.window.inner_size();
            if size.width == 0 || size.height == 0 || self.window.is_minimized() == Some(true) {
                return false;
            }
            let now = Instant::now();
            let mut input = self.state.take_egui_input(&self.window);
            egui_winit::update_viewport_info(
                input.viewports.entry(ViewportId::ROOT).or_default(),
                &self.ctx,
                &self.window,
                false,
            );
            let mut params = [0.0_f32, 1.0_f32, 0.0_f32, 1.0_f32];
            let out = self.ctx.run(input, |ctx| {
                params = self.app.render_frame(ctx);
            });
            self.state
                .handle_platform_output(&self.window, out.platform_output);

            let mut should_close = false;
            if let Some(vp) = out.viewport_output.get(&ViewportId::ROOT) {
                for cmd in &vp.commands {
                    match cmd {
                        ViewportCommand::Close => should_close = true,
                        ViewportCommand::Minimized(minimized) => {
                            self.window.set_minimized(*minimized);
                        }
                        ViewportCommand::Title(title) => {
                            self.window.set_title(title);
                        }
                        ViewportCommand::StartDrag => {
                            let _ = self.window.drag_window();
                        }
                        _ => {}
                    }
                }
                if should_close {
                    return true;
                }
                if vp.repaint_delay != Duration::MAX {
                    self.next = now.checked_add(vp.repaint_delay.max(Duration::from_millis(4)));
                }
            }

            let meshes = self.ctx.tessellate(out.shapes, out.pixels_per_point);
            self.canvas.render(
                [size.width as usize, size.height as usize],
                out.pixels_per_point,
                meshes,
                out.textures_delta,
                params,
            );
            self.window.pre_present_notify();
            let painted = present(
                &self.window,
                &self.canvas.frame,
                size.width as i32,
                size.height as i32,
            );
            // A fully obscured window can also report zero scan lines. Retry once
            // after the last scheduled frame, then wait for Windows to expose it.
            if !painted && !self.retrying && self.next.is_none() {
                self.next = Some(Instant::now() + Duration::from_millis(100));
                self.retrying = true;
            } else {
                self.retrying = false;
            }
            false
        }
    }

    #[allow(unsafe_code)]
    fn mica(window: &impl raw_window_handle::HasWindowHandle) -> bool {
        use raw_window_handle::RawWindowHandle;
        let Ok(handle) = window.window_handle() else {
            return false;
        };
        let RawWindowHandle::Win32(win) = handle.as_raw() else {
            return false;
        };
        #[link(name = "dwmapi")]
        unsafe extern "system" {
            fn DwmSetWindowAttribute(h: isize, id: u32, data: *const i32, size: u32) -> i32;
            fn DwmGetWindowAttribute(h: isize, id: u32, data: *mut i32, size: u32) -> i32;
            fn DwmExtendFrameIntoClientArea(h: isize, margins: *const i32) -> i32;
        }
        let h = win.hwnd.get();
        let mut actual = 0_i32;
        // SAFETY: HWND is borrowed from the live winit window for these synchronous
        // DWM attribute calls only. All attribute values are 32-bit ints and MARGINS
        // contains four signed 32-bit ints.
        unsafe {
            DwmSetWindowAttribute(h, 20, &1, 4);
            DwmSetWindowAttribute(h, 35, &0x0009_0603, 4);
            DwmSetWindowAttribute(h, 38, &2, 4) >= 0
                && DwmGetWindowAttribute(h, 38, &mut actual, 4) >= 0
                && actual == 2
                && DwmExtendFrameIntoClientArea(h, [-1_i32; 4].as_ptr()) >= 0
        }
    }

    #[allow(unsafe_code)]
    fn present(window: &Window, frame: &[u32], w: i32, h: i32) -> bool {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let Ok(handle) = window.window_handle() else {
            return false;
        };
        let RawWindowHandle::Win32(win) = handle.as_raw() else {
            return false;
        };
        let hwnd = win.hwnd.get();
        #[link(name = "user32")]
        unsafe extern "system" {
            fn GetDC(hwnd: isize) -> isize;
            fn ReleaseDC(hwnd: isize, dc: isize) -> i32;
        }
        #[link(name = "gdi32")]
        unsafe extern "system" {
            fn SetDIBitsToDevice(
                dc: isize,
                x: i32,
                y: i32,
                w: u32,
                h: u32,
                sx: i32,
                sy: i32,
                start: u32,
                lines: u32,
                data: *const u32,
                info: *const i32,
                usage: u32,
            ) -> i32;
        }
        // BITMAPINFOHEADER: negative height selects top-down rows, 1 plane, 32 bpp, BI_RGB.
        let header = [40, w, -h, 1 | (32 << 16), 0, 0, 0, 0, 0, 0];
        if frame.len() != (w.max(0) as usize).saturating_mul(h.max(0) as usize) {
            return false;
        }
        // SAFETY: HWND is borrowed from the live window; GDI reads the complete aligned
        // DIB synchronously. Release the DC on the same thread that acquired it.
        unsafe {
            let dc = GetDC(hwnd);
            if dc != 0 {
                let lines = SetDIBitsToDevice(
                    dc,
                    0,
                    0,
                    w as u32,
                    h as u32,
                    0,
                    0,
                    0,
                    h as u32,
                    frame.as_ptr(),
                    header.as_ptr(),
                    0,
                );
                ReleaseDC(hwnd, dc);
                lines > 0
            } else {
                false
            }
        }
    }
}

/// Premultiplied BGRA software framebuffer with cached `egui` overlay and aurora backdrop.
#[derive(Default)]
pub(crate) struct Canvas {
    size: [usize; 2],
    scale: f32,
    previous: Vec<ClippedPrimitive>,
    atlas: Atlas,
    overlay: Vec<u32>,
    bg: Vec<u32>,
    last_params: [f32; 4],
    has_bg: bool,
    pub(crate) frame: Vec<u32>,
    grain: Vec<i8>,
    columns: Vec<Column>,
    profile: Vec<f32>,
}

#[derive(Default)]
struct Atlas {
    width: usize,
    alpha: Vec<u8>,
}

impl Canvas {
    pub(crate) fn render(
        &mut self,
        size: [usize; 2],
        scale: f32,
        meshes: Vec<ClippedPrimitive>,
        delta: egui::TexturesDelta,
        params: [f32; 4],
    ) {
        let [w, h] = size;
        let resized = self.size != size;
        if resized {
            self.size = size;
            self.frame.resize(w * h, 0);
            self.overlay.resize(w * h, 0);
            self.bg.resize(w * h, 0);
            self.has_bg = false;
            self.columns.resize(w, Column::default());
            self.profile = (0..=1024)
                .map(|i| (f32::exp2(-(i as f32 / 320.0_f32).powi(2)) - 0.006_f32).max(0.0_f32))
                .collect();
            self.grain = (0..w * h)
                .map(|i| {
                    let dot =
                        (i % w) as f32 * 0.06711_f32 + (i / w) as f32 * 0.00584_f32 + 0.036475_f32;
                    (((52.982_f32 * dot.fract()).fract() - 0.5_f32) * 254.0_f32) as i8
                })
                .collect();
        }
        let dirty = resized
            || self.scale != scale
            || !delta.set.is_empty()
            || meshes.len() != self.previous.len()
            || meshes.iter().zip(&self.previous).any(|(a, b)| {
                a.clip_rect != b.clip_rect
                    || !matches!(
                        (&a.primitive, &b.primitive),
                        (Primitive::Mesh(x), Primitive::Mesh(y)) if x == y
                    )
            });

        for (id, patch) in delta.set {
            if id != egui::TextureId::default() {
                continue;
            }
            let egui::ImageData::Font(font) = patch.image else {
                continue;
            };
            let [pw, ph] = font.size;
            if patch.pos.is_none() {
                self.atlas.width = pw;
                self.atlas.alpha.resize(pw * ph, 0);
            }
            let [x, y] = patch.pos.unwrap_or_default();
            let mut pixels = font.srgba_pixels(Some(0.45_f32));
            for row in y..y.saturating_add(ph) {
                let Some(start) = row
                    .checked_mul(self.atlas.width)
                    .and_then(|r| r.checked_add(x))
                else {
                    break;
                };
                let Some(end) = start.checked_add(pw) else {
                    break;
                };
                if end > self.atlas.alpha.len() || x.saturating_add(pw) > self.atlas.width {
                    break;
                }
                for a in &mut self.atlas.alpha[start..start + pw] {
                    if let Some(px) = pixels.next() {
                        *a = px.a();
                    }
                }
            }
        }

        if dirty {
            self.scale = scale;
            self.overlay.fill(0);
            for item in &meshes {
                let Primitive::Mesh(m) = &item.primitive else {
                    continue;
                };
                if m.texture_id != egui::TextureId::default() {
                    continue;
                }
                let clip = (item.clip_rect * scale).intersect(egui::Rect::from_min_max(
                    egui::Pos2::ZERO,
                    egui::pos2(w as f32, h as f32),
                ));
                if !clip.is_positive() {
                    continue;
                }
                for tri in m.indices.as_chunks::<3>().0 {
                    let vertices = tri.map(|i| m.vertices[i as usize]);
                    self.triangle(vertices, clip);
                }
            }
            self.previous = meshes;
        }
        let bg_dirty = !self.has_bg
            || self
                .last_params
                .iter()
                .zip(&params)
                .any(|(a, b)| (a - b).abs() > 1e-4_f32);
        if bg_dirty {
            self.aurora_bg(params);
            self.last_params = params;
            self.has_bg = true;
        }
        if dirty || bg_dirty {
            for ((dst, &ov), &bg) in self.frame.iter_mut().zip(&self.overlay).zip(&self.bg) {
                *dst = if ov == 0 { bg } else { over(ov, bg) } | 0xff00_0000;
            }
        }
    }

    fn triangle(&mut self, v: [Vertex; 3], clip: egui::Rect) {
        if v[0].color.a() == 0 && v[1].color.a() == 0 && v[2].color.a() == 0 {
            return;
        }
        let [a, b, c] = v.map(|p| p.pos * self.scale);
        let ab = b - a;
        let ac = c - a;
        let det = ab.x * ac.y - ab.y * ac.x;
        if det.abs() < 1e-6_f32 {
            return;
        }
        let top = (a.y.min(b.y).min(c.y) - 0.5_f32).ceil().max(clip.top()) as usize;
        let bottom = (a.y.max(b.y).max(c.y) - 0.5_f32).ceil().min(clip.bottom()) as usize;
        let constant = v[0].color == v[1].color && v[1].color == v[2].color;
        let solid = v.iter().all(|p| p.uv == egui::Pos2::ZERO);
        let flat = pack(v[0].color.to_array());
        let colors = v.map(|p| p.color.to_array().map(f32::from));
        let stride = self.size[0];
        for y in top..bottom {
            let cy = y as f32 + 0.5_f32;
            let mut left = f32::INFINITY;
            let mut right = f32::NEG_INFINITY;
            for (u, z) in [(a, b), (b, c), (c, a)] {
                if (u.y > cy) != (z.y > cy) {
                    let x = u.x + (cy - u.y) * (z.x - u.x) / (z.y - u.y);
                    left = left.min(x);
                    right = right.max(x);
                }
            }
            let x0 = (left - 0.5_f32).ceil().max(clip.left()) as usize;
            let x1 = (right - 0.5_f32).ceil().min(clip.right()) as usize;
            if x1 <= x0 {
                continue;
            }
            let span = &mut self.overlay[y * stride + x0..y * stride + x1];
            if constant && solid {
                for dst in span {
                    *dst = over(flat, *dst);
                }
                continue;
            }
            if solid {
                for (i, dst) in span.iter_mut().enumerate() {
                    let dx = (x0 + i) as f32 + 0.5_f32 - a.x;
                    let dy = cy - a.y;
                    let t = (dx * ac.y - dy * ac.x) / det;
                    let u = (dy * ab.x - dx * ab.y) / det;
                    let src = pack(std::array::from_fn(|k| {
                        let start = colors[0][k];
                        (start + t * (colors[1][k] - start) + u * (colors[2][k] - start) + 0.5_f32)
                            as u8
                    }));
                    *dst = over(src, *dst);
                }
                continue;
            }
            for (i, dst) in span.iter_mut().enumerate() {
                let dx = (x0 + i) as f32 + 0.5_f32 - a.x;
                let dy = cy - a.y;
                let t = (dx * ac.y - dy * ac.x) / det;
                let u = (dy * ab.x - dx * ab.y) / det;
                let uv = v[0].uv + (v[1].uv - v[0].uv) * t + (v[2].uv - v[0].uv) * u;
                let mask = self.atlas.sample(uv);
                let src = pack(std::array::from_fn(|k| {
                    let start = colors[0][k];
                    ((start + t * (colors[1][k] - start) + u * (colors[2][k] - start)) * mask
                        + 0.5_f32) as u8
                }));
                *dst = over(src, *dst);
            }
        }
    }

    fn aurora_bg(&mut self, [t, on, tone, _]: [f32; 4]) {
        let [w, h] = self.size;
        for (x, col) in self.columns.iter_mut().enumerate() {
            let x = (x as f32 + 0.5_f32) / w as f32;
            let drape = (4.2_f32 * x + t).sin();
            let ripple = (8.0_f32 * x - t + 0.88_f32 * drape).sin();
            let crest = 0.04_f32 + 0.41_f32 * x + 0.072_f32 * drape + 0.032_f32 * ripple;
            let sweep = 0.5_f32 + 0.5_f32 * (3.6_f32 * x - t).sin();
            let tint = std::array::from_fn(|i| {
                let cool = [0.026_f32, 0.42_f32, 0.66_f32][i] * (1.0_f32 - sweep)
                    + [0.065_f32, 0.65_f32, 0.53_f32][i] * sweep;
                let warm = cool * (1.0_f32 - tone.min(1.0_f32))
                    + [0.88_f32, 0.44_f32, 0.08_f32][i] * tone.min(1.0_f32);
                (warm * (1.0_f32 - (tone - 1.0_f32).max(0.0_f32))
                    + [0.88_f32, 0.16_f32, 0.22_f32][i] * (tone - 1.0_f32).max(0.0_f32))
                    * 255.0_f32
            });
            *col = Column {
                crest,
                second: crest + 0.48_f32 + 0.07_f32 * (6.0_f32 * x - t).cos(),
                inv: 320.0_f32 / (0.075_f32 + 0.024_f32 * (6.0_f32 * x + 2.0_f32 * t).sin()),
                tint,
                brightness: on
                    * (0.50_f32 + 0.19_f32 * (std::f32::consts::TAU * x).cos())
                    * (0.85_f32 + 0.15_f32 * ripple),
            };
        }
        // Compute aurora glow per 2 horizontal pixels (visually identical for soft Gaussian bands,
        // ~2x faster when animating or resizing).
        for (y, row) in self.bg.chunks_exact_mut(w).enumerate() {
            let ny = (y as f32 + 0.5_f32) / h as f32;
            let base = y * w;
            let mut x = 0;
            while x < w {
                let col = &self.columns[x];
                let p = ((ny - col.crest).abs() * col.inv) as usize;
                let q = ((ny - col.second).abs() * (320.0_f32 / 0.075_f32)) as usize;
                let glow = col.brightness
                    * (self.profile[p.min(1024)] + 0.74_f32 * self.profile[q.min(1024)]);
                let grain = f32::from(self.grain[base + x]) * 0.055_f32;
                let [r, g, b] = col.tint;
                let rgb = if glow == 0.0_f32 {
                    0x0002_0405
                } else {
                    let rr = (2.03_f32 + glow * (r + grain)).clamp(0.0_f32, 255.0_f32) as u32;
                    let gg = (4.07_f32 + glow * (g + grain)).clamp(0.0_f32, 255.0_f32) as u32;
                    let bb = (5.345_f32 + glow * (b + grain)).clamp(0.0_f32, 255.0_f32) as u32;
                    (rr << 16) | (gg << 8) | bb
                };
                row[x] = rgb;
                if x + 1 < w {
                    row[x + 1] = rgb;
                }
                x += 2;
            }
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Column {
    crest: f32,
    second: f32,
    inv: f32,
    tint: [f32; 3],
    brightness: f32,
}

impl Atlas {
    fn sample(&self, uv: egui::Pos2) -> f32 {
        if self.width == 0 || self.alpha.is_empty() {
            return 0.0_f32;
        }
        let h = self.alpha.len() / self.width;
        if h == 0 {
            return 0.0_f32;
        }
        let x = (uv.x * self.width as f32 - 0.5_f32).clamp(0.0_f32, (self.width - 1) as f32);
        let y = (uv.y * h as f32 - 0.5_f32).clamp(0.0_f32, (h - 1) as f32);
        let row = |j: usize| {
            let i = j * self.width;
            let a = f32::from(self.alpha[i + x as usize]);
            let b = f32::from(self.alpha[i + (x as usize + 1).min(self.width - 1)]);
            a + (b - a) * x.fract()
        };
        let a = row(y as usize);
        (a + (row((y as usize + 1).min(h - 1)) - a) * y.fract()) / 255.0_f32
    }
}

fn pack([r, g, b, a]: [u8; 4]) -> u32 {
    u32::from_le_bytes([b, g, r, a])
}

#[inline]
fn over(src: u32, dst: u32) -> u32 {
    let inv = 255 - (src >> 24);
    let mul = |pair: u32| {
        let p = pair * inv + 0x0080_0080;
        ((p + ((p >> 8) & 0x00ff_00ff)) >> 8) & 0x00ff_00ff
    };
    // egui colors may be additive. Clamp each channel like an unorm target;
    // a packed addition would carry overflowing green into red.
    let add_pair = |a: u32, b: u32| {
        let sum = (a & 0x00ff_00ff) + mul(b & 0x00ff_00ff);
        let carry = sum & 0x0100_0100;
        (sum | (carry - (carry >> 8))) & 0x00ff_00ff
    };
    add_pair(src, dst) | (add_pair(src >> 8, dst >> 8) << 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blend_saturates_each_component() {
        let src = pack([200, 220, 240, 128]);
        let dst = pack([200, 220, 240, 255]);
        assert_eq!(over(src, dst), pack([255, 255, 255, 255]));
    }

    #[test]
    fn adjacent_triangles_share_edges_once() {
        let mut canvas = Canvas {
            size: [4, 4],
            scale: 1.0_f32,
            ..Default::default()
        };
        canvas.overlay.resize(16, 0);
        let clip = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(4.0_f32, 4.0_f32));
        let v = |x, y| Vertex {
            pos: egui::pos2(x, y),
            uv: egui::Pos2::ZERO,
            color: egui::Color32::from_rgba_premultiplied(80, 0, 0, 128),
        };
        canvas.triangle([v(0.0, 0.0), v(4.0, 0.0), v(0.0, 4.0)], clip);
        canvas.triangle([v(4.0, 0.0), v(4.0, 4.0), v(0.0, 4.0)], clip);
        assert!(canvas.overlay.iter().all(|&px| px == pack([80, 0, 0, 128])));
    }

    #[test]
    fn cached_overlay_survives_motion_and_resize() {
        let mut canvas = Canvas::default();
        let mesh = || {
            let mut m = egui::Mesh::default();
            m.add_colored_rect(
                egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(2.0_f32, 2.0_f32)),
                egui::Color32::from_rgb(20, 30, 40),
            );
            vec![ClippedPrimitive {
                clip_rect: egui::Rect::EVERYTHING,
                primitive: Primitive::Mesh(m),
            }]
        };
        canvas.render(
            [8, 8],
            1.0,
            mesh(),
            Default::default(),
            [0.0, 1.0, 0.0, 1.0],
        );
        let before = canvas.overlay.clone();
        canvas.render(
            [8, 8],
            1.0,
            mesh(),
            Default::default(),
            [1.0, 1.0, 1.0, 1.0],
        );
        assert_eq!(canvas.overlay, before);
        canvas.render(
            [12, 8],
            1.0,
            mesh(),
            Default::default(),
            [1.0, 1.0, 1.0, 1.0],
        );
        assert_eq!(canvas.overlay.len(), 96);
        assert_eq!(canvas.overlay[0], pack([20, 30, 40, 255]));
    }
}
