//! Aurora Silk `egui` views with collapsible sidebar and 5 functional tabs.

use std::path::Path;

use egui::{self, pos2, vec2, Color32, CornerRadius, CursorIcon, RichText, Sense, Stroke, Ui};

use crate::ipc_client::CalibrateTarget;
use crate::model::{sanitize_ui_emoji, ActionSlot, NavTab, PillStatus, StatusPill, VerdictKind};
use crate::state::GuiState;
use crate::theme::{
    self, accent_button, format_bytes_human, glass_card, glass_card_compact,
    glass_card_with_margin, glass_checkbox, glass_subpanel, secondary_button,
    secondary_button_sized, status_badge, BackdropMood, MetricIcon,
};

/// User action emitted by rendering controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiAction {
    /// Primary Start/Pause/Resume button in Overview.
    PrimaryToggle,
    /// Enable or disable Windows SCM delayed autostart.
    ToggleAutostart,
    /// Stop the running Windows service.
    StopService,
    /// Check for available AdaptiveDPI updates.
    CheckUpdate,
    /// Apply a verified AdaptiveDPI service update.
    ApplyUpdate,
    /// Download, verify, and launch the full-app installer (`AdaptiveDPI-Setup.exe`).
    FullAppUpdate,
    /// Open the GitHub releases page in the browser.
    OpenReleasesPage,
    /// Open `%ProgramData%\AdaptiveDPI` in Windows Explorer.
    OpenSettingsFolder,
    /// Launch `adpi-setup.exe --uninstall` and close the GUI window.
    UninstallApp,
    /// Refresh status, selection, and Clash Verge status.
    Refresh,
    /// Switch active sidebar tab.
    SelectTab(NavTab),
    /// Open native Windows file picker for Clash Verge `.yaml`.
    PickClashProfile,
    /// Open containing folder in Windows Explorer for the selected profile.
    RevealClashProfile,
    /// Cancel currently running cancellable CLI operation.
    CancelAction,
    /// Check Clash Verge status (`clash status --json`).
    CheckClashVerge,
    /// Patch Clash Verge profile in place (`clash patch`).
    SetupClashVerge,
    /// Restore Clash Verge profile (`clash restore`).
    RestoreClashVerge,
    /// Run read-only site check (`diagnose --suite --json`).
    Diagnose,
    /// Run read-only single-domain check (`diagnose <domain> --json`).
    DiagnoseSingleDomain,
    /// Run strategy calibration (`calibrate --service <target> --json`).
    Calibrate,
    /// Apply calibrated strategies (`calibrate --service <target> --apply --json`).
    CalibrateApply,
    /// Add a custom domain (`domains add <domain>`).
    AddUserDomain,
    /// Remove a custom domain (`domains remove <domain>`).
    RemoveUserDomain,
    /// Copy the `SanitizeMode::Public`-redacted issue report directly to clipboard and show a toast.
    CopyIssueReport,
    /// Confirm copying the previewed issue report to clipboard.
    ConfirmCopyIssueReport,
    /// Close the issue report preview modal without touching the clipboard.
    CancelIssueReportPreview,
}

fn pill_color(status: PillStatus) -> Color32 {
    match status {
        PillStatus::Healthy => theme::ACCENT_GREEN,
        PillStatus::Warning => theme::ACCENT_AMBER,
        PillStatus::Offline => theme::ACCENT_RED,
        PillStatus::Unknown => theme::TEXT_SECONDARY,
    }
}

/// Non-color-only ASCII symbol paired with [`pill_color`] for accessibility.
/// Avoids Unicode glyphs missing from `egui`'s bundled `default_fonts` (such as
/// U+2713 checkmark / U+2715 cross) that render as tofu squares on Windows.
#[cfg(test)]
pub(crate) const fn pill_symbol(status: PillStatus) -> &'static str {
    match status {
        PillStatus::Healthy => "[OK]",
        PillStatus::Warning => "[!]",
        PillStatus::Offline => "[X]",
        PillStatus::Unknown => "[?]",
    }
}

fn verdict_color(kind: VerdictKind) -> Color32 {
    match kind {
        VerdictKind::Valid => theme::ACCENT_GREEN,
        VerdictKind::Testing => theme::ACCENT_BLUE,
        VerdictKind::Error => theme::ACCENT_RED,
        VerdictKind::BreakerOpen => theme::ACCENT_AMBER,
    }
}

/// Renders the collapsible Aurora Silk sidebar (`64px` collapsed ↔ `224px` expanded).
pub fn render_sidebar(ui: &mut Ui, state: &mut GuiState, mood: BackdropMood) -> Option<UiAction> {
    render_sidebar_with_toggle(ui, state, mood, None)
}

/// Renders the collapsible Aurora Silk sidebar (`64px` collapsed ↔ `224px` expanded).
///
/// Icons remain locked at a fixed X position (`left + 32px`) while labels smoothly fade and clip
/// as the panel opens or closes.
pub fn render_sidebar_with_toggle(
    ui: &mut Ui,
    state: &mut GuiState,
    mood: BackdropMood,
    sidebar_open: Option<&mut bool>,
) -> Option<UiAction> {
    let mut action = None;
    let sidebar_rect = ui.max_rect();
    let accent = theme::mood_accent(mood);
    let text_alpha = ((sidebar_rect.width() - 84.0_f32) / 100.0_f32).clamp(0.0_f32, 1.0_f32);
    let show_bottom = text_alpha > 0.65_f32;
    let icon_center_x = sidebar_rect.left() + 32.0_f32;
    let label_x = sidebar_rect.left() + 56.0_f32;
    let clip_rect = egui::Rect::from_min_max(
        sidebar_rect.min,
        pos2(
            (sidebar_rect.right() - 8.0_f32).max(sidebar_rect.left() + 56.0_f32),
            sidebar_rect.bottom(),
        ),
    );
    let clipped = ui.painter().with_clip_rect(clip_rect);

    ui.painter()
        .rect_filled(sidebar_rect, CornerRadius::ZERO, theme::SILK_SIDEBAR_FILL);
    ui.painter().vline(
        sidebar_rect.right(),
        sidebar_rect.top()..=sidebar_rect.bottom(),
        Stroke::new(1.0_f32, theme::BORDER_SUBTLE),
    );

    let pad_x = 8.0_f32;
    let inner_rect = sidebar_rect.shrink2(vec2(pad_x, 14.0_f32));
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    child.spacing_mut().item_spacing.y = 0.0_f32;

    // Top bar: stationary hamburger icon (`left + 32px`) + clipping brand title.
    let header_h = 38.0_f32;
    let (hdr_rect, hdr_resp) =
        child.allocate_exact_size(vec2(child.available_width(), header_h), Sense::click());
    let btn_rect = egui::Rect::from_center_size(
        pos2(icon_center_x, hdr_rect.center().y),
        vec2(40.0_f32, 36.0_f32),
    );
    let btn_hovered = hdr_resp.hovered()
        && ui
            .input(|i| i.pointer.hover_pos())
            .is_some_and(|p| btn_rect.contains(p));
    if btn_hovered {
        ui.painter().rect_filled(
            btn_rect,
            CornerRadius::same(8),
            Color32::from_white_alpha(14),
        );
    }
    theme::paint_hamburger(ui.painter(), btn_rect.center(), theme::TEXT_PRIMARY);
    if let Some(open) = sidebar_open {
        let tip = if *open {
            "Свернуть меню"
        } else {
            "Развернуть меню"
        };
        if hdr_resp
            .on_hover_cursor(CursorIcon::PointingHand)
            .on_hover_text(tip)
            .clicked()
        {
            *open = !*open;
        }
    }
    if text_alpha > 0.02_f32 {
        let title_col = theme::TEXT_PRIMARY.linear_multiply(text_alpha);
        let sub_col = accent.linear_multiply(text_alpha);
        let sub = match mood {
            BackdropMood::Active => "Защита активна",
            BackdropMood::Paused => "Режим паузы",
            BackdropMood::Offline => "Служба недоступна",
        };
        let title_galley = clipped.layout_no_wrap(
            "AdaptiveDPI".to_owned(),
            theme::bold_font(ui.ctx(), 15.5_f32),
            title_col,
        );
        let sub_galley = clipped.layout_no_wrap(
            sub.to_owned(),
            egui::FontId::proportional(11.0_f32),
            sub_col,
        );
        let total_h = title_galley.size().y + sub_galley.size().y;
        let top_y = hdr_rect.center().y - total_h * 0.5_f32;
        clipped.galley(pos2(label_x, top_y), title_galley, title_col);
        clipped.galley(pos2(label_x, top_y + 18.0_f32), sub_galley, sub_col);
    }

    child.add_space(18.0_f32);

    // Animated Silk vertical active tab marker locked to exact row geometry.
    let active_idx = NavTab::ALL
        .iter()
        .position(|&t| t == state.active_tab)
        .unwrap_or(0) as f32;
    let marker =
        child
            .ctx()
            .animate_value_with_time(egui::Id::new("silk_nav_marker"), active_idx, 0.20);
    let nav_top_y = child.cursor().top();
    let row_h = 44.0_f32;
    let row_gap = 6.0_f32;
    let row_step = row_h + row_gap;
    child.painter().rect_filled(
        egui::Rect::from_min_size(
            pos2(
                sidebar_rect.left() + 4.0_f32,
                nav_top_y + (row_h - 24.0_f32) * 0.5_f32 + row_step * marker,
            ),
            vec2(3.0_f32, 24.0_f32),
        ),
        CornerRadius::same(2),
        accent,
    );

    // 5 Silk navigation entries: icons fixed at `icon_center_x`, text clips & fades.
    for tab in NavTab::ALL {
        let selected = state.active_tab == tab;
        let (row_rect, resp) =
            child.allocate_exact_size(vec2(child.available_width(), row_h), Sense::click());
        let resp = if text_alpha < 0.5_f32 {
            resp.on_hover_text(tab.label())
        } else {
            resp
        };
        let active_anim = child.ctx().animate_bool_with_time(resp.id, selected, 0.18);
        let hovered = resp.hovered();
        if child.is_rect_visible(row_rect) {
            let alpha = (active_anim * 28.0) as u8 + if hovered { 18 } else { 0 };
            if alpha > 0 {
                child.painter().rect_filled(
                    row_rect,
                    CornerRadius::same(8),
                    Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), alpha),
                );
            }
            let icon_color = if selected {
                accent
            } else if hovered {
                Color32::WHITE
            } else {
                theme::TEXT_SECONDARY
            };
            let icon_rect = egui::Rect::from_center_size(
                pos2(icon_center_x, row_rect.center().y),
                vec2(20.0_f32, 20.0_f32),
            );
            theme::paint_nav_icon(child.painter(), icon_rect, tab, icon_color);

            if text_alpha > 0.02_f32 {
                let text_color = (if selected {
                    theme::TEXT_PRIMARY
                } else if hovered {
                    Color32::WHITE
                } else {
                    theme::TEXT_SECONDARY
                })
                .linear_multiply(text_alpha);
                let galley = clipped.layout_no_wrap(
                    tab.label().to_owned(),
                    egui::FontId::proportional(13.5_f32),
                    text_color,
                );
                clipped.galley(
                    pos2(label_x, row_rect.center().y - galley.size().y * 0.5_f32),
                    galley,
                    text_color,
                );
            }
        }
        if resp.on_hover_cursor(CursorIcon::PointingHand).clicked() && !selected {
            action = Some(UiAction::SelectTab(tab));
        }
        child.add_space(row_gap);
    }

    // Bottom utility actions (full sidebar inner width, smoothly shown when expanded).
    if show_bottom {
        let bottom_alpha = ((text_alpha - 0.65_f32) / 0.35_f32).clamp(0.0_f32, 1.0_f32);
        child.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.set_opacity(bottom_alpha);
            ui.spacing_mut().item_spacing.y = 0.0_f32;
            ui.add_space(2.0_f32);
            if let Some((gui_v, svc_v)) = state.version_mismatch() {
                ui.label(
                    RichText::new(format!("GUI v{gui_v} · Служба v{svc_v}"))
                        .size(11.5_f32)
                        .color(theme::ACCENT_AMBER),
                );
            } else {
                let version = state
                    .snapshot
                    .version
                    .as_deref()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| state.gui_version());
                ui.label(
                    RichText::new(format!("Версия v{version}"))
                        .size(11.5_f32)
                        .color(theme::TEXT_SECONDARY),
                );
            }
            ui.add_space(10.0_f32);
            let full_w = ui.available_width();
            let refresh_label = if state.busy {
                "Обновляем..."
            } else {
                "Обновить статус"
            };
            if secondary_button_sized(ui, !state.busy, refresh_label, vec2(full_w, 34.0_f32))
                .clicked()
            {
                action = Some(UiAction::Refresh);
            }
            ui.add_space(6.0_f32);
            let copy_label = if state.issue_report_copied {
                "Отчёт скопирован"
            } else {
                "Скопировать отчёт"
            };
            if secondary_button_sized(ui, true, copy_label, vec2(full_w, 34.0_f32)).clicked() {
                action = Some(UiAction::CopyIssueReport);
            }
            ui.add_space(10.0_f32);
            let (sep_rect, _) = ui.allocate_exact_size(vec2(full_w, 1.0_f32), Sense::hover());
            ui.painter().line_segment(
                [
                    pos2(sep_rect.left(), sep_rect.center().y),
                    pos2(sep_rect.right(), sep_rect.center().y),
                ],
                Stroke::new(1.0_f32, theme::BORDER_SUBTLE),
            );
            if let Some(new_ver) = state.available_update_version() {
                ui.add_space(10.0_f32);
                if accent_button(
                    ui,
                    !state.busy,
                    &format!("Обновить до v{new_ver}"),
                    theme::ACCENT_GREEN,
                    vec2(full_w, 34.0_f32),
                )
                .clicked()
                {
                    action = Some(UiAction::FullAppUpdate);
                }
            }
        });
    }

    action
}

/// Renders the shared busy progress banner with elapsed timer and cancel button.
pub fn render_busy_banner(ui: &mut Ui, state: &GuiState, can_cancel: bool) -> Option<UiAction> {
    if !state.busy {
        return None;
    }
    let accent = theme::active_accent(ui.ctx());
    let mut action = None;
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            accent.r(),
            accent.g(),
            accent.b(),
            36,
        ))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 120),
        ))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                let what = state.active_action.as_deref().unwrap_or("Операция");
                let elapsed = state
                    .action_started_at
                    .map(|t| format!(" ({} сек)", t.elapsed().as_secs()))
                    .unwrap_or_default();
                ui.label(
                    RichText::new(format!("Выполняется: {what}{elapsed}"))
                        .size(13.5_f32)
                        .strong(),
                );
                if can_cancel {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, true, "Отмена").clicked() {
                            action = Some(UiAction::CancelAction);
                        }
                    });
                }
            });
        });
    ui.add_space(12.0_f32);
    action
}

/// Renders Tab 1: Simple user Overview dashboard in Liquid Glass style.
pub fn render_overview_tab(
    ui: &mut Ui,
    state: &mut GuiState,
    mood: BackdropMood,
) -> Option<UiAction> {
    let mut action = None;

    // Hero Liquid Glass card with luminous protection orb.
    glass_card_compact(ui, |ui| {
        let btn_color = if !state.service_available || state.snapshot.paused {
            theme::ACCENT_GREEN
        } else {
            theme::ACCENT_BLUE
        };
        let stack_button = ui.available_width() < 590.0_f32;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0_f32;
            ui.vertical(|ui| {
                ui.add_space(4.0_f32);
                let (orb_rect, _) =
                    ui.allocate_exact_size(vec2(54.0_f32, 54.0_f32), Sense::hover());
                theme::paint_hero_orb(ui.painter(), orb_rect.center(), 22.0_f32, mood);
            });

            let text_max_w = if stack_button {
                (ui.available_width() - 4.0_f32).max(120.0_f32)
            } else {
                (ui.available_width() - 232.0_f32).max(180.0_f32)
            };
            ui.allocate_ui_with_layout(
                vec2(text_max_w, 0.0_f32),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_max_width(text_max_w);
                    ui.spacing_mut().item_spacing.y = 4.0_f32;
                    ui.label(
                        RichText::new(state.service_status_headline())
                            .size(21.0_f32)
                            .strong()
                            .color(theme::TEXT_PRIMARY),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Локальный обход блокировок без VPN и подмены сертификатов",
                            )
                            .size(12.5_f32)
                            .color(theme::TEXT_SECONDARY),
                        )
                        .wrap(),
                    );
                    ui.add_space(4.0_f32);
                    ui.horizontal_wrapped(|ui| {
                        let main_color = match mood {
                            BackdropMood::Active => theme::ACCENT_GREEN,
                            BackdropMood::Paused => theme::ACCENT_AMBER,
                            BackdropMood::Offline => theme::ACCENT_RED,
                        };
                        status_badge(ui, state.service_status_headline(), main_color);
                        let pills = state.status_pills();
                        let clash_badge_text = match pills[3].status {
                            PillStatus::Healthy => "Clash Verge настроен",
                            PillStatus::Warning => "Clash Verge: нужна настройка",
                            _ => "Clash Verge: не проверен",
                        };
                        status_badge(ui, clash_badge_text, pill_color(pills[3].status));
                        let age_text = if state.service_available {
                            match state.snapshot_age_secs(std::time::Instant::now()) {
                                Some(secs) => format!("обновлено {secs} с назад"),
                                None => "ожидание снимка".to_owned(),
                            }
                        } else {
                            "нет связи со службой".to_owned()
                        };
                        ui.label(
                            RichText::new(age_text)
                                .size(11.5_f32)
                                .color(theme::TEXT_SECONDARY),
                        );
                    });
                },
            );

            if !stack_button {
                ui.with_layout(egui::Layout::top_down(egui::Align::Max), |ui| {
                    ui.add_space(12.0_f32);
                    if accent_button(
                        ui,
                        !state.busy,
                        state.primary_button_label(),
                        btn_color,
                        vec2(196.0_f32, 38.0_f32),
                    )
                    .clicked()
                    {
                        action = Some(UiAction::PrimaryToggle);
                    }
                });
            }
        });

        if stack_button {
            ui.add_space(10.0_f32);
            if accent_button(
                ui,
                !state.busy,
                state.primary_button_label(),
                btn_color,
                vec2(ui.available_width(), 38.0_f32),
            )
            .clicked()
            {
                action = Some(UiAction::PrimaryToggle);
            }
        }

        if let Some(err) = &state.last_error {
            ui.add_space(10.0_f32);
            ui.colored_label(theme::ACCENT_RED, err);
        }

        if state.last_action_slot == Some(ActionSlot::Overview)
            && matches!(
                state.last_action_label.as_deref(),
                Some(
                    "Запуск службы (ошибка)"
                        | "Остановка службы (ошибка)"
                        | "Пауза (ошибка)"
                        | "Возобновить (ошибка)"
                )
            )
        {
            render_action_feedback(ui, state);
        }
    });

    ui.add_space(10.0_f32);

    // Contextual first-run banner when the service is stopped or autostart is disabled.
    if !state.service_available || state.autostart_enabled == Some(false) {
        let (banner_text, btn_label, banner_action) = if !state.service_available {
            (
                "Служба AdaptiveDPI сейчас не запущена. Включите её, чтобы активировать защиту.",
                "Включить службу",
                UiAction::PrimaryToggle,
            )
        } else {
            (
                "Автозапуск с Windows выключен — включите его, чтобы защита работала после перезагрузки.",
                "Включить автозапуск",
                UiAction::ToggleAutostart,
            )
        };
        glass_card_compact(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(banner_text)
                            .size(12.5_f32)
                            .color(theme::ACCENT_AMBER),
                    )
                    .wrap(),
                );
                if accent_button(
                    ui,
                    !state.busy,
                    btn_label,
                    theme::ACCENT_GREEN,
                    vec2(178.0_f32, 32.0_f32),
                )
                .clicked()
                {
                    action = Some(banner_action);
                }
            });
        });
        ui.add_space(10.0_f32);
    }

    // Responsive status tiles: 2x2 grid on wide windows, single column when narrow.
    let pills = state.status_pills();
    if ui.available_width() < 460.0_f32 {
        render_simple_card(
            ui,
            MetricIcon::Network,
            "Защита сети",
            friendly_pipeline_value(&pills[0]),
            pills[0].status,
            false,
        );
        ui.add_space(8.0_f32);
        render_simple_card(
            ui,
            MetricIcon::VoiceGame,
            "Голос и игры",
            friendly_voice_game_value(&pills[1]),
            pills[1].status,
            false,
        );
        ui.add_space(8.0_f32);
        render_simple_card(
            ui,
            MetricIcon::DnsLock,
            "Защита DNS",
            friendly_dns_value(&pills[2]),
            pills[2].status,
            false,
        );
        ui.add_space(8.0_f32);
        let resp = render_simple_card(
            ui,
            MetricIcon::ClashLayers,
            "Clash Verge",
            friendly_clash_value(&pills[3], state.clash.has_adaptive_group),
            pills[3].status,
            true,
        );
        if resp.clicked()
            || (resp.has_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space)))
        {
            action = Some(UiAction::SelectTab(NavTab::ClashVerge));
        }
    } else {
        ui.columns(2, |cols| {
            render_simple_card(
                &mut cols[0],
                MetricIcon::Network,
                "Защита сети",
                friendly_pipeline_value(&pills[0]),
                pills[0].status,
                false,
            );
            cols[0].add_space(8.0_f32);
            render_simple_card(
                &mut cols[0],
                MetricIcon::DnsLock,
                "Защита DNS",
                friendly_dns_value(&pills[2]),
                pills[2].status,
                false,
            );

            render_simple_card(
                &mut cols[1],
                MetricIcon::VoiceGame,
                "Голос и игры",
                friendly_voice_game_value(&pills[1]),
                pills[1].status,
                false,
            );
            cols[1].add_space(8.0_f32);
            let resp = render_simple_card(
                &mut cols[1],
                MetricIcon::ClashLayers,
                "Clash Verge",
                friendly_clash_value(&pills[3], state.clash.has_adaptive_group),
                pills[3].status,
                true,
            );
            if resp.clicked()
                || (resp.has_focus()
                    && cols[1].input(|i| {
                        i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space)
                    }))
            {
                action = Some(UiAction::SelectTab(NavTab::ClashVerge));
            }
        });
    }

    ui.add_space(10.0_f32);

    // Windows autostart glass card.
    glass_card_compact(ui, |ui| {
        let narrow = ui.available_width() < 480.0_f32;
        let (badge_text, badge_color, desc) = match state.autostart_enabled {
            Some(true) => (
                "Включён",
                theme::ACCENT_GREEN,
                "Защита запускается автоматически после каждой перезагрузки Windows.",
            ),
            Some(false) => (
                "Выключен",
                theme::ACCENT_AMBER,
                "Включите, чтобы AdaptiveDPI сразу запускался и работал после перезагрузки Windows.",
            ),
            None => (
                "Неизвестно",
                theme::TEXT_SECONDARY,
                "Включите постоянный запуск службы после перезагрузки Windows.",
            ),
        };
        if narrow {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Автозапуск с Windows")
                        .size(16.0_f32)
                        .strong(),
                );
                status_badge(ui, badge_text, badge_color);
            });
            ui.add(
                egui::Label::new(
                    RichText::new(desc)
                        .size(12.5_f32)
                        .color(theme::TEXT_SECONDARY),
                )
                .wrap(),
            );
            ui.add_space(8.0_f32);
            let w = ui.available_width();
            let clicked = if matches!(state.autostart_enabled, Some(true)) {
                secondary_button_sized(ui, !state.busy, "Выключить", vec2(w, 34.0_f32)).clicked()
            } else {
                accent_button(
                    ui,
                    !state.busy,
                    "Включить",
                    theme::ACCENT_GREEN,
                    vec2(w, 34.0_f32),
                )
                .clicked()
            };
            if clicked {
                action = Some(UiAction::ToggleAutostart);
            }
        } else {
            let text_w = (ui.available_width() - 180.0_f32).max(180.0_f32);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    vec2(text_w, 0.0_f32),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_max_width(text_w);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new("Автозапуск с Windows")
                                    .size(16.0_f32)
                                    .strong(),
                            );
                            status_badge(ui, badge_text, badge_color);
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(desc)
                                    .size(12.5_f32)
                                    .color(theme::TEXT_SECONDARY),
                            )
                            .wrap(),
                        );
                    },
                );
                ui.with_layout(egui::Layout::top_down(egui::Align::Max), |ui| {
                    ui.add_space(4.0_f32);
                    let clicked = if matches!(state.autostart_enabled, Some(true)) {
                        secondary_button_sized(
                            ui,
                            !state.busy,
                            "Выключить",
                            vec2(154.0_f32, 34.0_f32),
                        )
                        .clicked()
                    } else {
                        accent_button(
                            ui,
                            !state.busy,
                            "Включить",
                            theme::ACCENT_GREEN,
                            vec2(154.0_f32, 34.0_f32),
                        )
                        .clicked()
                    };
                    if clicked {
                        action = Some(UiAction::ToggleAutostart);
                    }
                });
            });
        }

        if state.last_action_slot == Some(ActionSlot::Overview)
            && state.last_action_label.as_deref().is_some_and(|label| {
                label.starts_with("Включение автозапуска")
                    || label.starts_with("Отключение автозапуска")
            })
        {
            render_action_feedback(ui, state);
        }
    });

    ui.add_space(10.0_f32);

    // Quick site check glass card.
    glass_card_compact(ui, |ui| {
        let narrow = ui.available_width() < 480.0_f32;
        if narrow {
            ui.label(RichText::new("Проверка сайтов").size(16.0_f32).strong());
            ui.add(
                egui::Label::new(
                    RichText::new("Быстро проверяет, открываются ли YouTube, Discord, Roblox и X.")
                        .size(12.5_f32)
                        .color(theme::TEXT_SECONDARY),
                )
                .wrap(),
            );
            ui.add_space(8.0_f32);
            if accent_button(
                ui,
                !state.busy,
                "Проверить сайты",
                theme::ACCENT_BLUE,
                vec2(ui.available_width(), 34.0_f32),
            )
            .clicked()
            {
                action = Some(UiAction::Diagnose);
            }
            ui.add_space(8.0_f32);
            let resp = ui.add_sized(
                vec2(ui.available_width(), 34.0_f32),
                egui::TextEdit::singleline(&mut state.diagnose_domain_input)
                    .margin(egui::Margin::symmetric(10, 7))
                    .hint_text("Проверка одного домена (например, youtube.com)"),
            );
            let enter_pressed = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if enter_pressed && !state.busy {
                action = Some(UiAction::DiagnoseSingleDomain);
            }
            ui.add_space(6.0_f32);
            if secondary_button_sized(
                ui,
                !state.busy,
                "Проверить домен",
                vec2(ui.available_width(), 34.0_f32),
            )
            .clicked()
            {
                action = Some(UiAction::DiagnoseSingleDomain);
            }
        } else {
            let text_w = (ui.available_width() - 180.0_f32).max(180.0_f32);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    vec2(text_w, 0.0_f32),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_max_width(text_w);
                        ui.label(RichText::new("Проверка сайтов").size(16.0_f32).strong());
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Быстро проверяет, открываются ли YouTube, Discord, Roblox и X.",
                                )
                                .size(12.5_f32)
                                .color(theme::TEXT_SECONDARY),
                            )
                            .wrap(),
                        );
                    },
                );
                ui.with_layout(egui::Layout::top_down(egui::Align::Max), |ui| {
                    ui.add_space(4.0_f32);
                    if accent_button(
                        ui,
                        !state.busy,
                        "Проверить сайты",
                        theme::ACCENT_BLUE,
                        vec2(154.0_f32, 34.0_f32),
                    )
                    .clicked()
                    {
                        action = Some(UiAction::Diagnose);
                    }
                });
            });

            ui.add_space(8.0_f32);
            ui.horizontal(|ui| {
                let input_w = (ui.available_width() - 162.0_f32).max(160.0_f32);
                let resp = ui.add_sized(
                    vec2(input_w, 34.0_f32),
                    egui::TextEdit::singleline(&mut state.diagnose_domain_input)
                        .margin(egui::Margin::symmetric(10, 7))
                        .hint_text("Проверка одного домена (например, youtube.com)"),
                );
                let enter_pressed =
                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if enter_pressed && !state.busy {
                    action = Some(UiAction::DiagnoseSingleDomain);
                }
                if secondary_button_sized(
                    ui,
                    !state.busy,
                    "Проверить домен",
                    vec2(154.0_f32, 34.0_f32),
                )
                .clicked()
                {
                    action = Some(UiAction::DiagnoseSingleDomain);
                }
            });
        }
        if let Some(err) = &state.diagnose_domain_error {
            ui.label(RichText::new(err).size(11.5_f32).color(theme::ACCENT_RED));
        }

        if state.last_action_slot == Some(ActionSlot::Overview)
            && matches!(
                state.last_action_label.as_deref(),
                Some(
                    "Диагностика"
                        | "Диагностика (ошибка)"
                        | "Проверка домена"
                        | "Проверка домена (ошибка)"
                )
            )
        {
            render_action_feedback(ui, state);
        }
    });

    action
}

/// Renders the Issue report preview modal showing the exact sanitized text before copying.
pub fn render_issue_report_preview(ctx: &egui::Context, state: &GuiState) -> Option<UiAction> {
    let preview = state.issue_report_preview.as_deref()?;
    let mut action = None;
    let mut open = true;

    egui::Window::new("Предпросмотр отчёта для Issue")
        .collapsible(false)
        .resizable(true)
        .default_width(620.0_f32)
        .default_height(400.0_f32)
        .anchor(egui::Align2::CENTER_CENTER, vec2(0.0_f32, 0.0_f32))
        .open(&mut open)
        .show(ctx, |ui| {
            ui.label(
                RichText::new(
                    "Ниже показан точный текст, который попадёт в буфер обмена. Секреты, пути, IP и домены уже скрыты.",
                )
                .size(12.0_f32)
                .color(theme::TEXT_SECONDARY),
            );
            ui.add_space(6.0_f32);
            egui::ScrollArea::vertical()
                .id_salt("issue_report_preview_scroll")
                .max_height(280.0_f32)
                .show(ui, |ui| {
                    let mut text = preview.to_owned();
                    ui.add(
                        egui::TextEdit::multiline(&mut text)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY)
                            .interactive(false),
                    );
                });
            ui.add_space(8.0_f32);
            ui.horizontal(|ui| {
                if accent_button(
                    ui,
                    true,
                    "Скопировать в буфер",
                    theme::ACCENT_BLUE,
                    vec2(170.0_f32, 32.0_f32),
                )
                .clicked()
                {
                    action = Some(UiAction::ConfirmCopyIssueReport);
                }
                if secondary_button(ui, true, "Отмена").clicked() {
                    action = Some(UiAction::CancelIssueReportPreview);
                }
            });
        });

    if !open && action.is_none() {
        action = Some(UiAction::CancelIssueReportPreview);
    }
    action
}

fn friendly_pipeline_value(pill: &StatusPill) -> (&'static str, &str) {
    match pill.status {
        PillStatus::Healthy => ("Работает", "WinDivert активен"),
        PillStatus::Warning => ("Ожидание", pill.detail.as_str()),
        PillStatus::Offline => ("Выключена", "Служба не запущена"),
        PillStatus::Unknown => ("Нет данных", pill.detail.as_str()),
    }
}

fn friendly_voice_game_value(pill: &StatusPill) -> (&'static str, &str) {
    match pill.status {
        PillStatus::Healthy => ("Готово", "Discord и Roblox"),
        PillStatus::Warning if pill.value.eq_ignore_ascii_case("degraded") => {
            ("Сбой", "Проверьте диагностику")
        }
        PillStatus::Warning => ("На паузе", "Прямой режим без обхода"),
        PillStatus::Offline if pill.value.eq_ignore_ascii_case("degraded") => {
            ("Сбой", "Ошибка конвейера")
        }
        PillStatus::Offline => ("Недоступно", "Служба не запущена или сбой"),
        PillStatus::Unknown => ("Нет данных", "Discord и Roblox"),
    }
}

fn format_dns_detail(detail: &str) -> String {
    let mut pinned = None;
    let mut failed = None;
    for part in detail.split(',') {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix("pinned=") {
            pinned = v.trim().parse::<u64>().ok();
        } else if let Some(v) = trimmed.strip_prefix("failed=") {
            failed = v.trim().parse::<u64>().ok();
        }
    }
    match (pinned, failed) {
        (Some(p), Some(f)) if f > 0 => format!("Закреплено: {p} · сбой: {f} (автоповтор)"),
        (Some(p), Some(_)) => format!("Закреплено адресов: {p}"),
        _ => detail.to_owned(),
    }
}

fn friendly_dns_value(pill: &StatusPill) -> (&'static str, String) {
    match pill.status {
        PillStatus::Healthy => ("Включена", format_dns_detail(&pill.detail)),
        PillStatus::Warning => ("Частично", format_dns_detail(&pill.detail)),
        PillStatus::Unknown if pill.value.eq_ignore_ascii_case("Off") => {
            ("Выключена", "DNS Pin отключён в настройках".to_owned())
        }
        PillStatus::Unknown if pill.value.eq_ignore_ascii_case("N/A") => {
            ("Ожидание", "Проверка DNS выполняется...".to_owned())
        }
        _ => ("Нет данных", "Защищённый DNS".to_owned()),
    }
}

fn friendly_clash_value(
    pill: &StatusPill,
    has_adaptive_group: bool,
) -> (&'static str, &'static str) {
    match pill.status {
        PillStatus::Healthy if has_adaptive_group => ("Настроен", "Группа AdaptiveDPI"),
        PillStatus::Healthy => ("Настроен", "DIRECT-правила добавлены"),
        PillStatus::Warning => ("Нужна настройка", "Нажмите, чтобы открыть"),
        _ => ("Не проверен", "Нажмите, чтобы выбрать .yaml"),
    }
}

fn render_simple_card(
    ui: &mut Ui,
    icon: MetricIcon,
    title: &str,
    (value, subtitle): (&str, impl AsRef<str>),
    status: PillStatus,
    show_chevron: bool,
) -> egui::Response {
    let color = pill_color(status);
    let inner = glass_card_with_margin(ui, egui::Margin::symmetric(16, 10), |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0_f32;
            let (icon_rect, _) = ui.allocate_exact_size(vec2(34.0_f32, 34.0_f32), Sense::hover());
            theme::paint_metric_icon(ui.painter(), icon_rect.center(), icon, color);

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0_f32;
                ui.label(
                    RichText::new(title)
                        .size(12.5_f32)
                        .color(theme::TEXT_SECONDARY),
                );
                ui.label(
                    RichText::new(value)
                        .size(17.5_f32)
                        .strong()
                        .color(theme::TEXT_PRIMARY),
                );
            });

            if show_chevron {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (chev_rect, _) =
                        ui.allocate_exact_size(vec2(16.0_f32, 24.0_f32), Sense::hover());
                    theme::paint_chevron_right(
                        ui.painter(),
                        chev_rect.center(),
                        12.0_f32,
                        theme::TEXT_SECONDARY,
                    );
                });
            }
        });
        ui.add_space(6.0_f32);
        ui.label(
            RichText::new(subtitle.as_ref())
                .size(12.0_f32)
                .color(theme::TEXT_SECONDARY),
        );
    });
    if show_chevron {
        inner
            .response
            .interact(Sense::click())
            .on_hover_cursor(CursorIcon::PointingHand)
            .on_hover_text("Открыть раздел (клик, Enter или Пробел)")
    } else {
        inner.response
    }
}

/// Renders Tab 2: Dedicated Clash Verge YAML setup screen.
pub fn render_clash_tab(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    glass_card_compact(ui, |ui| {
        ui.label(RichText::new("Как это работает").size(15.0_f32).strong());
        ui.add_space(4.0_f32);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Добавляет в профиль .yaml группу AdaptiveDPI (fallback): при сбое обхода Clash Verge сам переключит трафик на ваш прокси. YouTube выключен по умолчанию (идёт через прокси Clash). После записи обновите профиль в Clash Verge.",
                )
                .size(12.5_f32)
                .color(theme::TEXT_SECONDARY),
            )
            .wrap(),
        );
    });

    ui.add_space(10.0_f32);

    glass_card_compact(ui, |ui| {
        let is_manual = !state.clash_profile_path.trim().is_empty();
        let effective_path = state.effective_clash_profile_path().map(ToOwned::to_owned);
        let already_patched = state.clash.checked && state.clash.patched;

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Рабочий файл профиля")
                    .size(16.0_f32)
                    .strong(),
            );
            if state.clash.checked {
                if state.clash.patched {
                    let badge = if state.clash.managed_rule_count > 0 {
                        format!("Настроен · {} правил", state.clash.managed_rule_count)
                    } else {
                        "Настроен".to_owned()
                    };
                    status_badge(ui, &badge, theme::ACCENT_GREEN);
                } else if state.clash.detected {
                    status_badge(ui, "Не настроен", theme::ACCENT_AMBER);
                }
            }
        });
        ui.add_space(8.0_f32);

        let (display_name, display_path) = match effective_path.as_deref() {
            Some(path) => {
                let file_name = Path::new(path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.to_owned());
                let name = if is_manual {
                    format!("{file_name} (выбран вручную)")
                } else {
                    format!("{file_name} (найден автоматически из Clash Verge)")
                };
                (name, path.to_owned())
            }
            None => (
                "Профиль пока не найден".to_owned(),
                "Нажмите «Проверить» для автопоиска или «Выбрать файл...»".to_owned(),
            ),
        };

        glass_subpanel(ui, |ui| {
            let text_w = (ui.available_width() - 152.0_f32).max(180.0_f32);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    vec2(text_w, 0.0_f32),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_max_width(text_w);
                        ui.add(
                            egui::Label::new(RichText::new(display_name).size(14.0_f32).strong())
                                .wrap(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(display_path)
                                    .size(11.5_f32)
                                    .color(theme::TEXT_SECONDARY),
                            )
                            .wrap(),
                        );
                    },
                );
                ui.with_layout(egui::Layout::top_down(egui::Align::Max), |ui| {
                    ui.add_space(2.0_f32);
                    if secondary_button(ui, !state.busy, "Выбрать файл...").clicked() {
                        action = Some(UiAction::PickClashProfile);
                    }
                });
            });
        });

        if !state.detected_clash_profiles.is_empty() {
            ui.add_space(8.0_f32);
            let before = state.clash_profile_path.clone();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Найденные профили:")
                        .size(12.5_f32)
                        .color(theme::TEXT_SECONDARY),
                );
                ui.add_enabled_ui(!state.busy, |ui| {
                    egui::ComboBox::from_id_salt("clash_profile_combo")
                        .width(280.0_f32)
                        .selected_text(if state.clash_profile_path.is_empty() {
                            "Автопоиск активного".to_owned()
                        } else {
                            Path::new(&state.clash_profile_path)
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "Выбран вручную".to_owned())
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut state.clash_profile_path,
                                String::new(),
                                "Автопоиск активного",
                            );
                            for candidate in &state.detected_clash_profiles {
                                let short = Path::new(candidate)
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| candidate.clone());
                                ui.selectable_value(
                                    &mut state.clash_profile_path,
                                    candidate.clone(),
                                    short,
                                );
                            }
                        });
                });
            });
            if state.clash_profile_path != before {
                state.clash = Default::default();
                state.clash_services = Default::default();
                state.clash_services_edited = false;
                action = Some(UiAction::CheckClashVerge);
            }
        }

        ui.add_space(8.0_f32);
        glass_subpanel(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Какие сервисы вести через AdaptiveDPI")
                        .size(13.5_f32)
                        .strong(),
                );
                if !state.clash_services.is_recommended_default() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, !state.busy, "Рекомендуемые (без YouTube)")
                            .clicked()
                        {
                            state.clash_services = Default::default();
                            state.clash_services_edited = true;
                        }
                    });
                }
            });
            ui.add_space(6.0_f32);
            ui.add_enabled_ui(!state.busy, |ui| {
                ui.columns(2, |cols| {
                    if glass_checkbox(
                        &mut cols[0],
                        &mut state.clash_services.discord,
                        "Discord (чаты, голос, медиа)",
                    )
                    .changed()
                    {
                        state.clash_services_edited = true;
                    }
                    if glass_checkbox(
                        &mut cols[0],
                        &mut state.clash_services.roblox,
                        "Roblox (сайт, API, ассеты)",
                    )
                    .changed()
                    {
                        state.clash_services_edited = true;
                    }
                    if glass_checkbox(
                        &mut cols[0],
                        &mut state.clash_services.x,
                        "X / Twitter (x.com, t.co, twimg)",
                    )
                    .changed()
                    {
                        state.clash_services_edited = true;
                    }
                    if glass_checkbox(
                        &mut cols[1],
                        &mut state.clash_services.github,
                        "GitHub (github.com, ассеты)",
                    )
                    .changed()
                    {
                        state.clash_services_edited = true;
                    }
                    if glass_checkbox(
                        &mut cols[1],
                        &mut state.clash_services.other,
                        "Прочие и свои домены (ECH, user)",
                    )
                    .changed()
                    {
                        state.clash_services_edited = true;
                    }
                    if glass_checkbox(
                        &mut cols[1],
                        &mut state.clash_services.youtube,
                        "YouTube (выкл. — через прокси Clash)",
                    )
                    .changed()
                    {
                        state.clash_services_edited = true;
                    }
                });
            });

            if state.clash.has_adaptive_group {
                if let Some(fb) = state.clash.fallback_group.as_deref() {
                    ui.add_space(6.0_f32);
                    let fb_clean = sanitize_ui_emoji(fb);
                    ui.label(
                        RichText::new(format!(
                            "Цель правил: AdaptiveDPI (fallback) · авторезерв при сбое: {fb_clean}"
                        ))
                        .size(12.0_f32)
                        .color(theme::TEXT_SECONDARY),
                    );
                }
            }
            if state.clash.checked && state.clash.patched && !state.clash.has_adaptive_group {
                ui.add_space(4.0_f32);
                if let Some(fb) = state.clash.fallback_group.as_deref() {
                    let fb_clean = sanitize_ui_emoji(fb);
                    ui.label(
                        RichText::new(format!(
                            "Цель правил: DIRECT (требуется обновление для авторезерва {fb_clean})."
                        ))
                        .size(12.0_f32)
                        .color(theme::ACCENT_AMBER),
                    );
                } else if state.clash.has_proxy_groups_section {
                    ui.label(
                        RichText::new(
                            "В секции proxy-groups не найдена подходящая резервная группа — правила работают в прямом режиме DIRECT.",
                        )
                        .size(12.0_f32)
                        .color(theme::TEXT_SECONDARY),
                    );
                } else {
                    ui.label(
                        RichText::new(
                            "В профиле нет секции proxy-groups — правила работают в прямом режиме DIRECT.",
                        )
                        .size(12.0_f32)
                        .color(theme::TEXT_SECONDARY),
                    );
                }
            }
        });

        ui.add_space(8.0_f32);
        let any_selected = state.clash_services.any_selected();
        let can_apply = !state.busy && any_selected;
        let patch_label = if already_patched {
            "Обновить правила в файле"
        } else {
            "Добавить правила в файл"
        };
        ui.horizontal_wrapped(|ui| {
            if accent_button(
                ui,
                can_apply,
                patch_label,
                theme::ACCENT_BLUE,
                vec2(216.0_f32, 36.0_f32),
            )
            .clicked()
            {
                action = Some(UiAction::SetupClashVerge);
            }
            if secondary_button(ui, !state.busy, "Проверить").clicked() {
                action = Some(UiAction::CheckClashVerge);
            }
            let can_restore_backup = state.clash.malformed_markers && state.clash.backup_exists;
            let can_restore =
                !state.busy && (!state.clash.checked || state.clash.patched || can_restore_backup);
            let restore_label = if can_restore_backup {
                "Восстановить из бэкапа"
            } else {
                "Отменить изменения"
            };
            if secondary_button(ui, can_restore, restore_label).clicked() {
                action = Some(UiAction::RestoreClashVerge);
            }
            if secondary_button(ui, effective_path.is_some(), "Показать в папке").clicked()
            {
                action = Some(UiAction::RevealClashProfile);
            }
        });
        if !any_selected {
            ui.add_space(4.0_f32);
            ui.label(
                RichText::new("Выберите хотя бы один сервис или нажмите «Отменить изменения».")
                    .size(12.0_f32)
                    .color(theme::ACCENT_AMBER),
            );
        }

        if state.last_action_slot == Some(ActionSlot::Clash) {
            render_action_feedback(ui, state);
        }
    });

    action
}

/// Renders Tab 3: Strategy calibration screen.
pub fn render_calibrate_tab(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    glass_card(ui, |ui| {
        ui.label(
            RichText::new("Автоподбор стратегии")
                .size(16.0_f32)
                .strong(),
        );
        ui.add_space(4.0_f32);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Проверяет рабочие стратегии для выбранного сервиса в пробном режиме (конфиг не перезаписывается). Обычно занимает 40–60 секунд на один сервис и 2–3 минуты для всех сразу.",
                )
                .size(13.0_f32)
                .color(theme::TEXT_SECONDARY),
            )
            .wrap(),
        );
        ui.add_space(14.0_f32);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Сервис:").size(13.5_f32).strong());
            ui.add_enabled_ui(!state.busy, |ui| {
                egui::ComboBox::from_id_salt("calibrate_target_combo")
                    .width(170.0_f32)
                    .selected_text(state.calibrate_target.label())
                    .show_ui(ui, |ui| {
                        for target in CalibrateTarget::ALL {
                            ui.selectable_value(
                                &mut state.calibrate_target,
                                target,
                                target.label(),
                            );
                        }
                    });
            });
            if accent_button(
                ui,
                !state.busy,
                "Запустить подбор",
                theme::ACCENT_BLUE,
                vec2(168.0_f32, 36.0_f32),
            )
            .clicked()
            {
                action = Some(UiAction::Calibrate);
            }
        });

        if let Some(comp) = &state.last_calibrate_comparison {
            ui.add_space(12.0_f32);
            glass_subpanel(ui, |ui| {
                ui.label(
                    RichText::new("Сводка: было → стало")
                        .size(13.5_f32)
                        .strong(),
                );
                ui.add_space(4.0_f32);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("улучшено: {}", comp.improved))
                            .size(12.5_f32)
                            .color(theme::synced_color(ui.ctx(), theme::ACCENT_GREEN)),
                    );
                    ui.label(
                        RichText::new(format!("без изменений: {}", comp.kept_ok))
                            .size(12.5_f32)
                            .color(theme::TEXT_SECONDARY),
                    );
                    ui.label(
                        RichText::new(format!("регрессии: {}", comp.regressed))
                            .size(12.5_f32)
                            .color(if comp.regressed > 0 {
                                theme::ACCENT_RED
                            } else {
                                theme::TEXT_SECONDARY
                            }),
                    );
                    ui.label(
                        RichText::new(format!("сбой: {}", comp.still_failed))
                            .size(12.5_f32)
                            .color(theme::TEXT_SECONDARY),
                    );
                    ui.label(
                        RichText::new(format!("напрямую OK: {}", comp.direct_ok))
                            .size(12.5_f32)
                            .color(theme::TEXT_SECONDARY),
                    );
                    ui.label(
                        RichText::new(format!("пропущено: {}", comp.skipped))
                            .size(12.5_f32)
                            .color(theme::TEXT_SECONDARY),
                    );
                });
                if comp.has_local_read_limit {
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new(
                            "Stage 2: достигнут локальный лимит чтения (local_read_limit).",
                        )
                        .size(12.0_f32)
                        .color(theme::ACCENT_AMBER),
                    );
                }
                if let Some(reason) = &comp.apply_blocked_reason {
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new(format!("Применение заблокировано: {reason}"))
                            .size(12.0_f32)
                            .color(theme::ACCENT_RED),
                    );
                }
                ui.add_space(8.0_f32);
                let can_apply = !state.busy && comp.can_apply();
                if accent_button(
                    ui,
                    can_apply,
                    "Применить найденные стратегии",
                    theme::ACCENT_GREEN,
                    vec2(248.0_f32, 34.0_f32),
                )
                .clicked()
                {
                    action = Some(UiAction::CalibrateApply);
                }
            });
        }

        if state.last_action_slot == Some(ActionSlot::Calibrate) {
            render_action_feedback(ui, state);
        }
    });

    action
}

/// Renders Tab 4: Expert telemetry only (no duplicated Simple controls).
pub fn render_expert_tab(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    glass_card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Стратегии (Ladder)").size(16.5_f32).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let copy_text = if state.issue_report_copied {
                    "Скопировано"
                } else {
                    "Скопировать отчёт для Issue"
                };
                if secondary_button(ui, true, copy_text).clicked() {
                    action = Some(UiAction::CopyIssueReport);
                }
            });
        });
        ui.add_space(8.0_f32);
        if state.ladder.is_empty() {
            let msg = if state.service_available {
                "Стратегии появятся после первого обращения к сайтам из списка правил."
            } else {
                "Активных стратегий пока нет."
            };
            ui.label(RichText::new(msg).color(theme::TEXT_SECONDARY));
        } else {
            egui::ScrollArea::horizontal()
                .id_salt("ladder_hscroll")
                .show(ui, |ui| {
                    egui::Grid::new("ladder_grid")
                        .striped(true)
                        .spacing([22.0_f32, 7.0_f32])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Стратегия").strong());
                            ui.label(RichText::new("Оценка").strong());
                            ui.label(RichText::new("Трафик").strong());
                            ui.label(RichText::new("Доменов").strong());
                            ui.label(RichText::new("Статус").strong());
                            ui.end_row();

                            for entry in &state.ladder {
                                ui.label(RichText::new(&entry.strategy).monospace());
                                ui.label(entry.score.to_string());
                                ui.label(format_bytes_human(entry.goodput_bytes));
                                ui.label(entry.domains_count.to_string());
                                ui.label(entry.state_label);
                                ui.end_row();
                            }
                        });
                });
        }
    });

    ui.add_space(14.0_f32);

    glass_card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Домены (Verdict Board)")
                    .size(16.5_f32)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                glass_checkbox(ui, &mut state.expert_only_active, "Только активные");
            });
        });
        ui.add_space(8.0_f32);
        let rows: Vec<_> = state
            .verdicts
            .iter()
            .filter(|r| {
                !state.expert_only_active
                    || r.active_strategy != "-"
                    || r.kind != VerdictKind::Testing
                    || r.switches > 0
                    || r.server_bytes_after_hello.is_some_and(|b| b > 0)
            })
            .collect();
        if rows.is_empty() {
            let empty_msg = if state.expert_only_active && !state.verdicts.is_empty() {
                format!(
                    "Трафик по {} настроенным правилам ещё не прошёл. Откройте YouTube, Discord или X, либо снимите «Только активные», чтобы увидеть все правила.",
                    state.verdicts.len()
                )
            } else {
                "Нет подходящих доменов. Снимите «Только активные», чтобы увидеть все.".to_owned()
            };
            ui.add(egui::Label::new(RichText::new(empty_msg).color(theme::TEXT_SECONDARY)).wrap());
        } else {
            egui::ScrollArea::horizontal()
                .id_salt("verdict_board_hscroll")
                .show(ui, |ui| {
                    egui::Grid::new("verdict_board_grid")
                        .striped(true)
                        .spacing([20.0_f32, 6.0_f32])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Домен").strong());
                            ui.label(RichText::new("Статус").strong());
                            ui.label(RichText::new("Стратегия").strong());
                            ui.label(RichText::new("Смены").strong());
                            ui.label(RichText::new("Трафик").strong());
                            ui.label(RichText::new("Причина").strong());
                            ui.end_row();

                            for row in &rows {
                                let is_expanded = state.expanded_verdict_domain.as_deref()
                                    == Some(row.domain.as_str());
                                let domain_label = if is_expanded {
                                    format!("v {}", row.domain)
                                } else {
                                    format!("> {}", row.domain)
                                };
                                if ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(domain_label).color(theme::TEXT_PRIMARY),
                                        )
                                        .sense(Sense::click()),
                                    )
                                    .clicked()
                                {
                                    if is_expanded {
                                        state.expanded_verdict_domain = None;
                                    } else {
                                        state.expanded_verdict_domain = Some(row.domain.clone());
                                    }
                                }
                                ui.colored_label(verdict_color(row.kind), row.kind.tag());
                                ui.label(RichText::new(&row.active_strategy).monospace());
                                ui.label(row.switches.to_string());
                                let traffic = match row.server_bytes_after_hello {
                                    Some(bytes) => format_bytes_human(bytes),
                                    None => "—".to_owned(),
                                };
                                ui.label(traffic);
                                ui.label(&row.last_switch_reason);
                                ui.end_row();
                            }
                        });
                });

            // Expandable B05 telemetry details strictly inside Expert tab.
            if let Some(expanded_domain) = state.expanded_verdict_domain.as_deref() {
                if let Some(detail) = rows.iter().find(|r| r.domain == expanded_domain) {
                    ui.add_space(10.0_f32);
                    glass_subpanel(ui, |ui| {
                        ui.label(
                            RichText::new(format!("Детали выбора: {}", detail.domain))
                                .size(13.5_f32)
                                .strong(),
                        );
                        if let Some(hold) = &detail.switch_hold_reason {
                            let label = crate::model::switch_hold_reason_label_ru(&hold.reason);
                            let rem = hold
                                .remaining_secs
                                .map(|s| format!(" (осталось {s} с)"))
                                .unwrap_or_default();
                            ui.label(
                                RichText::new(format!("Удержание: {label}{rem}"))
                                    .size(12.5_f32)
                                    .color(theme::ACCENT_AMBER),
                            );
                        }
                        if let Some(ws) = &detail.would_switch {
                            ui.label(
                                RichText::new(format!(
                                    "Shadow-кандидат: {} (причина: {}, evidence: {}, бюджет: {})",
                                    ws.candidate, ws.reason, ws.evidence, ws.budget_remaining
                                ))
                                .size(12.0_f32)
                                .color(theme::TEXT_SECONDARY),
                            );
                        }
                        let mut counters = Vec::new();
                        if let Some(b) = detail.switch_budget_remaining {
                            counters.push(format!("бюджет смен: {b}"));
                        }
                        if let Some(d) = detail.dwell_remaining_secs.filter(|&v| v > 0) {
                            counters.push(format!("dwell: {d} с"));
                        }
                        if let Some(p) = detail.probe_budget_remaining {
                            counters.push(format!("бюджет проб: {p}"));
                        }
                        if detail.success_guard_active {
                            counters.push("guard успеха: активен".to_owned());
                        }
                        if let Some(sb) = detail.sweep_backoff_remaining_secs.filter(|&v| v > 0) {
                            counters.push(format!("sweep backoff: {sb} с"));
                        }
                        if !counters.is_empty() {
                            ui.label(
                                RichText::new(counters.join(" · "))
                                    .size(12.0_f32)
                                    .color(theme::TEXT_SECONDARY),
                            );
                        }
                        if !detail.quarantined_strategies.is_empty() {
                            let q_text: Vec<String> = detail
                                .quarantined_strategies
                                .iter()
                                .map(|q| format!("{} ({} с)", q.strategy, q.remaining_seconds))
                                .collect();
                            ui.label(
                                RichText::new(format!("Карантин: {}", q_text.join(", ")))
                                    .size(12.0_f32)
                                    .color(theme::ACCENT_RED),
                            );
                        }
                        if !detail.strategies.is_empty() {
                            ui.add_space(4.0_f32);
                            for stat in &detail.strategies {
                                let pct = stat
                                    .success_ppm
                                    .map(|ppm| format!("{:.0}%", f64::from(ppm) / 10_000.0))
                                    .unwrap_or_else(|| "—".to_owned());
                                let ttfb = stat
                                    .ttfb_micros
                                    .map(|us| format!("{:.1} ms", us as f64 / 1000.0))
                                    .unwrap_or_else(|| "—".to_owned());
                                ui.label(
                                    RichText::new(format!(
                                        "  {} — попыток: {}, успехов: {}, доля: {}, TTFB: {}",
                                        stat.strategy, stat.attempts, stat.successes, pct, ttfb
                                    ))
                                    .monospace()
                                    .size(11.5_f32)
                                    .color(theme::TEXT_SECONDARY),
                                );
                            }
                        }
                    });
                }
            }
        }
    });

    action
}

/// Renders Tab 5: Settings (service & autostart, updates, config folder, safe uninstall).
pub fn render_settings_tab(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    // Card 1: Service & Autostart.
    glass_card(ui, |ui| {
        ui.label(RichText::new("Служба и автозапуск").size(16.5_f32).strong());
        ui.add_space(6.0_f32);
        let (auto_text, auto_color) = match state.autostart_enabled {
            Some(true) => ("Автозапуск включён", theme::ACCENT_GREEN),
            Some(false) => ("Автозапуск выключен", theme::ACCENT_AMBER),
            None => ("Статус неизвестен", theme::TEXT_SECONDARY),
        };
        ui.horizontal_wrapped(|ui| {
            let service_badge_color = if !state.service_available || state.snapshot.fatal.is_some()
            {
                theme::ACCENT_RED
            } else if state.snapshot.paused {
                theme::ACCENT_AMBER
            } else {
                theme::ACCENT_GREEN
            };
            status_badge(ui, state.service_status_headline(), service_badge_color);
            status_badge(ui, auto_text, auto_color);
        });
        ui.add_space(10.0_f32);
        ui.horizontal_wrapped(|ui| {
            let toggle_auto_label = if matches!(state.autostart_enabled, Some(true)) {
                "Выключить автозапуск"
            } else {
                "Включить автозапуск"
            };
            if accent_button(
                ui,
                !state.busy,
                toggle_auto_label,
                if matches!(state.autostart_enabled, Some(true)) {
                    theme::ACCENT_BLUE
                } else {
                    theme::ACCENT_GREEN
                },
                vec2(190.0_f32, 36.0_f32),
            )
            .on_hover_text("Включить или выключить отложенный автозапуск службы AdaptiveDPI (требуются права администратора)")
            .clicked()
            {
                action = Some(UiAction::ToggleAutostart);
            }

            if state.service_available {
                if secondary_button(ui, !state.busy, "Остановить службу")
                    .on_hover_text("Остановить системную службу AdaptiveDPI")
                    .clicked()
                {
                    action = Some(UiAction::StopService);
                }
            } else if accent_button(
                ui,
                !state.busy,
                "Включить службу",
                theme::ACCENT_GREEN,
                vec2(168.0_f32, 36.0_f32),
            )
            .on_hover_text("Запустить системную службу AdaptiveDPI")
            .clicked()
            {
                action = Some(UiAction::PrimaryToggle);
            }
        });

        if state.last_action_slot == Some(ActionSlot::Overview)
            && state.last_action_label.as_deref().is_some_and(|label| {
                label.starts_with("Запуск службы")
                    || label.starts_with("Остановка службы")
                    || label.starts_with("Включение автозапуска")
                    || label.starts_with("Отключение автозапуска")
            })
        {
            render_action_feedback(ui, state);
        }
    });

    ui.add_space(14.0_f32);

    // Card 2: Updates.
    glass_card(ui, |ui| {
        ui.label(
            RichText::new("Обновление AdaptiveDPI")
                .size(16.5_f32)
                .strong(),
        );
        ui.add_space(6.0_f32);
        let svc_ver = if state.service_available {
            state.snapshot.version.as_deref().unwrap_or("неизвестна")
        } else {
            "остановлена"
        };
        ui.label(
            RichText::new(format!(
                "Интерфейс: v{} · Служба: {}{}",
                state.gui_version(),
                if state.service_available && state.snapshot.version.is_some() {
                    "v"
                } else {
                    ""
                },
                svc_ver
            ))
            .size(13.0_f32)
            .color(theme::TEXT_SECONDARY),
        );

        if state.version_mismatch().is_some() {
            ui.add_space(8.0_f32);
            glass_subpanel(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Версия интерфейса отличается от версии службы — скачайте новый AdaptiveDPI-Setup.exe со страницы релизов, чтобы обновить интерфейс.",
                        )
                        .size(12.5_f32)
                        .color(theme::ACCENT_AMBER),
                    )
                    .wrap(),
                );
            });
        }

        let available_update = state.available_update_version().map(str::to_owned);
        if state.update_check.checked {
            ui.add_space(8.0_f32);
            let is_up_to_date_display = available_update.is_none() && state.update_check.up_to_date;
            ui.add(
                egui::Label::new(
                    RichText::new(&state.update_check.summary)
                        .size(13.0_f32)
                        .color(theme::synced_color(
                            ui.ctx(),
                            if is_up_to_date_display {
                                theme::ACCENT_GREEN
                            } else {
                                theme::ACCENT_AMBER
                            },
                        )),
                )
                .wrap(),
            );
        }

        ui.add_space(10.0_f32);
        ui.horizontal_wrapped(|ui| {
            if let Some(new_ver) = &available_update {
                if accent_button(
                    ui,
                    !state.busy,
                    &format!("Обновить приложение (v{new_ver})"),
                    theme::ACCENT_GREEN,
                    vec2(236.0_f32, 36.0_f32),
                )
                .clicked()
                {
                    action = Some(UiAction::FullAppUpdate);
                }
                let service_lagging = state
                    .snapshot
                    .version
                    .as_deref()
                    .is_some_and(|svc| crate::model::is_version_newer(new_ver, svc));
                if service_lagging && secondary_button(ui, !state.busy, "Только службу").clicked()
                {
                    action = Some(UiAction::ApplyUpdate);
                }
            }
            if accent_button(
                ui,
                !state.busy,
                "Проверить обновления",
                theme::ACCENT_BLUE,
                vec2(190.0_f32, 36.0_f32),
            )
            .on_hover_text("Проверить наличие новой подписанной версии AdaptiveDPI на GitHub")
            .clicked()
            {
                action = Some(UiAction::CheckUpdate);
            }
            if secondary_button(ui, true, "Открыть релизы GitHub").clicked() {
                action = Some(UiAction::OpenReleasesPage);
            }
        });
        ui.add_space(6.0_f32);
        let update_hint = if available_update.is_some() {
            "Скачает подписанный установщик, проверит цифровую подпись, автоматически заменит старую версию на новую и сохранит настройки и автозапуск."
        } else {
            "Если в релизе обновлялся интерфейс или драйвер WinDivert, запустите новый AdaptiveDPI-Setup.exe — настройки и автозапуск сохранятся."
        };
        ui.add(
            egui::Label::new(
                RichText::new(update_hint)
                    .size(12.0_f32)
                    .color(theme::TEXT_SECONDARY),
            )
            .wrap(),
        );

        if state.last_action_slot == Some(ActionSlot::Settings)
            && state.last_action_label.as_deref().is_some_and(|label| {
                label.starts_with("Проверка обновлений")
                    || label.starts_with("Обновление службы")
                    || label.starts_with("Загрузка обновления")
                    || label.starts_with("Страница релизов")
            })
        {
            render_action_feedback(ui, state);
        }
    });

    ui.add_space(14.0_f32);

    // Card 2b: Custom domains (`U02`).
    glass_card(ui, |ui| {
        ui.label(RichText::new("Свои домены").size(16.5_f32).strong());
        ui.add_space(6.0_f32);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Добавление или удаление пользовательского домена (например, example.com) через adpi-cli. Для добавления или удаления нужны права администратора (или меню adpi-setup [S]).",
                )
                .size(12.5_f32)
                .color(theme::TEXT_SECONDARY),
            )
            .wrap(),
        );
        ui.add_space(8.0_f32);
        ui.horizontal_wrapped(|ui| {
            let input_w = (ui.available_width() - 250.0_f32).clamp(160.0_f32, 320.0_f32);
            let domain_resp = ui.add_enabled(
                !state.busy,
                egui::TextEdit::singleline(&mut state.user_domain_input)
                    .hint_text("example.com")
                    .desired_width(input_w),
            );
            let enter_pressed =
                domain_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if enter_pressed && !state.busy {
                action = Some(UiAction::AddUserDomain);
            }
            if accent_button(
                ui,
                !state.busy,
                "Добавить",
                theme::ACCENT_GREEN,
                vec2(106.0_f32, 32.0_f32),
            )
            .on_hover_text("Добавить введённый домен в конфигурацию (Enter)")
            .clicked()
            {
                action = Some(UiAction::AddUserDomain);
            }
            if secondary_button(ui, !state.busy, "Удалить")
                .on_hover_text("Удалить введённый пользовательский домен")
                .clicked()
            {
                action = Some(UiAction::RemoveUserDomain);
            }
        });
        if let Some(err) = &state.user_domain_error {
            ui.add_space(6.0_f32);
            ui.colored_label(theme::ACCENT_RED, err);
        }
        if state.last_action_slot == Some(ActionSlot::Settings)
            && state.last_action_label.as_deref().is_some_and(|label| {
                label.starts_with("Добавление домена") || label.starts_with("Удаление домена")
            })
        {
            render_action_feedback(ui, state);
        }
    });

    ui.add_space(14.0_f32);

    // Card 3: Files & Uninstall.
    glass_card(ui, |ui| {
        ui.label(RichText::new("Файлы и удаление").size(16.5_f32).strong());
        ui.add_space(6.0_f32);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Файлы конфигурации (service.toml, domains.toml, strategies.toml) хранятся в %ProgramData%\\AdaptiveDPI.",
                )
                .size(12.5_f32)
                .color(theme::TEXT_SECONDARY),
            )
            .wrap(),
        );
        ui.add_space(10.0_f32);
        ui.horizontal_wrapped(|ui| {
            if secondary_button(ui, true, "Открыть папку настроек").clicked() {
                action = Some(UiAction::OpenSettingsFolder);
            }
            if !state.confirm_uninstall
                && secondary_button(ui, !state.busy, "Удалить AdaptiveDPI").clicked()
            {
                state.confirm_uninstall = true;
            }
        });

        if state.confirm_uninstall {
            ui.add_space(10.0_f32);
            glass_subpanel(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Удалить службу, драйвер и ярлыки AdaptiveDPI? Окно программы закроется автоматически.",
                        )
                        .size(13.0_f32)
                        .color(theme::ACCENT_RED),
                    )
                    .wrap(),
                );
                ui.add_space(8.0_f32);
                ui.horizontal_wrapped(|ui| {
                    if accent_button(
                        ui,
                        !state.busy,
                        "Да, удалить",
                        theme::ACCENT_RED,
                        vec2(140.0_f32, 34.0_f32),
                    )
                    .clicked()
                    {
                        action = Some(UiAction::UninstallApp);
                    }
                    if secondary_button(ui, true, "Отмена").clicked() {
                        state.confirm_uninstall = false;
                    }
                });
            });
        }

        if state.last_action_slot == Some(ActionSlot::Settings)
            && state.last_action_label.as_deref().is_some_and(|label| {
                label.starts_with("Папка настроек") || label.starts_with("Удаление AdaptiveDPI")
            })
        {
            render_action_feedback(ui, state);
        }
    });

    action
}

fn render_action_feedback(ui: &mut Ui, state: &GuiState) {
    let Some(output) = &state.last_action_output else {
        return;
    };
    if output.trim().is_empty() && state.last_action_summary.is_none() {
        return;
    }
    ui.add_space(12.0_f32);
    glass_subpanel(ui, |ui| {
        if let Some(label) = &state.last_action_label {
            ui.label(RichText::new(label).size(12.5_f32).strong());
            ui.add_space(3.0_f32);
        }
        if let Some(summary) = &state.last_action_summary {
            ui.add(egui::Label::new(RichText::new(summary).size(13.0_f32)).wrap());
            ui.add_space(4.0_f32);
            ui.collapsing("Подробности (JSON)", |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("raw_action_output_scroll")
                    .max_height(140.0_f32)
                    .show(ui, |ui| {
                        ui.monospace(output);
                    });
            });
        } else {
            egui::ScrollArea::vertical()
                .id_salt("action_output_scroll")
                .max_height(140.0_f32)
                .show(ui, |ui| {
                    ui.monospace(output);
                });
        }
    });
}
