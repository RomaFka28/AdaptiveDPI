//! Immediate-mode `egui` views for Simple and Expert modes.

use eframe::egui::{self, Color32, RichText, Ui};

use crate::ipc_client::CalibrateTarget;
use crate::model::{GuiMode, PillStatus, StatusPill, VerdictKind};
use crate::state::GuiState;

/// User action emitted by rendering controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiAction {
    /// Primary Start/Pause/Resume button in Simple mode.
    PrimaryToggle,
    /// Refresh status, selection, and Clash Verge status.
    Refresh,
    /// Open native Windows file picker for Clash Verge `.yaml`.
    PickClashProfile,
    /// Cancel currently running cancellable CLI operation.
    CancelAction,
    /// «Статус Clash Verge»
    CheckClashVerge,
    /// «Настроить с Clash Verge»
    SetupClashVerge,
    /// «Откатить Clash Verge»
    RestoreClashVerge,
    /// «Диагностика»
    Diagnose,
    /// «Калибровка»
    Calibrate,
    /// «Скопировать отчёт для Issue»
    CopyIssueReport,
}

fn pill_color(status: PillStatus) -> Color32 {
    match status {
        PillStatus::Healthy => Color32::from_rgb(46, 160, 67),
        PillStatus::Warning => Color32::from_rgb(210, 153, 34),
        PillStatus::Offline => Color32::from_rgb(218, 54, 51),
        PillStatus::Unknown => Color32::from_rgb(139, 148, 158),
    }
}

fn verdict_color(kind: VerdictKind) -> Color32 {
    match kind {
        VerdictKind::Valid => Color32::from_rgb(46, 160, 67),
        VerdictKind::Testing => Color32::from_rgb(88, 166, 255),
        VerdictKind::Error => Color32::from_rgb(218, 54, 51),
        VerdictKind::BreakerOpen => Color32::from_rgb(210, 153, 34),
    }
}

/// Renders the top header bar with Simple/Expert toggle and refresh button.
pub fn render_header(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;
    ui.horizontal(|ui| {
        ui.heading("AdaptiveDPI");
        ui.separator();
        ui.selectable_value(&mut state.mode, GuiMode::Simple, "Simple");
        ui.selectable_value(&mut state.mode, GuiMode::Expert, "Expert");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let label = if state.busy {
                "Обновление..."
            } else {
                "Обновить"
            };
            if ui
                .add_enabled(!state.busy, egui::Button::new(label))
                .clicked()
            {
                action = Some(UiAction::Refresh);
            }
            if let Some(version) = &state.snapshot.version {
                ui.label(RichText::new(format!("v{version}")).weak());
            }
        });
    });
    action
}

/// Renders the Simple mode view: one main button, status pills, and Clash profile selector.
pub fn render_simple_view(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    ui.add_space(8.0);
    ui.vertical_centered(|ui| {
        let headline_color = if !state.service_available || state.snapshot.fatal.is_some() {
            Color32::from_rgb(218, 54, 51)
        } else if state.snapshot.paused {
            Color32::from_rgb(210, 153, 34)
        } else {
            Color32::from_rgb(46, 160, 67)
        };
        ui.label(
            RichText::new(state.service_status_headline())
                .color(headline_color)
                .strong(),
        );
        ui.add_space(4.0);

        let button_text = RichText::new(state.primary_button_label()).size(20.0);
        let button = egui::Button::new(button_text).min_size(egui::vec2(260.0, 52.0));
        if ui.add_enabled(!state.busy, button).clicked() {
            action = Some(UiAction::PrimaryToggle);
        }

        if let Some(err) = &state.last_error {
            ui.add_space(6.0);
            ui.colored_label(Color32::from_rgb(218, 54, 51), err);
        }
    });

    ui.add_space(12.0);
    let pills = state.status_pills();
    ui.columns(2, |columns| {
        render_pill(&mut columns[0], &pills[0]);
        columns[0].add_space(8.0);
        render_pill(&mut columns[0], &pills[2]);

        render_pill(&mut columns[1], &pills[1]);
        columns[1].add_space(8.0);
        render_pill(&mut columns[1], &pills[3]);
    });

    ui.add_space(12.0);
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.label(RichText::new("Профиль Clash Verge (.yaml)").strong());
        if !state.detected_clash_profiles.is_empty() {
            egui::ComboBox::from_id_salt("clash_profile_combo")
                .width(ui.available_width() - 8.0)
                .selected_text(if state.clash_profile_path.is_empty() {
                    "Автопоиск"
                } else {
                    state.clash_profile_path.as_str()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.clash_profile_path, String::new(), "Автопоиск");
                    for candidate in &state.detected_clash_profiles {
                        ui.selectable_value(
                            &mut state.clash_profile_path,
                            candidate.clone(),
                            candidate,
                        );
                    }
                });
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.clash_profile_path)
                    .desired_width((ui.available_width() - 140.0).max(160.0))
                    .hint_text("Пусто — автопоиск, или нажмите «Выбрать файл...»"),
            );
            if ui
                .add_enabled(!state.busy, egui::Button::new("Выбрать файл..."))
                .clicked()
            {
                action = Some(UiAction::PickClashProfile);
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!state.busy, egui::Button::new("Проверить статус"))
                .clicked()
            {
                action = Some(UiAction::CheckClashVerge);
            }
            if ui
                .add_enabled(!state.busy, egui::Button::new("Применить (patch)"))
                .clicked()
            {
                action = Some(UiAction::SetupClashVerge);
            }
            if ui
                .add_enabled(!state.busy, egui::Button::new("Откатить"))
                .clicked()
            {
                action = Some(UiAction::RestoreClashVerge);
            }
        });
        ui.label(
            RichText::new("1. Выберите .yaml (или оставьте Автопоиск) → 2. Нажмите «Применить (patch)», чтобы направить сайты AdaptiveDPI в DIRECT.")
                .small()
                .weak(),
        );
    });

    action
}

fn render_pill(ui: &mut Ui, pill: &StatusPill) {
    let color = pill_color(pill.status);
    egui::Frame::group(ui.style())
        .stroke(egui::Stroke::new(1.5_f32, color))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(pill.status.tag()).color(color).strong());
                ui.label(RichText::new(pill.label).strong());
            });
            ui.label(RichText::new(&pill.value).size(15.0));
            if !pill.detail.is_empty() {
                ui.label(RichText::new(&pill.detail).small().weak());
            }
        });
}

/// Renders the Expert mode view: Verdict Board and strategy Ladder.
pub fn render_expert_view(ui: &mut Ui, state: &GuiState) {
    ui.add_space(6.0);
    ui.heading("Verdict Board");
    if state.verdicts.is_empty() {
        ui.label(RichText::new("Нет данных о доменах (служба недоступна или список пуст).").weak());
    } else {
        egui::ScrollArea::horizontal()
            .id_salt("verdict_board_hscroll")
            .show(ui, |ui| {
                egui::Grid::new("verdict_board_grid")
                    .striped(true)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Domain").strong());
                        ui.label(RichText::new("Verdict").strong());
                        ui.label(RichText::new("Strategy").strong());
                        ui.label(RichText::new("Switches").strong());
                        ui.label(RichText::new("Goodput").strong());
                        ui.label(RichText::new("Reason").strong());
                        ui.end_row();

                        for row in &state.verdicts {
                            ui.label(&row.domain);
                            ui.colored_label(verdict_color(row.kind), row.kind.tag());
                            ui.label(&row.active_strategy);
                            ui.label(row.switches.to_string());
                            let traffic = match row.server_bytes_after_hello {
                                Some(bytes) => format!("{bytes} B"),
                                None => "n/a".to_owned(),
                            };
                            ui.label(traffic);
                            ui.label(&row.last_switch_reason);
                            ui.end_row();
                        }
                    });
            });
    }

    ui.add_space(14.0);
    ui.heading("Ladder");
    if state.ladder.is_empty() {
        ui.label(RichText::new("Лестница стратегий пока пуста.").weak());
    } else {
        egui::ScrollArea::horizontal()
            .id_salt("ladder_hscroll")
            .show(ui, |ui| {
                egui::Grid::new("ladder_grid")
                    .striped(true)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Strategy").strong());
                        ui.label(RichText::new("Score").strong());
                        ui.label(RichText::new("Goodput").strong());
                        ui.label(RichText::new("Domains").strong());
                        ui.label(RichText::new("State").strong());
                        ui.end_row();

                        for entry in &state.ladder {
                            ui.label(&entry.strategy);
                            ui.label(entry.score.to_string());
                            ui.label(format!("{} B", entry.goodput_bytes));
                            ui.label(entry.domains_count.to_string());
                            ui.label(entry.state_label);
                            ui.end_row();
                        }
                    });
            });
    }
}

/// Renders the shared bottom action bar, busy spinner with cancel button, and output preview.
pub fn render_actions_bar(ui: &mut Ui, state: &mut GuiState, can_cancel: bool) -> Option<UiAction> {
    let mut action = None;
    ui.separator();

    if state.busy {
        ui.horizontal(|ui| {
            ui.spinner();
            let what = state.active_action.as_deref().unwrap_or("Операция");
            let elapsed = state
                .action_started_at
                .map(|t| format!(" ({} сек)", t.elapsed().as_secs()))
                .unwrap_or_default();
            ui.label(RichText::new(format!("Выполняется: {what}{elapsed}...")).strong());
            if can_cancel && ui.button("Отмена").clicked() {
                action = Some(UiAction::CancelAction);
            }
        });
        ui.add_space(4.0);
    }

    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(!state.busy, egui::Button::new("Диагностика"))
            .clicked()
        {
            action = Some(UiAction::Diagnose);
        }
        if ui
            .add_enabled(!state.busy, egui::Button::new("Калибровка"))
            .clicked()
        {
            action = Some(UiAction::Calibrate);
        }
        ui.add_enabled_ui(!state.busy, |ui| {
            egui::ComboBox::from_id_salt("calibrate_target_combo")
                .width(120.0)
                .selected_text(state.calibrate_target.label())
                .show_ui(ui, |ui| {
                    for target in CalibrateTarget::ALL {
                        ui.selectable_value(&mut state.calibrate_target, target, target.label());
                    }
                });
        });
        if ui.button("Скопировать отчёт для Issue").clicked() {
            action = Some(UiAction::CopyIssueReport);
        }
        if state.issue_report_copied {
            ui.label(RichText::new("Скопировано").color(Color32::from_rgb(46, 160, 67)));
        }
    });

    if let Some(output) = &state.last_action_output {
        if !output.trim().is_empty() {
            ui.add_space(6.0);
            if let Some(label) = &state.last_action_label {
                ui.label(RichText::new(label).small().strong());
            }
            if let Some(summary) = &state.last_action_summary {
                ui.label(summary);
                ui.collapsing("Показать сырой вывод (JSON)", |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("raw_action_output_scroll")
                        .max_height(160.0)
                        .show(ui, |ui| {
                            ui.monospace(output);
                        });
                });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("action_output_scroll")
                    .max_height(160.0)
                    .show(ui, |ui| {
                        ui.monospace(output);
                    });
            }
        }
    }

    action
}
