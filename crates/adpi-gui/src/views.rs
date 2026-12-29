//! Modern macOS / Apple HIG inspired `egui` views with a clean 4-tab sidebar.

use std::path::Path;

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke, Ui};

use crate::ipc_client::CalibrateTarget;
use crate::model::{NavTab, PillStatus, StatusPill, VerdictKind};
use crate::state::GuiState;
use crate::theme::{
    self, accent_button, card_frame, format_bytes_human, secondary_button, status_badge,
};

/// User action emitted by rendering controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiAction {
    /// Primary Start/Pause/Resume button in Overview.
    PrimaryToggle,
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
    /// Run strategy calibration (`calibrate --service <target> --json`).
    Calibrate,
    /// Copy redacted issue report to clipboard.
    CopyIssueReport,
}

fn pill_color(status: PillStatus) -> Color32 {
    match status {
        PillStatus::Healthy => theme::ACCENT_GREEN,
        PillStatus::Warning => theme::ACCENT_AMBER,
        PillStatus::Offline => theme::ACCENT_RED,
        PillStatus::Unknown => theme::TEXT_SECONDARY,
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

/// Renders the left macOS-style navigation sidebar.
pub fn render_sidebar(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        let dot_color = if !state.service_available || state.snapshot.fatal.is_some() {
            theme::ACCENT_RED
        } else if state.snapshot.paused {
            theme::ACCENT_AMBER
        } else {
            theme::ACCENT_GREEN
        };
        let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 5.0, dot_color);
        ui.label(
            RichText::new("AdaptiveDPI")
                .size(18.0)
                .strong()
                .color(theme::TEXT_PRIMARY),
        );
    });
    ui.add_space(14.0);

    for tab in NavTab::ALL {
        let selected = state.active_tab == tab;
        let fill = if selected {
            Color32::from_rgba_unmultiplied(
                theme::ACCENT_BLUE.r(),
                theme::ACCENT_BLUE.g(),
                theme::ACCENT_BLUE.b(),
                48,
            )
        } else {
            Color32::TRANSPARENT
        };
        let text_color = if selected {
            theme::TEXT_PRIMARY
        } else {
            theme::TEXT_SECONDARY
        };
        let btn = egui::Button::new(
            RichText::new(tab.label())
                .size(14.0)
                .color(text_color)
                .strong(),
        )
        .fill(fill)
        .stroke(if selected {
            Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(
                    theme::ACCENT_BLUE.r(),
                    theme::ACCENT_BLUE.g(),
                    theme::ACCENT_BLUE.b(),
                    110,
                ),
            )
        } else {
            Stroke::NONE
        })
        .corner_radius(CornerRadius::same(9))
        .min_size(egui::vec2(ui.available_width(), 36.0));
        if ui.add(btn).clicked() && !selected {
            action = Some(UiAction::SelectTab(tab));
        }
        ui.add_space(2.0);
    }

    ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
        ui.add_space(6.0);
        if let Some(version) = &state.snapshot.version {
            ui.label(
                RichText::new(format!("Версия {version}"))
                    .size(11.5)
                    .color(theme::TEXT_SECONDARY),
            );
        }
        ui.add_space(4.0);
        let refresh_label = if state.busy {
            "Обновление..."
        } else {
            "Обновить"
        };
        if secondary_button(ui, !state.busy, refresh_label).clicked() {
            action = Some(UiAction::Refresh);
        }
        ui.add_space(2.0);
        let copy_label = if state.issue_report_copied {
            "Отчёт скопирован"
        } else {
            "Скопировать отчёт"
        };
        if secondary_button(ui, true, copy_label).clicked() {
            action = Some(UiAction::CopyIssueReport);
        }
        ui.add_space(6.0);
        ui.separator();
    });

    action
}

/// Renders the shared busy progress banner with elapsed timer and cancel button.
pub fn render_busy_banner(ui: &mut Ui, state: &GuiState, can_cancel: bool) -> Option<UiAction> {
    if !state.busy {
        return None;
    }
    let mut action = None;
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            theme::ACCENT_BLUE.r(),
            theme::ACCENT_BLUE.g(),
            theme::ACCENT_BLUE.b(),
            28,
        ))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(
                theme::ACCENT_BLUE.r(),
                theme::ACCENT_BLUE.g(),
                theme::ACCENT_BLUE.b(),
                90,
            ),
        ))
        .corner_radius(CornerRadius::same(12))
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
                        .size(13.5)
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
    ui.add_space(12.0);
    action
}

/// Renders Tab 1: Simple user Overview dashboard.
pub fn render_overview_tab(ui: &mut Ui, state: &GuiState) -> Option<UiAction> {
    let mut action = None;

    // Hero card
    card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(state.service_status_headline())
                        .size(22.0)
                        .strong()
                        .color(theme::TEXT_PRIMARY),
                );
                ui.add_space(2.0);
                ui.label(
                    RichText::new("Локальный обход блокировок без VPN и подмены сертификатов")
                        .size(13.0)
                        .color(theme::TEXT_SECONDARY),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    let main_color = if !state.service_available || state.snapshot.fatal.is_some() {
                        theme::ACCENT_RED
                    } else if state.snapshot.paused {
                        theme::ACCENT_AMBER
                    } else {
                        theme::ACCENT_GREEN
                    };
                    status_badge(ui, state.service_status_headline(), main_color);
                    let pills = state.status_pills();
                    let clash_badge_text = match pills[3].status {
                        PillStatus::Healthy => "Clash Verge настроен",
                        PillStatus::Warning => "Clash Verge: нужна настройка",
                        _ => "Clash Verge: не проверен",
                    };
                    status_badge(ui, clash_badge_text, pill_color(pills[3].status));
                });
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let btn_color = if !state.service_available {
                    theme::ACCENT_BLUE
                } else if state.snapshot.paused {
                    theme::ACCENT_GREEN
                } else {
                    theme::ACCENT_BLUE
                };
                if accent_button(
                    ui,
                    !state.busy,
                    state.primary_button_label(),
                    btn_color,
                    egui::vec2(170.0, 44.0),
                )
                .clicked()
                {
                    action = Some(UiAction::PrimaryToggle);
                }
            });
        });

        if let Some(err) = &state.last_error {
            ui.add_space(8.0);
            ui.colored_label(theme::ACCENT_RED, err);
        }
    });

    ui.add_space(12.0);

    // 4 clean status cards
    let pills = state.status_pills();
    let titles = [
        ("Защита сети", friendly_pipeline_value(&pills[0])),
        ("Голос и игры", friendly_voice_game_value(&pills[1])),
        ("Защита DNS", friendly_dns_value(&pills[2])),
        ("Clash Verge", friendly_clash_value(&pills[3])),
    ];
    ui.columns(2, |cols| {
        render_simple_card(&mut cols[0], titles[0].0, titles[0].1, pills[0].status);
        cols[0].add_space(10.0);
        render_simple_card(&mut cols[0], titles[2].0, titles[2].1, pills[2].status);

        render_simple_card(&mut cols[1], titles[1].0, titles[1].1, pills[1].status);
        cols[1].add_space(10.0);
        let resp = render_simple_card(&mut cols[1], titles[3].0, titles[3].1, pills[3].status);
        if resp.clicked() {
            action = Some(UiAction::SelectTab(NavTab::ClashVerge));
        }
    });

    ui.add_space(12.0);

    // Quick site check card
    card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Проверка сайтов").size(16.0).strong());
                ui.label(
                    RichText::new("Быстро проверяет, открываются ли YouTube, Discord, Roblox и X.")
                        .size(12.5)
                        .color(theme::TEXT_SECONDARY),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if accent_button(
                    ui,
                    !state.busy,
                    "Проверить сайты",
                    theme::ACCENT_BLUE,
                    egui::vec2(148.0, 34.0),
                )
                .clicked()
                {
                    action = Some(UiAction::Diagnose);
                }
            });
        });

        if state.last_action_label.as_deref() == Some("Диагностика")
            || state.last_action_label.as_deref() == Some("Диагностика (ошибка)")
        {
            render_action_feedback(ui, state);
        }
    });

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
        PillStatus::Warning => ("На паузе", "Прямой режим без обхода"),
        PillStatus::Offline => ("Недоступно", "Служба не запущена или сбой"),
        PillStatus::Unknown => ("Нет данных", "Discord и Roblox"),
    }
}

fn friendly_dns_value(pill: &StatusPill) -> (&'static str, &str) {
    match pill.status {
        PillStatus::Healthy => ("Включена", pill.detail.as_str()),
        PillStatus::Warning => ("Частично", pill.detail.as_str()),
        _ => ("Нет данных", "Защищённый DNS"),
    }
}

fn friendly_clash_value(pill: &StatusPill) -> (&'static str, &str) {
    match pill.status {
        PillStatus::Healthy => ("Настроен", "DIRECT-правила добавлены"),
        PillStatus::Warning => ("Нужна настройка", "Нажмите, чтобы открыть"),
        _ => ("Не проверен", "Нажмите, чтобы выбрать .yaml"),
    }
}

fn render_simple_card(
    ui: &mut Ui,
    title: &str,
    (value, subtitle): (&str, &str),
    status: PillStatus,
) -> egui::Response {
    let color = pill_color(status);
    let inner = card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(9.0, 9.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 4.5, color);
            ui.label(RichText::new(title).size(13.0).color(theme::TEXT_SECONDARY));
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(value)
                .size(17.0)
                .strong()
                .color(theme::TEXT_PRIMARY),
        );
        ui.label(
            RichText::new(subtitle)
                .size(12.0)
                .color(theme::TEXT_SECONDARY),
        );
    });
    inner.response.interact(egui::Sense::click())
}

/// Renders Tab 2: Dedicated Clash Verge YAML setup screen.
pub fn render_clash_tab(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    card_frame().show(ui, |ui| {
        ui.label(RichText::new("Связка с Clash Verge").size(20.0).strong());
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Шаг 1. В режиме «Автопоиск» программа сама читает активный профиль из Clash Verge (profiles.yaml, поле current) — или выберите любой .yaml вручную.",
            )
            .size(13.0)
            .color(theme::TEXT_SECONDARY),
        );
        ui.label(
            RichText::new(
                "Шаг 2. Нажмите «Добавить правила в файл» — файл обновится на месте (ничего не скачивается), рядом создастся копия .adpi-backup.",
            )
            .size(13.0)
            .color(theme::TEXT_SECONDARY),
        );
        ui.label(
            RichText::new(
                "Шаг 3. Откройте Clash Verge → раздел «Профили» (Profiles) → нажмите кнопку обновления профиля, чтобы применить новые правила.",
            )
            .size(13.0)
            .color(theme::TEXT_SECONDARY),
        );
    });

    ui.add_space(12.0);

    card_frame().show(ui, |ui| {
        let is_manual = !state.clash_profile_path.trim().is_empty();
        let effective_path = state.effective_clash_profile_path().map(ToOwned::to_owned);
        let already_patched = state.clash.checked && state.clash.patched;

        ui.horizontal(|ui| {
            ui.label(RichText::new("Рабочий файл профиля").size(15.0).strong());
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
        ui.add_space(6.0);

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

        egui::Frame::new()
            .fill(theme::BG_CONTROL)
            .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(display_name).size(14.5).strong());
                        ui.label(
                            RichText::new(display_path)
                                .size(11.5)
                                .color(theme::TEXT_SECONDARY),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, !state.busy, "Выбрать файл...").clicked()
                        {
                            action = Some(UiAction::PickClashProfile);
                        }
                    });
                });
            });

        if !state.detected_clash_profiles.is_empty() {
            ui.add_space(6.0);
            let before = state.clash_profile_path.clone();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Найденные профили:")
                        .size(12.0)
                        .color(theme::TEXT_SECONDARY),
                );
                ui.add_enabled_ui(!state.busy, |ui| {
                    egui::ComboBox::from_id_salt("clash_profile_combo")
                        .width(280.0)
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
                action = Some(UiAction::CheckClashVerge);
            }
        }

        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            let patch_label = if already_patched {
                if state.clash.managed_rule_count > 0 {
                    format!("Уже настроено ({} правил)", state.clash.managed_rule_count)
                } else {
                    "Уже настроено".to_owned()
                }
            } else {
                "Добавить правила в файл".to_owned()
            };
            if accent_button(
                ui,
                !state.busy && !already_patched,
                &patch_label,
                if already_patched {
                    theme::ACCENT_GREEN
                } else {
                    theme::ACCENT_BLUE
                },
                egui::vec2(200.0, 36.0),
            )
            .clicked()
            {
                action = Some(UiAction::SetupClashVerge);
            }
            if secondary_button(ui, !state.busy, "Проверить").clicked() {
                action = Some(UiAction::CheckClashVerge);
            }
            let can_restore = !state.busy
                && (!state.clash.checked || state.clash.patched || state.clash.backup_exists);
            if secondary_button(ui, can_restore, "Отменить изменения").clicked() {
                action = Some(UiAction::RestoreClashVerge);
            }
            if secondary_button(ui, effective_path.is_some(), "Показать в папке").clicked()
            {
                action = Some(UiAction::RevealClashProfile);
            }
        });

        let is_clash_result = state.last_action_label.as_deref().is_some_and(|l| {
            l.contains("Clash")
                || l.starts_with("Профиль Clash")
                || l.starts_with("Выбор файла")
                || l.starts_with("Показать в папке")
        });
        if is_clash_result {
            render_action_feedback(ui, state);
        }
    });

    action
}

/// Renders Tab 3: Strategy calibration screen.
pub fn render_calibrate_tab(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    card_frame().show(ui, |ui| {
        ui.label(RichText::new("Подбор стратегии").size(20.0).strong());
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Проверяет рабочие стратегии для выбранного сервиса в пробном режиме (конфиг не перезаписывается). Обычно занимает 40–60 секунд на один сервис и 2–3 минуты для всех сразу.",
            )
            .size(13.0)
            .color(theme::TEXT_SECONDARY),
        );
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Сервис:").size(13.5).strong());
            ui.add_enabled_ui(!state.busy, |ui| {
                egui::ComboBox::from_id_salt("calibrate_target_combo")
                    .width(160.0)
                    .selected_text(state.calibrate_target.label())
                    .show_ui(ui, |ui| {
                        for target in CalibrateTarget::ALL {
                            ui.selectable_value(&mut state.calibrate_target, target, target.label());
                        }
                    });
            });
            if accent_button(
                ui,
                !state.busy,
                "Запустить подбор",
                theme::ACCENT_BLUE,
                egui::vec2(160.0, 36.0),
            )
            .clicked()
            {
                action = Some(UiAction::Calibrate);
            }
        });

        let is_cal_result = state
            .last_action_label
            .as_deref()
            .is_some_and(|l| l.starts_with("Калибровка"));
        if is_cal_result {
            render_action_feedback(ui, state);
        }
    });

    action
}

/// Renders Tab 4: Expert telemetry only (no duplicated Simple controls).
pub fn render_expert_tab(ui: &mut Ui, state: &mut GuiState) -> Option<UiAction> {
    let mut action = None;

    card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Стратегии (Ladder)").size(17.0).strong());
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
        ui.add_space(6.0);
        if state.ladder.is_empty() {
            ui.label(RichText::new("Активных стратегий пока нет.").color(theme::TEXT_SECONDARY));
        } else {
            egui::ScrollArea::horizontal()
                .id_salt("ladder_hscroll")
                .show(ui, |ui| {
                    egui::Grid::new("ladder_grid")
                        .striped(true)
                        .spacing([20.0, 6.0])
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

    ui.add_space(12.0);

    card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Домены (Verdict Board)").size(17.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.checkbox(&mut state.expert_only_active, "Только активные");
            });
        });
        ui.add_space(6.0);
        let rows: Vec<_> = state
            .verdicts
            .iter()
            .filter(|r| {
                !state.expert_only_active || r.kind != VerdictKind::Testing || r.switches > 0
            })
            .collect();
        if rows.is_empty() {
            ui.label(
                RichText::new(
                    "Нет подходящих доменов. Снимите «Только активные», чтобы увидеть все.",
                )
                .color(theme::TEXT_SECONDARY),
            );
        } else {
            egui::ScrollArea::horizontal()
                .id_salt("verdict_board_hscroll")
                .show(ui, |ui| {
                    egui::Grid::new("verdict_board_grid")
                        .striped(true)
                        .spacing([18.0, 5.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Домен").strong());
                            ui.label(RichText::new("Статус").strong());
                            ui.label(RichText::new("Стратегия").strong());
                            ui.label(RichText::new("Смены").strong());
                            ui.label(RichText::new("Трафик").strong());
                            ui.label(RichText::new("Причина").strong());
                            ui.end_row();

                            for row in rows {
                                ui.label(&row.domain);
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
    ui.add_space(10.0);
    egui::Frame::new()
        .fill(theme::BG_CONTROL)
        .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            if let Some(label) = &state.last_action_label {
                ui.label(RichText::new(label).size(12.5).strong());
                ui.add_space(3.0);
            }
            if let Some(summary) = &state.last_action_summary {
                ui.label(RichText::new(summary).size(13.0));
                ui.add_space(4.0);
                ui.collapsing("Подробности (JSON)", |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("raw_action_output_scroll")
                        .max_height(140.0)
                        .show(ui, |ui| {
                            ui.monospace(output);
                        });
                });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("action_output_scroll")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        ui.monospace(output);
                    });
            }
        });
}
