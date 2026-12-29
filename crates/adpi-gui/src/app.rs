//! `eframe::App` shell coordinating background `adpi-cli` calls and UI rendering.

use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;

use eframe::egui;
use serde_json::Value;

use crate::ipc_client::{CliAction, CliRunner, ProcessCliRunner};
use crate::model::{discover_clash_profiles, format_calibrate_summary, format_diagnose_summary};
use crate::redact::format_issue_report;
use crate::state::GuiState;
use crate::tray::{NoopTrayController, TrayController};
use crate::views::{self, UiAction};

enum WorkerEvent {
    Refreshed {
        status: Result<Value, String>,
        selection: Option<Value>,
        clash: Option<Value>,
    },
    ActionDone {
        action: CliAction,
        result: Result<String, String>,
    },
}

/// Top-level `eframe` application struct for AdaptiveDPI.
pub struct AdaptiveDpiApp {
    state: GuiState,
    runner: Arc<dyn CliRunner + Sync>,
    tray: Box<dyn TrayController>,
    rx: Option<Receiver<WorkerEvent>>,
}

impl AdaptiveDpiApp {
    /// Creates the live GUI application using `ProcessCliRunner` and `NoopTrayController`.
    /// Leaves `clash_profile_path` empty so `adpi-cli` auto-discovers the active `current:` profile.
    #[must_use]
    pub fn new_live() -> Self {
        let mut state = GuiState::new();
        state.detected_clash_profiles = discover_clash_profiles();
        let mut app = Self {
            state,
            runner: Arc::new(ProcessCliRunner::discover()),
            tray: Box::new(NoopTrayController::new()),
            rx: None,
        };
        app.start_refresh();
        app
    }

    /// Creates the GUI application with a custom runner (useful for integration testing).
    #[must_use]
    pub fn with_runner(runner: Arc<dyn CliRunner + Sync>) -> Self {
        Self {
            state: GuiState::new(),
            runner,
            tray: Box::new(NoopTrayController::new()),
            rx: None,
        }
    }

    /// Returns a read-only reference to the underlying `GuiState`.
    #[must_use]
    pub fn state(&self) -> &GuiState {
        &self.state
    }

    /// Starts a background refresh via the configured `CliRunner`.
    pub fn start_refresh(&mut self) {
        if self.state.busy {
            return;
        }
        self.state.busy = true;
        self.state.active_action = Some("Обновление статуса".to_owned());
        let runner = Arc::clone(&self.runner);
        let profile = optional_profile(&self.state.clash_profile_path);
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);

        thread::spawn(move || {
            let status = run_json(runner.as_ref(), CliAction::Status, None);
            let selection = run_json(runner.as_ref(), CliAction::ListSelection, None).ok();
            let clash = run_json(runner.as_ref(), CliAction::ClashStatus, profile.as_deref()).ok();
            let _ = tx.send(WorkerEvent::Refreshed {
                status,
                selection,
                clash,
            });
        });
    }

    fn start_action(&mut self, action: CliAction) {
        if self.state.busy {
            return;
        }
        self.state.busy = true;
        self.state.active_action = Some(action.label().to_owned());
        let runner = Arc::clone(&self.runner);
        let profile = optional_profile(&self.state.clash_profile_path);
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);

        thread::spawn(move || {
            let result = match runner.run_with_profile(action, profile.as_deref()) {
                Ok(output) if output.success => {
                    let body = if output.stdout.trim().is_empty() {
                        "OK".to_owned()
                    } else {
                        output.stdout
                    };
                    Ok(body)
                }
                Ok(output) => {
                    let msg = if output.stderr.trim().is_empty() {
                        output.stdout
                    } else {
                        output.stderr
                    };
                    Err(msg.trim().to_owned())
                }
                Err(err) => Err(err),
            };
            let _ = tx.send(WorkerEvent::ActionDone { action, result });
        });
    }

    /// Drains any completed background worker event into `GuiState`.
    pub fn drain_events(&mut self) {
        let Some(rx) = self.rx.take() else {
            return;
        };
        let mut keep = Some(rx);
        if let Some(receiver) = &keep {
            match receiver.try_recv() {
                Ok(WorkerEvent::Refreshed {
                    status,
                    selection,
                    clash,
                }) => {
                    self.state.busy = false;
                    self.state.active_action = None;
                    keep = None;
                    match status {
                        Ok(val) => self.state.apply_status_json(&val),
                        Err(err) => self.state.mark_unavailable(err),
                    }
                    if let Some(sel) = selection {
                        self.state.apply_selection_json(&sel);
                    }
                    if let Some(clash_val) = clash {
                        self.state.apply_clash_status_json(&clash_val);
                    }
                    self.tray.update(&self.state.tray);
                }
                Ok(WorkerEvent::ActionDone { action, result }) => {
                    self.state.busy = false;
                    self.state.active_action = None;
                    keep = None;
                    match result {
                        Ok(out) => {
                            if action == CliAction::ClashStatus {
                                if let Ok(val) = serde_json::from_str::<Value>(&out) {
                                    self.state.apply_clash_status_json(&val);
                                }
                            }
                            let summary = match action {
                                CliAction::Diagnose => format_diagnose_summary(&out),
                                CliAction::Calibrate => format_calibrate_summary(&out),
                                _ => None,
                            };
                            self.state.apply_action_result_with_summary(
                                action.label(),
                                summary,
                                out,
                            );
                        }
                        Err(err) => self
                            .state
                            .apply_action_result(format!("{} (ошибка)", action.label()), err),
                    }
                    self.tray.update(&self.state.tray);
                    if matches!(
                        action,
                        CliAction::Pause
                            | CliAction::Resume
                            | CliAction::ClashSetup
                            | CliAction::ClashRestore
                    ) {
                        self.start_refresh();
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.state.busy = false;
                    self.state.active_action = None;
                    keep = None;
                }
            }
        }
        if self.rx.is_none() {
            self.rx = keep;
        }
    }

    fn handle_action(&mut self, ctx: &egui::Context, action: UiAction) {
        match action {
            UiAction::PrimaryToggle => {
                if self.state.service_available {
                    self.start_action(self.state.primary_action());
                } else {
                    self.start_refresh();
                }
            }
            UiAction::Refresh => self.start_refresh(),
            UiAction::CheckClashVerge => self.start_action(CliAction::ClashStatus),
            UiAction::SetupClashVerge => self.start_action(CliAction::ClashSetup),
            UiAction::RestoreClashVerge => self.start_action(CliAction::ClashRestore),
            UiAction::Diagnose => self.start_action(CliAction::Diagnose),
            UiAction::Calibrate => self.start_action(CliAction::Calibrate),
            UiAction::CopyIssueReport => {
                let report = format_issue_report(&self.state);
                ctx.copy_text(report);
                self.state.issue_report_copied = true;
            }
        }
    }
}

impl eframe::App for AdaptiveDpiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        if self.state.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }

        let mut pending = None;
        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(a) = views::render_header(ui, &mut self.state) {
                pending = Some(a);
            }
            ui.separator();

            egui::ScrollArea::vertical()
                .id_salt("main_content_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    match self.state.mode {
                        crate::model::GuiMode::Simple => {
                            if let Some(a) = views::render_simple_view(ui, &mut self.state) {
                                pending = Some(a);
                            }
                        }
                        crate::model::GuiMode::Expert => {
                            views::render_expert_view(ui, &self.state);
                        }
                    }

                    if let Some(a) = views::render_actions_bar(ui, &self.state) {
                        pending = Some(a);
                    }
                });
        });

        if let Some(action) = pending {
            self.handle_action(ctx, action);
        }
    }
}

fn optional_profile(path: &str) -> Option<String> {
    let trimmed = path.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn run_json(
    runner: &dyn CliRunner,
    action: CliAction,
    profile: Option<&str>,
) -> Result<Value, String> {
    let output = runner.run_with_profile(action, profile)?;
    if !output.success {
        let msg = if output.stderr.trim().is_empty() {
            output.stdout
        } else {
            output.stderr
        };
        return Err(msg.trim().to_owned());
    }
    serde_json::from_str(&output.stdout).map_err(|err| format!("invalid JSON: {err}"))
}
