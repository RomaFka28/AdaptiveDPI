//! Application shell coordinating background `adpi-cli` calls and Silk UI rendering.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use egui;
use serde_json::Value;

use crate::ipc_client::{
    cleanup_stale_downloaded_setups, launch_downloaded_setup, launch_installed_uninstaller,
    open_releases_page, open_settings_folder, pick_yaml_file_dialog, reveal_file_in_explorer,
    CliAction, CliRunner, DirectIpcPoller, ProcessCliRunner,
};
use crate::model::{
    default_clash_profiles_dir, discover_clash_profiles, format_calibrate_summary,
    format_clash_action_summary, format_clash_status_summary, format_cli_error,
    format_diagnose_summary, format_update_apply_summary, parse_calibrate_comparison,
    parse_setup_update_result, ActionSlot, NavTab, SetupUpdateResult,
};
use crate::redact::format_issue_report;
use crate::state::GuiState;
use crate::views::{self, UiAction};

enum WorkerEvent {
    Refreshed {
        status: Result<Value, String>,
        selection: Option<Value>,
        clash: Option<Value>,
        autostart: Option<Value>,
    },
    ActionDone {
        action: CliAction,
        result: Result<String, String>,
    },
    SingleDiagnoseDone {
        result: Result<String, String>,
    },
    FilePicked(Result<Option<String>, String>),
}

struct SilentRefreshEvent {
    status: Result<Value, String>,
    selection: Option<Value>,
    autostart: Option<Value>,
    from_direct_ipc: bool,
}

const AUTO_POLL_INTERVAL: Duration = Duration::from_secs(8);
const TAB_REFRESH_DEBOUNCE: Duration = Duration::from_secs(3);
const AUTOSTART_REFRESH_INTERVAL: Duration = Duration::from_secs(120);

struct Toast {
    message: String,
    color: egui::Color32,
    created_at: Instant,
    duration: Duration,
}

/// Top-level application struct for AdaptiveDPI Silk GUI.
pub struct AdaptiveDpiApp {
    state: GuiState,
    runner: Arc<dyn CliRunner + Sync>,
    direct_poller: Option<Arc<dyn DirectIpcPoller>>,
    rx: Option<Receiver<WorkerEvent>>,
    silent_rx: Option<Receiver<SilentRefreshEvent>>,
    autostart_rx: Option<Receiver<Option<Value>>>,
    update_check_rx: Option<Receiver<Result<String, String>>>,
    cancel_flag: Option<Arc<AtomicBool>>,
    auto_poll_enabled: bool,
    last_refresh_at: Option<Instant>,
    last_autostart_refresh_at: Option<Instant>,
    pending_close: bool,
    aurora_phase: f32,
    last_frame_at: Instant,
    last_aurora_step: Instant,
    last_input_at: Instant,
    aurora_motion: bool,
    sidebar_open: bool,
    toast: Option<Toast>,
    manual_refresh_pending: bool,
}

impl AdaptiveDpiApp {
    /// Creates the live GUI application using `ProcessCliRunner` and direct named-pipe polling
    /// on Windows.
    /// Leaves `clash_profile_path` empty so `adpi-cli` auto-discovers the active `current:` profile.
    #[must_use]
    pub fn new_live() -> Self {
        cleanup_stale_downloaded_setups();
        let mut state = GuiState::new();
        state.detected_clash_profiles = discover_clash_profiles();
        #[cfg(windows)]
        let direct_poller: Option<Arc<dyn DirectIpcPoller>> =
            Some(Arc::new(crate::ipc_client::WindowsDirectPipePoller));
        #[cfg(not(windows))]
        let direct_poller: Option<Arc<dyn DirectIpcPoller>> = None;
        let now = Instant::now();
        let mut app = Self {
            state,
            runner: Arc::new(ProcessCliRunner::discover()),
            direct_poller,
            rx: None,
            silent_rx: None,
            autostart_rx: None,
            update_check_rx: None,
            cancel_flag: None,
            auto_poll_enabled: true,
            last_refresh_at: None,
            last_autostart_refresh_at: None,
            pending_close: false,
            aurora_phase: 0.0,
            last_frame_at: now,
            last_aurora_step: now,
            last_input_at: now,
            aurora_motion: true,
            sidebar_open: true,
            toast: None,
            manual_refresh_pending: false,
        };
        app.start_refresh();
        app.start_background_update_check();
        app
    }

    /// Creates the GUI application with a custom runner (useful for integration testing).
    #[must_use]
    pub fn with_runner(runner: Arc<dyn CliRunner + Sync>) -> Self {
        let now = Instant::now();
        Self {
            state: GuiState::new(),
            runner,
            direct_poller: None,
            rx: None,
            silent_rx: None,
            autostart_rx: None,
            update_check_rx: None,
            cancel_flag: None,
            auto_poll_enabled: false,
            last_refresh_at: None,
            last_autostart_refresh_at: None,
            pending_close: false,
            aurora_phase: 0.0,
            last_frame_at: now,
            last_aurora_step: now,
            last_input_at: now,
            aurora_motion: true,
            sidebar_open: true,
            toast: None,
            manual_refresh_pending: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_runner_and_poller(
        runner: Arc<dyn CliRunner + Sync>,
        poller: Arc<dyn DirectIpcPoller>,
    ) -> Self {
        let now = Instant::now();
        Self {
            state: GuiState::new(),
            runner,
            direct_poller: Some(poller),
            rx: None,
            silent_rx: None,
            autostart_rx: None,
            update_check_rx: None,
            cancel_flag: None,
            auto_poll_enabled: false,
            last_refresh_at: None,
            last_autostart_refresh_at: None,
            pending_close: false,
            aurora_phase: 0.0,
            last_frame_at: now,
            last_aurora_step: now,
            last_input_at: now,
            aurora_motion: true,
            sidebar_open: true,
            toast: None,
            manual_refresh_pending: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_auto_poll_enabled(&mut self, enabled: bool) {
        self.auto_poll_enabled = enabled;
    }

    #[cfg(test)]
    pub(crate) fn has_pending_silent_refresh(&self) -> bool {
        self.silent_rx.is_some()
    }

    #[cfg(test)]
    pub(crate) fn has_pending_autostart_refresh(&self) -> bool {
        self.autostart_rx.is_some()
    }

    #[cfg(test)]
    pub(crate) fn inject_autostart_rx(&mut self, rx: Receiver<Option<Value>>) {
        self.autostart_rx = Some(rx);
    }

    #[cfg(test)]
    pub(crate) fn pending_close(&self) -> bool {
        self.pending_close
    }

    /// Closes the active confirmation modal or Issue report preview when `Escape` is pressed.
    pub(crate) fn handle_escape_key(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.state.issue_report_preview.is_some() {
                self.state.issue_report_preview = None;
            } else if self.state.confirm_uninstall {
                self.state.confirm_uninstall = false;
            }
        }
    }

    /// Runs silent auto-polling when due and returns the requested repaint interval, if any.
    /// Pauses polling while the window viewport is minimized.
    pub(crate) fn poll_if_due(&mut self, ctx: &egui::Context) -> Option<Duration> {
        let minimized = ctx.input(|i| i.viewport().minimized == Some(true));
        if self.state.busy {
            Some(Duration::from_millis(100))
        } else if self.silent_rx.is_some()
            || self.autostart_rx.is_some()
            || self.update_check_rx.is_some()
        {
            Some(Duration::from_millis(150))
        } else if !minimized
            && self.auto_poll_enabled
            && matches!(self.state.active_tab, NavTab::Overview | NavTab::Expert)
        {
            let elapsed = self
                .last_refresh_at
                .map_or(AUTO_POLL_INTERVAL, |t| t.elapsed());
            if elapsed >= AUTO_POLL_INTERVAL {
                self.start_silent_refresh();
                Some(Duration::from_millis(200))
            } else {
                let remaining = AUTO_POLL_INTERVAL.saturating_sub(elapsed);
                Some(remaining.min(Duration::from_secs(2)))
            }
        } else {
            None
        }
    }

    /// Returns a read-only reference to the underlying `GuiState`.
    #[must_use]
    pub fn state(&self) -> &GuiState {
        &self.state
    }

    /// Starts a background refresh via the configured `CliRunner`.
    pub fn start_refresh(&mut self) {
        self.start_refresh_with_status_retries(0);
    }

    /// Starts a background refresh, optionally retrying `Status` while a newly started service binds IPC.
    pub fn start_refresh_with_status_retries(&mut self, retries: usize) {
        if self.state.busy {
            return;
        }
        self.state.busy = true;
        self.state.active_action = Some("Обновление статуса".to_owned());
        self.state.action_started_at = Some(Instant::now());
        self.cancel_flag = None;
        self.silent_rx = None;
        self.autostart_rx = None;
        let runner = Arc::clone(&self.runner);
        let profile = optional_profile(&self.state.clash_profile_path);
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);

        thread::spawn(move || {
            let mut status = run_json(runner.as_ref(), CliAction::Status, None);
            for _ in 0..retries {
                if status.is_ok() {
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(500));
                status = run_json(runner.as_ref(), CliAction::Status, None);
            }
            let selection = run_json(runner.as_ref(), CliAction::ListSelection, None).ok();
            let clash = run_json(runner.as_ref(), CliAction::ClashStatus, profile.as_deref()).ok();
            let autostart = run_json(runner.as_ref(), CliAction::AutostartStatus, None).ok();
            let _ = tx.send(WorkerEvent::Refreshed {
                status,
                selection,
                clash,
                autostart,
            });
        });
    }

    #[cfg(test)]
    pub(crate) fn state_mut(&mut self) -> &mut GuiState {
        &mut self.state
    }

    fn start_diagnose_domain(&mut self, domain: String) {
        if self.state.busy {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.state.busy = true;
        self.state.active_action = Some(format!("Проверка домена {domain}"));
        self.state.action_started_at = Some(Instant::now());
        self.cancel_flag = Some(Arc::clone(&cancel));
        self.silent_rx = None;
        self.autostart_rx = None;
        let runner = Arc::clone(&self.runner);
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);

        thread::spawn(move || {
            let result = match runner.run_diagnose_domain(&domain, &cancel) {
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
                    Err(format_cli_error(&msg))
                }
                Err(err) => Err(format_cli_error(&err)),
            };
            let _ = tx.send(WorkerEvent::SingleDiagnoseDone { result });
        });
    }

    fn start_action(&mut self, action: CliAction) {
        if self.state.busy {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.state.busy = true;
        self.state.active_action = Some(action.label().to_owned());
        self.state.action_started_at = Some(Instant::now());
        self.cancel_flag = Some(Arc::clone(&cancel));
        self.silent_rx = None;
        self.autostart_rx = None;
        if matches!(
            action,
            CliAction::UpdateCheck | CliAction::UpdateApply | CliAction::UpdateSetup
        ) {
            self.update_check_rx = None;
        }
        let runner = Arc::clone(&self.runner);
        let profile = optional_profile(&self.state.clash_profile_path);
        let calibrate_target = self.state.calibrate_target;
        let clash_services = if action == CliAction::ClashSetup {
            self.state.clash_services.as_cli_csv()
        } else {
            None
        };
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);

        thread::spawn(move || {
            let result = match runner.run_cancellable_with_clash_services(
                action,
                profile.as_deref(),
                calibrate_target,
                clash_services.as_deref(),
                &cancel,
            ) {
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
                    Err(format_cli_error(&msg))
                }
                Err(err) => Err(format_cli_error(&err)),
            };
            let _ = tx.send(WorkerEvent::ActionDone { action, result });
        });
    }

    fn start_user_domain_action(&mut self, action: CliAction, domain: String) {
        if self.state.busy {
            return;
        }
        self.state.busy = true;
        self.state.active_action = Some(action.label().to_owned());
        self.state.action_started_at = Some(Instant::now());
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel_flag = Some(Arc::clone(&cancel));
        let runner = Arc::clone(&self.runner);
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);

        thread::spawn(move || {
            let result = match runner.run_user_domain(action, &domain, &cancel) {
                Ok(output) if output.success => Ok(output.stdout),
                Ok(output) => {
                    let msg = if output.stderr.trim().is_empty() {
                        output.stdout
                    } else {
                        output.stderr
                    };
                    Err(format_cli_error(&msg))
                }
                Err(err) => Err(format_cli_error(&err)),
            };
            let _ = tx.send(WorkerEvent::ActionDone { action, result });
        });
    }

    fn start_file_picker(&mut self) {
        if self.state.busy {
            return;
        }
        self.state.busy = true;
        self.state.active_action = Some("Выбор файла профиля".to_owned());
        self.state.action_started_at = Some(Instant::now());
        self.cancel_flag = None;
        let initial_dir = optional_profile(&self.state.clash_profile_path)
            .and_then(|p| {
                std::path::PathBuf::from(p)
                    .parent()
                    .map(std::path::Path::to_path_buf)
            })
            .or_else(default_clash_profiles_dir);
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);

        thread::spawn(move || {
            let result = pick_yaml_file_dialog(initial_dir.as_deref());
            let _ = tx.send(WorkerEvent::FilePicked(result));
        });
    }

    fn cancel_active_action(&mut self) {
        if let Some(flag) = &self.cancel_flag {
            flag.store(true, Ordering::Relaxed);
            self.state.active_action = Some("Отмена операции".to_owned());
        }
    }

    /// Starts a non-blocking background refresh without setting `state.busy` or showing the busy banner.
    ///
    /// When a `DirectIpcPoller` is configured (live Windows builds), polls `Status` and
    /// `ListSelection` directly over the named pipe without spawning `adpi-cli.exe`.
    pub fn start_silent_refresh(&mut self) {
        if self.state.busy || self.silent_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.silent_rx = Some(rx);
        if let Some(poller) = self.direct_poller.clone() {
            thread::spawn(move || {
                let result = poller.poll();
                let _ = tx.send(SilentRefreshEvent {
                    status: result.status,
                    selection: result.selection,
                    autostart: None,
                    from_direct_ipc: true,
                });
            });
            return;
        }
        let runner = Arc::clone(&self.runner);
        thread::spawn(move || {
            let status = run_json(runner.as_ref(), CliAction::Status, None);
            let selection = if status.is_ok() {
                run_json(runner.as_ref(), CliAction::ListSelection, None).ok()
            } else {
                None
            };
            let autostart = run_json(runner.as_ref(), CliAction::AutostartStatus, None).ok();
            let _ = tx.send(SilentRefreshEvent {
                status,
                selection,
                autostart,
                from_direct_ipc: false,
            });
        });
    }

    fn start_autostart_refresh(&mut self) {
        if self.state.busy || self.autostart_rx.is_some() {
            return;
        }
        let runner = Arc::clone(&self.runner);
        let (tx, rx) = mpsc::channel();
        self.autostart_rx = Some(rx);
        thread::spawn(move || {
            let autostart = run_json(runner.as_ref(), CliAction::AutostartStatus, None).ok();
            let _ = tx.send(autostart);
        });
    }

    /// Runs a single silent background `update --check` without blocking the UI.
    fn start_background_update_check(&mut self) {
        if self.update_check_rx.is_some() {
            return;
        }
        let runner = Arc::clone(&self.runner);
        let (tx, rx) = mpsc::channel();
        self.update_check_rx = Some(rx);
        thread::spawn(move || {
            let result = match runner.run_with_profile(CliAction::UpdateCheck, None) {
                Ok(output) if output.success => Ok(output.stdout),
                Ok(output) => {
                    let msg = if output.stderr.trim().is_empty() {
                        output.stdout
                    } else {
                        output.stderr
                    };
                    Err(msg)
                }
                Err(err) => Err(err),
            };
            let _ = tx.send(result);
        });
    }

    fn drain_silent_events(&mut self) {
        if let Some(rx) = self.silent_rx.take() {
            match rx.try_recv() {
                Ok(event) => {
                    if !self.state.busy {
                        self.last_refresh_at = Some(Instant::now());
                        match event.status {
                            Ok(val) => self.state.apply_status_json(&val),
                            Err(err) => self.state.mark_unavailable(format_cli_error(&err)),
                        }
                        if let Some(sel) = event.selection {
                            self.state.apply_selection_json(&sel);
                        }
                        if let Some(auto_val) = event.autostart {
                            self.state.apply_autostart_status_json(&auto_val);
                            self.last_autostart_refresh_at = Some(Instant::now());
                        } else if !event.from_direct_ipc {
                            self.state.autostart_enabled = None;
                            self.state.autostart_start_mode = None;
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.silent_rx = Some(rx);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.last_refresh_at = Some(Instant::now());
                }
            }
        }
        if let Some(rx) = self.autostart_rx.take() {
            match rx.try_recv() {
                Ok(auto_val) => {
                    if !self.state.busy {
                        self.last_autostart_refresh_at = Some(Instant::now());
                        if let Some(val) = auto_val {
                            self.state.apply_autostart_status_json(&val);
                        } else {
                            self.state.autostart_enabled = None;
                            self.state.autostart_start_mode = None;
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.autostart_rx = Some(rx);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.last_autostart_refresh_at = Some(Instant::now());
                }
            }
        }
        if let Some(rx) = self.update_check_rx.take() {
            match rx.try_recv() {
                Ok(Ok(raw)) => {
                    self.state.apply_update_check_json(&raw);
                }
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {}
                Err(mpsc::TryRecvError::Empty) => {
                    self.update_check_rx = Some(rx);
                }
            }
        }
    }

    /// Drains any completed background worker event into `GuiState`.
    pub fn drain_events(&mut self) {
        self.drain_silent_events();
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
                    autostart,
                }) => {
                    self.state.busy = false;
                    self.state.active_action = None;
                    self.state.action_started_at = None;
                    self.cancel_flag = None;
                    keep = None;
                    self.last_refresh_at = Some(Instant::now());
                    match status {
                        Ok(val) => self.state.apply_status_json(&val),
                        Err(err) => self.state.mark_unavailable(format_cli_error(&err)),
                    }
                    if let Some(sel) = selection {
                        self.state.apply_selection_json(&sel);
                    }
                    if let Some(clash_val) = clash {
                        self.state.apply_clash_status_json(&clash_val);
                    }
                    if let Some(auto_val) = autostart {
                        self.state.apply_autostart_status_json(&auto_val);
                        self.last_autostart_refresh_at = Some(Instant::now());
                    } else {
                        self.state.autostart_enabled = None;
                        self.state.autostart_start_mode = None;
                    }
                    if self.manual_refresh_pending {
                        self.manual_refresh_pending = false;
                        self.show_toast("Статус обновлён", crate::theme::ACCENT_GREEN);
                    }
                }
                Ok(WorkerEvent::ActionDone { action, result }) => {
                    self.state.busy = false;
                    self.state.active_action = None;
                    self.state.action_started_at = None;
                    self.cancel_flag = None;
                    keep = None;
                    let action_ok = result.is_ok();
                    match result {
                        Ok(out) => {
                            if action == CliAction::ClashStatus {
                                if let Ok(val) = serde_json::from_str::<Value>(&out) {
                                    self.state.apply_clash_status_json(&val);
                                }
                            } else if matches!(
                                action,
                                CliAction::ClashSetup
                                    | CliAction::ClashRestore
                                    | CliAction::ClashRestoreFromBackup
                            ) {
                                self.state.clash_services_edited = false;
                            } else if action == CliAction::UpdateCheck {
                                self.state.apply_update_check_json(&out);
                            } else if action == CliAction::UpdateApply {
                                self.state.update_check = Default::default();
                            }
                            let summary = match action {
                                CliAction::StartService => {
                                    Some("Служба AdaptiveDPI запущена.".to_owned())
                                }
                                CliAction::StopService => {
                                    Some("Служба AdaptiveDPI остановлена.".to_owned())
                                }
                                CliAction::AutostartEnable => Some(
                                    "Автозапуск с Windows включён — защита будет запускаться автоматически после каждой перезагрузки."
                                        .to_owned(),
                                ),
                                CliAction::AutostartDisable => Some(
                                    "Автозапуск с Windows выключен — после перезагрузки службу нужно запускать вручную."
                                        .to_owned(),
                                ),
                                CliAction::UpdateCheck => self
                                    .state
                                    .update_check
                                    .checked
                                    .then(|| self.state.update_check.summary.clone()),
                                CliAction::UpdateApply => format_update_apply_summary(&out),
                                CliAction::UpdateSetup => match parse_setup_update_result(&out) {
                                    Some(SetupUpdateResult::Downloaded {
                                        version,
                                        setup_path,
                                    }) => match launch_downloaded_setup(&setup_path) {
                                        Ok(()) => {
                                            self.pending_close = true;
                                            Some(format!(
                                                "Запущен установщик v{version}. Окно закроется, чтобы обновить все файлы и сохранить настройки."
                                            ))
                                        }
                                        Err(err) => {
                                            self.state.apply_action_result_in_slot(
                                                ActionSlot::Settings,
                                                "Загрузка обновления (ошибка)",
                                                err,
                                            );
                                            return;
                                        }
                                    },
                                    Some(SetupUpdateResult::UpToDate { version }) => {
                                        Some(format!("Уже установлена актуальная версия v{version}."))
                                    }
                                    None => None,
                                },
                                CliAction::Diagnose => format_diagnose_summary(&out),
                                CliAction::Calibrate => {
                                    self.state.last_calibrate_comparison =
                                        parse_calibrate_comparison(&out);
                                    self.state.last_calibrate_target =
                                        Some(self.state.calibrate_target);
                                    format_calibrate_summary(&out)
                                }
                                CliAction::CalibrateApply => {
                                    self.state.last_calibrate_comparison =
                                        parse_calibrate_comparison(&out);
                                    format_calibrate_summary(&out)
                                }
                                CliAction::DomainsAdd => {
                                    self.state.user_domain_input.clear();
                                    Some("Пользовательский домен добавлен.".to_owned())
                                }
                                CliAction::DomainsRemove => {
                                    self.state.user_domain_input.clear();
                                    Some("Пользовательский домен удалён.".to_owned())
                                }
                                CliAction::ClashStatus => format_clash_status_summary(&out),
                                CliAction::ClashSetup => format_clash_action_summary(false, &out),
                                CliAction::ClashRestore | CliAction::ClashRestoreFromBackup => {
                                    format_clash_action_summary(true, &out)
                                }
                                _ => None,
                            };
                            self.state.apply_action_result_with_summary_in_slot(
                                action_slot_for_cli(action),
                                action.label(),
                                summary,
                                out,
                            );
                            let toast_info = match action {
                                CliAction::Pause => Some((
                                    "Защита приостановлена".to_owned(),
                                    crate::theme::ACCENT_AMBER,
                                )),
                                CliAction::Resume => Some((
                                    "Защита возобновлена".to_owned(),
                                    crate::theme::ACCENT_GREEN,
                                )),
                                CliAction::StartService => {
                                    Some(("Служба запущена".to_owned(), crate::theme::ACCENT_GREEN))
                                }
                                CliAction::StopService => Some((
                                    "Служба остановлена".to_owned(),
                                    crate::theme::ACCENT_RED,
                                )),
                                CliAction::AutostartEnable => Some((
                                    "Автозапуск включён".to_owned(),
                                    crate::theme::ACCENT_GREEN,
                                )),
                                CliAction::AutostartDisable => Some((
                                    "Автозапуск выключен".to_owned(),
                                    crate::theme::ACCENT_AMBER,
                                )),
                                CliAction::UpdateCheck => {
                                    if let Some(ver) = self.state.available_update_version() {
                                        Some((
                                            format!("Доступно обновление v{ver}!"),
                                            crate::theme::ACCENT_GREEN,
                                        ))
                                    } else {
                                        Some((
                                            "У вас установлена актуальная версия!".to_owned(),
                                            crate::theme::ACCENT_GREEN,
                                        ))
                                    }
                                }
                                CliAction::ClashSetup => Some((
                                    "Clash Verge настроен".to_owned(),
                                    crate::theme::ACCENT_GREEN,
                                )),
                                CliAction::ClashRestore | CliAction::ClashRestoreFromBackup => {
                                    Some((
                                        "Настройки Clash Verge восстановлены".to_owned(),
                                        crate::theme::ACCENT_AMBER,
                                    ))
                                }
                                CliAction::ClashStatus => Some((
                                    "Статус Clash Verge обновлён".to_owned(),
                                    crate::theme::ACCENT_GREEN,
                                )),
                                CliAction::DomainsAdd => {
                                    Some(("Домен добавлен".to_owned(), crate::theme::ACCENT_GREEN))
                                }
                                CliAction::DomainsRemove => {
                                    Some(("Домен удалён".to_owned(), crate::theme::ACCENT_AMBER))
                                }
                                _ => None,
                            };
                            if let Some((msg, col)) = toast_info {
                                self.show_toast(msg, col);
                            }
                        }
                        Err(err) => {
                            let message = if matches!(
                                action,
                                CliAction::DomainsAdd | CliAction::DomainsRemove
                            ) && is_admin_required_error(&err)
                            {
                                format!(
                                    "Для добавления или удаления своих доменов нужны права администратора (или меню adpi-setup [S]).\n{err}"
                                )
                            } else {
                                err
                            };
                            let toast_msg = message
                                .lines()
                                .next()
                                .unwrap_or("Ошибка операции")
                                .to_owned();
                            self.show_toast(toast_msg, crate::theme::ACCENT_RED);
                            self.state.apply_action_result_in_slot(
                                action_slot_for_cli(action),
                                format!("{} (ошибка)", action.label()),
                                message,
                            );
                        }
                    }
                    if action == CliAction::StartService && action_ok {
                        self.start_refresh_with_status_retries(6);
                    } else if matches!(
                        action,
                        CliAction::StartService
                            | CliAction::StopService
                            | CliAction::Pause
                            | CliAction::Resume
                            | CliAction::AutostartEnable
                            | CliAction::AutostartDisable
                            | CliAction::UpdateApply
                            | CliAction::CalibrateApply
                            | CliAction::DomainsAdd
                            | CliAction::DomainsRemove
                            | CliAction::ClashSetup
                            | CliAction::ClashRestore
                            | CliAction::ClashRestoreFromBackup
                    ) {
                        self.start_refresh();
                    }
                    if action == CliAction::UpdateApply && action_ok {
                        self.start_background_update_check();
                    }
                }
                Ok(WorkerEvent::SingleDiagnoseDone { result }) => {
                    self.state.busy = false;
                    self.state.active_action = None;
                    self.state.action_started_at = None;
                    self.cancel_flag = None;
                    keep = None;
                    match result {
                        Ok(out) => {
                            let summary = format_diagnose_summary(&out);
                            self.state.apply_action_result_with_summary_in_slot(
                                ActionSlot::Overview,
                                "Проверка домена",
                                summary,
                                out,
                            );
                        }
                        Err(err) => self.state.apply_action_result_in_slot(
                            ActionSlot::Overview,
                            "Проверка домена (ошибка)",
                            err,
                        ),
                    }
                }
                Ok(WorkerEvent::FilePicked(result)) => {
                    self.state.busy = false;
                    self.state.active_action = None;
                    self.state.action_started_at = None;
                    self.cancel_flag = None;
                    keep = None;
                    match result {
                        Ok(Some(path)) => {
                            self.state.clash_profile_path = path.clone();
                            self.state.clash = Default::default();
                            self.state.clash_services = Default::default();
                            self.state.clash_services_edited = false;
                            self.state.apply_action_result_with_summary_in_slot(
                                ActionSlot::Clash,
                                "Профиль Clash Verge выбран",
                                Some(format!(
                                    "Выбран файл: {path}\nНажмите «Добавить правила в файл», чтобы настроить группу AdaptiveDPI."
                                )),
                                path,
                            );
                            self.start_refresh();
                        }
                        Ok(None) => {}
                        Err(err) => self.state.apply_action_result_in_slot(
                            ActionSlot::Clash,
                            "Выбор файла (ошибка)",
                            err,
                        ),
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.state.busy = false;
                    self.state.active_action = None;
                    self.state.action_started_at = None;
                    self.cancel_flag = None;
                    keep = None;
                }
            }
        }
        if self.rx.is_none() {
            self.rx = keep;
        }
    }

    #[cfg(test)]
    pub(crate) fn trigger_ui_action(&mut self, ctx: &egui::Context, action: UiAction) {
        self.handle_action(ctx, action);
    }

    fn handle_action(&mut self, ctx: &egui::Context, action: UiAction) {
        match action {
            UiAction::PrimaryToggle => {
                self.start_action(self.state.primary_action());
            }
            UiAction::ToggleAutostart => {
                self.start_action(self.state.autostart_toggle_action());
            }
            UiAction::StopService => {
                self.start_action(CliAction::StopService);
            }
            UiAction::CheckUpdate => {
                self.start_action(CliAction::UpdateCheck);
            }
            UiAction::ApplyUpdate => {
                self.start_action(CliAction::UpdateApply);
            }
            UiAction::FullAppUpdate => {
                self.state.set_tab(NavTab::Settings);
                self.start_action(CliAction::UpdateSetup);
            }
            UiAction::OpenReleasesPage => {
                if let Err(err) = open_releases_page() {
                    self.state.apply_action_result_in_slot(
                        ActionSlot::Settings,
                        "Страница релизов (ошибка)",
                        err,
                    );
                }
            }
            UiAction::OpenSettingsFolder => {
                if let Err(err) = open_settings_folder() {
                    self.state.apply_action_result_in_slot(
                        ActionSlot::Settings,
                        "Папка настроек (ошибка)",
                        err,
                    );
                }
            }
            UiAction::UninstallApp => match launch_installed_uninstaller() {
                Ok(()) => {
                    self.state.confirm_uninstall = false;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(err) => {
                    self.state.confirm_uninstall = false;
                    self.state.apply_action_result_in_slot(
                        ActionSlot::Settings,
                        "Удаление AdaptiveDPI (ошибка)",
                        err,
                    );
                }
            },
            UiAction::Refresh => {
                self.manual_refresh_pending = true;
                self.start_refresh();
            }
            UiAction::SelectTab(tab) => {
                self.state.set_tab(tab);
                if matches!(tab, NavTab::Overview | NavTab::Expert)
                    && !self.state.busy
                    && self.silent_rx.is_none()
                    && self
                        .last_refresh_at
                        .is_none_or(|t| t.elapsed() >= TAB_REFRESH_DEBOUNCE)
                {
                    self.start_silent_refresh();
                }
                if matches!(tab, NavTab::Overview | NavTab::Settings)
                    && self.direct_poller.is_some()
                    && self
                        .last_autostart_refresh_at
                        .is_none_or(|t| t.elapsed() >= AUTOSTART_REFRESH_INTERVAL)
                {
                    self.start_autostart_refresh();
                }
            }
            UiAction::PickClashProfile => self.start_file_picker(),
            UiAction::RevealClashProfile => {
                let target = self
                    .state
                    .effective_clash_profile_path()
                    .unwrap_or("")
                    .to_owned();
                if let Err(err) = reveal_file_in_explorer(&target) {
                    self.state.apply_action_result_in_slot(
                        ActionSlot::Clash,
                        "Показать в папке (ошибка)",
                        err,
                    );
                }
            }
            UiAction::CancelAction => self.cancel_active_action(),
            UiAction::CheckClashVerge => self.start_action(CliAction::ClashStatus),
            UiAction::SetupClashVerge => self.start_action(CliAction::ClashSetup),
            UiAction::RestoreClashVerge => {
                let restore_action =
                    if self.state.clash.malformed_markers && self.state.clash.backup_exists {
                        CliAction::ClashRestoreFromBackup
                    } else {
                        CliAction::ClashRestore
                    };
                self.start_action(restore_action);
            }
            UiAction::Diagnose => self.start_action(CliAction::Diagnose),
            UiAction::DiagnoseSingleDomain => {
                match GuiState::validate_diagnose_domain(&self.state.diagnose_domain_input) {
                    Ok(domain) => {
                        self.state.diagnose_domain_error = None;
                        self.state.diagnose_domain_input.clone_from(&domain);
                        self.start_diagnose_domain(domain);
                    }
                    Err(msg) => {
                        self.state.diagnose_domain_error = Some(msg.to_owned());
                    }
                }
            }
            UiAction::Calibrate => {
                self.state.last_calibrate_comparison = None;
                self.start_action(CliAction::Calibrate);
            }
            UiAction::CalibrateApply => {
                if let Some(comp) = &self.state.last_calibrate_comparison {
                    if !comp.can_apply() {
                        return;
                    }
                } else {
                    return;
                }
                if let Some(target) = self.state.last_calibrate_target {
                    self.state.calibrate_target = target;
                }
                self.start_action(CliAction::CalibrateApply);
            }
            UiAction::AddUserDomain => {
                match GuiState::validate_user_domain(&self.state.user_domain_input) {
                    Ok(domain) => {
                        self.state.user_domain_error = None;
                        self.state.user_domain_input.clone_from(&domain);
                        self.start_user_domain_action(CliAction::DomainsAdd, domain);
                    }
                    Err(msg) => {
                        self.state.user_domain_error = Some(msg.to_owned());
                    }
                }
            }
            UiAction::RemoveUserDomain => {
                match GuiState::validate_user_domain(&self.state.user_domain_input) {
                    Ok(domain) => {
                        self.state.user_domain_error = None;
                        self.state.user_domain_input.clone_from(&domain);
                        self.start_user_domain_action(CliAction::DomainsRemove, domain);
                    }
                    Err(msg) => {
                        self.state.user_domain_error = Some(msg.to_owned());
                    }
                }
            }
            UiAction::CopyIssueReport => {
                let report = format_issue_report(&self.state);
                ctx.copy_text(report);
                self.state.issue_report_copied = true;
                self.state.issue_report_preview = None;
                let mood = backdrop_mood(&self.state);
                self.show_toast(
                    "Отчёт скопирован в буфер обмена!",
                    crate::theme::mood_accent(mood),
                );
            }
            UiAction::ConfirmCopyIssueReport => {
                if let Some(report) = self.state.issue_report_preview.take() {
                    ctx.copy_text(report);
                    self.state.issue_report_copied = true;
                }
            }
            UiAction::CancelIssueReportPreview => {
                self.state.issue_report_preview = None;
            }
        }
    }
}

pub(crate) fn backdrop_mood(state: &GuiState) -> crate::theme::BackdropMood {
    if !state.service_available || state.is_windivert_failed() {
        crate::theme::BackdropMood::Offline
    } else if state.snapshot.paused {
        crate::theme::BackdropMood::Paused
    } else {
        crate::theme::BackdropMood::Active
    }
}

fn is_admin_required_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("access_denied")
        || lower.contains("admin_required")
        || lower.contains("requires_admin")
        || lower.contains("administrator")
        || lower.contains("права администратора")
        || lower.contains("отказано в доступе")
        || lower.contains("os error 5")
}

fn aurora_background_speed(idle_secs: f32) -> f32 {
    if idle_secs >= 8.0_f32 {
        return 0.0_f32;
    }
    let fade = ((idle_secs - 4.0_f32) / 4.0_f32).clamp(0.0_f32, 1.0_f32);
    1.0_f32 - fade * fade * (3.0_f32 - 2.0_f32 * fade)
}

impl AdaptiveDpiApp {
    /// Shows a sleek bottom-center phone-style notification toast.
    pub fn show_toast(&mut self, message: impl Into<String>, color: egui::Color32) {
        self.toast = Some(Toast {
            message: message.into(),
            color,
            created_at: Instant::now(),
            duration: Duration::from_millis(3150),
        });
    }

    /// Returns the currently visible toast message, if any.
    #[cfg(test)]
    pub(crate) fn active_toast_message(&self) -> Option<&str> {
        self.toast.as_ref().map(|t| t.message.as_str())
    }

    /// Renders one frame of the Silk GUI and returns the aurora shader parameters
    /// `[phase, brightness, tone, mica_alpha]`.
    pub fn render_frame(&mut self, ctx: &egui::Context) -> [f32; 4] {
        self.drain_events();
        if self.pending_close {
            self.pending_close = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return [self.aurora_phase, 1.0, 0.0, 1.0];
        }
        self.handle_escape_key(ctx);
        if let Some(delay) = self.poll_if_due(ctx) {
            ctx.request_repaint_after(delay);
        }

        let now = Instant::now();
        if ctx.input(|i| !i.events.is_empty()) {
            self.last_input_at = now;
        }
        if ctx.input(|i| {
            i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::Key {
                        key: egui::Key::F8,
                        pressed: true,
                        repeat: false,
                        ..
                    }
                )
            })
        }) {
            self.aurora_motion = !self.aurora_motion;
        }

        let mood = backdrop_mood(&self.state);
        crate::theme::set_active_mood(ctx, mood);

        let idle_secs = self.last_input_at.elapsed().as_secs_f32();
        let speed = aurora_background_speed(idle_secs);
        let focused = ctx.input(|i| i.focused && !i.viewport().minimized.unwrap_or(false));
        let dragging_or_scrolling =
            ctx.input(|i| i.pointer.any_down() || i.raw_scroll_delta != egui::Vec2::ZERO);
        if self.aurora_motion && speed > 0.0_f32 && focused && !dragging_or_scrolling {
            let since_step = now.duration_since(self.last_aurora_step);
            if since_step >= Duration::from_millis(33) {
                let dt = since_step.as_secs_f32().min(0.2_f32);
                self.aurora_phase =
                    (self.aurora_phase + dt * 0.34_f32 * speed) % std::f32::consts::TAU;
                self.last_aurora_step = now;
            }
            let frame_ms = if idle_secs < 4.0_f32 { 33 } else { 112 };
            ctx.request_repaint_after(Duration::from_millis(frame_ms));
        }
        self.last_frame_at = now;

        let tone = ctx.animate_value_with_time(
            egui::Id::new("silk_aurora_tone"),
            crate::theme::mood_tone(mood),
            0.46,
        );

        let mut pending = None;

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ctx, |ui| {
                let total_rect = ui.max_rect();
                let effective_open = self.sidebar_open && total_rect.width() >= 680.0_f32;
                let expand = ctx.animate_bool_with_time(
                    egui::Id::new("silk_sidebar_expand"),
                    effective_open,
                    0.22,
                );
                let sidebar_w = (64.0_f32 + 160.0_f32 * expand)
                    .min((total_rect.width() * 0.30_f32).max(64.0_f32));
                let content_pad = if total_rect.width() < 860.0_f32 {
                    14.0_f32
                } else {
                    20.0_f32
                };
                let sidebar_rect = egui::Rect::from_min_max(
                    total_rect.min,
                    egui::pos2(total_rect.left() + sidebar_w, total_rect.bottom()),
                );
                let content_rect = egui::Rect::from_min_max(
                    egui::pos2(
                        sidebar_rect.right() + content_pad,
                        total_rect.top() + 16.0_f32,
                    ),
                    egui::pos2(
                        total_rect.right() - content_pad,
                        total_rect.bottom() - 12.0_f32,
                    ),
                );

                // Collapsible translucent Silk sidebar.
                let mut sidebar_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(sidebar_rect)
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );
                if let Some(a) = views::render_sidebar_with_toggle(
                    &mut sidebar_ui,
                    &mut self.state,
                    mood,
                    Some(&mut self.sidebar_open),
                ) {
                    pending = Some(a);
                }

                // Main Silk content column.
                let mut main_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(content_rect)
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );
                let header_title = match self.state.active_tab {
                    crate::model::NavTab::Overview => "Обзор",
                    crate::model::NavTab::ClashVerge => "Связка с Clash Verge",
                    crate::model::NavTab::Calibrate => "Подбор стратегии",
                    crate::model::NavTab::Expert => "Для профи",
                    crate::model::NavTab::Settings => "Настройки",
                };
                let status_pill = match mood {
                    crate::theme::BackdropMood::Active => {
                        Some(("Активна", crate::theme::ACCENT_GREEN))
                    }
                    crate::theme::BackdropMood::Paused => {
                        Some(("Пауза", crate::theme::ACCENT_AMBER))
                    }
                    crate::theme::BackdropMood::Offline => {
                        Some(("Нет связи", crate::theme::ACCENT_RED))
                    }
                };
                crate::theme::render_silk_header(&mut main_ui, header_title, status_pill);
                main_ui.add_space(10.0_f32);

                if let Some(a) =
                    views::render_busy_banner(&mut main_ui, &self.state, self.cancel_flag.is_some())
                {
                    pending = Some(a);
                }

                egui::ScrollArea::vertical()
                    .id_salt("main_content_scroll")
                    .auto_shrink([false, false])
                    .show(&mut main_ui, |ui| {
                        let tab_action = match self.state.active_tab {
                            crate::model::NavTab::Overview => {
                                views::render_overview_tab(ui, &mut self.state, mood)
                            }
                            crate::model::NavTab::ClashVerge => {
                                views::render_clash_tab(ui, &mut self.state)
                            }
                            crate::model::NavTab::Calibrate => {
                                views::render_calibrate_tab(ui, &mut self.state)
                            }
                            crate::model::NavTab::Expert => {
                                views::render_expert_tab(ui, &mut self.state)
                            }
                            crate::model::NavTab::Settings => {
                                views::render_settings_tab(ui, &mut self.state)
                            }
                        };
                        if let Some(a) = tab_action {
                            pending = Some(a);
                        }
                        ui.add_space(10.0_f32);
                    });
            });

        if let Some(preview_action) = views::render_issue_report_preview(ctx, &self.state) {
            if pending.is_none() {
                pending = Some(preview_action);
            }
        }

        if let Some(action) = pending {
            self.handle_action(ctx, action);
        }

        if let Some(toast) = &self.toast {
            let elapsed = now.duration_since(toast.created_at).as_secs_f32();
            let total = toast.duration.as_secs_f32();
            if elapsed >= total {
                self.toast = None;
            } else {
                let fade_in = (elapsed / 0.18_f32).clamp(0.0_f32, 1.0_f32);
                let fade_out = ((total - elapsed) / 0.35_f32).clamp(0.0_f32, 1.0_f32);
                let alpha = fade_in.min(fade_out);
                crate::theme::render_toast(ctx, &toast.message, toast.color, alpha);
                ctx.request_repaint_after(Duration::from_millis(
                    if fade_in < 1.0 || fade_out < 1.0 {
                        16
                    } else {
                        120
                    },
                ));
            }
        }

        [self.aurora_phase, 1.0_f32, tone, 0.97_f32]
    }
}

fn action_slot_for_cli(action: CliAction) -> ActionSlot {
    match action {
        CliAction::ClashStatus
        | CliAction::ClashSetup
        | CliAction::ClashRestore
        | CliAction::ClashRestoreFromBackup => ActionSlot::Clash,
        CliAction::Calibrate | CliAction::CalibrateApply => ActionSlot::Calibrate,
        CliAction::DoctorIssue => ActionSlot::Expert,
        CliAction::UpdateCheck
        | CliAction::UpdateApply
        | CliAction::UpdateSetup
        | CliAction::DomainsAdd
        | CliAction::DomainsRemove => ActionSlot::Settings,
        CliAction::Status
        | CliAction::ListSelection
        | CliAction::StartService
        | CliAction::StopService
        | CliAction::Pause
        | CliAction::Resume
        | CliAction::AutostartStatus
        | CliAction::AutostartEnable
        | CliAction::AutostartDisable
        | CliAction::Diagnose => ActionSlot::Overview,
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
