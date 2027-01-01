//! Pure Win32 system tray icon and context menu for AdaptiveDPI.
//!
//! Uses only `windows-sys` (`Win32_UI_Shell`, `Win32_UI_WindowsAndMessaging`)
//! with no extra crate dependencies. A dedicated thread owns a message-only
//! window (`HWND_MESSAGE`), manages the `Shell_NotifyIconW` lifecycle, and
//! forwards fixed context-menu commands over an `mpsc::Receiver`.
//!
//! In headless or Session 0 environments where `CreateWindowExW` or
//! `Shell_NotifyIconW(NIM_ADD, ...)` fails, [`NativeTray::spawn`] returns
//! `Err(...)` without panicking so callers can fall back to a no-op tray.

use std::cell::Cell;
use std::fmt;
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW,
    EndMenu, GetCursorPos, GetMessageW, GetWindowLongPtrW, InsertMenuW, LoadIconW, PostMessageW,
    PostQuitMessage, RegisterClassW, SetForegroundWindow, SetWindowLongPtrW, TrackPopupMenuEx,
    TranslateMessage, GWLP_USERDATA, HWND_MESSAGE, IDI_APPLICATION, MF_BYPOSITION, MF_CHECKED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY,
    TPM_RETURNCMD, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NULL, WM_RBUTTONUP,
    WNDCLASSW,
};

const TRAY_ICON_ID: u32 = 1;
const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_TRAY_UPDATE: u32 = WM_APP + 2;
const WM_TRAY_QUIT: u32 = WM_APP + 3;

const CMD_SHOW_WINDOW: usize = 1001;
const CMD_TOGGLE_PAUSE: usize = 1002;
const CMD_OPEN_EXPERT: usize = 1003;
const CMD_COPY_ISSUE_REPORT: usize = 1004;
const CMD_QUIT: usize = 1005;

const TOOLTIP_CAPACITY: usize = 128;

/// High-level service state reflected in the tray icon and tooltip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeTrayStatus {
    /// Service is running and protecting traffic.
    Active,
    /// Service is running in maintenance/direct pause mode.
    Paused,
    /// Service is unreachable or stopped.
    Offline,
    /// Service status has not been determined yet.
    Unknown,
}

impl NativeTrayStatus {
    /// Returns a stable machine label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Offline => "offline",
            Self::Unknown => "unknown",
        }
    }
}

/// Snapshot of state displayed by the native tray icon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayState {
    /// Current service status.
    pub status: NativeTrayStatus,
    /// Tooltip text (truncated cleanly to Win32 `szTip` bounds).
    pub tooltip: String,
    /// Whether the pause/resume menu item reflects a paused service.
    pub is_paused: bool,
}

impl Default for TrayState {
    fn default() -> Self {
        Self {
            status: NativeTrayStatus::Unknown,
            tooltip: "AdaptiveDPI".to_owned(),
            is_paused: false,
        }
    }
}

/// User actions emitted by the native tray icon or context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeTrayEvent {
    /// User asked to bring the main window to the foreground.
    ShowWindow,
    /// User clicked Pause/Resume protection.
    TogglePause,
    /// User asked to open the Expert view.
    OpenExpert,
    /// User asked to copy a diagnostic issue report.
    CopyIssueReport,
    /// User asked to exit the application.
    Quit,
}

/// Error returned when the Win32 tray cannot be initialized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeTrayError {
    /// `RegisterClassW` failed.
    WindowClass,
    /// `CreateWindowExW` failed (for example, in a headless session).
    WindowCreate,
    /// `Shell_NotifyIconW(NIM_ADD, ...)` failed.
    IconAdd,
    /// Spawning the tray message-loop thread failed.
    ThreadSpawn(String),
    /// The tray thread exited before reporting initialization status.
    InitChannelClosed,
}

impl fmt::Display for NativeTrayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WindowClass => f.write_str("failed to register Win32 tray window class"),
            Self::WindowCreate => f.write_str("failed to create Win32 message-only tray window"),
            Self::IconAdd => f.write_str("Shell_NotifyIconW(NIM_ADD) failed"),
            Self::ThreadSpawn(err) => write!(f, "failed to spawn tray thread: {err}"),
            Self::InitChannelClosed => f.write_str("tray thread exited before initializing"),
        }
    }
}

impl std::error::Error for NativeTrayError {}

/// Live native Win32 system tray controller.
///
/// Dropping this value posts `WM_TRAY_QUIT`, removes the icon with
/// `NIM_DELETE`, destroys the message-only window, and joins the tray thread.
pub struct NativeTray {
    state: Arc<Mutex<TrayState>>,
    hwnd: isize,
    thread: Option<JoinHandle<()>>,
}

impl NativeTray {
    /// Starts the dedicated tray thread, creates the message-only window, and
    /// registers the tray icon.
    ///
    /// # Errors
    ///
    /// Returns [`NativeTrayError`] if the window class, window, icon, or
    /// thread cannot be created. Never panics in headless/Session 0 contexts.
    pub fn spawn(initial: TrayState) -> Result<(Self, Receiver<NativeTrayEvent>), NativeTrayError> {
        let state = Arc::new(Mutex::new(initial));
        let thread_state = Arc::clone(&state);
        let (event_tx, event_rx) = mpsc::channel();
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<isize, NativeTrayError>>(1);

        let handle = thread::Builder::new()
            .name("adpi-tray".to_owned())
            .spawn(move || tray_thread_main(thread_state, event_tx, init_tx))
            .map_err(|err| NativeTrayError::ThreadSpawn(err.to_string()))?;

        match init_rx.recv() {
            Ok(Ok(hwnd)) => Ok((
                Self {
                    state,
                    hwnd,
                    thread: Some(handle),
                },
                event_rx,
            )),
            Ok(Err(err)) => {
                let _ = handle.join();
                Err(err)
            }
            Err(_) => {
                let _ = handle.join();
                Err(NativeTrayError::InitChannelClosed)
            }
        }
    }

    /// Updates the tray state and schedules a `NIM_MODIFY` refresh on the tray
    /// thread.
    pub fn update(&self, next: TrayState) {
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = next;
        }
        if self.hwnd != 0 {
            // SAFETY: `self.hwnd` is valid while the tray thread is running;
            // `PostMessageW` safely returns 0 if the window is already gone.
            unsafe {
                let _ = PostMessageW(self.hwnd as HWND, WM_TRAY_UPDATE, 0, 0);
            }
        }
    }

    /// Returns a snapshot of the last requested tray state.
    #[must_use]
    pub fn state(&self) -> TrayState {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Drop for NativeTray {
    fn drop(&mut self) {
        if self.hwnd != 0 {
            // SAFETY: Posting `WM_TRAY_QUIT` signals the owning tray thread to
            // delete the icon, destroy the window, and exit its message loop.
            unsafe {
                let _ = PostMessageW(self.hwnd as HWND, WM_TRAY_QUIT, 0, 0);
            }
            self.hwnd = 0;
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

struct TrayContext {
    state: Arc<Mutex<TrayState>>,
    events: Sender<NativeTrayEvent>,
    icon_added: Cell<bool>,
    in_menu: Cell<bool>,
    quit_requested: Cell<bool>,
}

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Encodes tooltip text as a null-terminated UTF-16 buffer for
/// `NOTIFYICONDATAW::szTip`, never splitting a surrogate pair.
pub(crate) fn encode_tooltip(text: &str) -> [u16; TOOLTIP_CAPACITY] {
    let mut buf = [0u16; TOOLTIP_CAPACITY];
    let mut idx = 0;
    for ch in text.chars() {
        let mut pair = [0u16; 2];
        let units = ch.encode_utf16(&mut pair);
        if idx + units.len() >= TOOLTIP_CAPACITY {
            break;
        }
        for unit in units {
            buf[idx] = *unit;
            idx += 1;
        }
    }
    buf[idx] = 0;
    buf
}

fn build_notify_icon_data(hwnd: HWND, state: &TrayState) -> NOTIFYICONDATAW {
    // SAFETY: `NOTIFYICONDATAW` is a plain C struct where zeroed memory is a
    // valid initial state before filling `cbSize` and the flagged fields.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = u32::try_from(std::mem::size_of::<NOTIFYICONDATAW>()).unwrap_or(0);
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_CALLBACK;
    // SAFETY: Loading the standard stock `IDI_APPLICATION` icon with a null
    // instance handle requires no cleanup and cannot fail with UB.
    nid.hIcon = unsafe { LoadIconW(ptr::null_mut(), IDI_APPLICATION) };
    nid.szTip = encode_tooltip(&state.tooltip);
    nid
}

fn show_context_menu(hwnd: HWND, ctx: &TrayContext) {
    let is_paused = ctx
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_paused;
    let events = ctx.events.clone();

    // SAFETY: `CreatePopupMenu` creates a menu owned by this function and
    // always destroyed with `DestroyMenu` before returning.
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }

    let show_label = wide_null("Show AdaptiveDPI");
    let pause_label = if is_paused {
        wide_null("Resume protection")
    } else {
        wide_null("Pause protection")
    };
    let expert_label = wide_null("Open Expert");
    let report_label = wide_null("Copy issue report");
    let quit_label = wide_null("Quit");
    let pause_flags = MF_BYPOSITION | MF_STRING | if is_paused { MF_CHECKED } else { MF_UNCHECKED };

    // SAFETY: Every label buffer is null-terminated UTF-16 and lives for the
    // duration of the `InsertMenuW` calls.
    unsafe {
        let _ = InsertMenuW(
            menu,
            0,
            MF_BYPOSITION | MF_STRING,
            CMD_SHOW_WINDOW,
            show_label.as_ptr(),
        );
        let _ = InsertMenuW(menu, 1, pause_flags, CMD_TOGGLE_PAUSE, pause_label.as_ptr());
        let _ = InsertMenuW(
            menu,
            2,
            MF_BYPOSITION | MF_STRING,
            CMD_OPEN_EXPERT,
            expert_label.as_ptr(),
        );
        let _ = InsertMenuW(menu, 3, MF_BYPOSITION | MF_SEPARATOR, 0, ptr::null());
        let _ = InsertMenuW(
            menu,
            4,
            MF_BYPOSITION | MF_STRING,
            CMD_COPY_ISSUE_REPORT,
            report_label.as_ptr(),
        );
        let _ = InsertMenuW(menu, 5, MF_BYPOSITION | MF_SEPARATOR, 0, ptr::null());
        let _ = InsertMenuW(
            menu,
            6,
            MF_BYPOSITION | MF_STRING,
            CMD_QUIT,
            quit_label.as_ptr(),
        );
    }

    ctx.in_menu.set(true);
    let mut pt = POINT { x: 0, y: 0 };
    // SAFETY: `pt` is a valid writable `POINT` and `hwnd` belongs to this thread.
    // `TrackPopupMenuEx` runs a nested modal message loop; `WM_TRAY_QUIT` checks
    // `in_menu` and calls `EndMenu()` instead of destroying `hwnd` reentrantly.
    let cmd = unsafe {
        if GetCursorPos(&mut pt) != 0 {
            let _ = SetForegroundWindow(hwnd);
            TrackPopupMenuEx(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_NONOTIFY | TPM_RETURNCMD,
                pt.x,
                pt.y,
                hwnd,
                ptr::null(),
            )
        } else {
            0
        }
    };

    // SAFETY: `menu` was created above and is no longer referenced after this call.
    unsafe {
        let _ = DestroyMenu(menu);
    }
    ctx.in_menu.set(false);

    // SAFETY: Required by Microsoft KB135788 so tray popup menus dismiss reliably
    // after `SetForegroundWindow` + `TrackPopupMenuEx`.
    unsafe {
        let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
    }

    let event = match usize::try_from(cmd).ok() {
        Some(CMD_SHOW_WINDOW) => Some(NativeTrayEvent::ShowWindow),
        Some(CMD_TOGGLE_PAUSE) => Some(NativeTrayEvent::TogglePause),
        Some(CMD_OPEN_EXPERT) => Some(NativeTrayEvent::OpenExpert),
        Some(CMD_COPY_ISSUE_REPORT) => Some(NativeTrayEvent::CopyIssueReport),
        Some(CMD_QUIT) => Some(NativeTrayEvent::Quit),
        _ => None,
    };
    if let Some(event) = event {
        let _ = events.send(event);
    }

    if ctx.quit_requested.get() {
        // SAFETY: Quit was requested while the modal menu loop was active;
        // destroy `hwnd` safely now that `TrackPopupMenuEx` has returned.
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: `GWLP_USERDATA` holds either null or the `*const TrayContext`
    // owned by `tray_thread_main` for the entire lifetime of `hwnd`. Only
    // shared references (`&TrayContext`) are ever created, avoiding aliasing UB
    // across reentrant `TrackPopupMenuEx` dispatches.
    let ctx_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayContext };

    match msg {
        WM_TRAY_CALLBACK => {
            let event_code = (lparam as usize) & 0xFFFF;
            if let Some(ctx) = unsafe { ctx_ptr.as_ref() } {
                match u32::try_from(event_code).ok() {
                    Some(WM_LBUTTONDBLCLK) => {
                        let _ = ctx.events.send(NativeTrayEvent::ShowWindow);
                        return 0;
                    }
                    Some(WM_RBUTTONUP | WM_CONTEXTMENU) => {
                        show_context_menu(hwnd, ctx);
                        return 0;
                    }
                    _ => {}
                }
            }
            0
        }
        WM_TRAY_UPDATE => {
            if let Some(ctx) = unsafe { ctx_ptr.as_ref() } {
                if ctx.icon_added.get() {
                    let snapshot = ctx
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    let nid = build_notify_icon_data(hwnd, &snapshot);
                    // SAFETY: `nid` is initialized and `hwnd` is valid on this thread.
                    unsafe {
                        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
                    }
                }
            }
            0
        }
        WM_TRAY_QUIT => {
            let mut defer_destroy = false;
            if let Some(ctx) = unsafe { ctx_ptr.as_ref() } {
                if ctx.icon_added.replace(false) {
                    let nid = NOTIFYICONDATAW {
                        cbSize: u32::try_from(std::mem::size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
                        hWnd: hwnd,
                        uID: TRAY_ICON_ID,
                        ..unsafe { std::mem::zeroed() }
                    };
                    // SAFETY: Deleting our registered icon before destroying `hwnd`.
                    unsafe {
                        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                    }
                }
                ctx.quit_requested.set(true);
                if ctx.in_menu.get() {
                    defer_destroy = true;
                    // SAFETY: Closes the active modal popup menu so
                    // `show_context_menu` returns and destroys `hwnd` safely.
                    unsafe {
                        let _ = EndMenu();
                    }
                }
            }
            if !defer_destroy {
                // SAFETY: `hwnd` was created on this thread and no modal menu
                // loop is active.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            0
        }
        WM_DESTROY => {
            // SAFETY: Ends only this dedicated tray thread's message loop.
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => {
            // SAFETY: Default window procedure for unhandled Win32 messages.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn tray_thread_main(
    state: Arc<Mutex<TrayState>>,
    events: Sender<NativeTrayEvent>,
    init_tx: mpsc::SyncSender<Result<isize, NativeTrayError>>,
) {
    let class_name = wide_null("AdaptiveDPITrayWindow");
    // SAFETY: `GetModuleHandleW(null)` returns the current executable module handle.
    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };

    // SAFETY: `WNDCLASSW` is zero-initialized before populating required fields.
    let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
    wc.lpfnWndProc = Some(tray_wnd_proc);
    wc.hInstance = hinstance;
    wc.lpszClassName = class_name.as_ptr();

    // SAFETY: Registering the window class with valid static proc and UTF-16 name.
    // Re-registration across multiple tray instances returns 0 with
    // ERROR_CLASS_ALREADY_EXISTS, which is safe to proceed with.
    let registered = unsafe { RegisterClassW(&wc) };
    if registered == 0 {
        let last_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        // ERROR_CLASS_ALREADY_EXISTS == 1410
        if last_err != 1410 {
            let _ = init_tx.send(Err(NativeTrayError::WindowClass));
            return;
        }
    }

    let window_title = wide_null("AdaptiveDPI Tray");
    // SAFETY: Creates a hidden message-only window (`HWND_MESSAGE`) owned by this thread.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            window_title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        let _ = init_tx.send(Err(NativeTrayError::WindowCreate));
        return;
    }

    let ctx = Box::new(TrayContext {
        state: Arc::clone(&state),
        events,
        icon_added: Cell::new(false),
        in_menu: Cell::new(false),
        quit_requested: Cell::new(false),
    });
    let ctx_ptr = std::ptr::from_ref(ctx.as_ref());
    // SAFETY: `ctx` stays alive on this thread until after the message loop ends
    // (after `DestroyWindow` has completed) and `GWLP_USERDATA` is cleared.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx_ptr as isize);
    }

    let initial = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let nid = build_notify_icon_data(hwnd, &initial);
    // SAFETY: `nid` is initialized and points to our live `hwnd`.
    let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
    if added == 0 {
        // SAFETY: Clean up the window and user-data pointer before returning error.
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = DestroyWindow(hwnd);
        }
        let _ = init_tx.send(Err(NativeTrayError::IconAdd));
        return;
    }
    ctx.icon_added.set(true);

    let _ = init_tx.send(Ok(hwnd as isize));

    // SAFETY: `MSG` is populated by `GetMessageW` before being inspected.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: Blocking wait on this thread's message queue.
        let status = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
        if status <= 0 {
            break;
        }
        // SAFETY: Standard Win32 dispatch loop for messages fetched above.
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if ctx.icon_added.replace(false) {
        // SAFETY: Fallback cleanup in case the loop exited without `WM_TRAY_QUIT`.
        unsafe {
            let delete_nid = NOTIFYICONDATAW {
                cbSize: u32::try_from(std::mem::size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
                hWnd: hwnd,
                uID: TRAY_ICON_ID,
                ..std::mem::zeroed()
            };
            let _ = Shell_NotifyIconW(NIM_DELETE, &delete_nid);
        }
    }
    // SAFETY: Always clear `GWLP_USERDATA` before dropping `ctx` so no dangling
    // pointer can ever remain on `hwnd`.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_tooltip_handles_ascii_unicode_and_truncation() {
        let ascii = encode_tooltip("AdaptiveDPI — Active");
        assert_eq!(ascii[ascii.iter().position(|&c| c == 0).unwrap()], 0);
        let decoded =
            String::from_utf16_lossy(&ascii[..ascii.iter().position(|&c| c == 0).unwrap()]);
        assert_eq!(decoded, "AdaptiveDPI — Active");

        // 4-byte UTF-8 / surrogate pair emoji repeated past 127 UTF-16 units.
        let long = "🛡".repeat(100);
        let buf = encode_tooltip(&long);
        let len = buf.iter().position(|&c| c == 0).expect("null terminated");
        assert!(len < TOOLTIP_CAPACITY);
        assert_eq!(len % 2, 0, "must not split UTF-16 surrogate pair");
        assert!(String::from_utf16(&buf[..len]).is_ok());
    }

    #[test]
    fn tray_state_default_and_status_labels() {
        let state = TrayState::default();
        assert_eq!(state.status, NativeTrayStatus::Unknown);
        assert_eq!(state.tooltip, "AdaptiveDPI");
        assert!(!state.is_paused);

        assert_eq!(NativeTrayStatus::Active.label(), "active");
        assert_eq!(NativeTrayStatus::Paused.label(), "paused");
        assert_eq!(NativeTrayStatus::Offline.label(), "offline");
        assert_eq!(NativeTrayStatus::Unknown.label(), "unknown");
    }

    #[test]
    fn spawn_update_and_drop_never_panic() {
        let initial = TrayState {
            status: NativeTrayStatus::Active,
            tooltip: "AdaptiveDPI: active".to_owned(),
            is_paused: false,
        };
        match NativeTray::spawn(initial) {
            Ok((tray, _rx)) => {
                tray.update(TrayState {
                    status: NativeTrayStatus::Paused,
                    tooltip: "AdaptiveDPI: paused".to_owned(),
                    is_paused: true,
                });
                let snap = tray.state();
                assert_eq!(snap.status, NativeTrayStatus::Paused);
                assert!(snap.is_paused);
                drop(tray);
            }
            Err(err) => {
                // Headless / Session 0 fallback is expected and must not panic.
                assert!(!err.to_string().is_empty());
            }
        }
    }
}
