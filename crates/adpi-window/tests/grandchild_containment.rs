//! The containment regression must fail with the old running-spawn then
//! assign order. The native helper creates a 30 s grandchild as its first
//! action; the test checks both job accounting and the grandchild pid.

#![cfg(windows)]
#![allow(unsafe_code)]

use std::fs;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use adpi_window::job::{run_probe, ProbeCommand};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn helper() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_adpi-window-grandchild"))
}

fn pid_file() -> PathBuf {
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "adpi-window-grandchild-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).expect("test directory");
    directory.join("grandchild.pid")
}

fn read_pid(path: &Path) -> u32 {
    fs::read_to_string(path)
        .expect("pid file")
        .trim()
        .parse()
        .expect("decimal pid")
}

fn is_alive(pid: u32, wait_ms: u32) -> bool {
    // SAFETY: the pid came from the helper's own spawn; the handle is closed
    // before returning.
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return false;
    }
    // SAFETY: the process handle is live until CloseHandle below.
    let wait = unsafe { WaitForSingleObject(handle, wait_ms) };
    // SAFETY: this handle is owned here and closed exactly once.
    unsafe {
        CloseHandle(handle);
    }
    wait == WAIT_TIMEOUT
}

fn kill(pid: u32) {
    // SAFETY: the pid is still owned by this test; the handle is closed once.
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !handle.is_null() {
            TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
    }
}

#[test]
fn grandchild_created_before_assignment_is_dead_and_accounted() {
    let file = pid_file();
    let mut command = ProbeCommand::new(helper());
    command.args = vec![file.display().to_string()];

    let outcome = run_probe(&command, Duration::from_secs(20)).expect("probe");
    assert!(!outcome.timed_out, "the helper exits on its own");
    assert!(outcome.killed, "the leftover grandchild must be terminated");
    assert_eq!(
        outcome.active_processes_at_close, 0,
        "job accounting must report no survivor"
    );
    assert!(
        outcome.total_processes >= 2,
        "job accounting must have seen the grandchild"
    );

    let pid = read_pid(&file);
    let alive = is_alive(pid, 1000);
    if alive {
        kill(pid);
    }
    assert!(
        !alive,
        "grandchild pid {pid} must be dead after the job close"
    );
    let _ = fs::remove_dir_all(file.parent().expect("test directory"));
}

#[test]
fn running_spawn_then_assign_leaves_the_grandchild_alive() {
    // Negative control: this is the old order. It must leave the grandchild
    // outside the job, which is exactly what the regression above detects.
    let file = pid_file();
    // SAFETY: a null name creates an anonymous job; the handle is checked.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    assert!(!job.is_null(), "job creation");
    let mut command = Command::new(helper());
    command
        .arg(&file)
        .env("ADPI_WINDOW_TEST_HOLD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn().expect("running spawn");
    std::thread::sleep(Duration::from_millis(300));
    let process = child.as_raw_handle() as HANDLE;
    // SAFETY: both handles are live for this call.
    let assigned = unsafe { AssignProcessToJobObject(job, process) };
    // SAFETY: the job handle is owned here and closed once.
    unsafe {
        TerminateJobObject(job, 1);
        CloseHandle(job);
    }
    let _ = child.kill();
    let _ = child.wait();

    let pid = read_pid(&file);
    let alive = is_alive(pid, 1000);
    if alive {
        kill(pid);
    }
    assert_ne!(
        assigned, 0,
        "the parent must still exist for the negative control to be meaningful"
    );
    assert!(
        alive,
        "with the old order the grandchild escapes the job and survives"
    );
    let _ = fs::remove_dir_all(file.parent().expect("test directory"));
}
