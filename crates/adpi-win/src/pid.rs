//! Проверка живости процесса по pid для кооперативных lock-файлов.

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, STILL_ACTIVE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE,
};

/// Возвращает true, если процесс с этим pid существует и ещё не завершился.
///
/// Неопределённость (нет прав на открытие) трактуется как «жив»: lock нельзя
/// отбирать у процесса, который может работать. Завершившийся процесс, для
/// которого ещё удерживается handle (зомби-handle), считается мёртвым.
#[must_use]
pub fn process_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    // SAFETY: OpenProcess вызывается с документированной маской и pid.
    let mut handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    let mut can_wait = true;
    if handle.is_null() {
        // SAFETY: GetLastError не принимает аргументов.
        let code = unsafe { GetLastError() };
        if code == ERROR_INVALID_PARAMETER {
            return false;
        }
        if code == ERROR_ACCESS_DENIED {
            // SAFETY: fallback без PROCESS_SYNCHRONIZE для процессов с
            // ограниченным ACL, где query ещё возможен.
            handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if handle.is_null() {
                // SAFETY: GetLastError не принимает аргументов.
                return unsafe { GetLastError() } != ERROR_INVALID_PARAMETER;
            }
            can_wait = false;
        } else {
            return true;
        }
    }

    let waited = if can_wait {
        // SAFETY: дескриптор открыт с PROCESS_SYNCHRONIZE и принадлежит этому вызову.
        Some(unsafe { WaitForSingleObject(handle, 0) })
    } else {
        None
    };

    let mut exit_code: u32 = 0;
    // SAFETY: дескриптор открыт с PROCESS_QUERY_LIMITED_INFORMATION, exit_code валиден.
    let queried = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    // SAFETY: дескриптор только что открыт и принадлежит этому вызову.
    let _ = unsafe { CloseHandle(handle) };

    if waited == Some(WAIT_OBJECT_0) {
        return false;
    }
    if queried != 0 {
        return exit_code == STILL_ACTIVE as u32;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::process_is_alive;

    #[test]
    fn current_process_is_alive() {
        assert!(process_is_alive(std::process::id()));
    }

    #[test]
    fn exited_child_with_held_handle_is_not_alive() {
        let mut child = Command::new("cmd")
            .args(["/c", "exit", "0"])
            .spawn()
            .expect("spawn child process");
        let pid = child.id();
        let status = child.wait().expect("wait for child exit");
        assert!(status.success());

        // `child` is still in scope, so its Windows process handle stays open
        // (a zombie handle keeping the PID valid for OpenProcess).
        assert!(
            !process_is_alive(pid),
            "exited child pid {pid} with held handle must be reported as dead"
        );
        drop(child);
    }

    #[test]
    fn exited_child_with_still_active_exit_code_and_held_handle_is_not_alive() {
        let mut child = Command::new("cmd")
            .args(["/c", "exit", "259"])
            .spawn()
            .expect("spawn child process");
        let pid = child.id();
        let status = child.wait().expect("wait for child exit");
        assert_eq!(status.code(), Some(259));

        assert!(
            !process_is_alive(pid),
            "exited child pid {pid} with exit code 259 and held handle must be reported as dead"
        );
        drop(child);
    }
}
