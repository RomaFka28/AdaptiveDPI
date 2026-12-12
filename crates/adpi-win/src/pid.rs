//! Проверка живости процесса по pid для кооперативных lock-файлов.

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

/// Возвращает true, если процесс с этим pid существует.
///
/// Неопределённость (нет прав на открытие) трактуется как «жив»: lock нельзя
/// отбирать у процесса, который может работать.
#[must_use]
pub fn process_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    // SAFETY: OpenProcess вызывается с документированной маской и pid.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        // SAFETY: GetLastError не принимает аргументов.
        let code = unsafe { GetLastError() };
        return code != ERROR_INVALID_PARAMETER;
    }
    // SAFETY: дескриптор только что открыт и принадлежит этому вызову.
    let _ = unsafe { CloseHandle(handle) };
    true
}
