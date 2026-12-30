//! Start-menu shortcuts and the Windows uninstall registry entry.
//!
//! Start-menu and Desktop `.lnk` files are created directly via the Windows
//! Shell COM interfaces (`IShellLinkW` + `IPersistFile`) using UTF-16 paths so
//! non-ASCII shortcut names (such as `Удалить AdaptiveDPI.lnk`) work on any
//! system ANSI code page. `reg.exe` argument vectors remain pure functions with
//! unit tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use adpi_win::installer_windows::system_powershell;
#[cfg(windows)]
use windows_sys::Win32::Foundation::S_OK;
#[cfg(windows)]
use windows_sys::Win32::System::Com::CoTaskMemFree;
#[cfg(windows)]
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_Desktop, SHGetKnownFolderPath,
};

use crate::SetupFailure;

/// Registry key of the Add/Remove Programs entry.
pub const UNINSTALL_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AdaptiveDPI";

/// File names of the Start-menu links, in creation order.
pub const SHORTCUT_FILES: [&str; 2] = ["AdaptiveDPI.lnk", "Удалить AdaptiveDPI.lnk"];

/// File name of the uninstall shortcut placed in the install root folder.
pub const ROOT_UNINSTALL_SHORTCUT: &str = "Удалить AdaptiveDPI.lnk";

/// Values of the Add/Remove Programs entry.
///
/// The quiet uninstall string ends with `--uninstall --no-pause`: without
/// `--no-pause` a silent uninstall would wait forever on the Enter pause.
pub fn uninstall_registry_values(setup_exe: &Path, version: &str) -> Vec<(String, String)> {
    let exe = setup_exe.display();
    vec![
        ("DisplayName".to_owned(), "AdaptiveDPI".to_owned()),
        ("DisplayVersion".to_owned(), version.to_owned()),
        ("Publisher".to_owned(), "AdaptiveDPI".to_owned()),
        (
            "UninstallString".to_owned(),
            format!("\"{exe}\" --uninstall"),
        ),
        (
            "QuietUninstallString".to_owned(),
            format!("\"{exe}\" --uninstall --no-pause"),
        ),
        ("NoModify".to_owned(), "1".to_owned()),
        ("NoRepair".to_owned(), "1".to_owned()),
    ]
}

/// `reg.exe` arguments that write one registry value.
///
/// `NoModify` and `NoRepair` are DWORDs, everything else is a string.
pub fn registry_value_args(name: &str, value: &str) -> Vec<String> {
    let kind = match name {
        "NoModify" | "NoRepair" => "REG_DWORD",
        _ => "REG_SZ",
    };
    [
        "add",
        UNINSTALL_KEY,
        "/v",
        name,
        "/t",
        kind,
        "/d",
        value,
        "/f",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// `reg.exe` arguments that remove the whole entry.
pub fn registry_delete_args() -> Vec<String> {
    ["delete", UNINSTALL_KEY, "/f"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Specification of a Windows `.lnk` shortcut written via `IShellLinkW` and `IPersistFile`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutSpec {
    pub link: PathBuf,
    pub target: PathBuf,
    pub arguments: String,
    pub working_directory: PathBuf,
}

/// Shortcut specs that create the Start-menu links.
///
/// `AdaptiveDPI.lnk` launches `launch_exe` (the native GUI when bundled, or
/// `setup_exe` as fallback), while `Удалить AdaptiveDPI.lnk` always targets
/// `setup_exe --uninstall`.
pub fn shortcut_specs(
    start_menu_dir: &Path,
    launch_exe: &Path,
    setup_exe: &Path,
) -> Vec<ShortcutSpec> {
    let launch_dir = launch_exe
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    let setup_dir = setup_exe
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    vec![
        ShortcutSpec {
            link: start_menu_dir.join(SHORTCUT_FILES[0]),
            target: launch_exe.to_path_buf(),
            arguments: String::new(),
            working_directory: launch_dir,
        },
        ShortcutSpec {
            link: start_menu_dir.join(SHORTCUT_FILES[1]),
            target: setup_exe.to_path_buf(),
            arguments: "--uninstall".to_owned(),
            working_directory: setup_dir,
        },
    ]
}

#[cfg(windows)]
const MAX_KNOWN_FOLDER_WIDE: usize = 32_768;

#[cfg(windows)]
struct CoTaskMemStr(windows_sys::core::PWSTR);

#[cfg(windows)]
impl Drop for CoTaskMemStr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `SHGetKnownFolderPath` and is freed once here.
            #[allow(unsafe_code)]
            unsafe {
                CoTaskMemFree(self.0.cast());
            }
        }
    }
}

#[cfg(windows)]
fn known_folder_path(
    folder_id: &windows_sys::core::GUID,
    label: &str,
) -> Result<PathBuf, SetupFailure> {
    let mut raw: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `folder_id` is a valid GUID reference and `raw` receives a
    // CoTaskMem-allocated null-terminated UTF-16 path freed on drop of `CoTaskMemStr`.
    #[allow(unsafe_code)]
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, std::ptr::null_mut(), &mut raw) };
    if hr != S_OK || raw.is_null() {
        return Err(SetupFailure::plain(format!(
            "Не удалось определить системную папку {label} (код 0x{hr:08x})."
        )));
    }
    let owned = CoTaskMemStr(raw);
    // SAFETY: `owned.0` is a valid non-null CoTaskMem-allocated UTF-16 buffer bounded by
    // `MAX_KNOWN_FOLDER_WIDE`.
    #[allow(unsafe_code)]
    let len = unsafe {
        let mut n = 0usize;
        while n < MAX_KNOWN_FOLDER_WIDE && *owned.0.add(n) != 0 {
            n += 1;
        }
        if n == MAX_KNOWN_FOLDER_WIDE {
            return Err(SetupFailure::plain(format!(
                "Системная папка {label} вернула слишком длинный путь."
            )));
        }
        n
    };
    // SAFETY: `owned.0` points to `len` initialized UTF-16 code units before the NUL terminator.
    #[allow(unsafe_code)]
    let slice = unsafe { std::slice::from_raw_parts(owned.0, len) };
    Ok(PathBuf::from(String::from_utf16_lossy(slice)))
}

/// `%ProgramData%\Microsoft\Windows\Start Menu\Programs\AdaptiveDPI` via Known Folders API.
pub fn start_menu_dir() -> Result<PathBuf, SetupFailure> {
    #[cfg(windows)]
    {
        Ok(known_folder_path(&FOLDERID_CommonPrograms, "Меню Пуск")?.join("AdaptiveDPI"))
    }
    #[cfg(not(windows))]
    {
        let program_data = std::env::var_os("ProgramData")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                SetupFailure::plain("Переменная окружения ProgramData не задана.".to_owned())
            })?;
        Ok(PathBuf::from(program_data)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("AdaptiveDPI"))
    }
}

/// Specification for the uninstall shortcut placed in `install_root`.
pub fn root_uninstall_shortcut_spec(install_root: &Path, setup_exe: &Path) -> ShortcutSpec {
    ShortcutSpec {
        link: install_root.join(ROOT_UNINSTALL_SHORTCUT),
        target: setup_exe.to_path_buf(),
        arguments: "--uninstall".to_owned(),
        working_directory: install_root.to_path_buf(),
    }
}

/// Creates `Удалить AdaptiveDPI.lnk` in the install root pointing to `setup_exe --uninstall`.
pub fn create_root_uninstall_shortcut(
    install_root: &Path,
    setup_exe: &Path,
) -> Result<(), SetupFailure> {
    let spec = root_uninstall_shortcut_spec(install_root, setup_exe);
    create_shortcut(&spec)
}

/// Creates both Start-menu links.
pub fn create_shortcuts(
    start_menu_dir: &Path,
    launch_exe: &Path,
    setup_exe: &Path,
) -> Result<(), SetupFailure> {
    fs::create_dir_all(start_menu_dir).map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось создать папку ярлыков {}: {error}",
            start_menu_dir.display()
        ))
    })?;
    for spec in shortcut_specs(start_menu_dir, launch_exe, setup_exe) {
        create_shortcut(&spec)?;
    }
    Ok(())
}

/// Desktop shortcut of the installed copy via Known Folders API (`FOLDERID_Desktop`).
pub fn desktop_shortcut_path() -> Result<PathBuf, SetupFailure> {
    #[cfg(windows)]
    {
        Ok(known_folder_path(&FOLDERID_Desktop, "Рабочий стол")?.join("AdaptiveDPI.lnk"))
    }
    #[cfg(not(windows))]
    {
        let profile = std::env::var_os("USERPROFILE")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                SetupFailure::plain("Переменная окружения USERPROFILE не задана.".to_owned())
            })?;
        Ok(PathBuf::from(profile)
            .join("Desktop")
            .join("AdaptiveDPI.lnk"))
    }
}

/// Pure part of [create_desktop_shortcut] with the link path given.
pub fn desktop_shortcut_spec_in(launch_exe: &Path, link: &Path) -> ShortcutSpec {
    let working_directory = launch_exe
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    ShortcutSpec {
        link: link.to_path_buf(),
        target: launch_exe.to_path_buf(),
        arguments: String::new(),
        working_directory,
    }
}

/// Creates the Desktop shortcut pointing to `launch_exe`.
pub fn create_desktop_shortcut(launch_exe: &Path) -> Result<(), SetupFailure> {
    let link = desktop_shortcut_path()?;
    let spec = desktop_shortcut_spec_in(launch_exe, &link);
    create_shortcut(&spec)
}

/// Removes the Desktop shortcut; a missing link is fine.
pub fn remove_desktop_shortcut() -> Result<(), SetupFailure> {
    let link = desktop_shortcut_path()?;
    match fs::remove_file(&link) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SetupFailure::plain(format!(
            "Не удалось удалить ярлык {}: {error}",
            link.display()
        ))),
    }
}

/// Removes both Start-menu links and the folder when it becomes empty.
pub fn remove_shortcuts() -> Result<(), SetupFailure> {
    let dir = start_menu_dir()?;
    for name in SHORTCUT_FILES {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SetupFailure::plain(format!(
                    "Не удалось удалить ярлык {name}: {error}"
                )))
            }
        }
    }
    match fs::remove_dir(&dir) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(error) => {
            return Err(SetupFailure::plain(format!(
                "Не удалось удалить папку ярлыков {}: {error}",
                dir.display()
            )))
        }
    }
    Ok(())
}

/// Writes the Add/Remove Programs entry.
pub fn register_uninstall(setup_exe: &Path, version: &str) -> Result<(), SetupFailure> {
    for (name, value) in uninstall_registry_values(setup_exe, version) {
        let args = registry_value_args(&name, &value);
        let output = run_reg(&args)?;
        if !output.status.success() {
            return Err(reg_failure("add", &output));
        }
    }
    Ok(())
}

/// Removes the Add/Remove Programs entry when it exists.
pub fn remove_uninstall_registry() -> Result<(), SetupFailure> {
    let query = run_reg(&["query", UNINSTALL_KEY])?;
    if !query.status.success() {
        return Ok(());
    }
    let output = run_reg(&registry_delete_args())?;
    if !output.status.success() {
        return Err(reg_failure("delete", &output));
    }
    Ok(())
}

#[cfg(windows)]
mod com_shortcut {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::core::{BOOL, GUID, HRESULT, PCWSTR, PWSTR};
    use windows_sys::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK, TRUE};
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };

    use super::{SetupFailure, ShortcutSpec};

    const CLSID_SHELL_LINK: GUID = GUID {
        data1: 0x0002_1401,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    const IID_ISHELL_LINK_W: GUID = GUID {
        data1: 0x0002_14F9,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    const IID_IPERSIST_FILE: GUID = GUID {
        data1: 0x0000_010B,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface: unsafe extern "system" fn(
            this: *mut c_void,
            riid: *const GUID,
            ppv_object: *mut *mut c_void,
        ) -> HRESULT,
        add_ref: unsafe extern "system" fn(this: *mut c_void) -> u32,
        release: unsafe extern "system" fn(this: *mut c_void) -> u32,
    }

    #[repr(C)]
    struct IShellLinkWVtbl {
        base: IUnknownVtbl,
        get_path: unsafe extern "system" fn(
            this: *mut c_void,
            psz_file: PWSTR,
            cch: i32,
            pfd: *mut c_void,
            f_flags: u32,
        ) -> HRESULT,
        get_id_list: *const c_void,
        set_id_list: *const c_void,
        get_description: *const c_void,
        set_description: *const c_void,
        get_working_directory:
            unsafe extern "system" fn(this: *mut c_void, psz_dir: PWSTR, cch: i32) -> HRESULT,
        set_working_directory:
            unsafe extern "system" fn(this: *mut c_void, psz_dir: PCWSTR) -> HRESULT,
        get_arguments:
            unsafe extern "system" fn(this: *mut c_void, psz_args: PWSTR, cch: i32) -> HRESULT,
        set_arguments: unsafe extern "system" fn(this: *mut c_void, psz_args: PCWSTR) -> HRESULT,
        get_hotkey: *const c_void,
        set_hotkey: *const c_void,
        get_show_cmd: *const c_void,
        set_show_cmd: *const c_void,
        get_icon_location: *const c_void,
        set_icon_location: *const c_void,
        set_relative_path: *const c_void,
        resolve: *const c_void,
        set_path: unsafe extern "system" fn(this: *mut c_void, psz_file: PCWSTR) -> HRESULT,
    }

    #[repr(C)]
    struct IPersistFileVtbl {
        base: IUnknownVtbl,
        get_class_id: *const c_void,
        is_dirty: *const c_void,
        load: unsafe extern "system" fn(
            this: *mut c_void,
            psz_file_name: PCWSTR,
            dw_mode: u32,
        ) -> HRESULT,
        save: unsafe extern "system" fn(
            this: *mut c_void,
            psz_file_name: PCWSTR,
            f_remember: BOOL,
        ) -> HRESULT,
        save_completed: *const c_void,
        get_cur_file: *const c_void,
    }

    struct ComInitGuard {
        should_uninit: bool,
    }

    impl ComInitGuard {
        fn init() -> Result<Self, HRESULT> {
            // SAFETY: `CoInitializeEx` is called with null reserved pointer and STA flag.
            #[allow(unsafe_code)]
            let hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
            match hr {
                S_OK | S_FALSE => Ok(Self {
                    should_uninit: true,
                }),
                RPC_E_CHANGED_MODE => Ok(Self {
                    should_uninit: false,
                }),
                err => Err(err),
            }
        }
    }

    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matches the successful `CoInitializeEx` call on this thread.
                #[allow(unsafe_code)]
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    struct ComPtr<V> {
        ptr: *mut *const V,
    }

    impl<V> ComPtr<V> {
        fn as_void(&self) -> *mut c_void {
            self.ptr.cast()
        }

        fn vtbl(&self) -> &V {
            // SAFETY: `ptr` is a valid non-null COM interface pointer returned by
            // `CoCreateInstance` or `QueryInterface`, whose first field points to its vtable.
            #[allow(unsafe_code)]
            unsafe {
                &**self.ptr
            }
        }
    }

    impl<V> Drop for ComPtr<V> {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: Every COM interface vtable starts with `IUnknownVtbl` (slot 2 = Release).
                #[allow(unsafe_code)]
                unsafe {
                    let vtbl = *(self.ptr as *const *const IUnknownVtbl);
                    ((*vtbl).release)(self.ptr.cast());
                }
            }
        }
    }

    fn to_wide_nul(value: &OsStr, label: &str) -> Result<Vec<u16>, SetupFailure> {
        let mut wide = Vec::with_capacity(value.len() + 1);
        for unit in value.encode_wide() {
            if unit == 0 {
                return Err(SetupFailure::plain(format!(
                    "Некорректный нулевой символ в параметре ярлыка ({label})."
                )));
            }
            wide.push(unit);
        }
        wide.push(0);
        Ok(wide)
    }

    fn com_error(step: &str, link: &Path, hr: HRESULT) -> SetupFailure {
        SetupFailure::plain(format!(
            "Не удалось создать ярлык {} ({step}, код 0x{hr:08x}).",
            link.display()
        ))
    }

    pub(super) fn create_shortcut_com(spec: &ShortcutSpec) -> Result<(), SetupFailure> {
        let _com =
            ComInitGuard::init().map_err(|hr| com_error("CoInitializeEx", &spec.link, hr))?;

        let link_wide = to_wide_nul(spec.link.as_os_str(), "link")?;
        let target_wide = to_wide_nul(spec.target.as_os_str(), "target")?;
        let args_wide = to_wide_nul(OsStr::new(&spec.arguments), "arguments")?;
        let workdir_wide = to_wide_nul(spec.working_directory.as_os_str(), "working_directory")?;

        let mut raw_link: *mut c_void = std::ptr::null_mut();
        // SAFETY: `CLSID_ShellLink` and `IID_IShellLinkW` are valid COM GUIDs; `raw_link`
        // receives an owning `IShellLinkW` interface pointer on success.
        #[allow(unsafe_code)]
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_SHELL_LINK,
                std::ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_ISHELL_LINK_W,
                &mut raw_link,
            )
        };
        if hr < 0 || raw_link.is_null() {
            return Err(com_error("CoCreateInstance(ShellLink)", &spec.link, hr));
        }
        let shell_link = ComPtr::<IShellLinkWVtbl> {
            ptr: raw_link.cast(),
        };

        // SAFETY: `target_wide` is a valid NUL-terminated UTF-16 string.
        #[allow(unsafe_code)]
        let hr =
            unsafe { (shell_link.vtbl().set_path)(shell_link.as_void(), target_wide.as_ptr()) };
        if hr < 0 {
            return Err(com_error("IShellLinkW::SetPath", &spec.link, hr));
        }

        if !spec.arguments.is_empty() {
            // SAFETY: `args_wide` is a valid NUL-terminated UTF-16 string.
            #[allow(unsafe_code)]
            let hr = unsafe {
                (shell_link.vtbl().set_arguments)(shell_link.as_void(), args_wide.as_ptr())
            };
            if hr < 0 {
                return Err(com_error("IShellLinkW::SetArguments", &spec.link, hr));
            }
        }

        if !spec.working_directory.as_os_str().is_empty() {
            // SAFETY: `workdir_wide` is a valid NUL-terminated UTF-16 string.
            #[allow(unsafe_code)]
            let hr = unsafe {
                (shell_link.vtbl().set_working_directory)(
                    shell_link.as_void(),
                    workdir_wide.as_ptr(),
                )
            };
            if hr < 0 {
                return Err(com_error(
                    "IShellLinkW::SetWorkingDirectory",
                    &spec.link,
                    hr,
                ));
            }
        }

        let mut raw_persist: *mut c_void = std::ptr::null_mut();
        // SAFETY: `QueryInterface` is called with valid `IID_IPersistFile` and output slot.
        #[allow(unsafe_code)]
        let hr = unsafe {
            (shell_link.vtbl().base.query_interface)(
                shell_link.as_void(),
                &IID_IPERSIST_FILE,
                &mut raw_persist,
            )
        };
        if hr < 0 || raw_persist.is_null() {
            return Err(com_error("QueryInterface(IPersistFile)", &spec.link, hr));
        }
        let persist_file = ComPtr::<IPersistFileVtbl> {
            ptr: raw_persist.cast(),
        };

        // SAFETY: `link_wide` is a valid NUL-terminated UTF-16 file path.
        #[allow(unsafe_code)]
        let hr =
            unsafe { (persist_file.vtbl().save)(persist_file.as_void(), link_wide.as_ptr(), TRUE) };
        if hr < 0 {
            return Err(com_error("IPersistFile::Save", &spec.link, hr));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn read_shortcut_com(link: &Path) -> Result<(String, String, String), SetupFailure> {
        let _com = ComInitGuard::init().map_err(|hr| com_error("CoInitializeEx", link, hr))?;
        let link_wide = to_wide_nul(link.as_os_str(), "link")?;

        let mut raw_link: *mut c_void = std::ptr::null_mut();
        // SAFETY: `CLSID_ShellLink` and `IID_IShellLinkW` are valid COM GUIDs.
        #[allow(unsafe_code)]
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_SHELL_LINK,
                std::ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_ISHELL_LINK_W,
                &mut raw_link,
            )
        };
        if hr < 0 || raw_link.is_null() {
            return Err(com_error("CoCreateInstance(ShellLink)", link, hr));
        }
        let shell_link = ComPtr::<IShellLinkWVtbl> {
            ptr: raw_link.cast(),
        };

        let mut raw_persist: *mut c_void = std::ptr::null_mut();
        // SAFETY: `QueryInterface` is called with valid `IID_IPersistFile` and output slot.
        #[allow(unsafe_code)]
        let hr = unsafe {
            (shell_link.vtbl().base.query_interface)(
                shell_link.as_void(),
                &IID_IPERSIST_FILE,
                &mut raw_persist,
            )
        };
        if hr < 0 || raw_persist.is_null() {
            return Err(com_error("QueryInterface(IPersistFile)", link, hr));
        }
        let persist_file = ComPtr::<IPersistFileVtbl> {
            ptr: raw_persist.cast(),
        };

        // SAFETY: `link_wide` is a valid NUL-terminated UTF-16 file path; 0 = STGM_READ.
        #[allow(unsafe_code)]
        let hr =
            unsafe { (persist_file.vtbl().load)(persist_file.as_void(), link_wide.as_ptr(), 0) };
        if hr < 0 {
            return Err(com_error("IPersistFile::Load", link, hr));
        }

        let mut target_buf = vec![0u16; 1024];
        // SAFETY: `target_buf` is a writable UTF-16 buffer of length `target_buf.len()`.
        #[allow(unsafe_code)]
        let hr = unsafe {
            (shell_link.vtbl().get_path)(
                shell_link.as_void(),
                target_buf.as_mut_ptr(),
                target_buf.len() as i32,
                std::ptr::null_mut(),
                0,
            )
        };
        if hr < 0 {
            return Err(com_error("IShellLinkW::GetPath", link, hr));
        }

        let mut args_buf = vec![0u16; 1024];
        // SAFETY: `args_buf` is a writable UTF-16 buffer of length `args_buf.len()`.
        #[allow(unsafe_code)]
        let hr = unsafe {
            (shell_link.vtbl().get_arguments)(
                shell_link.as_void(),
                args_buf.as_mut_ptr(),
                args_buf.len() as i32,
            )
        };
        if hr < 0 {
            return Err(com_error("IShellLinkW::GetArguments", link, hr));
        }

        let mut workdir_buf = vec![0u16; 1024];
        // SAFETY: `workdir_buf` is a writable UTF-16 buffer of length `workdir_buf.len()`.
        #[allow(unsafe_code)]
        let hr = unsafe {
            (shell_link.vtbl().get_working_directory)(
                shell_link.as_void(),
                workdir_buf.as_mut_ptr(),
                workdir_buf.len() as i32,
            )
        };
        if hr < 0 {
            return Err(com_error("IShellLinkW::GetWorkingDirectory", link, hr));
        }

        let decode = |buf: &[u16]| -> String {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            String::from_utf16_lossy(&buf[..len])
        };

        Ok((decode(&target_buf), decode(&args_buf), decode(&workdir_buf)))
    }
}

fn create_shortcut(spec: &ShortcutSpec) -> Result<(), SetupFailure> {
    #[cfg(windows)]
    {
        com_shortcut::create_shortcut_com(spec)
    }
    #[cfg(not(windows))]
    {
        let _ = spec;
        Err(SetupFailure::plain(
            "Создание ярлыков поддерживается только на Windows.".to_owned(),
        ))
    }
}

fn run_reg<S: AsRef<std::ffi::OsStr>>(args: &[S]) -> Result<std::process::Output, SetupFailure> {
    let sys_ps = system_powershell().map_err(|error| {
        SetupFailure::plain(format!("Не удалось найти системный каталог: {error}"))
    })?;
    let reg_exe = sys_ps.system_directory.join("reg.exe");
    Command::new(&reg_exe)
        .args(args)
        .output()
        .map_err(|error| SetupFailure::plain(format!("Не удалось запустить reg.exe: {error}")))
}

fn reg_failure(operation: &str, output: &std::process::Output) -> SetupFailure {
    let stderr = String::from_utf8_lossy(&output.stderr);
    SetupFailure::plain(format!(
        "reg.exe {operation} завершился с ошибкой: {}",
        stderr.trim()
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        desktop_shortcut_path, desktop_shortcut_spec_in, registry_delete_args, registry_value_args,
        shortcut_specs, uninstall_registry_values, UNINSTALL_KEY,
    };

    #[test]
    fn quiet_uninstall_string_carries_no_pause() {
        let values = uninstall_registry_values(
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
            "1.0.0",
        );
        let quiet = values
            .iter()
            .find(|(name, _)| name == "QuietUninstallString")
            .expect("quiet string")
            .1
            .clone();
        assert!(quiet.ends_with("--uninstall --no-pause"), "{quiet}");
        assert!(values
            .iter()
            .any(|(name, value)| name == "NoModify" && value == "1"));
        assert!(values
            .iter()
            .any(|(name, value)| name == "NoRepair" && value == "1"));
    }

    #[test]
    fn registry_values_carry_version_and_quoted_setup_path() {
        let values = uninstall_registry_values(
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
            "1.0.0",
        );
        assert!(values
            .iter()
            .any(|(name, value)| name == "DisplayVersion" && value == "1.0.0"));
        assert!(values.iter().any(|(name, value)| name == "UninstallString"
            && value == r#""C:\Program Files\AdaptiveDPI\adpi-setup.exe" --uninstall"#));
    }

    #[test]
    fn registry_args_keep_the_key_and_value_as_single_arguments() {
        let args = registry_value_args(
            "QuietUninstallString",
            r#""C:\Program Files\AdaptiveDPI\adpi-setup.exe" --uninstall --no-pause"#,
        );
        assert_eq!(args[0], "add");
        assert_eq!(args[1], UNINSTALL_KEY);
        assert!(args
            .iter()
            .any(|arg| arg
                == r#""C:\Program Files\AdaptiveDPI\adpi-setup.exe" --uninstall --no-pause"#));
        assert!(!args.iter().any(|arg| arg.contains("&&")));

        let dword = registry_value_args("NoModify", "1");
        assert!(dword.windows(2).any(|pair| pair == ["/t", "REG_DWORD"]));
        let delete = registry_delete_args();
        assert_eq!(
            delete,
            vec![
                "delete".to_owned(),
                UNINSTALL_KEY.to_owned(),
                "/f".to_owned()
            ]
        );
    }

    #[test]
    fn shortcut_specs_match_start_menu_and_desktop_targets() {
        let gui = Path::new(r"C:\Program Files\AdaptiveDPI\service\adpi-gui.exe");
        let setup = Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe");
        let specs = shortcut_specs(
            Path::new(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\AdaptiveDPI"),
            gui,
            setup,
        );
        assert_eq!(specs.len(), 2);
        assert!(specs[0].link.ends_with("AdaptiveDPI.lnk"));
        assert_eq!(specs[0].target, gui);
        assert_eq!(specs[0].arguments, "");
        assert_eq!(
            specs[0].working_directory,
            Path::new(r"C:\Program Files\AdaptiveDPI\service")
        );
        assert!(specs[1].link.ends_with("Удалить AdaptiveDPI.lnk"));
        assert_eq!(specs[1].target, setup);
        assert_eq!(specs[1].arguments, "--uninstall");
        assert_eq!(
            specs[1].working_directory,
            Path::new(r"C:\Program Files\AdaptiveDPI")
        );

        let desktop =
            desktop_shortcut_spec_in(gui, Path::new(r"C:\Users\TestUser\Desktop\AdaptiveDPI.lnk"));
        assert_eq!(desktop.target, gui);
        assert_eq!(desktop.arguments, "");
        assert_eq!(
            desktop.working_directory,
            Path::new(r"C:\Program Files\AdaptiveDPI\service")
        );
    }

    #[cfg(windows)]
    #[test]
    fn create_shortcuts_preserves_unicode_filenames_independent_of_ansi_codepage() {
        let unique = format!(
            "adpi-setup-shortcut-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = TempDirGuard(root.clone());

        let start_menu = root.join("Меню Пуск テスト");
        let target_dir = root.join("Папка テスト");
        std::fs::create_dir_all(&target_dir).expect("create target dir");
        let fake_exe = target_dir.join("adpi-setup.exe");
        std::fs::write(&fake_exe, b"stub").expect("write stub exe");
        let fake_gui = target_dir.join("adpi-gui.exe");
        std::fs::write(&fake_gui, b"gui-stub").expect("write stub gui exe");

        super::create_shortcuts(&start_menu, &fake_gui, &fake_exe)
            .expect("create start-menu shortcuts");

        let main_lnk = start_menu.join("AdaptiveDPI.lnk");
        let uninstall_lnk = start_menu.join("Удалить AdaptiveDPI.lnk");
        assert!(main_lnk.is_file(), "main shortcut missing");
        assert!(
            uninstall_lnk.is_file(),
            "cyrillic uninstall shortcut missing"
        );

        let expected_exe = std::fs::canonicalize(&fake_exe).expect("canonicalize fake_exe");
        let expected_gui = std::fs::canonicalize(&fake_gui).expect("canonicalize fake_gui");
        let expected_dir = std::fs::canonicalize(&target_dir).expect("canonicalize target_dir");

        let (main_target, main_args, main_workdir) =
            super::com_shortcut::read_shortcut_com(&main_lnk).expect("read main .lnk");
        assert_eq!(
            std::fs::canonicalize(Path::new(&main_target)).expect("canonicalize main target"),
            expected_gui
        );
        assert_eq!(main_args, "");
        assert_eq!(
            std::fs::canonicalize(Path::new(&main_workdir)).expect("canonicalize main workdir"),
            expected_dir
        );

        let (target, args, workdir) =
            super::com_shortcut::read_shortcut_com(&uninstall_lnk).expect("read uninstall .lnk");
        assert_eq!(
            std::fs::canonicalize(Path::new(&target)).expect("canonicalize target"),
            expected_exe
        );
        assert_eq!(args, "--uninstall");
        assert_eq!(
            std::fs::canonicalize(Path::new(&workdir)).expect("canonicalize workdir"),
            expected_dir
        );

        // Also test a shortcut whose filename contains characters outside CP1251/CP1252.
        let non_acp_lnk = start_menu.join("テスト AdaptiveDPI.lnk");
        let spec = super::desktop_shortcut_spec_in(&fake_exe, &non_acp_lnk);
        super::create_shortcut(&spec).expect("create non-ACP Unicode shortcut");
        assert!(non_acp_lnk.is_file(), "non-ACP Unicode shortcut missing");
        let (target2, args2, workdir2) =
            super::com_shortcut::read_shortcut_com(&non_acp_lnk).expect("read non-ACP .lnk");
        assert_eq!(
            std::fs::canonicalize(Path::new(&target2)).expect("canonicalize target2"),
            expected_exe
        );
        assert_eq!(args2, "");
        assert_eq!(
            std::fs::canonicalize(Path::new(&workdir2)).expect("canonicalize workdir2"),
            expected_dir
        );
    }

    #[test]
    fn known_folder_desktop_resolves_on_windows() {
        let path = desktop_shortcut_path().expect("desktop path via SHGetKnownFolderPath");
        assert!(path.is_absolute());
        assert!(path.ends_with("AdaptiveDPI.lnk"));
    }

    #[test]
    fn root_uninstall_shortcut_spec_targets_setup_uninstall() {
        let install_root = Path::new(r"C:\Program Files\AdaptiveDPI");
        let setup_exe = install_root.join("adpi-setup.exe");
        let spec = super::root_uninstall_shortcut_spec(install_root, &setup_exe);
        assert_eq!(spec.link, install_root.join(super::ROOT_UNINSTALL_SHORTCUT));
        assert_eq!(spec.target, setup_exe);
        assert_eq!(spec.arguments, "--uninstall");
        assert_eq!(spec.working_directory, install_root);
    }
}
