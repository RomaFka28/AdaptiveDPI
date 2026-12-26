//! Trust-boundary tests for the production WinDivert loader.
//!
//! The tests never load a real WinDivert DLL or the driver. Synthetic x64 PE
//! images are built in memory and written to temporary directories:
//!
//! * a user-mode DLL with no version resource and no export table, mirroring
//!   the official WinDivert.dll, which reaches the missing-export branch and
//!   proves the module reference is released again;
//! * that DLL plus the seven WinDivert functions as never-called stubs, which
//!   exercises LoadLibraryExW success, export resolution and the binding table;
//! * a driver image with a synthetic VS_VERSION_INFO resource, which is what
//!   the version guard reads because the official DLL has no version resource.
//!
//! The version resource is parameterized per test and carries a real
//! VS_VERSION_INFO block with a VS_FFI_SIGNATURE and a selectable file version.
//! None of the fixtures is a copy of any shipped DLL or driver.

#![cfg(windows)]

use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use adpi_win::windivert_loader::{
    load_from_install_root, verify_file_version, LoaderError, DLL_FILE_NAME, DRIVER_FILE_NAME,
    SUPPORTED_WINDIVERT_MAJOR,
};
use adpi_win::WinDivertBinding;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

/// .edata virtual address in the exported fixture.
const EXPORT_RVA: u32 = 0x3000;
/// First stub function in .text; each stub is 0x10 bytes apart.
const STUB_RVA: u32 = 0x1020;

/// The seven WinDivert exports, already sorted.
///
/// GetProcAddress binary-searches the export name table, so the fixture must
/// keep this order; the fixture builder asserts it.
const EXPORT_NAMES: [&str; 7] = [
    "WinDivertClose",
    "WinDivertGetParam",
    "WinDivertOpen",
    "WinDivertRecv",
    "WinDivertSend",
    "WinDivertSetParam",
    "WinDivertShutdown",
];

/// Unique temporary directory removed on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "adpi-windivert-loader-{}-{}-{tag}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("temporary directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// VS_VERSION_INFO block for the given file version, little-endian and
/// padded to a DWORD.
fn version_resource(major: u16, minor: u16, build: u16, revision: u16) -> Vec<u8> {
    let mut version = Vec::new();
    version.extend_from_slice(&0u16.to_le_bytes()); // wLength, patched below
    version.extend_from_slice(&52u16.to_le_bytes()); // wValueLength
    version.extend_from_slice(&0u16.to_le_bytes()); // wType
    for unit in "VS_VERSION_INFO\0".encode_utf16() {
        version.extend_from_slice(&unit.to_le_bytes());
    }
    while !version.len().is_multiple_of(4) {
        version.push(0);
    }
    let file_version_ms = (u32::from(major) << 16) | u32::from(minor);
    let file_version_ls = (u32::from(build) << 16) | u32::from(revision);
    for value in [
        0xFEEF_04BDu32,  // dwSignature
        0x0001_0000,     // dwStrucVersion
        file_version_ms, // dwFileVersionMS
        file_version_ls, // dwFileVersionLS
        file_version_ms, // dwProductVersionMS
        file_version_ls, // dwProductVersionLS
        0x3F,            // dwFileFlagsMask
        0,               // dwFileFlags
        0x0004_0004,     // dwFileOS: VOS_NT_WINDOWS32
        2,               // dwFileType: VFT_DLL
        0,               // dwFileSubtype
        0,               // dwFileDateMS
        0,               // dwFileDateLS
    ] {
        version.extend_from_slice(&value.to_le_bytes());
    }
    let version_len = version.len() as u16;
    version[0..2].copy_from_slice(&version_len.to_le_bytes());
    version
}

/// One resource of `resource_type` whose single item is `data`.
fn resource_section(resource_type: u32, data: &[u8]) -> Vec<u8> {
    let mut rsrc = Vec::new();
    // Root directory: one ID entry pointing at 0x18.
    rsrc.extend_from_slice(&[0u8; 14]);
    rsrc.extend_from_slice(&1u16.to_le_bytes());
    rsrc.extend_from_slice(&resource_type.to_le_bytes());
    rsrc.extend_from_slice(&(0x8000_0000u32 | 0x18).to_le_bytes());
    // Second directory: one ID entry (resource ID 1) pointing at 0x30.
    rsrc.extend_from_slice(&[0u8; 14]);
    rsrc.extend_from_slice(&1u16.to_le_bytes());
    rsrc.extend_from_slice(&1u32.to_le_bytes());
    rsrc.extend_from_slice(&(0x8000_0000u32 | 0x30).to_le_bytes());
    // Third directory: one language entry (0x0409) pointing at 0x48.
    rsrc.extend_from_slice(&[0u8; 14]);
    rsrc.extend_from_slice(&1u16.to_le_bytes());
    rsrc.extend_from_slice(&0x0409u32.to_le_bytes());
    rsrc.extend_from_slice(&0x48u32.to_le_bytes());
    // Data entry: RVA 0x2058, size of the blob, code page 0.
    rsrc.extend_from_slice(&0x2058u32.to_le_bytes());
    rsrc.extend_from_slice(&(data.len() as u32).to_le_bytes());
    rsrc.extend_from_slice(&0u32.to_le_bytes());
    rsrc.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(rsrc.len(), 0x58);
    rsrc.extend_from_slice(data);
    rsrc
}

/// IMAGE_EXPORT_DIRECTORY plus its arrays and the name strings.
fn export_section(names: &[&str]) -> Vec<u8> {
    assert!(
        names.windows(2).all(|pair| pair[0] < pair[1]),
        "GetProcAddress needs a sorted name table"
    );
    const DIRECTORY: usize = 40;
    let count = names.len();
    let functions = DIRECTORY;
    let name_table = functions + 4 * count;
    let ordinals = name_table + 4 * count;
    let strings = (ordinals + 2 * count + 3) & !3;
    let mut edata = vec![0u8; strings];

    put_u32(&mut edata, 12, EXPORT_RVA + strings as u32); // Name
    put_u32(&mut edata, 16, 1); // Base
    put_u32(&mut edata, 20, count as u32); // NumberOfFunctions
    put_u32(&mut edata, 24, count as u32); // NumberOfNames
    put_u32(&mut edata, 28, EXPORT_RVA + functions as u32);
    put_u32(&mut edata, 32, EXPORT_RVA + name_table as u32);
    put_u32(&mut edata, 36, EXPORT_RVA + ordinals as u32);

    edata.extend_from_slice(b"WinDivert.dll\0");
    for (index, name) in names.iter().enumerate() {
        let rva = EXPORT_RVA + edata.len() as u32;
        edata.extend_from_slice(name.as_bytes());
        edata.push(0);
        put_u32(
            &mut edata,
            functions + 4 * index,
            STUB_RVA + 0x10 * index as u32,
        );
        put_u32(&mut edata, name_table + 4 * index, rva);
        put_u16(&mut edata, ordinals + 2 * index, index as u16);
    }
    assert!(edata.len() <= 0x200);
    edata
}

/// Builds a minimal x64 DLL image in memory.
///
/// .text holds a DllMain that returns 1 plus one `xor eax, eax; ret` stub per
/// requested export; .rsrc holds an RT_VERSION resource when `version` is
/// Some, otherwise an RT_MANIFEST resource so the image still has a resource
/// section but no version resource; and .edata exists only when `names` is not
/// empty. The stub bodies are never called.
fn synthetic_dll(names: &[&str], version: Option<(u16, u16, u16, u16)>) -> Vec<u8> {
    let rsrc = match version {
        Some((major, minor, build, revision)) => resource_section(
            16, // RT_VERSION
            &version_resource(major, minor, build, revision),
        ),
        None => resource_section(
            24, // RT_MANIFEST
            b"<assembly/>",
        ),
    };
    assert!(rsrc.len() <= 0x200);
    let edata = export_section(names);
    let has_exports = !names.is_empty();

    let mut image = vec![0u8; if has_exports { 0x800 } else { 0x600 }];
    image[0] = b'M';
    image[1] = b'Z';
    put_u32(&mut image, 0x3C, 0x40);

    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    put_u16(&mut image, 0x44, 0x8664); // IMAGE_FILE_MACHINE_AMD64
    put_u16(&mut image, 0x46, if has_exports { 3 } else { 2 }); // NumberOfSections
    put_u16(&mut image, 0x54, 0xF0); // SizeOfOptionalHeader (PE32+)
    put_u16(&mut image, 0x56, 0x2022); // DLL | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    let optional = 0x58;
    put_u16(&mut image, optional, 0x20B); // PE32+
    put_u32(&mut image, optional + 4, 0x200); // SizeOfCode
    put_u32(&mut image, optional + 8, 0x200); // SizeOfInitializedData
    put_u32(&mut image, optional + 16, 0x1000); // AddressOfEntryPoint
    put_u32(&mut image, optional + 20, 0x1000); // BaseOfCode
    image[optional + 24..optional + 32].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
    put_u32(&mut image, optional + 32, 0x1000); // SectionAlignment
    put_u32(&mut image, optional + 36, 0x200); // FileAlignment
    put_u16(&mut image, optional + 40, 6); // MajorOperatingSystemVersion
    put_u16(&mut image, optional + 48, 6); // MajorSubsystemVersion
    put_u32(
        &mut image,
        optional + 56,
        if has_exports { 0x4000 } else { 0x3000 },
    );
    put_u32(&mut image, optional + 60, 0x200); // SizeOfHeaders
    put_u16(&mut image, optional + 68, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    image[optional + 72..optional + 80].copy_from_slice(&0x10_0000u64.to_le_bytes());
    image[optional + 80..optional + 88].copy_from_slice(&0x1000u64.to_le_bytes());
    image[optional + 88..optional + 96].copy_from_slice(&0x10_0000u64.to_le_bytes());
    image[optional + 96..optional + 104].copy_from_slice(&0x1000u64.to_le_bytes());
    put_u32(&mut image, optional + 108, 16); // NumberOfRvaAndSizes

    let directories = optional + 112;
    if has_exports {
        // IMAGE_DIRECTORY_ENTRY_EXPORT
        put_u32(&mut image, directories, EXPORT_RVA);
        put_u32(&mut image, directories + 4, edata.len() as u32);
    }
    // IMAGE_DIRECTORY_ENTRY_RESOURCE
    put_u32(&mut image, directories + 2 * 8, 0x2000);
    put_u32(&mut image, directories + 2 * 8 + 4, rsrc.len() as u32);

    let sections = optional + 0xF0;
    image[sections..sections + 8].copy_from_slice(b".text\0\0\0");
    put_u32(&mut image, sections + 8, 0x100); // VirtualSize
    put_u32(&mut image, sections + 12, 0x1000); // VirtualAddress
    put_u32(&mut image, sections + 16, 0x200); // SizeOfRawData
    put_u32(&mut image, sections + 20, 0x200); // PointerToRawData
    put_u32(&mut image, sections + 36, 0x6000_0020); // code | execute | read

    let rsrc_header = sections + 40;
    image[rsrc_header..rsrc_header + 8].copy_from_slice(b".rsrc\0\0\0");
    put_u32(&mut image, rsrc_header + 8, rsrc.len() as u32);
    put_u32(&mut image, rsrc_header + 12, 0x2000);
    put_u32(&mut image, rsrc_header + 16, 0x200);
    put_u32(&mut image, rsrc_header + 20, 0x400);
    put_u32(&mut image, rsrc_header + 36, 0x4000_0040); // initialized data | read

    image[0x200..0x206].copy_from_slice(&[0xB8, 1, 0, 0, 0, 0xC3]); // mov eax, 1; ret
    image[0x400..0x400 + rsrc.len()].copy_from_slice(&rsrc);

    if has_exports {
        let edata_header = sections + 80;
        image[edata_header..edata_header + 8].copy_from_slice(b".edata\0\0");
        put_u32(&mut image, edata_header + 8, edata.len() as u32);
        put_u32(&mut image, edata_header + 12, EXPORT_RVA);
        put_u32(&mut image, edata_header + 16, 0x200);
        put_u32(&mut image, edata_header + 20, 0x600);
        put_u32(&mut image, edata_header + 36, 0x4000_0040);
        image[0x600..0x600 + edata.len()].copy_from_slice(&edata);

        for index in 0..names.len() {
            let offset = 0x200 + (STUB_RVA - 0x1000 + 0x10 * index as u32) as usize;
            image[offset..offset + 3].copy_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax, eax; ret
        }
    }

    image
}

/// The file version of the accepted fixture and of the official 2.2 line.
const FIXTURE_VERSION: (u16, u16, u16, u16) = (2, 2, 2, 0);

/// Writes the official-package shape: a user-mode DLL with no version
/// resource (the real WinDivert.dll has none) and a driver with 2.2.
fn write_dll(root: &Path, names: &[&str]) -> PathBuf {
    let dll = root.join(DLL_FILE_NAME);
    fs::write(&dll, synthetic_dll(names, None)).expect("synthetic DLL");
    write_driver(root, FIXTURE_VERSION);
    dll
}

fn write_driver(root: &Path, version: (u16, u16, u16, u16)) -> PathBuf {
    let driver = root.join(DRIVER_FILE_NAME);
    fs::write(&driver, synthetic_dll(&[], Some(version))).expect("synthetic driver");
    driver
}

fn write_driver_without_version(root: &Path) -> PathBuf {
    let driver = root.join(DRIVER_FILE_NAME);
    fs::write(&driver, synthetic_dll(&[], None)).expect("synthetic driver");
    driver
}

fn load_error(root: &Path) -> LoaderError {
    match load_from_install_root(root) {
        Ok(_) => panic!("the loader unexpectedly accepted {}", root.display()),
        Err(error) => error,
    }
}

/// Creates `link` as a directory junction to `target`; false when mklink fails.
fn junction(link: &Path, target: &Path) -> bool {
    Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .is_ok_and(|status| status.success())
}

/// True while the image at `path` is mapped into this process.
#[allow(unsafe_code)] // one Win32 probe; the workspace denies unsafe otherwise
fn module_is_loaded(path: &Path) -> bool {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut handle: HMODULE = std::ptr::null_mut();
    // SAFETY: the name is NUL-terminated and lives for the call, and the
    // out-pointer is valid. UNCHANGED_REFCOUNT takes no reference, so nothing
    // needs to be released afterwards.
    let found = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            wide.as_ptr(),
            &mut handle,
        )
    };
    found != 0 && !handle.is_null()
}

/// The eight resolved entry points as plain integers, for comparison.
fn pointers(binding: &WinDivertBinding) -> [usize; 8] {
    [
        binding.open as usize,
        binding.recv as usize,
        binding.send as usize,
        binding.shutdown as usize,
        binding.close as usize,
        binding.set_param as usize,
        binding.get_param as usize,
        binding.get_last_error as usize,
    ]
}

/// Restores the inherited DACL, including when an assertion panics.
struct RestoreAcl<'a>(&'a Path);

impl Drop for RestoreAcl<'_> {
    fn drop(&mut self) {
        let _ = Command::new("icacls").arg(self.0).arg("/reset").status();
    }
}

/// Applies a deny-read ACE to `path` or aborts the test.
///
/// The access-denied case is one of the required trust-boundary tests, so a
/// missing icacls or a failed deny is a broken prerequisite, not a reason to
/// report green without ever exercising LoaderError::AccessDenied.
fn deny_read(path: &Path) {
    let status = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/deny", "*S-1-1-0:(RD)"])
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "the test environment cannot provide the ACL prerequisite for the \
                 access-denied test: icacls could not be spawned for {}: {error}",
                path.display()
            )
        });
    assert!(
        status.success(),
        "the test environment cannot provide the ACL prerequisite for the access-denied \
         test: icacls exited with {status} for {}",
        path.display()
    );
}

#[test]
fn a_missing_dll_is_reported_as_missing() {
    let root = TempDir::new("missing");
    assert_eq!(load_error(root.path()), LoaderError::Missing);
}

#[test]
fn a_directory_named_like_the_dll_is_not_a_regular_file() {
    let root = TempDir::new("directory");
    fs::create_dir(root.path().join(DLL_FILE_NAME)).expect("directory");
    assert_eq!(load_error(root.path()), LoaderError::NotRegularFile);
}

#[test]
fn an_empty_install_root_is_rejected_before_touching_the_filesystem() {
    assert_eq!(load_error(Path::new("")), LoaderError::LoadLibrary(123));
}

#[test]
fn a_relative_install_root_is_rejected() {
    assert_eq!(
        load_error(Path::new("adpi-relative-install")),
        LoaderError::LoadLibrary(123)
    );
}

#[test]
fn a_drive_relative_install_root_is_rejected() {
    assert_eq!(
        load_error(Path::new("C:adpi-relative-install")),
        LoaderError::LoadLibrary(123)
    );
}

#[test]
fn a_reparse_point_install_root_is_rejected() {
    let base = TempDir::new("reparse");
    let target = base.path().join("target");
    fs::create_dir(&target).expect("target directory");
    write_dll(&target, &[]);
    let link = base.path().join("install");
    assert!(junction(&link, &target), "creating the junction failed");

    assert_eq!(load_error(&link), LoaderError::ReparsePoint);
}

#[test]
fn a_junction_above_the_install_root_is_rejected() {
    let base = TempDir::new("ancestor");
    let real = base.path().join("real");
    let install = real.join("install");
    fs::create_dir_all(&install).expect("install directory");
    write_dll(&install, &[]);
    let link = base.path().join("link");
    assert!(junction(&link, &real), "creating the junction failed");

    // GetFileAttributesW on "link\install" reports the target's attributes, so
    // only a component-by-component walk can see the junction itself.
    assert_eq!(load_error(&link.join("install")), LoaderError::ReparsePoint);
}

#[test]
fn a_dll_that_is_a_junction_is_rejected() {
    let root = TempDir::new("dll-link");
    let target = TempDir::new("dll-link-target");
    write_dll(target.path(), &[]);
    let link = root.path().join(DLL_FILE_NAME);
    assert!(
        junction(&link, target.path()),
        "creating the junction failed"
    );

    // The reparse check runs before the directory check, so the answer is
    // ReparsePoint and not NotRegularFile.
    assert_eq!(load_error(root.path()), LoaderError::ReparsePoint);
}

#[test]
fn access_denied_is_not_reported_as_missing() {
    let root = TempDir::new("denied");
    let dll = write_dll(root.path(), &[]);
    deny_read(&dll);
    let _restore = RestoreAcl(&dll);

    // icacls can return success and still leave the file readable: a volume
    // without ACL support, or an account that bypasses the deny. Prove the ACE
    // landed before asking the loader, so a green run cannot hide a no-op.
    let read = fs::read(&dll).expect_err("the deny ACE must make the DLL unreadable");
    assert_eq!(
        read.kind(),
        std::io::ErrorKind::PermissionDenied,
        "reading the denied DLL failed with {read:?} instead of a permission error"
    );
    assert_eq!(
        read.raw_os_error(),
        Some(5),
        "reading the denied DLL must fail with ERROR_ACCESS_DENIED: {read:?}"
    );

    assert_eq!(load_error(root.path()), LoaderError::AccessDenied);
}

#[test]
fn the_2_2_driver_fixture_passes_the_version_guard() {
    let root = TempDir::new("version-ok");
    let driver = write_driver(root.path(), FIXTURE_VERSION);

    assert_eq!(SUPPORTED_WINDIVERT_MAJOR, 2);
    assert_eq!(verify_file_version(&driver), Ok(()));
}

#[test]
fn another_driver_major_is_rejected_before_the_module_is_loaded() {
    let root = TempDir::new("version-3");
    let dll = write_dll(root.path(), &EXPORT_NAMES);
    // Replace the accepted driver with a 3.0 one. The DLL exports every
    // WinDivert entry point, so only the driver guard can stop LoadLibraryExW.
    write_driver(root.path(), (3, 0, 0, 0));

    assert_eq!(
        verify_file_version(&root.path().join(DRIVER_FILE_NAME)),
        Err(LoaderError::UnsupportedVersion(3))
    );
    assert_eq!(load_error(root.path()), LoaderError::UnsupportedVersion(3));
    assert!(
        !module_is_loaded(&dll),
        "the version guard must run before LoadLibraryExW"
    );
}

#[test]
fn a_missing_driver_is_rejected_before_the_module_is_loaded() {
    let root = TempDir::new("driver-missing");
    let dll = write_dll(root.path(), &EXPORT_NAMES);
    fs::remove_file(root.path().join(DRIVER_FILE_NAME)).expect("remove the driver");

    assert_eq!(
        verify_file_version(&root.path().join(DRIVER_FILE_NAME)),
        Err(LoaderError::Missing)
    );
    assert_eq!(load_error(root.path()), LoaderError::Missing);
    assert!(
        !module_is_loaded(&dll),
        "a missing driver must fail before LoadLibraryExW"
    );
}

#[test]
fn a_driver_without_a_version_resource_fails_closed() {
    let root = TempDir::new("version-missing");
    let dll = write_dll(root.path(), &EXPORT_NAMES);
    let driver = write_driver_without_version(root.path());

    assert!(
        matches!(
            verify_file_version(&driver),
            Err(LoaderError::VersionUnavailable(_))
        ),
        "a resource section without RT_VERSION must not be accepted"
    );
    assert!(matches!(
        load_error(root.path()),
        LoaderError::VersionUnavailable(_)
    ));
    assert!(
        !module_is_loaded(&dll),
        "a missing version resource must fail before LoadLibraryExW"
    );
}

#[test]
fn the_official_package_shape_loads_without_a_dll_version_resource() {
    let root = TempDir::new("official-shape");
    let dll = write_dll(root.path(), &EXPORT_NAMES);

    // The real WinDivert.dll has no version resource; only the driver does.
    assert!(matches!(
        verify_file_version(&dll),
        Err(LoaderError::VersionUnavailable(_))
    ));
    assert_eq!(
        verify_file_version(&root.path().join(DRIVER_FILE_NAME)),
        Ok(())
    );
    let loaded = load_from_install_root(root.path()).expect("2.2 driver + unversioned DLL loads");
    drop(loaded);
}

#[test]
fn a_plain_text_driver_is_not_accepted_by_the_version_guard() {
    let root = TempDir::new("version-text");
    write_dll(root.path(), &EXPORT_NAMES);
    let driver = root.path().join(DRIVER_FILE_NAME);
    fs::write(&driver, b"not a PE image").expect("text file");

    assert!(matches!(
        verify_file_version(&driver),
        Err(LoaderError::VersionUnavailable(_))
    ));
    assert!(matches!(
        load_error(root.path()),
        LoaderError::VersionUnavailable(_)
    ));
}

#[test]
fn a_truncated_driver_is_not_accepted_by_the_version_guard() {
    let root = TempDir::new("version-truncated");
    let dll = write_dll(root.path(), &EXPORT_NAMES);
    let mut image = synthetic_dll(&[], Some(FIXTURE_VERSION));
    // Cut the image before the .rsrc payload, so the PE header may parse but
    // the version resource cannot be read completely.
    image.truncate(0x250);
    let driver = root.path().join(DRIVER_FILE_NAME);
    fs::write(&driver, image).expect("truncated image");

    assert!(matches!(
        verify_file_version(&driver),
        Err(LoaderError::VersionUnavailable(_))
    ));
    assert!(matches!(
        load_error(root.path()),
        LoaderError::VersionUnavailable(_)
    ));
    assert!(!module_is_loaded(&dll));
}

#[test]
fn a_missing_file_is_reported_as_missing_by_the_version_guard() {
    let root = TempDir::new("version-missing-file");
    assert_eq!(
        verify_file_version(&root.path().join(DRIVER_FILE_NAME)),
        Err(LoaderError::Missing)
    );
}

#[test]
fn an_interior_nul_in_the_install_root_is_rejected_before_resolution() {
    let root = TempDir::new("nul-root");
    // std::path::absolute truncates at NUL, so the loader must reject the raw
    // root before it resolves anything against the truncated path.
    let mut raw = root.path().as_os_str().to_os_string();
    raw.push("\u{0}C:\\evil");
    let hostile = PathBuf::from(raw);

    assert_eq!(load_error(&hostile), LoaderError::LoadLibrary(123));
}

#[test]
fn a_dll_without_the_windivert_exports_is_rejected() {
    let root = TempDir::new("exports-missing");
    let dll = write_dll(root.path(), &[]);

    // This fixture is a valid loadable image, so the error comes from export
    // resolution, and the module must be released before the error escapes.
    assert_eq!(
        load_error(root.path()),
        LoaderError::MissingExport("WinDivertOpen")
    );
    assert!(
        !module_is_loaded(&dll),
        "a failed resolution must release the module reference"
    );
}

#[test]
#[allow(unsafe_code)] // the table accessor is unsafe by contract
fn the_exported_fixture_loads_and_resolves_every_export() {
    let root = TempDir::new("exports-ok");
    let dll = write_dll(root.path(), &EXPORT_NAMES);
    let canonical = fs::canonicalize(&dll).expect("canonical DLL path");

    let loaded = load_from_install_root(root.path()).expect("the fixture loads");
    assert_eq!(loaded.module_path(), canonical);
    assert!(loaded.module_path().is_absolute());
    assert_eq!(
        loaded.module_path().file_name(),
        Some(std::ffi::OsStr::new(DLL_FILE_NAME))
    );
    // SAFETY: both copies are read while the loader is alive, and the loader is
    // dropped only after the last read.
    let first = pointers(&unsafe { loaded.binding() });
    let second = pointers(&unsafe { loaded.binding() });
    assert_eq!(
        first, second,
        "binding() must be stable while the loader lives"
    );
    assert!(first.iter().all(|pointer| *pointer != 0));
    assert!(module_is_loaded(&dll));

    drop(loaded);
    assert!(!module_is_loaded(&dll), "Drop must call FreeLibrary");
}

// The unsafety of the table accessor is pinned by the compiler at every call
// site: this file calls it inside unsafe blocks, so making it safe again would
// produce unused_unsafe warnings and fail the clippy gate.
