//! Trust-boundary tests for the production WinDivert loader.
//!
//! The tests never load a real WinDivert DLL or the driver. A synthetic
//! x64 DLL fixture with a 2.2 version resource exercises path validation and
//! export resolution without any vendor binary.

#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use adpi_win::windivert_loader::{load_from_install_root, LoaderError};

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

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

/// Builds a minimal x64 DLL with one version resource and no exports.
///
/// The image has a .text section with "mov eax, 1; ret" as DllMain and a
/// .rsrc section containing VS_VERSION_INFO 2.2.2.0. It is a fixture, not
/// a copy of any shipped DLL.
fn synthetic_dll() -> Vec<u8> {
    let mut version = Vec::new();
    version.extend_from_slice(&0u16.to_le_bytes()); // wLength, patched below
    version.extend_from_slice(&52u16.to_le_bytes()); // wValueLength
    version.extend_from_slice(&0u16.to_le_bytes()); // wType
    for unit in "VS_VERSION_INFO\0".encode_utf16() {
        version.extend_from_slice(&unit.to_le_bytes());
    }
    while version.len() % 4 != 0 {
        version.push(0);
    }
    for value in [
        0xFEEF_04BDu32, // dwSignature
        0x0001_0000,    // dwStrucVersion
        0x0002_0002,    // dwFileVersionMS: 2.2
        0x0002_0000,    // dwFileVersionLS: 2.0
        0x0002_0002,    // dwProductVersionMS
        0x0002_0000,    // dwProductVersionLS
        0x3F,           // dwFileFlagsMask
        0,              // dwFileFlags
        0x0004_0004,    // dwFileOS: VOS_NT_WINDOWS32
        2,              // dwFileType: VFT_DLL
        0,              // dwFileSubtype
        0,              // dwFileDateMS
        0,              // dwFileDateLS
    ] {
        version.extend_from_slice(&value.to_le_bytes());
    }
    let version_len = version.len() as u16;
    version[0..2].copy_from_slice(&version_len.to_le_bytes());

    let mut rsrc = Vec::new();
    // Root directory: one ID entry (RT_VERSION = 16) pointing at 0x18.
    rsrc.extend_from_slice(&[0u8; 14]);
    rsrc.extend_from_slice(&1u16.to_le_bytes());
    rsrc.extend_from_slice(&16u32.to_le_bytes());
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
    // Data entry: RVA 0x2058, size of the version blob, code page 0.
    rsrc.extend_from_slice(&0x2058u32.to_le_bytes());
    rsrc.extend_from_slice(&(version.len() as u32).to_le_bytes());
    rsrc.extend_from_slice(&0u32.to_le_bytes());
    rsrc.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(rsrc.len(), 0x58);
    rsrc.extend_from_slice(&version);
    assert!(rsrc.len() <= 0x200);

    let mut image = vec![0u8; 0x600];
    image[0] = b'M';
    image[1] = b'Z';
    put_u32(&mut image, 0x3C, 0x40);

    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    put_u16(&mut image, 0x44, 0x8664); // IMAGE_FILE_MACHINE_AMD64
    put_u16(&mut image, 0x46, 2); // NumberOfSections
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
    put_u32(&mut image, optional + 56, 0x3000); // SizeOfImage
    put_u32(&mut image, optional + 60, 0x200); // SizeOfHeaders
    put_u16(&mut image, optional + 68, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    image[optional + 72..optional + 80].copy_from_slice(&0x10_0000u64.to_le_bytes());
    image[optional + 80..optional + 88].copy_from_slice(&0x1000u64.to_le_bytes());
    image[optional + 88..optional + 96].copy_from_slice(&0x10_0000u64.to_le_bytes());
    image[optional + 96..optional + 104].copy_from_slice(&0x1000u64.to_le_bytes());
    put_u32(&mut image, optional + 108, 16); // NumberOfRvaAndSizes
                                             // IMAGE_DIRECTORY_ENTRY_RESOURCE
    put_u32(&mut image, optional + 112 + 2 * 8, 0x2000);
    put_u32(&mut image, optional + 112 + 2 * 8 + 4, rsrc.len() as u32);

    let sections = optional + 0xF0;
    image[sections..sections + 8].copy_from_slice(b".text\0\0\0");
    put_u32(&mut image, sections + 8, 6); // VirtualSize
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
    image
}

fn write_dll(root: &Path) -> PathBuf {
    let dll = root.join("WinDivert.dll");
    fs::write(&dll, synthetic_dll()).expect("synthetic DLL");
    dll
}

fn load_error(root: &Path) -> LoaderError {
    match load_from_install_root(root) {
        Ok(_) => panic!("the loader unexpectedly accepted {}", root.display()),
        Err(error) => error,
    }
}

#[test]
fn a_missing_dll_is_reported_as_missing() {
    let root = TempDir::new("missing");
    assert_eq!(load_error(root.path()), LoaderError::Missing);
}

#[test]
fn a_directory_named_like_the_dll_is_not_a_regular_file() {
    let root = TempDir::new("directory");
    fs::create_dir(root.path().join("WinDivert.dll")).expect("directory");
    assert_eq!(load_error(root.path()), LoaderError::NotRegularFile);
}

#[test]
fn a_reparse_point_install_root_is_rejected() {
    let base = TempDir::new("reparse");
    let target = base.path().join("target");
    fs::create_dir(&target).expect("target directory");
    write_dll(&target);
    let link = base.path().join("install");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .status()
        .expect("mklink runs");
    assert!(status.success(), "creating the junction failed: {status}");

    assert_eq!(load_error(&link), LoaderError::ReparsePoint);
}

fn deny_read(path: &Path) {
    let status = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/deny", "*S-1-1-0:(RD)"])
        .status()
        .expect("icacls runs");
    assert!(status.success(), "denying read failed: {status}");
}

fn restore_read(path: &Path) {
    let _ = Command::new("icacls")
        .arg(path)
        .args(["/remove:d", "*S-1-1-0"])
        .status();
}

#[test]
fn access_denied_is_not_reported_as_missing() {
    let root = TempDir::new("denied");
    let dll = write_dll(root.path());
    deny_read(&dll);
    let result = load_error(root.path());
    restore_read(&dll);

    assert_eq!(result, LoaderError::AccessDenied);
}

#[test]
fn a_dll_without_the_windivert_exports_is_rejected() {
    let root = TempDir::new("exports");
    write_dll(root.path());

    assert_eq!(
        load_error(root.path()),
        LoaderError::MissingExport("WinDivertOpen")
    );
}
