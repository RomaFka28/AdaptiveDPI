//! Windows ACL, owner.sid and Event Log helper contract.
//!
//! These tests create temporary directories and files under the process temp
//! directory. They never create a service, never open the SCM and never write
//! the real Event Log registry key.

use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use adpi_win::installer_windows::{
    create_secured_directory, event_log_source_matches, owner_sid_sddl, read_path_security,
    require_usable_event_log_key, set_dacl_sddl, validate_owner_sid_value, verify_owner_sid_file,
    write_owner_sid_file, PathSecurity, DATA_ROOT_SDDL, EVENT_LOG_MARKER_VALUE,
    EVENT_LOG_SOURCE_KEY, EVENT_LOG_SOURCE_SUBKEY, INSTALL_ROOT_SDDL, MAX_OWNER_SID_BYTES,
    REG_CREATED_NEW_KEY, REG_OPENED_EXISTING_KEY,
};
use adpi_win::ipc_server::current_user_sid;
use adpi_win::owner_file::{
    owner_file_acl_is_trusted, read_owner_sid, FileAce, OwnerFileError, OwnerFilePolicy,
};
use adpi_win::ServiceControlError;

const SYSTEM_SID: &str = "S-1-5-18";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const USERS_SID: &str = "S-1-5-32-545";
const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const WRITE_ACCESS_MASK: u32 =
    0x4000_0000 | 0x0000_0002 | 0x0000_0004 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x0000_0100;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "adpi-installer-win-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp root is created");
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ace_sids(security: &PathSecurity) -> Vec<String> {
    let mut sids: Vec<String> = security.aces.iter().map(|ace| ace.sid.clone()).collect();
    sids.sort_unstable();
    sids
}

fn ace_mask(security: &PathSecurity, sid: &str) -> u32 {
    security
        .aces
        .iter()
        .find(|ace| ace.sid == sid)
        .unwrap_or_else(|| panic!("{sid} is present in the DACL: {security:?}"))
        .mask
}

fn create_junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .expect("cmd runs for the junction fixture");
    assert!(status.success(), "junction {link:?} is created");
    let metadata = std::fs::symlink_metadata(link).expect("junction exists");
    assert!(
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        "fixture is a reparse point"
    );
}

#[test]
fn install_root_acl_is_protected_and_limited() {
    let root = TempRoot::new("install-acl");
    let directory = root.join("AdaptiveDPI");

    create_secured_directory(&directory, INSTALL_ROOT_SDDL).expect("install root is created");

    let security = read_path_security(&directory).expect("install root security is readable");
    assert!(security.protected, "the DACL is protected from inheritance");
    assert_eq!(
        ace_sids(&security),
        vec![
            SYSTEM_SID.to_owned(),
            ADMINISTRATORS_SID.to_owned(),
            USERS_SID.to_owned()
        ],
        "only SYSTEM, Administrators and Users appear in the DACL: {security:?}"
    );
    assert_eq!(ace_mask(&security, SYSTEM_SID), FILE_ALL_ACCESS);
    assert_eq!(ace_mask(&security, ADMINISTRATORS_SID), FILE_ALL_ACCESS);
    assert_eq!(
        ace_mask(&security, USERS_SID) & WRITE_ACCESS_MASK,
        0,
        "users may read and execute, never write"
    );
    assert_ne!(ace_mask(&security, USERS_SID), 0, "users keep read access");
}

#[test]
fn data_root_acl_is_protected_and_limited() {
    let root = TempRoot::new("data-acl");
    let directory = root.join("AdaptiveDPI");

    create_secured_directory(&directory, DATA_ROOT_SDDL).expect("data root is created");

    let security = read_path_security(&directory).expect("data root security is readable");
    assert!(security.protected, "the DACL is protected from inheritance");
    assert_eq!(
        ace_sids(&security),
        vec![
            SYSTEM_SID.to_owned(),
            ADMINISTRATORS_SID.to_owned(),
            USERS_SID.to_owned()
        ],
        "only SYSTEM, Administrators and Users appear in the DACL: {security:?}"
    );
    assert_eq!(ace_mask(&security, SYSTEM_SID), FILE_ALL_ACCESS);
    assert_eq!(ace_mask(&security, ADMINISTRATORS_SID), FILE_ALL_ACCESS);
    assert_eq!(
        ace_mask(&security, USERS_SID) & WRITE_ACCESS_MASK,
        0,
        "users may read the CLI state, never write it"
    );
}

#[test]
fn an_existing_directory_is_never_adopted() {
    let root = TempRoot::new("existing-directory");
    let directory = root.join("AdaptiveDPI");
    std::fs::create_dir(&directory).expect("pre-existing directory is created");
    std::fs::write(directory.join("foreign.txt"), b"not ours").expect("foreign file is written");

    let error = create_secured_directory(&directory, INSTALL_ROOT_SDDL)
        .expect_err("an existing directory is rejected");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert_eq!(
        std::fs::read(directory.join("foreign.txt")).expect("foreign file survives"),
        b"not ours"
    );
}

#[test]
fn a_reparse_point_is_rejected() {
    let root = TempRoot::new("reparse");
    let target = root.join("target");
    let link = root.join("link");
    std::fs::create_dir(&target).expect("junction target is created");
    create_junction(&link, &target);

    let error = create_secured_directory(&link, INSTALL_ROOT_SDDL)
        .expect_err("a reparse point is rejected");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert_eq!(
        std::fs::read_dir(&target)
            .expect("target remains readable")
            .count(),
        0,
        "nothing was created inside the junction target"
    );
}

#[test]
fn owner_sid_value_longer_than_the_limit_is_rejected() {
    assert_eq!(MAX_OWNER_SID_BYTES, 256);
    let root = TempRoot::new("owner-too-large");
    let path = root.join("owner.sid");
    let oversized = "S-1-5-21-".repeat(30);
    assert!(oversized.len() as u64 > MAX_OWNER_SID_BYTES);

    let error = validate_owner_sid_value(&oversized).expect_err("the value is too large");
    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");

    let error =
        write_owner_sid_file(&path, &oversized).expect_err("an oversized owner.sid is not written");
    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(!path.exists(), "no partial owner.sid remains");
}

#[test]
fn owner_sid_rejects_service_and_broad_accounts() {
    for sid in [
        SYSTEM_SID,
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-32-545",
        "S-1-1-0",
        "not-a-sid",
        "s-1-5-18",
    ] {
        assert!(
            validate_owner_sid_value(sid).is_err(),
            "{sid} must be rejected as an interactive owner"
        );
    }
    assert_eq!(
        validate_owner_sid_value("s-1-5-21-1111-2222-3333-1001").expect("a user SID is accepted"),
        "S-1-5-21-1111-2222-3333-1001"
    );
}

#[test]
fn an_existing_owner_sid_is_never_overwritten() {
    let root = TempRoot::new("owner-exists");
    let path = root.join("owner.sid");
    std::fs::write(&path, b"S-1-5-21-1-2-3-1001").expect("foreign owner.sid is written");

    let error = write_owner_sid_file(&path, "S-1-5-21-1111-2222-3333-1001")
        .expect_err("an existing owner.sid is not replaced");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert_eq!(
        std::fs::read(&path).expect("foreign owner.sid survives"),
        b"S-1-5-21-1-2-3-1001"
    );
}

#[test]
fn owner_sid_dacl_names_only_expected_trustees() {
    let user = "S-1-5-21-1111-2222-3333-1001";
    let sddl = owner_sid_sddl(user);

    assert!(
        sddl.starts_with("O:BAD:P"),
        "owner is Administrators, DACL protected: {sddl}"
    );
    assert!(sddl.contains("(A;;FA;;;SY)"), "{sddl}");
    assert!(sddl.contains("(A;;FA;;;BA)"), "{sddl}");
    assert!(sddl.contains(&format!("(A;;FR;;;{user})")), "{sddl}");
    assert!(!sddl.contains(";;;WD)"), "Everyone must not appear: {sddl}");
    assert!(
        !sddl.contains(";;;BU)"),
        "BUILTIN\\Users must not appear: {sddl}"
    );
}

#[test]
fn a_tampered_owner_sid_dacl_is_untrusted() {
    // The fixture is owned by the test process, so the policy trusts that SID;
    // the Everyone write ACE is what must be rejected. The sealed test below
    // repeats this check with the default policy when an elevated token is
    // available.
    let root = TempRoot::new("owner-tampered");
    let path = root.join("owner.sid");
    let user = current_user_sid().expect("the test user SID is available");
    std::fs::write(&path, user.as_bytes()).expect("owner.sid fixture is written");
    set_dacl_sddl(
        &path,
        &format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{user})(A;;FA;;;WD)"),
    )
    .expect("the tampered DACL is applied");

    let policy = OwnerFilePolicy::new([user.as_str(), SYSTEM_SID, ADMINISTRATORS_SID]);
    let error = read_owner_sid(&path, &policy)
        .expect_err("write access for Everyone is not installer-owned");

    assert!(
        matches!(error, OwnerFileError::UntrustedAcl { .. }),
        "{error:?}"
    );
}

#[test]
fn default_policy_rejects_a_write_ace_for_everyone() {
    let aces = vec![
        FileAce {
            sid: SYSTEM_SID.to_owned(),
            mask: FILE_ALL_ACCESS,
        },
        FileAce {
            sid: ADMINISTRATORS_SID.to_owned(),
            mask: FILE_ALL_ACCESS,
        },
        FileAce {
            sid: "S-1-1-0".to_owned(),
            mask: FILE_ALL_ACCESS,
        },
    ];

    let error = owner_file_acl_is_trusted(ADMINISTRATORS_SID, &aces, &OwnerFilePolicy::default())
        .expect_err("a write ACE for Everyone is not installer-owned");

    assert!(
        matches!(error, OwnerFileError::UntrustedAcl { .. }),
        "{error:?}"
    );
}

#[test]
fn created_owner_sid_is_sealed_for_the_default_policy() {
    let root = TempRoot::new("owner-sealed");
    let path = root.join("owner.sid");
    let user = current_user_sid().expect("the test user SID is available");

    match write_owner_sid_file(&path, &user) {
        Ok(()) => {
            assert_eq!(
                read_owner_sid(&path, &OwnerFilePolicy::default())
                    .expect("the default policy accepts an installer-owned owner.sid"),
                user
            );
            let security = read_path_security(&path).expect("owner.sid security is readable");
            assert!(security.protected);
            assert_eq!(
                ace_sids(&security),
                vec![
                    SYSTEM_SID.to_owned(),
                    user.clone(),
                    ADMINISTRATORS_SID.to_owned()
                ],
                "{security:?}"
            );
            assert_eq!(
                ace_mask(&security, &user) & WRITE_ACCESS_MASK,
                0,
                "the interactive user may only read owner.sid"
            );
            assert_eq!(security.owner_sid, ADMINISTRATORS_SID);

            set_dacl_sddl(&path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)")
                .expect("a hostile DACL is applied");
            let error = read_owner_sid(&path, &OwnerFilePolicy::default())
                .expect_err("a hostile DACL is rejected under the default policy");
            assert!(
                matches!(error, OwnerFileError::UntrustedAcl { .. }),
                "{error:?}"
            );

            // A sealed file with the wrong value fails read-back and is
            // removed rather than left for the service to reject later.
            let mismatched = root.join("owner-mismatched.sid");
            write_owner_sid_file(&mismatched, &user).expect("the second owner.sid is sealed");
            let error = verify_owner_sid_file(&mismatched, "S-1-5-21-1111-2222-3333-9999")
                .expect_err("the read-back value must match exactly");
            assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
            assert!(
                !mismatched.exists(),
                "a mismatched read-back removes owner.sid"
            );
        }
        Err(error) => {
            // Sealing the file owner to Administrators needs an elevated token.
            // Without it the installer must fail closed and leave nothing behind;
            // the elevated install path is covered by the branch above.
            assert_eq!(error, ServiceControlError::AdminRequired, "{error:?}");
            assert!(!path.exists(), "a failed seal leaves no owner.sid");
            let leftovers = std::fs::read_dir(&root.0)
                .expect("the temp root is readable")
                .count();
            assert_eq!(leftovers, 0, "a failed seal leaves no temporary file");
        }
    }
}

#[test]
fn owner_sid_dacl_is_protected_when_applied() {
    let root = TempRoot::new("owner-sddl");
    let path = root.join("owner.sid");
    let user = "S-1-5-21-1111-2222-3333-1001";
    std::fs::write(&path, user.as_bytes()).expect("owner.sid fixture is written");

    set_dacl_sddl(&path, &owner_sid_sddl(user)).expect("the installer DACL is applied");

    let security = read_path_security(&path).expect("owner.sid security is readable");
    assert!(security.protected, "the DACL is protected from inheritance");
    assert_eq!(
        ace_sids(&security),
        vec![
            SYSTEM_SID.to_owned(),
            user.to_owned(),
            ADMINISTRATORS_SID.to_owned()
        ],
        "only the installer and the interactive user appear: {security:?}"
    );
    assert_eq!(ace_mask(&security, SYSTEM_SID), FILE_ALL_ACCESS);
    assert_eq!(ace_mask(&security, ADMINISTRATORS_SID), FILE_ALL_ACCESS);
    assert_eq!(ace_mask(&security, user) & WRITE_ACCESS_MASK, 0);
    assert_ne!(ace_mask(&security, user), 0);
}

#[test]
fn event_log_registration_accepts_new_and_own_existing_keys() {
    let binary = Path::new(r"C:\Program Files\AdaptiveDPI\adpi-service.exe");
    require_usable_event_log_key(REG_CREATED_NEW_KEY, None, binary)
        .expect("a newly created key is accepted");

    require_usable_event_log_key(
        REG_OPENED_EXISTING_KEY,
        Some(r"C:\Program Files\AdaptiveDPI\adpi-service.exe"),
        binary,
    )
    .expect("a leftover source that points at this binary is adopted");

    let error = require_usable_event_log_key(
        REG_OPENED_EXISTING_KEY,
        Some(r"C:\Program Files\Other\service.exe"),
        binary,
    )
    .expect_err("a foreign source is never modified");
    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");

    let error = require_usable_event_log_key(REG_OPENED_EXISTING_KEY, None, binary)
        .expect_err("an existing source without a message file is refused");
    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");

    let error = require_usable_event_log_key(0, None, binary)
        .expect_err("an unknown disposition is rejected");
    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
}

#[test]
fn event_log_ownership_requires_the_marker_and_message_file() {
    let root = TempRoot::new("event-log-owner");
    let install_root = root.join("AdaptiveDPI");
    let binary = install_root
        .join("adpi-service.exe")
        .to_string_lossy()
        .into_owned();
    let install_id = "1a2b3c-4d5e-6f70";

    event_log_source_matches(&binary, install_id, &install_root, install_id)
        .expect("matching marker and message file are owned by this install");

    event_log_source_matches(&binary, "another-install", &install_root, install_id)
        .expect("a stale marker from an earlier install of this root is still ours");

    let error = event_log_source_matches(
        r"C:\Program Files\Other\service.exe",
        install_id,
        &install_root,
        install_id,
    )
    .expect_err("a different message file is not ours");
    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");

    let error = event_log_source_matches(&binary, "", &install_root, install_id)
        .expect_err("a source without a marker is not ours");
    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");

    let error = event_log_source_matches(&binary, install_id, &install_root, "")
        .expect_err("an empty expected id never matches");
    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");

    assert_eq!(EVENT_LOG_MARKER_VALUE, "AdpiInstallId");
}

#[test]
fn unreadable_owner_sid_is_removed_after_read_back() {
    let root = TempRoot::new("owner-readback-failure");
    let path = root.join("owner.sid");
    let user = current_user_sid().expect("the test user SID is available");
    std::fs::write(&path, user.as_bytes()).expect("owner.sid fixture is written");

    // The fixture is owned by the test process, not by the installer, so the
    // default policy rejects it; the read-back still must not leave the file.
    let error = verify_owner_sid_file(&path, &user)
        .expect_err("a file the default policy rejects fails read-back");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(!path.exists(), "a failed read-back removes owner.sid");
}

#[test]
fn event_log_registry_path_is_fixed() {
    assert_eq!(
        EVENT_LOG_SOURCE_SUBKEY,
        r"SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI"
    );
    assert_eq!(
        EVENT_LOG_SOURCE_KEY,
        r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI"
    );
}
