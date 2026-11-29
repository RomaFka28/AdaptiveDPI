//! Разрешение SID владельца: явная конфигурация важнее токена процесса.

use adpi_ipc::LocalEndpoint;
use adpi_service::{
    is_service_account, resolve_owner_sid, OwnerSidError, LOCAL_SERVICE_SID, NETWORK_SERVICE_SID,
    OWNER_SID_FILE, SYSTEM_SID,
};

const OWNER: &str = "S-1-5-21-1111-2222-3333-1001";
const OTHER: &str = "S-1-5-21-4444-5555-6666-1002";

#[test]
fn explicit_sid_wins_over_file_and_process_token() {
    let sid = resolve_owner_sid(Some(OWNER), Some(OTHER), SYSTEM_SID).expect("explicit SID wins");
    assert_eq!(sid, OWNER);
    assert_eq!(
        LocalEndpoint::new(sid).unwrap().pipe_name(),
        LocalEndpoint::new(OWNER).unwrap().pipe_name()
    );
}

#[test]
fn installer_file_is_used_when_environment_is_absent() {
    assert_eq!(
        resolve_owner_sid(None, Some(OWNER), "S-1-5-21-9-9-9-1001").unwrap(),
        OWNER
    );
}

#[test]
fn interactive_process_token_is_a_fallback() {
    assert_eq!(resolve_owner_sid(None, None, OWNER).unwrap(), OWNER);
}

#[test]
fn service_account_is_rejected_as_the_process_fallback() {
    for sid in [SYSTEM_SID, LOCAL_SERVICE_SID, NETWORK_SERVICE_SID] {
        let error = resolve_owner_sid(None, None, sid).expect_err("service account is rejected");
        assert!(matches!(
            error,
            OwnerSidError::ServiceAccountNotAllowed(ref found) if found == sid
        ));
        assert_eq!(
            resolve_owner_sid(Some(OWNER), None, sid).unwrap(),
            OWNER,
            "an explicit user SID overrides the {sid} process token"
        );
    }
}

#[test]
fn service_accounts_are_rejected_even_when_the_owner_is_explicit() {
    for sid in [SYSTEM_SID, LOCAL_SERVICE_SID, NETWORK_SERVICE_SID] {
        for (explicit, file) in [
            (Some(sid), None),
            (None, Some(sid)),
            (Some(sid), Some(OWNER)),
        ] {
            let error = resolve_owner_sid(explicit, file, OWNER)
                .expect_err("a service account cannot be the configured pipe owner");
            assert!(
                matches!(
                    error,
                    OwnerSidError::ServiceAccountNotAllowed(ref found) if found == sid
                ),
                "expected ServiceAccountNotAllowed for {sid}, got {error:?}"
            );
        }
    }
}

#[test]
fn virtual_service_accounts_are_rejected_as_the_configured_owner() {
    let virtual_accounts = [
        "S-1-5-80-0-0-0-0-0-5",
        "S-1-5-80-3880718306-3832830129-1677859214-2598158968-1052248003",
        "S-1-5-80-0000-0000-0000-0000-1",
    ];
    for sid in virtual_accounts {
        assert!(
            is_service_account(sid),
            "{sid} is a virtual service account"
        );
        let canonical = adpi_ipc::canonicalize_sid(sid).expect("valid SID");
        for (explicit, file) in [(Some(sid), None), (None, Some(sid))] {
            let error = resolve_owner_sid(explicit, file, OWNER)
                .expect_err("a virtual service account cannot own the user pipe");
            assert!(
                matches!(
                    error,
                    OwnerSidError::ServiceAccountNotAllowed(ref found) if *found == canonical
                ),
                "expected ServiceAccountNotAllowed for {sid}, got {error:?}"
            );
        }
    }
}

#[test]
fn the_bare_nt_service_authority_is_a_service_account() {
    // Structural rule: S-1-5-80 is the NT SERVICE authority itself and is not
    // a user account even without subauthorities. Every textual form of that
    // SID must be rejected as a configured owner, not just "S-1-5-80-...".
    for sid in ["S-1-5-80", "S-1-5-080", "s-1-5-80"] {
        assert!(is_service_account(sid), "{sid} must be a service account");
        let canonical = adpi_ipc::canonicalize_sid(sid).expect("valid SID");
        assert_eq!(canonical, "S-1-5-80");

        for (explicit, file) in [(Some(sid), None), (None, Some(sid))] {
            let error = resolve_owner_sid(explicit, file, OWNER)
                .expect_err("the NT SERVICE authority cannot own the user pipe");
            assert!(
                matches!(
                    error,
                    OwnerSidError::ServiceAccountNotAllowed(ref found) if *found == canonical
                ),
                "expected ServiceAccountNotAllowed for {sid}, got {error:?}"
            );
        }
        assert!(matches!(
            resolve_owner_sid(None, None, sid),
            Err(OwnerSidError::ServiceAccountNotAllowed(found)) if found == canonical
        ));
    }
}

#[test]
fn neighbouring_authorities_are_not_matched_by_prefix() {
    for sid in ["S-1-5-81", "S-1-5-800", "S-1-5-801", "S-1-5-8"] {
        assert!(
            !is_service_account(sid),
            "{sid} is not an NT SERVICE account and must not be classified by prefix"
        );
    }
    assert!(is_service_account("S-1-5-80-1"));
    assert!(is_service_account("S-1-5-80-0000-0000-0000-0000-5"));
}

#[test]
fn group_sids_are_rejected_even_when_the_owner_is_explicit() {
    for sid in [
        "S-1-5-32-544",
        "S-1-5-32-545",
        "S-1-5-32-546",
        "S-1-5-11",
        "S-1-1-0",
    ] {
        assert!(!is_service_account(sid), "{sid} is not a service account");
        for (explicit, file) in [(Some(sid), None), (None, Some(sid))] {
            let error = resolve_owner_sid(explicit, file, OWNER)
                .expect_err("a group SID cannot own the user pipe");
            assert!(
                matches!(error, OwnerSidError::Invalid(_)),
                "expected Invalid for {sid}, got {error:?}"
            );
        }
    }
}

#[test]
fn invalid_and_empty_configuration_is_rejected() {
    assert_eq!(resolve_owner_sid(None, None, ""), Err(OwnerSidError::Empty));
    assert!(matches!(
        resolve_owner_sid(Some("S-1-1-0"), None, OWNER),
        Err(OwnerSidError::Invalid(_))
    ));
    assert!(matches!(
        resolve_owner_sid(Some("not-a-sid"), None, OWNER),
        Err(OwnerSidError::Invalid(_))
    ));
}

#[test]
fn installer_contract_names_the_same_file() {
    assert_eq!(OWNER_SID_FILE, "owner.sid");
}

#[cfg(windows)]
mod installer_file {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use adpi_ipc::LocalEndpoint;
    use adpi_service::owner::{
        configured_owner_sid, configured_owner_sid_with_policy, owner_sid_file,
        resolve_owner_sid_sources, resolve_owner_sid_sources_with_policy, OwnerSidError,
    };
    use adpi_win::ipc_server::current_user_sid;
    use adpi_win::owner_file::OwnerFilePolicy;

    use super::{OTHER, OWNER};

    fn temp_program_data(tag: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "adpi-program-data-{}-{}-{tag}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp ProgramData");
        root
    }

    /// The test process owns its fixture, so the test policy trusts the real
    /// current user in addition to the production principals.
    fn trusted_policy() -> OwnerFilePolicy {
        OwnerFilePolicy::new([
            current_user_sid().expect("current user SID"),
            "S-1-5-32-544".to_owned(),
            "S-1-5-18".to_owned(),
        ])
    }

    #[test]
    fn explicit_value_and_trusted_file_select_the_same_endpoint() {
        let root = temp_program_data("trusted");
        std::fs::create_dir_all(owner_sid_file(&root).parent().unwrap()).unwrap();
        std::fs::write(owner_sid_file(&root), format!("{OWNER}\r\n")).expect("owner.sid");

        assert_eq!(
            configured_owner_sid_with_policy(&root, &trusted_policy()).unwrap(),
            Some(OWNER.to_owned())
        );

        let policy = trusted_policy();
        let from_file = resolve_owner_sid_sources_with_policy(None, Some(&root), OTHER, &policy)
            .expect("trusted file");
        let from_env = resolve_owner_sid_sources(Some(OWNER), None, OTHER).expect("explicit env");
        assert_eq!(from_file, OWNER);
        assert_eq!(from_env, from_file);
        assert_eq!(
            LocalEndpoint::new(&from_env).unwrap().pipe_name(),
            LocalEndpoint::new(&from_file).unwrap().pipe_name()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_installer_file_falls_back_to_the_process_sid() {
        let root = temp_program_data("missing");
        assert_eq!(configured_owner_sid(&root).unwrap(), None);
        assert_eq!(
            resolve_owner_sid_sources(None, Some(&root), OWNER).unwrap(),
            OWNER
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn present_untrusted_file_fails_closed_even_with_an_explicit_sid() {
        let root = temp_program_data("untrusted");
        std::fs::create_dir_all(owner_sid_file(&root).parent().unwrap()).unwrap();
        std::fs::write(owner_sid_file(&root), OWNER).expect("owner.sid");

        let error = configured_owner_sid(&root).expect_err("default policy rejects the fixture");
        assert!(
            matches!(error, OwnerSidError::InstallerFile(_)),
            "expected InstallerFile, got {error:?}"
        );

        let error = resolve_owner_sid_sources(None, Some(&root), OWNER)
            .expect_err("an untrusted file must not fall back to the process SID");
        assert!(
            matches!(error, OwnerSidError::InstallerFile(_)),
            "expected InstallerFile, got {error:?}"
        );

        let error = resolve_owner_sid_sources(Some(OTHER), Some(&root), OWNER)
            .expect_err("an untrusted file is reported regardless of the explicit value");
        assert!(
            matches!(error, OwnerSidError::InstallerFile(_)),
            "expected InstallerFile, got {error:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn absent_program_data_means_no_installer_file() {
        assert_eq!(
            resolve_owner_sid_sources(None, None, OWNER).expect("process fallback"),
            OWNER
        );
    }
}
