//! Разрешение SID владельца: явная конфигурация важнее токена процесса.

use adpi_ipc::LocalEndpoint;
use adpi_service::{
    resolve_owner_sid, OwnerSidError, LOCAL_SERVICE_SID, OWNER_SID_FILE, SYSTEM_SID,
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
fn service_account_requires_an_explicit_owner() {
    for sid in [SYSTEM_SID, LOCAL_SERVICE_SID] {
        let error = resolve_owner_sid(None, None, sid).expect_err("service account is rejected");
        assert!(matches!(
            error,
            OwnerSidError::ServiceAccountRequiresExplicit(ref found) if found == sid
        ));
        assert_eq!(
            resolve_owner_sid(Some(OWNER), None, sid).unwrap(),
            OWNER,
            "explicit SID overrides {sid}"
        );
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
