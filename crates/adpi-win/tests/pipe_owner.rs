//! Verification of the pipe object owner against the expected user DACL.
//!
//! The DACL grant and the security descriptor Owner are separate fields. Under
//! LocalSystem the pipe object belongs to SYSTEM while the protected DACL still
//! grants only the configured user and Administrators. These tests prove that
//! the DACL is still compared exactly and that the object owner is accepted
//! only for the expected user or a trusted service principal.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};

use adpi_ipc::PipeAcl;
use adpi_win::ipc_server::{
    current_user_sid, is_trusted_pipe_object_owner, verify_pipe_dacl, IpcServerError, PipeDacl,
    PipeServer, DEFAULT_MAX_INSTANCES,
};

const USER: &str = "S-1-5-21-1111-2222-3333-1001";
const OTHER_USER: &str = "S-1-5-21-4444-5555-6666-1002";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const SYSTEM: &str = "S-1-5-18";
const LOCAL_SERVICE: &str = "S-1-5-19";
const NETWORK_SERVICE: &str = "S-1-5-20";

fn acl() -> PipeAcl {
    PipeAcl::new(USER).expect("synthetic user SID is a valid owner")
}

fn dacl(owner: &str, sids: &[&str]) -> PipeDacl {
    PipeDacl {
        owner_sid: owner.to_owned(),
        sids: sids.iter().map(|sid| (*sid).to_owned()).collect(),
        ace_count: sids.len() as u32,
        protected: true,
    }
}

fn mismatch(result: Result<(), IpcServerError>) -> bool {
    matches!(result, Err(IpcServerError::DaclMismatch(_)))
}

#[test]
fn expected_user_owner_is_accepted() {
    verify_pipe_dacl(&dacl(USER, &[USER, ADMINISTRATORS]), &acl())
        .expect("the configured user may own its own pipe");
}

#[test]
fn trusted_service_object_owners_are_accepted() {
    for owner in [SYSTEM, ADMINISTRATORS] {
        assert!(
            is_trusted_pipe_object_owner(owner),
            "{owner} must be a trusted pipe object owner"
        );
        verify_pipe_dacl(&dacl(owner, &[USER, ADMINISTRATORS]), &acl()).unwrap_or_else(|error| {
            panic!("object owner {owner} must be accepted for the user DACL: {error}")
        });
    }
}

#[test]
fn arbitrary_and_group_object_owners_are_rejected() {
    for owner in [
        OTHER_USER,
        LOCAL_SERVICE,
        NETWORK_SERVICE,
        "S-1-5-32-545",
        "S-1-5-32-546",
        "S-1-5-11",
        "S-1-1-0",
        "S-1-5-80-0-0-0-0-0-5",
        "S-1-12-1-1-1-1",
        "not-a-sid",
    ] {
        assert!(
            !is_trusted_pipe_object_owner(owner),
            "{owner} must not be a trusted pipe object owner"
        );
        assert!(
            mismatch(verify_pipe_dacl(
                &dacl(owner, &[USER, ADMINISTRATORS]),
                &acl()
            )),
            "object owner {owner} must be rejected even with the exact user DACL"
        );
    }
}

#[test]
fn the_dacl_is_still_verified_exactly_for_a_trusted_object_owner() {
    let cases = [
        dacl(SYSTEM, &[USER]),
        dacl(SYSTEM, &[USER, ADMINISTRATORS, "S-1-5-11"]),
        dacl(SYSTEM, &[OTHER_USER, ADMINISTRATORS]),
        dacl(SYSTEM, &[]),
    ];
    for case in cases {
        assert!(
            mismatch(verify_pipe_dacl(&case, &acl())),
            "a trusted owner must not weaken the exact DACL check: {case:?}"
        );
    }

    let mut unprotected = dacl(SYSTEM, &[USER, ADMINISTRATORS]);
    unprotected.protected = false;
    assert!(
        mismatch(verify_pipe_dacl(&unprotected, &acl())),
        "an inherited DACL must be rejected even when SYSTEM owns the object"
    );
}

#[test]
fn extra_ace_entries_are_rejected_even_when_the_allowed_sids_match() {
    // A deny, audit or object ACE is not collected into `sids`, so the allowed
    // set alone still matches the policy. The ACE count must expose it.
    let mut hidden_extra = dacl(USER, &[USER, ADMINISTRATORS]);
    hidden_extra.ace_count = u32::try_from(hidden_extra.sids.len() + 1).expect("test count");
    assert!(
        mismatch(verify_pipe_dacl(&hidden_extra, &acl())),
        "an extra unparsed ACE must be rejected although the allowed SIDs match"
    );

    let mut hidden_extra_service = dacl(SYSTEM, &[USER, ADMINISTRATORS]);
    hidden_extra_service.ace_count =
        u32::try_from(hidden_extra_service.sids.len() + 1).expect("test count");
    assert!(
        mismatch(verify_pipe_dacl(&hidden_extra_service, &acl())),
        "a trusted object owner must not excuse an extra unparsed ACE"
    );

    // The count is compared for equality, not as a lower bound.
    let mut undercounted = dacl(USER, &[USER, ADMINISTRATORS]);
    undercounted.ace_count = 1;
    assert!(
        mismatch(verify_pipe_dacl(&undercounted, &acl())),
        "an ACE count that does not match the collected entries must be rejected"
    );
}

fn unique_name() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!(
        r"\\.\pipe\AdaptiveDPI.{}.owner.{}.{}",
        current_user_sid().expect("current user SID"),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

#[test]
fn a_real_pipe_dacl_is_accepted_when_only_the_object_owner_differs() {
    let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
    let server = PipeServer::bind_with_name(&unique_name(), acl.clone(), DEFAULT_MAX_INSTANCES)
        .expect("pipe instance is created");

    let real = server.dacl().expect("DACL is readable");
    verify_pipe_dacl(&real, &acl).expect("the creating user owns its pipe");

    // The ACE set below is the one the kernel returned for the bound pipe; only
    // the Owner field is rewritten to simulate a LocalSystem service object.
    let mut system_owned = real.clone();
    system_owned.owner_sid = SYSTEM.to_owned();
    verify_pipe_dacl(&system_owned, &acl).expect("SYSTEM may own a pipe with the user DACL");

    let mut foreign_owner = real.clone();
    foreign_owner.owner_sid = OTHER_USER.to_owned();
    assert!(
        mismatch(verify_pipe_dacl(&foreign_owner, &acl)),
        "a pipe owned by another user must not be trusted"
    );

    let mut tampered = system_owned;
    tampered.sids.push("S-1-5-11".to_owned());
    tampered.ace_count += 1;
    assert!(
        mismatch(verify_pipe_dacl(&tampered, &acl)),
        "the real ACE set plus an extra grant must be rejected"
    );
}
