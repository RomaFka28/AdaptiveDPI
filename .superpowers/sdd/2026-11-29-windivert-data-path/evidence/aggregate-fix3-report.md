# aggregate-fix3 report (fix3b update)

Branch `feature/aggregate-fix3`, base `eb7311e`. fix3 was committed as
`1951370`; fix3b is a new commit, not an amend. Worktree-only; no push/merge,
no live/driver/admin/network actions, no new dependencies.

## Changes retained from fix3

1. `docs/security-review.md` release-signature row: BLOCKED on the pinned
   release key and wiring the verifier to `release.ps1`/dispatch; transport and
   verifier are stated as prepared (no longer "verifier missing").
2. `TempRoot::drop` and `relax_dacl` log DACL/removal errors with the path via
   `eprintln!`, matching `cleanup_protected` in adpi-win tests.

## fix3b: review-2 resolution

### Important — the junction link-DACL helper was a no-op

Review-2 reproduced the leak fixture against pre-fix code: `Drop` returns `Ok`
and the root is gone. `CLEANUP_SDDL` applied to the parent grants
`FILE_DELETE_CHILD` (included in `FA`), so `remove_dir_all` unlinks the
junction regardless of the link's own DACL. The fix3 link-DACL helper did not
change that outcome; its RED came from a different configuration (plain
`remove_dir_all` with no parent relax).

Resolved by reverting rather than keeping an untestable helper:

- `set_dacl_sddl_no_follow` removed; `crates/adpi-win/src/installer_windows.rs`
  is identical to `eb7311e` again (no public test-only API, no
  `SetSecurityInfo`/`GetSecurityDescriptorDacl` imports).
- `crates/adpi-cli/tests/service_commands.rs`: `relax_dacl` again skips
  reparse points. The code comment now states that the relaxed parent grants
  `FILE_DELETE_CHILD`, which authorises deletion of the link, so the link's own
  DACL need not be relaxed; the target keeps its own DACL.
- The protected-parent junction fixture is kept **only as regression coverage**.
  Its comment states explicitly that it proves the protected temp tree is gone
  after `drop`, not that a link-DACL relaxation path is required. It would also
  pass against `eb7311e` and is intentionally non-discriminating for that path.
- No discriminating link-DACL test exists and none is claimed: the only
  link-DACL-controlled behaviour (open the link with `DELETE` +
  `FILE_FLAG_OPEN_REPARSE_POINT`, denied before / allowed after) has no
  production helper behind it now, so keeping such a test would only test a
  test-only API.

### Minors

1. Moot: with the helper removed there is no dropped `SE_DACL_PROTECTED`, no
   wrong `present == 0` error text, and no test-only public API.
2. `installer/README.portable.md`: install is optional-WinDivert — driver files
   are copied only when a verified local ZIP is supplied via
   `ADPI_WINDIVERT_PACKAGE`; without it `install` still succeeds but a later
   `start` fails because the driver files are absent. The duplicated
   "portable ZIP" wording was removed.
3. Leak check regenerated as `aggregate-fix3b-leakcheck.log` with the exact
   command line, timestamp, `BEFORE-COUNT`, `AFTER-COUNT` and one explicit
   `EXITCODE=` line. Every fix3b evidence log below has a command line and an
   explicit `EXITCODE=` line; the old fix3 logs are retained but superseded and
   are not claimed to have them.

## What the RED proves and what it does not

- The fix3 RED (pre-fix `Drop`, plain `remove_dir_all`, no parent relax)
  proves that a protected directory DACL without `DELETE`/`FILE_DELETE_CHILD`
  leaks a temp tree unless the tree is relaxed first. It does **not** prove that
  a junction link's own DACL blocks removal, nor that a no-follow link-DACL
  helper is needed.
- Review-2's reproduction proves the fix3 fixture could not distinguish the
  helper from its absence. Consequently fix3b claims no new RED: removing dead
  code is not a behaviour fix. The retained green tests prove cleanup works and
  the tree is removed; they do not prove a link-DACL path is exercised.

## Verification (CARGO_TARGET_DIR=%LOCALAPPDATA%/Temp/opencode/adpi-target-fix3, CARGO_INCREMENTAL=0, CARGO_PROFILE_DEV_DEBUG=0)

| Check | Result | Evidence |
|---|---|---|
| `cargo test -p adpi-cli --test service_commands` x3 | exit 0 x3; 22 passed, 0 failed each | `aggregate-fix3b-svc1.log`, `aggregate-fix3b-svc2.log`, `aggregate-fix3b-svc3.log` |
| nonce-format temp-dir leak check (`adpi-verifier-location-*-*-*-*`) | before 0, after 0; exit 0 | `aggregate-fix3b-leakcheck.log` |
| `cargo fmt --all -- --check` | exit 0 | `aggregate-fix3b-fmt.log` |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | `aggregate-fix3b-clippy.log` |
| `cargo test --workspace --all-targets --locked` | exit 0; 80 suites, 1446 passed, 0 failed, 12 ignored | `aggregate-fix3b-ws.log` |
| `cargo +1.83 check --workspace --all-targets --locked` (MSRV) | exit 0 | `aggregate-fix3b-msrv.log` |
| `cargo build --release --workspace --locked --target x86_64-pc-windows-gnu` | exit 0 | `aggregate-fix3b-release.log` |

`git diff --check` clean. Old-format (pre-nonce) directories leaked from other
worktrees/branches are excluded from the leak comparison by design; only the
nonce-format names are counted.

## Residual risk

- The nanosecond nonce is not a cryptographic RNG; a PID-recycled collision is
  still theoretically possible, but the DACL reset on drop makes it harmless.
- No live driver/SCM/admin, packaging, or release publication was attempted;
  those gates remain NOT RUN / BLOCKED as documented.
