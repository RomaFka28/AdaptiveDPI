# aggregate-fix3 report

Branch `feature/aggregate-fix3`, base `eb7311e` (merge of fix2 delta).
Worktree-only; no push/merge, no live/driver/admin/network actions, no new dependencies.

## Changes

1. `docs/security-review.md` release-signature row: no longer says the verifier is
   missing. Now BLOCKED on the pinned release key and wiring the verifier to
   `release.ps1`/dispatch; transport and verifier are stated as prepared.
2. `installer/README.portable.md:40`: removed the nonexistent "packaging Task 17"
   reference. Now states the portable ZIP deliberately excludes WinDivert and the
   verifier script, and install requires the separate verified local ZIP
   (`ADPI_WINDIVERT_PACKAGE`).
3. `crates/adpi-win/src/installer_windows.rs`: new public helper
   `set_dacl_sddl_no_follow` — applies an SDDL DACL to the link itself through a
   handle opened with `FILE_FLAG_OPEN_REPARSE_POINT | WRITE_DAC | READ_CONTROL`.
   `READ_CONTROL` is required alongside `WRITE_DAC` because `SetSecurityInfo`
   reads the owner/group back when they are passed as null (with `WRITE_DAC`
   alone the call fails with Win32 error 5; probed in isolation before fixing).
   `crates/adpi-cli/tests/service_commands.rs`: `relax_dacl` now relaxes junction
   nodes via the no-follow handle instead of skipping them. New fixture
   `a_junction_inside_a_protected_parent_is_removed_on_drop` builds a junction
   inside a protected parent (link DACL set to `INSTALL_ROOT_SDDL` via the
   no-follow helper, target outside the temp root), drops the `TempRoot`, and
   asserts the root is gone while the outside target sentinel survives. The
   existing `scripts` junction fixture now also writes a target sentinel and
   asserts it survives, proving the resolver rejects the reparse point without
   following it.
4. Same file: `TempRoot::drop` and `relax_dacl` now log DACL/removal errors with
   the path via `eprintln!`, matching the `cleanup_protected` style in
   adpi-win tests, so leaks stay visible.
5. Every evidence log below ends with an explicit `EXITCODE=` line; MSRV and
   release logs are retained.

## TDD red/green

- RED: with a pre-fix `Drop` (plain `remove_dir_all`, no relax) the new fixture
  fails with "a protected temp root with a junction must be gone after drop"
  (transient local run, log not retained; the one leaked nonce dir was removed
  afterwards with the same relax logic, also proving the relax removes such trees).
- GREEN: with the fix, the fixture passes; service_commands is 22/22 x3.
- Helper isolation probe (transient, not retained): `set_dacl_sddl_no_follow` on
  a junction leaves the target writable, proving the DACL lands on the link;
  `SetSecurityInfo` returns 5 with `WRITE_DAC` alone and 0 with
  `WRITE_DAC | READ_CONTROL`.

## Verification (CARGO_TARGET_DIR=%LOCALAPPDATA%/Temp/opencode/adpi-target-fix3, CARGO_INCREMENTAL=0, CARGO_PROFILE_DEV_DEBUG=0)

| Check | Result | Evidence |
|---|---|---|
| `cargo test -p adpi-cli --test service_commands` x3 | exit 0 x3; 22 passed, 0 failed each | evidence/aggregate-fix3-svc{1,2,3}.log |
| temp-dir leak check (nonce-format `adpi-verifier-location-*-*-*-*` before/after) | 0 before, 0 after | evidence/aggregate-fix3-leakcheck.log |
| `cargo fmt --all -- --check` | exit 0 | evidence/aggregate-fix3-fmt.log |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | evidence/aggregate-fix3-clippy.log |
| `cargo test --workspace --all-targets --locked` | exit 0; 80 suites, 1446 passed, 0 failed, 12 ignored | evidence/aggregate-fix3-ws.log |
| `cargo +1.83 check --workspace --all-targets --locked` (MSRV) | exit 0 | evidence/aggregate-fix3-msrv.log |
| `cargo build --release --workspace --locked --target x86_64-pc-windows-gnu` (release-checklist :40) | exit 0 | evidence/aggregate-fix3-release.log |

`git diff --check` clean. Old-format (pre-nonce) stale directories from other
worktrees on old branches remain in temp and are excluded from the leak
comparison by design (only nonce-format names are compared).

## Residual risk

- The nanosecond nonce is not a cryptographic RNG; a PID-recycled collision is
  still theoretically possible, but DACL reset on drop makes it harmless.
- No live driver/SCM/admin, packaging, or release publication was attempted;
  those gates remain NOT RUN / BLOCKED as documented.
