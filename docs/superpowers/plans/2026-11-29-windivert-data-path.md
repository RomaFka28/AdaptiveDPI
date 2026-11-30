# WinDivert Data Path Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. The review protocol is in docs/development-workflow.md.

**Goal:** Connect production WinDivert to the AdaptiveDPI service and pass from loader to real TCP 80/443, adaptive selector, installer, signing and release gate.

**Architecture:** One WinDivert handle per service process. adpi-win gets the production loader and composition root; adpi-service owns lifecycle and the packet thread; pure adpi-core pipeline/selector remains testable without a driver. Any driver, strategy or shutdown failure must preserve direct/fail-open traffic.

**Tech Stack:** Rust 1.83+, x86_64-pc-windows-gnu, windows-sys 0.61.2, windows-service 0.8.1, official WinDivert 2.2.x, PowerShell 5.1+, existing adpi-core/adpi-win/adpi-service crates.

**Spec:** docs/spec.md, docs/security-review.md, docs/testing/live-runbook.md, docs/testing/maintenance-window.md, docs/release-checklist.md

## Global Constraints

- One WinDivert handle and one service process.
- Only the official signed WinDivert package; DLL/SYS are never committed or re-signed.
- Hosted CI never loads the driver.
- Real driver runs only in a separately approved window with pause, rollback and network control.
- Production filter stays narrow: outbound IPv4 TCP 80/443; loopback and impostor excluded.
- Inbound observation packets, if added, are immediately reinjected direct and never transformed.
- Any loader/pipeline/strategy/sink error moves the affected flow to direct; no silent drops.
- MSRV 1.83, edition 2021, GNU target; new external dependencies only after explicit approval.
- Commits only in task branches; push/merge/PR only after the review gate.
- Every task follows the review protocol in docs/development-workflow.md (DeepSeek -> HungerG -> Hy4; reviewers sequential; two consecutive clean reviews after the last fix) and is recorded in the ledger.

## Review Focus

- Loader loads the DLL only from a protected install root by absolute path, without DLL search-path hijack or reparse points - Tasks 1-2.
- Service stop/kill with an open handle loses no packets and leaves a working direct path - Tasks 4, 7, 9.
- Inbound observation packets are never mutated or delayed - Task 11.
- Adaptive selector changes strategy only on real handshake outcomes and does not flap - Task 12.
- Installer/updater verify official WinDivert against a pinned trust anchor and can roll back - Tasks 15-16.

---

### Task 0: Baseline and isolated branch

**Files:** none
**Interfaces:** Produces a clean feature/datapath-mvp from current main.

- [ ] **Step 1:** Create the worktree with using-git-worktrees, branch feature/datapath-mvp.
- [ ] **Step 2:** Record baseline.
~~~powershell
cargo check --workspace --all-targets --locked --target x86_64-pc-windows-gnu
cargo test --workspace --all-targets --locked --target x86_64-pc-windows-gnu
~~~
Expected: exit 0; record commit SHA and test count in the ledger.

### Task 1: Loader trust boundary

**Files:**
- Create: crates/adpi-win/src/windivert_loader.rs
- Modify: crates/adpi-win/src/lib.rs
- Test: crates/adpi-win/tests/windivert_loader.rs

**Interfaces:**
- Produces:
  - pub struct LoadedWinDivert { module: HMODULE, binding: WinDivertBinding }
  - pub fn load_from_install_root(install_root: &Path) -> Result<LoadedWinDivert, LoaderError>
  - pub enum LoaderError { Missing, NotRegularFile, ReparsePoint, AccessDenied, LoadLibrary(u32), MissingExport(&'static str), ArchitectureMismatch }
  - impl Drop for LoadedWinDivert releases the module after the handle is closed.

- [ ] **Step 1:** Failing tests: missing DLL, directory instead of file, reparse point, access denied, missing export.
- [ ] **Step 2:** RED - cargo test -p adpi-win --test windivert_loader.
- [ ] **Step 3:** Implement a safe path: canonical absolute path, regular file, no reparse, LoadLibraryExW with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32.
- [ ] **Step 4:** GetProcAddress for WinDivertOpen/Recv/Send/Shutdown/Close/SetParam/GetParam and kernel32!GetLastError; any missing export closes the module.
- [ ] **Step 5:** GREEN + clippy. No real DLL is loaded in tests.

### Task 2: Binding assembly and version guard

**Files:**
- Modify: crates/adpi-win/src/windivert_loader.rs
- Test: crates/adpi-win/tests/windivert_loader.rs

**Interfaces:**
- Produces:
  - pub unsafe fn binding(&self) -> WinDivertBinding
    (deviation from the original plan: the table is `Copy` with raw code pointers, so a safe accessor would let safe code call into the module after `Drop` calls `FreeLibrary`; the caller must guarantee every use ends before the loader is dropped)
  - pub fn module_path(&self) -> &Path
  - pub const SUPPORTED_WINDIVERT_MAJOR: u16 = 2
  - pub fn verify_file_version(path: &Path) -> Result<(), LoaderError>
    (the loader calls it on the x64 driver file WinDivert64.sys, not on WinDivert.dll: controller verification of the official 2.2.2 package found that the DLL has no version resource while the SYS reports FileVersion 2.2 / Major 2. Requiring a DLL version would reject the official package.)

- [ ] **Step 1:** Tests: version 2.x accepted; missing/other major rejected; unreadable version fails closed. The integration fixture must include a synthetic WinDivert64.sys; the runtime driver-version check through WinDivertGetParam remains in the adapter.
- [ ] **Step 2:** Implement file version query through existing Win32 version APIs; no new crate.
- [ ] **Step 3:** Assert binding pointers are non-null and constructed once.
- [ ] **Step 4:** GREEN + clippy.

### Task 3: Composition root skeleton

**Files:**
- Create: crates/adpi-win/src/production.rs
- Modify: crates/adpi-win/src/lib.rs
- Test: crates/adpi-win/tests/production.rs

**Interfaces:**
- Produces:
  - pub struct DataPathConfig { pub config: ConfigBundle, pub install_root: PathBuf }
  - pub struct DataPath { control: DataPathControl, handle: LoadedWinDivert, thread: JoinHandle<()> }
  - pub fn start(config: DataPathConfig, metrics: LocalMetrics) -> Result<DataPath, DataPathError>
  - pub fn stop(&mut self)
  - pub fn pause(&self) -> Result<(), DataPathError>
  - pub fn resume(&self) -> Result<(), DataPathError>
  - pub fn close_outcome(&self) -> Option<CloseOutcome> / pub fn is_failed(&self) -> bool
    (deviation: a Failed close must be a sticky, observable fatal state; the service must stop/terminate rather than report a normal Stopped. Never FreeLibrary after a Failed close. The adapter must expose a sticky close-failure flag so a watchdog Failed followed by a deferred close that returns AlreadyClosed cannot hide the failure.)

- [ ] **Step 1:** Tests on fakes: startup order loader -> adapter -> pipeline; stop idempotent; pause/resume state. The composition root must drop the adapter before `LoadedWinDivert`, because the adapter holds a by-value table whose code pointers die with the module. Every startup rollback must route through the same sticky close helper: if the adapter close fails, the loader is leaked rather than released. The install root must contain both WinDivert.dll and WinDivert64.sys; the loader version guard reads the SYS.
- [ ] **Step 1a:** Call `LoadedWinDivert::binding()` only inside the documented unsafe lifetime contract, or keep the loader alive for the full adapter lifetime.
- [ ] **Step 2:** Build runtime policy: allowed domains, strategy registry, filter config, resolver.
- [ ] **Step 3:** Do not open a real handle in unit tests; inject a loader/adapter factory. The public factory `open` must be `unsafe fn` (or lifetime-tie its result) so safe code cannot let an adapter outlive the `LoadedWinDivert` whose table it holds.
- [ ] **Step 4:** GREEN + clippy.

### Task 4: Service packet thread and honest status

**Files:**
- Modify: crates/adpi-service/src/windows.rs
- Modify: crates/adpi-service/src/app.rs
- Test: crates/adpi-service/tests/service_datapath.rs

**Interfaces:**
- Produces ServiceApp::attach_data_path(Arc<DataPathControl>); status fields:
  - windivert="loaded"
  - pipeline="attached"
  - applied=true
  - metrics.scope="pipeline"
  - driver_composition=true
  - fatal close: when DataPathControl::is_failed() is true, the service must transition to a failed/stop state and let the process terminate; it must not report a normal Stopped with an open handle.

- [ ] **Step 1:** Tests: start failure leaves pipe/lifecycle consistent; attached status truthful; no false applied.
- [ ] **Step 2:** Start DataPath after the config store opens and before SCM Running.
- [ ] **Step 3:** Own the packet thread separately from the IPC thread; SCM pause/resume controls the data path.
- [ ] **Step 4:** Stop closes the handle and joins the packet thread before reporting Stopped.
- [ ] **Step 5:** Update service_binary_guard so service source may call only adpi_win::production, never raw WinDivert symbols.

### Task 5: Config apply into live pipeline

**Files:**
- Modify: crates/adpi-service/src/app.rs
- Modify: crates/adpi-win/src/production.rs
- Test: crates/adpi-service/tests/config_store.rs

**Interfaces:**
- Produces DataPathControl::replace_policy(RuntimePolicy, Option<u64>) -> Result<(), DataPathError>; the live policy and version/skipped_rules must be published atomically under one lock, and the packet thread must consume the swapped snapshot.
- Config apply keeps scope="control_plane" but adds pipeline_attached=true; status.applied becomes true only after the new policy is actually active.

- [ ] **Step 1:** Tests: valid apply swaps policy for new flows; invalid apply keeps old policy; active snapshot preserved.
- [ ] **Step 2:** Build an immutable runtime policy snapshot; swap under lock/atomic.
- [ ] **Step 3:** Existing flows keep the current pin until handshake completion or shutdown.

### Task 6: Loopback harness

**Files:**
- Create: tests/live/loopback_datapath.rs
- Create: scripts/live/loopback-smoke.ps1
- Modify: crates/adpi-win/src/filter.rs

**Interfaces:**
- Produces a test-only filter branch for loopback and a chosen test port; production filter unchanged.

- [ ] **Step 1:** Tests: production filter still excludes loopback; test filter matches only the loopback test port.
- [ ] **Step 2:** Implement a synthetic TCP sender/receiver and capture evidence.
- [ ] **Step 3:** Assert unknown/UDP/impostor packets are byte-identical direct.
- [ ] **Step 4:** Assert transformed packets have valid checksums and the expected split/fake shape.

### Task 7: Fail-open, stop, kill and queue overflow

**Files:**
- Modify: crates/adpi-win/src/production.rs
- Test: tests/live/loopback_datapath.rs
- Test: crates/adpi-win/tests/production.rs

**Interfaces:**
- Produces evidence fields: p50_us, p95_us, queue_drops, fail_open, close_timeouts.
- Calls `Pipeline::prune_pending_handshakes` periodically so Task 13 abandoned reassemblies expire exactly once and increment only `pipeline.reassembly.abandoned`.

- [ ] **Step 1:** Test forced strategy error -> original packet direct.
- [ ] **Step 2:** Test queue overflow -> overflow direct, not dropped.
- [ ] **Step 3:** Test service stop while recv blocked -> reinject pending, close within timeout.
- [ ] **Step 4:** Test process kill -> no service/pipe residue after restart; network direct remains.
- [ ] **Step 5:** Write evidence JSON under .superpowers/sdd/.../live-evidence.
- [ ] **Step 6:** Wire periodic `prune_pending_handshakes` into the production packet loop and verify TTL abandonment does not increment packet/adapter fail-open counters.

### Task 8: Official WinDivert package trust

**Files:**
- Create: installer/windivert-trust.json
- Create: scripts/verify-windivert-package.ps1
- Test: scripts/tests/windivert-trust.test.ps1
- Modify: docs/release-checklist.md

**Interfaces:**
- Produces pinned publisher_thumbprint, sha256, version and source_url.

- [ ] **Step 1:** Fill the trust anchor from the official WinDivert release after owner verification.
- [ ] **Step 2:** Test checksum mismatch, wrong publisher, missing signature, unexpected DLL/SYS.
- [ ] **Step 3:** Test LGPL notice/source offer presence.
- [ ] **Step 4:** Do not commit driver binaries.

### Task 9: Driver-level window with rollback

**Files:**
- Modify: docs/testing/maintenance-window.md
- Create: scripts/live/driver-window.ps1

**Interfaces:**
- Produces signed/checksummed evidence: window id, start/end, filter, adapter stats, network control, rollback result.

- [ ] **Step 1:** Owner approves the window; fill exact zapret pause/restore commands.
- [ ] **Step 2:** Pre-check service absent/stopped, WinDivert state and network baseline.
- [ ] **Step 3:** Install the verified WinDivert package and the control-plane service only.
- [ ] **Step 4:** Run loopback harness, stop/kill, overflow and invalid config.
- [ ] **Step 5:** Restore zapret and network; uninstall AdaptiveDPI; verify no residue.
- [ ] **Step 6:** Any network loss or unexpected driver state -> immediate rollback; evidence remains BLOCKED.

### Task 10: Real outbound TCP 80/443

**Files:**
- Modify: crates/adpi-core/src/pipeline.rs
- Modify: crates/adpi-win/src/production.rs
- Test: tests/live/site_matrix.rs

**Interfaces:**
- Produces real capture evidence for allowlisted domains and direct traffic.

- [ ] **Step 1:** Enable the outbound production filter only for the approved test window.
- [ ] **Step 2:** Verify SNI/Host classification on real TLS/HTTP. Also wire the DNS cache/resolver here (Task 3 leaves an empty InMemoryResolver fail-safe placeholder): populate it with TTL-bounded DNS observations so IP-only flows can be classified, keeping unresolved flows direct.
- [ ] **Step 3:** Verify non-target domains are byte-identical direct.
- [ ] **Step 4:** Verify pre-existing flows and interrupted handshakes fail open.

### Task 11: Handshake outcome observer

**Files:**
- Modify: crates/adpi-win/src/filter.rs
- Modify: crates/adpi-core/src/pipeline.rs
- Test: crates/adpi-core/tests/handshake_observer.rs

**Interfaces:**
- Produces HandshakeOutcome { Success, Reset, Timeout, Retransmit } to the selector.

- [ ] **Step 1:** Tests: inbound ServerHello/RST recognized; unknown inbound direct.
- [ ] **Step 2:** Add an inbound observation branch; every inbound packet is reinjected direct immediately.
- [ ] **Step 3:** Correlate ClientHello/ServerHello by FlowKey and pin TTL.
- [ ] **Step 4:** Timeout/retransmit produce failure only after bounded evidence.

### Task 12: Adaptive selector live wiring

**Files:**
- Modify: crates/adpi-core/src/selection.rs
- Modify: crates/adpi-core/src/pipeline.rs
- Modify: crates/adpi-config/src/validate.rs
- Modify: crates/adpi-cli/src/commands.rs
- Test: crates/adpi-core/tests/selector_integration.rs

**Interfaces:**
- Produces record_success(flow, strategy), record_failure(flow, strategy, outcome); admin-only enable/disable auto-switch.

- [ ] **Step 1:** Tests: success increases score; RST/timeout decreases; breaker goes direct; no flapping.
- [ ] **Step 2:** Wire observer outcomes into the controller.
- [ ] **Step 3:** Enable auto_switch=true only after validation gates and an admin command.
- [ ] **Step 4:** Expose the active strategy and last switch reason in status.

### Task 13: Segmented ClientHello

**Files:**
- Modify: crates/adpi-core/src/pipeline.rs
- Modify: crates/adpi-packet/src/tls.rs
- Test: crates/adpi-core/tests/pipeline.rs
- Test: tests/replay/harness.rs
- Update: docs/spec.md, docs/security-review.md, docs/testing/live-runbook.md

**Interfaces:**
- Produces packet-level `pipeline.fail_open.reassembled` only for a reassembled flow with a known domain whose concrete packet cannot be transformed.
- Produces flow-level `pipeline.reassembly.abandoned` exactly once for incomplete/truncated/abandoned reassembly without a packet decision; it does not increment `pipeline.fail_open` or `adapter.fail_open`.
- Produces safe TCP split of only the last contiguous TLS ClientHello fragment. `split_at` remains ClientHello-relative and must fall inside that fragment; the already-sent prefix is never rewritten or resent.
- Successful tail split is audited as `strategy_applied_reassembled_tail`; a split point in the sent prefix uses `transform_unavailable_reassembled_prefix`.

**Round 1 ruling (binding spec §8):** abandonment is a flow-level event, not a packet-level fail-open. Cost if wrong is metric expectation rework, not unsafe packet behavior.

- [x] **Step 1:** Measure the inert handshake rate through the real Pipeline on the deterministic replay corpus; live measurement remains deferred to the approved driver window.
- [x] **Step 2:** Implement transformation for the supported reassembled shape without duplicate mutation.
- [x] **Step 3:** Unsupported reassembled packets with a known domain stay direct and increment `pipeline.fail_open.reassembled`; abandoned flows increment only `pipeline.reassembly.abandoned`.
- [x] **Step 4:** Property tests: no payload corruption, no double transform, options/flags preserved, and wire payload reconstructed from sent prefix plus tail outputs.

### Task 14: Real journeys and soak

**Files:**
- Modify: tests/live/site_matrix.rs
- Modify: docs/testing/live-runbook.md

**Interfaces:**
- Produces per-service evidence: Discord connect/voice, YouTube playback, X feed, GitHub clone.

- [ ] **Step 1:** Capture baseline without AdaptiveDPI on a control site.
- [ ] **Step 2:** Run journeys with AdaptiveDPI.
- [ ] **Step 3:** Measure p50/p95 latency, throughput, CPU, memory and queue drops.
- [ ] **Step 4:** Soak for the approved duration; any network loss stops the run.

### Task 15: Installer WinDivert

**Files:**
- Modify: crates/adpi-win/src/installer_windows.rs
- Modify: crates/adpi-cli/src/commands/service.rs
- Test: crates/adpi-win/tests/installer_windivert.rs

**Interfaces:**
- Produces install/uninstall of the verified official WinDivert package; uninstall removes only recorded own files.

- [ ] **Step 1:** Tests: bad hash/publisher refuses before write; partial install rollback; foreign DLL preserved.
- [ ] **Step 2:** Download only the official source with pinned trust. The verifier script must be an absolute protected-path executable and powershell.exe must be resolved from System32, never cwd/PATH/package-relative. Production install accepts only a ZIP with package_sha256_verified=true; directory mode is diagnostic only.
- [ ] **Step 3:** Copy LGPL notice/source offer. The official archive does not contain the authored notice/source-offer files; ship them as committed assets, stage them for verification via -InstallRoot and record their hashes.
- [ ] **Step 4:** Self-test loader+loopback after install; loopback is deferred to Task 6/9.
- [ ] **Step 5:** Roll back on any failure. Uninstall removes only files whose recorded name/size/hash match the pinned anchor; a tampered record preserves foreign files.

### Task 16: Signing, HTTPS updater and pinned verifier

**Files:**
- Modify: crates/adpi-service/src/update.rs
- Modify: crates/adpi-cli/src/commands/update.rs
- Modify: scripts/release.ps1
- Test: crates/adpi-service/tests/update.rs
- Test: scripts/tests/release-provenance.test.ps1

**Interfaces:**
- Produces signed manifest verification with a pinned key; HTTPS transport only; rollback on failed self-test.

- [ ] **Step 1:** Tests: unsigned/wrong key/wrong checksum fail closed; downgrade rejected.
- [ ] **Step 2:** Implement HTTPS transport with a pinned verifier.
- [ ] **Step 3:** Verify signature/checksum before any write.
- [ ] **Step 4:** Self-test the new version and roll back on failure.
- [ ] **Step 5:** WinDivert is never auto-updated.

### Task 17: Release candidate and publication

**Files:**
- Modify: docs/release-checklist.md
- Modify: docs/release-notes.md
- Modify: scripts/release.ps1

**Interfaces:**
- Produces signed release assets, checksums, provenance, rollback evidence and a publication gate.

- [ ] **Step 1:** Complete all live/driver gates with evidence.
- [ ] **Step 2:** Build signed artifacts and SBOM/notices.
- [ ] **Step 3:** Publish only after two clean aggregate reviews and owner approval.
- [ ] **Step 4:** Verify release download, updater, rollback and uninstall from published artifacts.

## Self-Review Coverage

- Loader/trust: Tasks 1-2, 8, 15.
- Composition/lifecycle/status: Tasks 3-5.
- Loopback/fail-open: Tasks 6-7, 9.
- Real traffic/observation/adaptive: Tasks 10-14.
- Signing/updater/release: Tasks 15-17.
- Process and evidence: docs/development-workflow.md.
