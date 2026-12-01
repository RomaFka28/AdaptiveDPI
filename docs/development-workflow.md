# AdaptiveDPI Development Workflow

## 1. Task lifecycle

~~~text
planned -> assigned -> implementing -> review-1 -> fix-1 -> review-2 -> fix-2 -> review-3 -> done
                                      -> blocked / parked
~~~

- planned: task is in the plan, no worktree yet.
- assigned: implementer model chosen, task branch created.
- implementing: TDD edits in progress.
- review-N: independent reviewer reads the diff.
- fix-N: the best-suited model fixes findings.
- done: completion rules below are met.
- blocked: external dependency, access or approval is required.
- parked: a Minor/finding is consciously deferred with a ruling.

## 2. Models

- Allowed: DeepSeek V4.1 Flash, Hy4 Flash (`opencode-go/hy4-flash`) and Muse Spark 1.3 Contributor. HungerG is no longer available and must not be used.
- Reviewer order: DeepSeek -> Hy4 -> Muse -> DeepSeek -> Hy4 -> Muse.
- Reviewers for one task run strictly sequentially, one at a time. Never run two reviewers on the same task concurrently.
- Reviewer prompts are neutral: they are never told that this is review N or that another model already approved.
- A fixer session never reviews its own fix. A different-model review is preferred; if only the fixer model remains available, a fresh independent session of that model may perform the review.
- Model IDs: DeepSeek `opencode-go/deepseek-v4.1-flash`, Hy4 `opencode-go/hy4-flash` (not the `-free` variant and not the `opencode` provider), Muse `opencode-go/muse-spark-1.3-contributor`.
- Fixer is chosen by bug type, not necessarily the original implementer:
  - Windows/SCM/ACL/driver: DeepSeek or Hy4 by complexity.
  - Integration/state machine: DeepSeek by default; Hy4 for simpler mechanical integration.
  - Mechanical/docs/PowerShell: Hy4.
- Escalation: rounds 1-3 normally return to the same implementer. After three unsuccessful fix rounds, repeated same-class findings, or clear model/domain mismatch, dispatch a fresh implementer session on another allowed model with the brief, report and full findings. Do not keep one model in an unbounded fix loop.
- Task 6 is demoted to code-only/BLOCKED (branch 53c1dc3, never merged or executed); the live entrypoint comes from the Task 9 thin orchestrator.

## 3. Clean review definition

A review is clean only if:

- Spec is compliant;
- Critical = 0;
- Important = 0.

Minor findings are recorded as deferred in the ledger and do not block the task.

## 4. Task completion rule

A task is done when:

1. at least two different models have reviewed the current fixed tree;
2. the last two reviews after the most recent fix are clean;
3. no Critical/Important findings remain open;
4. the ledger contains commits, review range, test evidence and deferred findings.

The rotation determines the next reviewer. If the first review is clean and the next review is also clean, the task may close without a third review; if a review finds a bug, fix it and restart the clean-review count after the fix.

If three consecutive reviews find errors, the cycle restarts from DeepSeek.

## 5. Ledger

One file per plan:

~~~text
.superpowers/sdd/<plan-name>/progress.md
~~~

For each task record:

~~~text
Task N: status
Task N: branch/worktree
Task N: implementer model/session
Task N: review model/session + diff path
Task N: findings (Critical/Important/Minor)
Task N: fix round R/5
Task N: test evidence
Task N: deferred minors
Task N: complete (commits BASE..HEAD, review clean)
~~~

Rulings are recorded as:

~~~text
Task N: Ruling: <decision> - <why> - <cost if wrong>
~~~

## 6. Worktrees

- One task, one branch feature/task-N-....
- A separate CARGO_TARGET_DIR per **active** worktree, not per historical task.
- Delete the task target directory and remove the worktree as soon as the task is merged. Keep only main, the integration worktree and the currently active task(s).
- Reuse the same target directory across implementation, fix rounds and reviews of one task. Do not create a new target directory per review.
- Set CARGO_INCREMENTAL=0. For test-only tasks also set CARGO_PROFILE_DEV_DEBUG=0 unless a debugger is needed; debug info is most of a target directory.
- For MSRV, reuse the task target directory (Cargo separates toolchains) or delete the MSRV directory after the check.
- Prefer 'cargo test -p <crate> --test <name>' for reviewers; run the full workspace only when the task changes shared behavior or before a completion claim.
- Cap parallel work at two active task target directories. A shared target directory is acceptable for strictly sequential work but not for parallel builds, because Cargo serializes on its lock.
- Housekeeping command: list '%LOCALAPPDATA%\Temp\opencode\adpi-target-*' by size after each merge and delete completed ones.
- Dependent tasks receive approved commits by merge, not by copying files.
- Run cargo check on the next task's worktree before dispatch.

## 6a. Review artifacts

- Generate diff artifacts with a byte-preserving redirect: `cmd /c "git diff BASE..HEAD > review.diff"`.
- Do not use PowerShell `>` for diffs: Windows PowerShell 5.1 writes UTF-16LE, which some reviewers misparse as binary or truncated.
- Prefer UTF-8 without BOM; attach `git diff --stat` and the exact commit range.
- A stale or unreadable diff invalidates the review; regenerate it before counting the review.

## 7. Review package

- A reviewer gets the diff file, brief, report and global constraints.
- Reviewers run one at a time per task; different tasks may be reviewed in parallel.
- The reviewer does not edit code and does not run the full suite without a concrete reason.
- The fixer gets the findings verbatim and the controller ruling.
- After a fix, run a scoped re-review only over the findings and fix diff.

## 8. Evidence

- TDD: RED command/output and GREEN command/output.
- Full suite: fmt, clippy -D warnings, workspace tests, MSRV.
- Live/driver: only with approval, a window, rollback and a saved transcript.
- Machine-local evidence lives in .superpowers/sdd/<plan>/evidence/ and is not tracked in the repository.

## 9. Git and GitHub

- Commits only in task branches.
- Push/PR after task review.
- Merge only after **two consecutive clean reviews on the final commit**.
- Clean = SPEC_COMPLIANT: yes, CRITICAL 0, IMPORTANT 0. Minor findings do not block.
- Any fix after a review resets the count: two new clean reviews on the new commit are required.
- Exception: documentation or comment-only changes may be checked by one review of the delta.
- The primary reviewer is DeepSeek V4.1 Flash; Hy4 Flash and Muse Spark are secondary and do not replace its pass.
- Force-push is forbidden without separate approval.
- After merge, remove temporary worktrees/branches/target directories.

## 10. Current status

- Control-plane MVP: done and live-tested.
- WinDivert data path: implemented and live-tested on this branch (install, attach,
  transform, probe, cleanup and uninstall). Machine-local evidence lives in
  .superpowers/sdd/2026-11-29-windivert-data-path/evidence/ and is not tracked in
  the repository.
- DPI bypass: tls_fake_sni with repeats, a sequence offset behind the data and an
  optional split of the real ClientHello returns HTTP 200 for discord.com,
  www.youtube.com and x.com on the test ISP. Plain tls_split does not bypass these
  three. github.com also returned 200, but it is reachable without any bypass, so
  it is not evidence for the transform.
- Open: UDP/QUIC is not filtered, the selector represents exact domains only, and
  adpi-cli uninstall still fails when the WinDivert driver is loaded (the live
  panel works around it by stopping the driver first).
