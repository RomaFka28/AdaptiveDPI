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

- Ruling 2026-12-13 (owner): only Muse Ember (`opencode-go/muse-ember-1.1-free`) and SubQ Savant (`opencode-go/subq-savant-1.4-free`) are available on this account, and no other reviewer models will become available (geo/quota). DeepSeek V4.1 Flash, Hy4 Flash, Beam, Tinsel Alpha and Muse Spark are unavailable. SubQ Savant is the delta filter reviewer; Muse Ember is the final reviewer/gate. The two models together satisfy the two-reviewer completion rule in section 4.
- Reviewer order depends on the change class (section 3a):
  - A (tests, docs, comments) and B (config without behaviour change): one SubQ pass over the delta; mutations are mandatory for tests.
  - C (runtime config such as strategy profiles or domain rules, or Rust code): SubQ as a filter until clean, then a Muse Ember full gate on the same final commit.
- SubQ alone never closes C; the Muse pass is the final gate.
- Reviewers run strictly sequentially, one at a time. Never run two reviewers concurrently.
- Reviewer prompts are neutral and delta-only: commit range, file list, what is claimed. Do not ask a reviewer to study the whole repository.
- A fixer session never reviews its own fix.
- Fixer is chosen by bug type between the two available models: Windows/SCM/ACL/driver and integration/state machine work — Muse Ember; mechanical/docs/PowerShell/tests — SubQ Savant.
- Do not keep one model in an unbounded fix loop.

## 3. Clean review definition

A review is clean only if:

- Spec is compliant;
- Critical = 0;
- Important = 0.

Minor findings are recorded as deferred in the ledger and do not block the task.

## 3a. Change classes

- **A** — tests, documentation, comments only.
- **B** — config without behaviour change (comments, ordering, formatting).
- **C** — runtime config (strategy profiles, domain rules) or Rust code.

A/B close after one SubQ delta review with mutations where tests changed. C runs
SubQ until clean, then Muse Ember on the same final commit.

## 4. Task completion rule

A task is done when:

1. at least two different models have reviewed the current fixed tree;
2. the last two reviews after the most recent fix are clean;
3. no Critical/Important findings remain open;
4. the ledger contains commits, review range, test evidence and deferred findings.

The rotation determines the next reviewer. If the first review is clean and the next review is also clean, the task may close without a third review; if a review finds a bug, fix it and restart the clean-review count after the fix.

If three consecutive reviews find errors, the cycle restarts from Muse Ember.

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
- The final gate is Muse Ember for C under the 2026-12-13 ruling (section 2); SubQ alone closes A/B.
- Before any merge and before any push to GitHub, refresh every text document
  (README, docs/spec, decisions, security-review, backlog, release notes and
  checklist, runbooks, installer README, PROGRESS.md) so it matches the code and
  the live state. Do not publish stale docs. Current state lives in docs/status.md.
- Force-push is forbidden without separate approval.
- After merge, remove temporary worktrees/branches/target directories.

## 10. Current status

See docs/status.md for the canonical snapshot.

- M0-M9 are merged (main = 1f5162a, PR #6). Data path, strategies v2, rules,
  composition, hold-and-rewrite ClientHello and per-site disorder are in place.
- Live 2026-12-05: YouTube pages and video, x.com feed and discord.com login/QR
  load in the browser. GitHub is not filtered and keeps the ordered split.
- Open: M7 perf (capture less) is a separate task; deferred M8 minors; release
  remains blocked (unsigned package; signing, downloader and the live gates are
  still open, while the release key is pinned and update dispatch is wired).
