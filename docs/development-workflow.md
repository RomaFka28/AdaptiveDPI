# AdaptiveDPI Development Workflow

## 1. Task lifecycle

~~~text
planned -> assigned -> implementing -> review-1 -> fix-1 -> review-2 -> ... -> done
                                      -> blocked / parked
~~~

- planned: task is in the plan, no worktree yet.
- assigned: Hydrogen implementer subagent assigned, task branch/worktree created.
- implementing: TDD edits (`RED -> GREEN`) in progress.
- review-N: independent Hydrogen delta reviewer reads the diff (or Carbon director gate for phase/release).
- fix-N: Hydrogen fixer resolves findings (a fixer never reviews its own fix).
- done: completion rules in section 4 are met.
- blocked: external dependency, access or approval is required.
- parked: a Minor/finding is consciously deferred with a ruling.

## 2. Roles and Agent Architecture

The workflow operates under the unified **Orchestrator + Hydrogen + Carbon** model:

- **Orchestrator (main agent)**: decomposes work into isolated mini-tasks, manages worktrees and `feature/task-N-...` branches, dispatches subagents, runs workspace-level checks (`cargo fmt`, `cargo check`, `cargo clippy -D warnings`, `cargo test`), merges approved branches, and maintains `.superpowers/sdd/<plan-name>/progress.md`.
- **Implementer (`Hydrogen` subagent)**: implements an isolated mini-task in its assigned worktree following TDD (`RED -> GREEN`) and runs local crate/target tests.
- **Delta Reviewer (`Hydrogen`, separate independent subagent session)**: verifies another agent's mini-task delta (`SPEC_COMPLIANT: yes`, `CRITICAL: 0`, `IMPORTANT: 0`). Iron rule: an implementer or fixer **never** reviews its own code or its own fix.
- **Director (`Carbon`)**: owns **Checkpoint 1** (plan architecture review) and **Checkpoint 2 / final director gate** for a phase or release.
- Reviewer prompts are strictly neutral and delta-only: commit range (`BASE..HEAD`), file list, and what is claimed. Do not ask a reviewer to study the whole repository.
- Do not keep an implementer/fixer in an unbounded fix loop.

## 3. Clean review definition

A review is clean only if:

- `SPEC_COMPLIANT: yes`;
- `CRITICAL: 0`;
- `IMPORTANT: 0`.

Minor findings are recorded as deferred in the ledger and do not block the task.

## 3a. Change classes and gates

- **Class A** — tests, documentation, comments only.
- **Class B** — config without behaviour change (comments, ordering, formatting).
- **Class C** — runtime config (strategy profiles, domain rules) or Rust code.

Gate requirements by class:

- **Class A / Class B**: **1 clean delta review pass by an independent `Hydrogen` reviewer** over `BASE..HEAD` (for test changes, mutation checks are mandatory).
- **Class C**:
  - **Mini-task gate**: **1 clean delta review pass by an independent `Hydrogen` reviewer** on the task's final commit. Any fix after a review resets the pass and requires a fresh independent `Hydrogen` delta review on the new commit.
  - **Phase / release final gate**: **1 clean `Carbon` director gate** over the aggregated final state of the phase/release. If `Carbon` raises findings and a fix is applied: first pass a clean `Hydrogen` delta review on the fix, then re-run the final `Carbon` director gate.

## 4. Task completion rule

A task is done when:

1. For **Class A / Class B**: an independent `Hydrogen` delta reviewer has completed 1 clean review pass on the final commit (with mandatory mutation checks when tests changed).
2. For **Class C**: an independent `Hydrogen` delta reviewer has completed 1 clean review pass on the task's final commit (any fix after review resets the pass and requires a new independent `Hydrogen` review).
3. At phase or release closure (when Class C changes are included): `Carbon` has passed the final director gate over the aggregated final state (if `Carbon` finds issues, fix -> clean `Hydrogen` delta review on the fix -> repeat `Carbon` director gate).
4. The implementer/fixer session never reviewed its own code or fix.
5. No Critical/Important findings remain open.
6. The ledger contains commits, review range (`BASE..HEAD`), test evidence and deferred minors.

## 5. Ledger

One file per plan:

~~~text
.superpowers/sdd/<plan-name>/progress.md
~~~

For each task record:

~~~text
Task N: status
Task N: branch/worktree
Task N: implementer role/session (Hydrogen)
Task N: reviewer role/session (Hydrogen / Carbon) + diff path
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

- One task, one branch `feature/task-N-...`.
- Cap active subagents at **10 concurrently**; cap parallel work at **2 active worktrees / `CARGO_TARGET_DIR`** simultaneously.
- A separate `CARGO_TARGET_DIR` per **active** worktree, not per historical task.
- Delete the task target directory and remove the worktree as soon as the task is merged. Keep only `main`, the integration worktree and the currently active task(s).
- Reuse the same target directory across implementation, fix rounds and reviews of one task. Do not create a new target directory per review.
- Set `CARGO_INCREMENTAL=0`. For test-only tasks also set `CARGO_PROFILE_DEV_DEBUG=0` unless a debugger is needed; debug info is most of a target directory.
- For MSRV, reuse the task target directory (Cargo separates toolchains) or delete the MSRV directory after the check.
- Prefer `cargo test -p <crate> --test <name>` for local task/review verification; the Orchestrator runs the full workspace suite (`cargo fmt`, `cargo check`, `cargo clippy -D warnings`, `cargo test`) when integrating or before a completion claim.
- Housekeeping command: list temporary `adpi-target-*` directories by size after each merge and delete completed ones.
- Dependent tasks receive approved commits by merge, not by copying files.
- Run `cargo check` on the next task's worktree before dispatch.

## 6a. Review artifacts

- Generate diff artifacts strictly with a byte-preserving redirect: `cmd /c "git diff BASE..HEAD > review.diff"`.
- Do not use PowerShell `>` for diffs: Windows PowerShell 5.1 writes UTF-16LE, which reviewers misparse as binary or truncated.
- Always produce UTF-8 without BOM; attach `git diff --stat` and the exact commit range `BASE..HEAD`.
- A stale or unreadable diff invalidates the review; regenerate it before counting the review.

## 7. Review package

- A reviewer gets a strictly delta-only prompt (`BASE..HEAD`, file list, what is claimed), the diff file, brief, report and global constraints.
- Different tasks may be reviewed in parallel within the 10-subagent limit.
- The reviewer does not edit code and does not run the full suite without a concrete reason.
- The fixer gets the findings verbatim and the Orchestrator ruling.
- After a fix, a fresh independent `Hydrogen` session reviews the updated delta/fix commit (never the fixer itself).

## 8. Evidence

- TDD: RED command/output and GREEN command/output.
- Orchestrator full suite: `cargo fmt`, `cargo check`, `cargo clippy -D warnings`, workspace `cargo test`, MSRV.
- Live/driver: only with approval, a window, rollback and a saved transcript.
- Machine-local evidence lives in `.superpowers/sdd/<plan>/evidence/` and is not tracked in the repository.

## 9. Git and GitHub

- Commits only in task branches.
- Push/PR after task review.
- Merge only after the applicable gate in sections 3a–4 is clean on the final commit:
  - **Class A / Class B**: 1 clean `Hydrogen` delta review (mutation checks required for tests).
  - **Class C**: 1 clean `Hydrogen` delta review on the task's final commit; phase/release integration additionally requires a clean `Carbon` director gate.
- Clean = `SPEC_COMPLIANT: yes`, `CRITICAL: 0`, `IMPORTANT: 0`. Minor findings do not block.
- Any fix after a review resets the review pass and requires a fresh independent `Hydrogen` delta review on the new commit (and if the fix followed a `Carbon` gate, a repeat `Carbon` gate after the clean `Hydrogen` pass).
- Before any merge and before any push to GitHub, refresh every text document
  (README, docs/spec, decisions, security-review, release notes and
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
