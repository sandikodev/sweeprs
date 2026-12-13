---
name: sweeprs-multi-agent-collab
description: Coordinate safely in a shared sweeprs working tree when multiple AI agents or developers run concurrently. Prevents accidental regressions, git add -A mix-ups, destructive resets, formatting conflicts, and target-directory lock contention.
---

# `sweeprs` Multi-Agent & Shared-Workdir Collaboration

Use this skill **before editing any file or running any `git` command** in `sweeprs` whenever multiple agent sessions (OpenCode, Antigravity, Claude Code, Codex, etc.) or developers may share the same workspace.

## Hard Non-Negotiable Rules

1. **NEVER use blanket Git staging or destructive resets in a shared workdir.**
   - **Forbidden:** `git add -A`, `git add .`, `git reset --hard`, `git checkout -- .`, `git restore .`, `git clean -fd`, or an unscoped `git stash`.
   - **Required:** Stage and commit **only explicit file paths** that belong to your own task (`git add <file1> <file2>` followed by `git commit -m "..." -- <file1> <file2>`).
2. **NEVER revert or overwrite another agent's uncommitted edits.**
   - Any modified or untracked file in `git status -s` that you did not create or intentionally modify for your assigned task belongs to another active session. Leave it untouched.
3. **NEVER run `cargo fmt --all` blindly while peers are editing Rust files.**
   - `cargo fmt --all` reformats files currently being edited by other agents, causing edit conflicts and mixed diffs. Format only the specific files you edited (`rustfmt <path>`), or verify `git status -s` is clean outside your files first.
4. **NEVER publish `v*` release tags or GitHub Releases unprompted.**
   - Pushing `v*` tags triggers `.github/workflows/release.yml` to publish artifacts. Only tag/release when a maintainer explicitly authorizes it.

---

## Step-by-Step Safe Workflow

### Step 1: Pre-Flight Workspace & Peer Check

Before making your first edit:

1. Inspect the working tree:
   ```bash
   git status -s
   ```
2. Record which files are already dirty or untracked so you never accidentally stage, reset, or overwrite them.
3. If `agent-bridge` (or an equivalent peer-discovery tool) is available, check active peers (`peers`) to see which sessions are `busy` in this repository (`main` vs `secondary`).
4. **One worktree per OpenCode/ACP tab:** Because `agent-bridge` derives OpenCode peer slots from `cwd` (`opencode-<basename(cwd)>`), opening multiple OpenCode tabs in `/home/dev/ccleaner-rust` overwrites the same `opencode-ccleaner-rust` slot. Give each parallel worker tab its own `git worktree` (for example `/tmp/opencode/sweeprs-tui` or `/tmp/opencode/sweeprs-gui`) so every tab gets a unique peer name. Use a native OpenCode model on worker tabs if you need external `wake-on-idle`, or launch isolated `invoke_subagent` (`Workspace: "branch"` / `"share"`) workers from a single `antigravity-acp` orchestrator tab.

### Step 2: Isolated Build & Dual-Host Verification

When developing or testing on both Linux/WSL and Windows host from the same WSL2 checkout (`\\wsl.localhost\Ubuntu\...`):

- **Linux/WSL host:** Uses the default `target/` directory inside the Linux filesystem.
- **Windows host (PowerShell):** **Always** set a Windows-local target directory so Windows `msvc` artifacts do not collide with Linux `target/` locks or suffer 9P I/O slowdowns:
  ```powershell
  $env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\sweeprs-target-win"
  ```
- When another agent is actively editing Rust files in the shared worktree, run targeted checks (`cargo test -p <your-crate> --offline`) if workspace-wide compilation would race with their half-written edits.

### Step 3: Selective Commit & Push Discipline

Before committing:

1. Run `git status -s` again and separate **your files** from **peer files**.
2. Stage **only your exact paths**:
   ```bash
   git add skills/sweeprs-multi-agent-collab/SKILL.md
   git commit -m "docs(skills): add multi-agent collaboration guardrails" -- skills/sweeprs-multi-agent-collab/SKILL.md
   ```
3. Before pushing, verify the active `gh auth status` / credential helper matches the repository owner if the machine holds multiple SSH/GitHub accounts (for example, `git -c credential.helper='!gh auth git-credential' push ...` when `~/.ssh` is bound to a different account).

### Step 3.5: CI/CD Quota Discipline (mandatory)

GitHub-hosted runner minutes are weighted (Linux 1x, Windows 2x, macOS 10x).
Every `push` to `main` and every `workflow_dispatch` burns that budget, so:

1. **Batch pushes.** Accumulate locally verified commits (including cherry-picked
   peer branches) and push `main` **once per milestone batch**, not once per
   cherry-pick/commit. Intermediate verification belongs on the local machine
   (`cargo test`/`clippy` on Linux + Windows) and in isolated worktrees.
2. **Dispatch budget.** Only the orchestrator session may trigger a full
   `workflow_dispatch` of `ci.yml`, at most **once per milestone batch** and
   only when the push fast lane cannot verify the change (e.g. workflow-file
   edits themselves). Never dispatch "just to check" repeatedly; the weekly
   `schedule` cron already runs the full matrix.
3. **Tiered lanes are intentional — do not bypass them.** Push runs the fast
   lane (area-gated by the `changes` job); heavy jobs (macOS/Windows/musl/
   containers) run on non-draft PRs, the weekly schedule, or a budgeted
   dispatch. Docs-only commits should ride `paths-ignore`/`[skip ci]` instead
   of forcing a full run.
4. **Report CI cost in handovers.** State which run IDs you created and why,
   so duplicate dispatches by parallel sessions are visible immediately.

### Step 4: Clean Handover Reporting

In your final summary, explicitly distinguish:
- Which files you created/modified and committed.
- Which dirty/untracked files were observed in `git status -s` and intentionally left untouched for active peer sessions.
