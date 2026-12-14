# ADR 0004: `sweeprs-tui` Is an Honest Line-Buffered Console (not Raw-Key)

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

RFC-001 (`docs/COMMUNITY_DISCUSSIONS.md`) framed two directions for
`crates/sweeprs-tui`:

1. **Option A — Full raw-key operator console:** terminal raw mode with
   single-keypress navigation (`htop`-style), interactive Quarantine
   restore/purge, and Disk Analyzer drill-down.
2. **Option B — Lightweight live progress & review viewer:** zero-dependency,
   line-buffered rendering attached to CLI runs.

The pre-decision TUI sat between the two: it rendered keybinding-style hints
(`[n]`, `[1-4]`, `[tab]`) while actually parsing line-buffered input
(`stdin.read_line` + Enter), and it lacked Quarantine listing/restore and
target switching entirely. That half-state incurred maintenance cost without
delivering either the speed of a raw console or the scriptability of the CLI.

## Decision

`sweeprs-tui` remains a **line-buffered interactive console** (Option B,
strengthened with Option A's most valuable workflows), with honest prompts:

1. **Input model:** commands are typed lines submitted with Enter. All hints
   say so explicitly (`Commands (+Enter): n|j=next p|k=prev 1-5=panel
   tab=next r=rescan a=apply restore purge profile analyze help q=quit`,
   plus a `target <spec>` command handled by the host loop). No raw-mode
   keypress interception is promised or required.
2. **Zero new runtime dependencies:** no `crossterm`/`ratatui` (or equivalent)
   is introduced. This preserves the workspace discipline of `deny.toml`
   (sync-first, no async runtime), the `clap`-only-in-CLI convention of
   `ARCHITECTURE.md`, and the pure-Rust VT100/plain renderers.
3. **Workflow parity where cheap:** the console exposes the workflows an SSH/
   headless operator actually needs through the shared engine — initial scan,
   `profile`, `analyze`, `rescan`, `apply` (Quarantine), a Quarantine panel
   with `restore [id]` / `purge [id]`, and `target <spec>` switching via
   `sweeprs_platform::runtime::build_host_runtime_for_target`.
4. **Scriptability is a feature:** because input is line-buffered, sessions
   are replayable (`printf 'profile\nq\n' | sweeprs-tui --plain`), which raw
   mode would break. `--plain` remains the deterministic non-TTY mode.

## Consequences

- **Positive:** prompts never lie about the interaction model; the TUI stays
  dependency-free and auditable; every workflow still flows through the same
  policy-gated `CleanerEngine` as CLI/MCP/GUI (no TUI-only logic).
- **Trade-offs:** no single-keypress `htop`-style navigation; operators who
  want that experience should use the CLI with `--output json | jq` or the
  desktop GUI. Startup performs one scan before accepting commands, which is
  intentional (a plan is the console's working set).
- **Revisit criteria:** a future ADR may adopt raw mode only if (a) a
  dependency-free cross-platform key-event approach exists that passes
  `cargo-deny`, (b) `--plain` line mode remains fully functional for
  scripting, and (c) Windows console handling is verified live.

## Verification

- `crates/sweeprs-tui` unit tests cover command parsing (including
  `restore`/`purge` arguments and `profile`), view-model transitions through
  scan/apply/quarantine events, and renderer selection.
- Live smoke (2026-12-14): `printf 'profile\nquarantine\nhelp\nq\n' |
  sweeprs-tui --plain` profiles the host, switches to the Quarantine panel
  (tab 5), and prints the honest `(+Enter)` help line.
