# ADR 0006: Single Frontend Composition Root and Modular Frontend Layout

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

All four frontends (CLI, TUI, MCP, GUI) drive the same policy-gated engine, but
each had grown its own engine-construction path: `sweeprs-mcp` re-exported
`build_host_engine`/`default_quarantine_dir`/policy loaders that merely
forwarded to `sweeprs-platform`, `sweeprs-gui-core` copied the
unsafe-path/platform error mapping, and every frontend invented its own
bootstrap struct. At the same time the largest frontend files had become
monoliths (MCP `server.rs` 1,864 lines, TUI `lib.rs` 1,647, CLI `output.rs`
1,112, GUI `state.rs` 859), mixing transport, dispatch, rendering, and tests.
This violated the single-source-of-truth rule in `AGENTS.md` and made
cross-frontend changes expensive and risky.

Decisions below were debated with the sessions that authored the original
code; three initial refactor assumptions were corrected by that review.

## Decision

1. **One composition root:** Frontends build engines exclusively through
   `sweeprs_platform::runtime::HostOptions` +
   `build_host_runtime_for_target_with_options` /
   `build_host_engine_with_options`. The previous six-positional-argument
   builder remains only as a thin delegating wrapper inside `runtime.rs`.
   Engine-build error mapping lives in one place:
   `platform_error_for_engine_error` (`runtime.rs`).
2. **MCP is transport-only:** The free functions `build_host_engine{,_for_target}`,
   `default_quarantine_dir`, `load_policy_override`, and
   `discover_policy_override` were removed from `sweeprs-mcp`. The server is
   constructed via `McpServer::from_host_options(rules_dir, &HostOptions)`;
   per-request target switching rebuilds through the same options. The CLI's
   `sweeprs-mcp` dependency exists solely for the `McpServer` transport type
   (`sweeprs mcp serve`), never for engine wiring.
3. **Kept after debate (do not "fix"):**
   - `sweeprs-gui-core`'s tray `format_bytes` stays: tray labels intentionally
     use one decimal place, and the function is a one-line delegation to
     `sweeprs_core::format_bytes_with_precision(bytes, 1)` — the single
     implementation in core.
   - `GuiConfig` string fields in `sweeprs-core` stay: they are the lenient
     `config.toml` serialization DTO. Typed conversion lives in
     `sweeprs-gui-core` (`ThemeMode`/`MenuLayout: FromStr`), and
     `GuiPreferences::default()` now derives from `SweeprsConfig::default()`
     so universal defaults are defined once.
   - TUI argument parsing stays manual and zero-dependency (`clap` remains
     confined to `sweeprs-cli`, per `ARCHITECTURE.md`). The TUI binary instead
     gained a single renderer-resolution function and resolves
     `[general].default_target` *before* its one host build (no double
     build/scan on startup).
4. **Modularity budget:** Production frontend modules target ~300–500 lines.
   Large inline test modules moved to sibling `tests.rs` files (MCP server,
   GUI controller/tray, CLI output, TUI). CLI output renderers split by domain
   (`output/{profile,targets,rules,plan,quarantine,analyze}.rs`), the TUI
   library split into `model`/`render`/`host`/`command`, and the GUI app
   state split into `state/{actions,worker_events,app}.rs`. Mechanical splits
   must not change behavior; existing tests are the specification.

## Consequences

- **Positive:** Adding a frontend or a launch flag touches one options struct,
  not four builders; error mapping and config defaults have one home; files
  can be reviewed and navigated per responsibility; the CLI→MCP dependency is
  transport-only, restoring strict inward dependency direction.
- **Trade-off:** `sweeprs-mcp`'s public free-function API was removed
  (workspace-internal consumers only; no external consumers in-tree).
  `HostServerConfig` now stores a cloned `HostOptions` for target switching.

## Verification

- `cargo test --workspace --offline` green (CLI incl. `e2e_cli_mcp`, MCP, TUI,
  GUI-core, platform incl. new `runtime` unit tests), `cargo clippy
  --workspace --all-targets -- -D warnings`, `cargo fmt --all -- --check`.
- `cargo check --manifest-path apps/sweeprs-gui/Cargo.toml --offline` green.
- `grep -rn "build_host_engine" crates/` returns only
  `sweeprs-platform::runtime`; no frontend imports engine builders from
  another frontend.
- Note: e2e quarantine tests require >64 MiB free on the test temp volume
  (engine headroom gate). On hosts where `/tmp` is a small full tmpfs, point
  `TMPDIR` at a larger volume before running workspace tests.
