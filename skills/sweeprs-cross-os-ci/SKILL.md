---
name: sweeprs-cross-os-ci
description: Prevent CI, supply-chain, vendor-free core, and cross-OS (Linux/macOS/Windows) test regressions in sweeprs. Covers cargo-deny workspace rules, sweeprs-core boundary checks, Windows \\?\ canonicalization and placeholder ordering, Node 24-native GitHub Actions, and runner quota discipline.
---

# `sweeprs` Cross-OS, Supply-Chain & CI/CD Guardrails

Use this skill whenever modifying Rust crates, `Cargo.toml` / `Cargo.lock`, `deny.toml`, `.github/workflows/*.yml`, or cross-platform filesystem/test helpers in `sweeprs`.

---

## 1. `sweeprs-core` Vendor-Free Boundary (`vendor-free-core-check`)

CI enforces strict purity on `crates/sweeprs-core/src/`:

1. `crates/sweeprs-core/src/lib.rs` MUST declare `#![forbid(unsafe_code)]`.
2. `crates/sweeprs-core/Cargo.toml` MUST NOT depend on outer workspace crates (`sweeprs-rules`, `sweeprs-platform`, `sweeprs-mcp`, `sweeprs-cli`, `sweeprs-tui`, `sweeprs-gui-core`) or async runtimes (`tokio`).
3. **No forbidden vendor/UI tokens anywhere in `crates/sweeprs-core/src/`** — the CI Python scanner checks **identifiers, CamelCase sub-tokens, comments, and string literals** against:
   `wsl`, `termux`, `macos`, `mac_os`, `android`, `windows`, `vhdx`, `apt`, `pacman`, `ntfs`, `reparse`, `linux`, `homebrew`, `xcode`, `tcc`, `docker`, `podman`, `tauri`, `tray`.
   - Use neutral domain names in `sweeprs-core` (e.g., `"unix_host"`, `"sandbox_target"`, `show_status_indicator`, `minimize_to_background`), and map platform/UI-specific terms in `sweeprs-platform` or `sweeprs-gui-core`.

---

## 2. Supply-Chain & Workspace Dependency Policy (`deny.toml`)

1. **No wildcard internal dependencies:**
   - Every internal crate listed under `[workspace.dependencies]` in root `Cargo.toml` MUST include `version = "0.1.0"` alongside `path = "..."`.
   - Every member crate `Cargo.toml` MUST reference internal crates via `{ workspace = true }`, never bare `{ path = "../..." }`. Otherwise `cargo-deny` fails with `error[wildcard]`.
2. **Sync-first only:** `tokio` is explicitly denied in `deny.toml`. Never introduce async runtimes.
3. **Advisories & yanked crates:** When `cargo-deny` flags an advisory or `warning[yanked]` in `Cargo.lock`, run a targeted `cargo update -p <crate>` and re-verify `cargo test --workspace --locked`.

---

## 3. Cross-OS Path & Test Determinism (`linux`, `macos`, `windows-msvc`)

Avoid the four most common cross-OS test failures:

1. **Windows `\\?\` verbatim prefix vs macOS `/var` symlink:**
   - On macOS, `/var` is a symlink to `/private/var`, so test temp-dir helpers should call `std::fs::canonicalize(&dir).unwrap_or(dir)`.
   - On Windows, `fs::canonicalize` returns `\\?\C:\...`, whereas `canonicalize_scoped_dir` strips `r"\\?\"`. Strip `r"\\?\"` under `#[cfg(windows)]` in test temp-dir helpers too, and do not re-call `fs::canonicalize` in assertions on already-normalized test paths.
2. **Placeholder replacement ordering (Windows):**
   - Longer/braced tokens (`${HOME}`, `${TEMP}`, `${LOCALAPPDATA}`, `${APPDATA}`, `${USERPROFILE}`) MUST be replaced **before** `{HOME}`, `{TEMP}`, etc. Otherwise `{HOME}` partially matches `${HOME}` and leaves a stray `$` prefix (`$C:\...`).
3. **POSIX `/...` paths on Windows:**
   - On Windows, `std::path::Path::new("/foo").is_absolute()` is `false` (no drive letter).
   - `sweeprs-core` `is_absolute_path` must recognize POSIX root `/` alongside drive/UNC prefixes so guest/container `TargetProfile` validation works uniformly from any host.
   - Unit tests that construct synthetic Unix host paths (`/mnt/c/...`, `path:/`) and invoke host `std::fs` or `resolve_analyze_root` should guard those Unix-only blocks with `#[cfg(unix)]` (and pair `path:/` with `#[cfg(windows)]` `path:C:\`).
4. **E2E environment isolation & path separators:**
   - CLI/MCP E2E tests MUST override `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, and `TMP` in addition to `HOME` and `XDG_*`, so Windows test runs never pick up the developer's real `%APPDATA%\sweeprs\policy.toml`.
   - Never compare raw `PathBuf::from(r"C:\a\b\c")` with `.join(...)` on Linux; build paths with `.join(...)` or normalize `\` to `/`.

---

## 4. CI/CD Conventions & Runner Quota Discipline

1. **Keep GitHub Actions on Node 24-native versions:**
   - Use `actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, and `softprops/action-gh-release@v3` (avoid `@v4`/`@v5`/`@v2` `node20` actions that emit deprecation annotations).
   - Declare workflow-level `permissions: { contents: read }` and `concurrency: { group: ..., cancel-in-progress: true }`.
2. **Protect runner minutes (`ci.yml`):**
   - Automatic `push` runs on `main` only run fast Ubuntu checks (and ignore `**.md` and `docs/**`).
   - Expensive jobs (`macos-latest`, `windows-latest`, `musl` binary build, and 4x `container-conformance`) run only on `pull_request` and `workflow_dispatch`.
3. **Rule schema & `CATALOG.md` sync:**
   - Any change to `rules/**/*.toml` or `schemas/rule.schema.json` must keep `CATALOG.md` in sync (`cargo run -q --locked -p sweeprs-cli -- rules catalog --format markdown | diff -u CATALOG.md -`).
4. **Local verification checklist before pushing CI/workflow changes:**
   - Linux: `cargo clippy --workspace --all-targets --offline -- -D warnings && cargo test --workspace --offline -q`
   - Windows (via PowerShell when accessible): `$env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\sweeprs-target-win"; cargo test --workspace --offline`
   - After pushing workflow changes, inspect `gh run watch <run-id> --exit-status` to confirm all jobs pass with zero deprecation annotations.
