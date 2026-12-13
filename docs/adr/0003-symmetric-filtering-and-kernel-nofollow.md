# ADR 0003: Symmetric Scan/Apply Filtering and Kernel-Level Symlink Safety

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Two high-severity failure modes in filesystem cleaners are:
1. **Asymmetric Filtering:** Evaluating `exclude_globs`, `min_age_hours`, or `include_hidden` during `scan`, then unlinking or moving the entire root directory during `apply`.
2. **TOCTOU Symlink / Mount Races:** Validating a path string via `lstat` during `scan` or pre-flight, only for an attacker or background process to swap a directory component for a symlink or junction before `apply` mutates it.

## Decision

1. **Symmetric `CleanupFilter`:**
   - Every `CleanupCandidate` carries `filter: CleanupFilter { exclude_globs, min_age_hours, include_hidden }`.
   - `DefaultCleanerEngine` passes `&candidate.filter` identically to `PlatformAdapter::measure_path` during `scan` and to `PlatformAdapter::quarantine_path` / `PlatformAdapter::delete_path` during `apply`.
   - `HostPlatformAdapter` (`crates/sweeprs-platform/src/lib.rs`) uses one shared `collect_matching_entries` traversal for measurement, quarantine staging, and permanent deletion so excluded lockfiles, dotfiles, and under-age files are preserved symmetrically.
2. **Kernel-Level `O_NOFOLLOW` / `openat` Traversal (Unix):**
   - `crates/sweeprs-platform/src/unix_fs.rs` avoids path-string-only recursive deletes in favor of descriptor-relative primitives (`open_dir_nofollow`, `open_child_dir_nofollow`, `fstatat(..., AT_SYMLINK_NOFOLLOW)`, `unlinkat(2)`), enforcing `O_NOFOLLOW` and `st_dev` mount-boundary equality at every directory step.
3. **Reparse-Point & Link Guards (Cross-Platform):**
   - `SafetyPolicy::allow_symlinks` defaults to `false`, `RuleValidator` rejects non-advisory rules lacking `exclude_globs`, and `crates/sweeprs-platform/src/windows_native.rs` rejects `FILE_ATTRIBUTE_REPARSE_POINT` / junction entries during resolution, authorization, and mutation.

## Consequences

- **Positive:** Eliminates silent deletion of excluded or newly created files in shared cache directories, and blocks symlink swaps and unintended cross-mount traversals at the kernel syscall boundary.
- **Trade-off:** `crates/sweeprs-platform/src/unix_fs.rs` contains narrowly audited `unsafe` `libc` FFI calls with explicit `// SAFETY:` invariants while keeping `crates/sweeprs-core` `#![forbid(unsafe_code)]`.

## Verification

- `crates/sweeprs-platform` tests verify symmetric `exclude_globs` and `min_age_hours` across `measure_path`, `quarantine_path`, and `delete_path`, `ELOOP` rejection in `unix_nofollow_refuses_symlinks_with_eloop` and `unix_symlink_refused_during_measure_and_delete`, Windows reparse-point detection, and 400-iteration glob/traversal property checks.
