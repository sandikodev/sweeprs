# ADR 0005: Shizuku Transport Stays Advisory-Only (`AndroidTransport::ShizukuBridge`)

- **Status:** Accepted (deferral with explicit revisit criteria)
- **Date:** 2026-12-14

## Context

`crates/sweeprs-platform/src/android.rs` models three Android transports:
`TermuxLocal` (in-sandbox), `AdbHostBridge { serial }` (host-side ADB), and
`ShizukuBridge`. The first two execute only strictly allowlisted read-only
probes (`getprop <key>`, `pm path <package>`) through a `CommandRunner`
abstraction, with shell-interpolation-free discrete arguments.

Shizuku is a privileged binder service (`app_process` user-service over
Binder IPC) that can grant apps shell-uid capabilities without root. Using it
from `sweeprs` would require a dedicated binder IPC adapter — Android
framework stubs, parcel marshalling, and a privileged helper process — none
of which exists in the crate today. The transport variant therefore returns
`PlatformError::Unsupported` on any probe attempt and reports
`reachable: false` with an advisory note from `probe_capability`.

## Decision

1. **Keep `ShizukuBridge` advisory-only.** It names a capability posture for
   reporting/profile purposes; it must never execute raw shell strings,
   never fall back to `su`, and never silently degrade into ADB or Termux
   execution.
2. **No binder IPC in the sync-first core adapters.** A Shizuku adapter would
   add Android-framework-specific FFI/IPC surface area that cannot be
   exercised in this workspace's Linux/Windows/macOS CI and has no physical
   device in the development environment to verify against. Shipping it
   unverified would violate the project's evidence discipline
   (cf. `verification_notes` honesty in `rules/**/*.toml`).
3. **Revisit criteria (all required):**
   - a physical Android device (or emulator image pinned in CI) with Shizuku
     installed and user-consented activation;
   - a binder IPC design reviewed as its own ADR amendment, including
     parcel-size limits, death-recipient handling, and permission re-checks
     per probe (consent can be revoked between calls);
   - the same read-only allowlist (`getprop`, `pm path`) enforced at the IPC
     boundary, with `cargo-deny`-clean dependencies;
   - live probe evidence recorded the same way rule packs record
     `verification_notes`.

## Consequences

- **Positive:** Android support today is honest — Termux sandbox and ADB host
  bridge probes work within their allowlists, and Shizuku users get a clear
  `reachable: false` advisory instead of a silent capability claim.
- **Trade-off:** features that would need Shizuku-level privileges (e.g.
  inspecting other apps' private caches without root) remain unavailable;
  such targets stay out of the Android rule pack's mutation scope.
- **Verification:** `crates/sweeprs-platform/src/android.rs` unit tests cover
  allowlist rejection of arbitrary shells/injection, mock-runner ADB probes,
  Termux sandbox detection, and the Shizuku advisory report
  (`AdbBridge::new(MockRunner::default(), AndroidTransport::ShizukuBridge)`).

## Verification

- `cargo test -p sweeprs-platform android` passes on Linux and Windows.
- No physical Android device is attached to the development host
  (`adb` not installed in WSL PATH, 2026-12-14), so no live-device claim is
  made anywhere in rules or docs.
