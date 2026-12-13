# ADR 0001: Vendor-Free Core Domain and Sync-First SDK

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

System cleanup tools frequently embed OS-specific paths, shell invocations, UI callbacks, and heavy async runtimes directly inside business logic. That coupling makes cross-platform testing brittle, obscures policy enforcement, inflates static binary footprints, and forces every new target environment to modify core engine code.

## Decision

1. **Vendor-Free Core (`crates/sweeprs-core`):**
   - `sweeprs-core` declares `#![forbid(unsafe_code)]`, has zero dependencies on sibling `sweeprs-*` crates (`sweeprs-rules`, `sweeprs-platform`, `sweeprs-mcp`, `sweeprs-cli`, `sweeprs-tui`), and contains zero OS, distro, or vendor identifiers.
   - Runtime environments are represented strictly through vendor-neutral domain types: `TargetProfile` (`target_id`, `family_tags`, `abi`, `is_immutable`, `privilege: PrivilegeLevel`, `boundary: BoundaryPosture`, `confined_roots`, `denied_prefixes`, `attributes`) and trait ports (`PlatformAdapter`, `RuleProvider`, `CleanerEngine`, `EventSink`).
2. **Edge Isolation (`crates/sweeprs-platform`):**
   - OS detection, path template resolution, `authorize_path` boundary checks, Unix `libc` filesystem primitives, Windows NTFS reparse guards, macOS TCC/SIP prefixes, WSL `IsolatedGuest` bridge isolation, and Android Termux/ADB/Shizuku capability probes (`AdbBridge`, `AndroidTransport`) reside solely in `sweeprs-platform`.
3. **Sync-First Dependency Graph:**
   - All workspace crates execute synchronously over `std::fs` and explicit trait ports without an async runtime (`tokio` is explicitly banned). Progress and diagnostics flow synchronously through `EventSink` (`EngineEvent`).

## Consequences

- **Positive:** New platforms or sandboxes can be added behind `PlatformAdapter` without editing `sweeprs-core`; static `x86_64-unknown-linux-musl` builds stay lean; policy and digest invariants remain deterministic and unit-testable with mock adapters.
- **Trade-off:** Callers cannot cancel long-running directory walks via async futures; traversal safety and responsiveness rely on bounded engine/platform operations and incremental `EngineEvent` emission.

## Verification

- `.github/workflows/ci.yml` (`vendor-free-core-check`) statically verifies `#![forbid(unsafe_code)]`, zero forbidden dependencies (`sweeprs-*`, `tokio`), and zero vendor tokens or sub-identifiers in `crates/sweeprs-core/src/`.
- `deny.toml` and the `supply-chain` CI job enforce the workspace-wide `tokio` ban and dependency license/advisory policy.
