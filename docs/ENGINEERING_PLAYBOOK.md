# Engineering Playbook: Mental Models, Codebase Stewardship & Agentic Collaboration

This document captures the engineering standards, mental models, and operational blindspots that distinguish durable systems software from code that merely compiles. It serves both as a guide for engineers using AI agent harnesses and as a comprehensive checklist for maintaining `sweeprs`.

---

## 1. The Engineer's Mental Model When Working with AI Agent Harnesses

An AI/LLM coding harness is a high-throughput **synthesizer and executor**, not an autonomous steward of long-term architecture. Without deliberate framing by the engineer, LLM assistants exhibit predictable structural biases:

| LLM Tendency | Why It Happens | Engineer's Countermeasure |
|---|---|---|
| **Literal Mirroring** | Models map explicit prompt keywords 1:1 into struct fields, enum variants, and `if/else` branches instead of distilling domain boundaries. | Separate **what must happen** (outcome/boundary) from **where it belongs** (core vs. adapter vs. rule). Enforce zero-leak rules like those in [AGENTS.md](../AGENTS.md). |
| **Checkbox Engineering** | Agents optimize for looking "done" across a prompt's bullet list, leading to broad surface area with uneven depth. | Demand **end-to-end vertical slices** with real invariants before expanding breadth. |
| **Local Optimization & Bloat** | Generating new helpers or duplicating checks is cheaper in one turn than refactoring existing shared abstractions. | Enforce **Single Source of Truth**, file-size/cohesion reviews, and periodic simplification passes. |
| **Verification Illusion** | Syntax plausibility feels like correctness when no compiler or runtime harness is executed. | Treat unexecuted code as **unverified draft**. Require executable feedback loops (tests, linters, container runs). |
| **Context Amnesia** | Rationale discussed in chat evaporates when sessions compact or change hands. | Persist *why* decisions were made inside `AGENTS.md`, `ARCHITECTURE.md`, ADRs, and concise `why` comments. |

### Core Rule of Collaboration
> **Code is a medium of communication between engineers (human and AI).** Compiling into a binary is the *minimum* bar—never the finish line. A maintainable codebase must remain legible, modular, and honest about its boundaries months after the original prompt is forgotten.

### Cognitive Ergonomics: Human Metacognition vs. Machine Reliability
Effective human–AI engineering rests on respecting the asymmetric strengths and limits of biological cognition versus statistical/deterministic computation:

- **Human Cognition (High Intuition, High Layer-Switching Cost):**
  - The human brain excels at **systemic intuition**—sensing architectural *code smells*, weighing socio-technical risks, judging real-world operational consequences, and knowing *what should not be built*.
  - However, human working memory is sharply bounded; rapidly switching across mental layers (from product intent and threat boundaries down to OS syscalls, serialization formats, and parser edge cases) imposes heavy cognitive fatigue and demands sharp **metacognition** and situational awareness.
- **Machine / AI Harness (Relentless Breadth, Zero Intuition):**
  - Computing harnesses excel at tireless mechanical consistency, traversing dozens of files across layers without fatigue, and holding explicit rule sets uniformly.
  - Yet LLMs possess **no embodied intuition or real-world stakes**—left unguided by human metacognition, they can produce statistically plausible, neatly formatted workarounds that optimize the wrong abstraction.
- **Modular Architecture as a Cognitive Prosthetic:**
  - Clean separation (`Core` vs. `Adapters` vs. `Rules` vs. `Interfaces`) reduces **mental context-switching** for human maintainers (allowing you to reason about safety invariants without holding OS-specific quirks in working memory) while giving AI harnesses **explicit, enforceable boundaries** in place of the intuition they lack.
- **Empirical Courage (Challenge What Is Not Concrete):**
  - Never mistake fluent prose, green-looking abstractions, or plausible designs for verified engineering truth. Both human maintainers and AI assistants must cultivate the discipline to challenge and reject any claim, abstraction, or behavior that is **not backed by concrete, empirical evidence** (executed builds, test output, measured traces, or real target runs).

---

## 2. Architectural Discipline for Cross-Platform Systems

1. **Vendor-Free Core (Hexagonal / Ports & Adapters):**
   - The core domain defines *universal capabilities, invariants, and contracts* (`CleanerEngine`, `PlatformAdapter`, `RuleProvider`, `ExecutionPlan`, `SafetyPolicy`).
   - OS-specific detection, path conventions, privilege models, and edge-case workarounds belong exclusively in outer adapters.
   - **Test of purity:** Can an external team add support for an unforeseen platform (e.g., FreeBSD, Qubes OS, custom enterprise sandbox) *without editing a single line of `sweeprs-core`*?. If not, vendor concepts have leaked into the core.
2. **Containment of Workarounds:**
   - Systems programming inevitably requires workarounds for OS quirks (reparse points, cross-device `EXDEV` moves, sandbox path restrictions).
   - Never spread a workaround across call sites. Isolate it behind a narrow wrapper with an explicit invariant comment explaining **why** it exists and **what assumption** it depends on.
3. **Symmetric Invariants:**
   - Any constraint applied during planning/analysis (`scan`) must hold identically during execution (`apply`). Asymmetric filtering in destructive tools is a critical correctness bug, not a minor feature gap.

---

## 3. Comprehensive Codebase Concerns (Including Common Blindspots)

Beyond clean syntax and architecture, experienced software engineers systematically evaluate the following dimensions—many of which are easily overlooked during initial ideation:

### 3.1 Executable Verification & Test Harnesses
- **Compiler & Static Gates:** `cargo check`, `cargo clippy -D warnings`, `cargo fmt --check`, MSRV checks.
- **Test Pyramid for Systems Code:**
  - *Unit tests* with mock adapters for deterministic core policy/digest logic.
  - *Property-based testing* (e.g., path normalization, glob matching, canonical digest invariants across arbitrary inputs).
  - *Fuzzing* on untrusted inputs (TOML rule parser, JSON-RPC MCP envelopes, path template expansion).
  - *Container/VM conformance tests* against real Linux flavours (`debian:bookworm-slim`, `alpine:latest`, `fedora:latest`, `archlinux:latest` via `.github/workflows/ci.yml` `container-conformance` against `/tmp/sweeprs-fixture`), plus pending live Windows, macOS, and Android/Termux target runs.
- **Mutation Testing / Fault Injection:** Deliberately inject permission errors, disk-full (`ENOSPC`), missing files, and symlink swaps to verify failure behavior.

### 3.2 Concurrency, Atomicity, Idempotency & TOCTOU
- **TOCTOU (Time-of-Check to Time-of-Use):** In filesystem cleaners, a path validated during `scan` can be swapped for a symlink or junction before `apply`. Mitigate with `O_NOFOLLOW` / `openat(2)` / `fstatat(..., AT_SYMLINK_NOFOLLOW)` / `unlinkat(2)` directory-fd traversal and `st_dev` mount-boundary verification (`crates/sweeprs-platform/src/unix_fs.rs`), re-validation immediately prior to mutation, and atomic `rename` semantics.
- **Partial Failure & Crash Consistency:** What happens if the process is killed (`SIGKILL` / power loss) halfway through moving a directory across filesystems (`copy` + `delete`) or writing a quarantine manifest? Write manifests atomically (write temp file -> `sync_all` -> atomic rename) and ensure operations are safely **idempotent** or recoverable.
- **Locking & Concurrent Runs:** Prevent two `sweeprs` instances (or an agent + human running simultaneously) from corrupting the same quarantine index using `PlatformAdapter::acquire_lock` on `.sweeprs.lock` (non-blocking `flock(LOCK_EX | LOCK_NB)` on Unix, exclusive `create_new(true)` on Windows).

### 3.3 Error Taxonomy & Recoverability
- Distinguish clearly between:
  - **User/Agent Input Errors** (bad digest, unknown rule ID) -> actionable message, zero side effects.
  - **Policy/Boundary Blocks** (exceeds `RiskTier`, protected path) -> explicit policy reason so agents stop rather than retry blindly.
  - **Transient Environmental Errors** (`EAGAIN`, locked file on Windows) -> structured retryability hint.
  - **Fatal Invariant Violations** (corrupt quarantine manifest) -> fail closed immediately.
- Never swallow errors silently (`let _ = ...`) on state-mutating or security-critical paths.

### 3.4 Observability, Auditability & Forensics
- **Structured Event Streams:** Emit machine-parseable events (`EngineEvent`) with timestamps, correlation IDs (`plan_id`, `plan_digest`), and counts so post-incident debugging can reconstruct *exactly* what happened.
- **Privacy & Secret Redaction:** Paths and environment variables can leak usernames, tokens, or project names; sanitize telemetry when generating bug reports or sharing logs.
- **Audit Trail Durability:** Keep an append-only or structured audit record for mutations so operators can answer *"what deleted this file and under which rule/digest?"*.

### 3.5 State Lifecycle, Resource Budgets & Backpressure
- **Bounded Resources:** Directory traversal on huge trees (`node_modules`, `target`, `/var`) can exhaust memory, file descriptors, or time. Enforce depth limits, visited-inode cycle detection, and streaming/bounded buffers.
- **Quarantine Garbage Collection & Headroom:** Staging deleted files without **capacity limits (`new_with_budget`), disk-headroom checks (`SafetyPolicy.min_free_headroom_bytes`, 64 MiB default via `statvfs(2)`), or TTL expiration (`prune_expired`)** turns a cleaner into a disk-space leak.
- **Cross-Device Fallback Safety:** Before copying across filesystems into quarantine, verify target partition free space so a cleanup does not fill `/` or `$HOME`.

### 3.6 API Evolution, Schema Versioning & Backward Compatibility
- **SemVer Discipline:** Separate internal unstable helpers from public SDK traits/DTOs.
- **Wire & Manifest Versioning:**
  - Rule packs (`PackMetadata.schema_version`), `ExecutionPlan`, `ExecutionReport`, and `QuarantineEntry` (`CURRENT_SCHEMA_VERSION = 1`), and MCP tool schemas all evolve over time. Include explicit `schema_version` fields and forward/backward compatibility rules.
  - Remember that `plan_digest` stability depends on canonical serialization—changing struct fields or serialization order breaks in-flight plans unless handled deliberately.

### 3.7 Complexity Budget, YAGNI & Deletion Discipline
- **Code is Liability:** Every line of code requires reading, testing, securing, and updating.
- **Avoid Premature Abstractions:** Do not build generic plugin loaders, RPC layers, or UI frameworks until concrete callers prove the shape of the interface (for example, `sweeprs-tui` uses a zero-dependency pure-Rust VT100 `AnsiRenderer` and `PlainTextRenderer` rather than pulling in a heavy terminal widget ecosystem).
- **Refuse Dead Code:** Remove unused parameters, stale docs, and speculative scaffolding promptly.

### 3.8 Supply-Chain Hygiene & Security Posture
- **Dependency Minimalism:** Every third-party crate expands compile times, binary size, and supply-chain attack surface. Enforce [deny.toml](../deny.toml) (`cargo-deny` v2 license allowlist, advisory checks, `tokio` ban) alongside `cargo check --workspace --locked` in CI (`supply-chain`).
- **`unsafe` Discipline:** Keep `#![forbid(unsafe_code)]` in `sweeprs-core`; isolate unavoidable OS FFI `unsafe` strictly inside audited platform primitives (`crates/sweeprs-platform/src/unix_fs.rs`) with `// SAFETY:` proofs.
- **Prompt Injection & Bridge Guardrails:** Treat rule descriptions, file names, and environment values returned to MCP clients as **untrusted data**—never construct shell commands from them and enforce policy server-side. External capability probes such as `AdbBridge` / `AndroidTransport` (`TermuxLocal`, `AdbHostBridge`, advisory `ShizukuBridge` in `crates/sweeprs-platform/src/android.rs`) permit only strictly allowlisted read-only commands (`getprop`, `pm path`) with validated arguments.

### 3.9 Operability, Packaging & Distribution
- **Cross-Compilation & Binary Footprint:** Account for static `musl` builds (Alpine), `glibc` compatibility baselines, macOS code-signing/notarization, Windows MSVC/manifest elevation, and Termux/Android Bionic targets.
- **Predictable CLI Ergonomics:** Standardized exit codes (success, policy block, validation failure, runtime error), deterministic `--output json|jsonl`, and `XDG` / Windows known-folder config precedence.
- **Upgrade & Rollback:** Document how users migrate rule catalogs or quarantine layouts across versions.

### 3.10 Decision Records (ADRs) & Knowledge Continuity
- Record significant trade-offs in Architecture Decision Records under `docs/adr/` so future maintainers do not accidentally undo hard-won invariants:
  - [ADR 0001: Vendor-Free Core Domain and Sync-First SDK](adr/0001-vendor-free-core-and-sync-first-sdk.md)
  - [ADR 0002: Two-Phase Digest Binding and Quarantine-by-Default Lifecycle](adr/0002-two-phase-digest-and-quarantine-by-default.md)
  - [ADR 0003: Symmetric Scan/Apply Filtering and Kernel-Level Symlink Safety](adr/0003-symmetric-filtering-and-kernel-nofollow.md)

---

## 4. Practical Review Checklist for Every Milestone

- [ ] **Purity:** Does `sweeprs-core` remain free of vendor/OS names and external UI/runtime assumptions?
- [ ] **Symmetry:** Are scan filters (`exclude_globs`, `min_age_hours`, boundaries) enforced identically during `apply`?
- [ ] **Atomicity & Safety:** Are symlink/junction/TOCTOU checks and cross-device quarantine edge cases covered?
- [ ] **Verification:** Were tests, linters, and realistic sandbox runs actually executed on target platforms?
- [ ] **Clarity:** Can another engineer understand the module boundaries and *why* each non-obvious decision exists?
