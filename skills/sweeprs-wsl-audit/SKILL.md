---
name: sweeprs-wsl-audit
description: Audit and clean disk usage across Windows Native (DirectHost) and Isolated WSL (BoundaryPosture::IsolatedGuest) environments using sweeprs-mcp while strictly honoring allow_host_bridge = false, host_bridge_prefixes (/mnt/<drive>), and MaintenanceAdvisory (ext4.vhdx compaction) boundaries.
---

# `sweeprs` Windows + WSL Boundary Audit

Use this skill when operating inside a WSL guest (`target_id: "windows_wsl"`, `boundary: "isolated_guest"`) or auditing Windows host + WSL disk consumption (`target_id: "windows_native"`, `target_kind: "maintenance_advisory"`).

## Isolation Boundary Contract

WSL separates the Linux guest filesystem (`ext4.vhdx`) from the Windows NTFS host (`C:\`, mounted inside WSL at `/mnt/c`). Crossing this boundary carelessly causes severe performance degradation, permission corruption, or unintended data loss on the host.

1. **Inside `isolated_guest` (`target_id: "windows_wsl"`):**
   - You own ONLY the Linux guest rootfs (`${HOME}`, `/tmp`, distro package caches, guest container layers).
   - **DO NOT** scan, quarantine, or delete paths under `attributes["host_bridge_prefixes"]` (`/mnt/<drive>`, `/mnt/wsl`, `/mnt/wslg`), `\\wsl.localhost\...`, or Windows `.vhdx` files. `SafetyPolicy::default_for` sets `allow_host_bridge = false` and `PlatformAdapter::authorize_path` enforces this boundary.
   - Only execute rules with `sandbox_compatible: true`.
2. **On `windows_native` (`boundary: "direct_host"`):**
   - You own native Windows user/system caches (`%LOCALAPPDATA%`, `%TEMP%`, NuGet/crash dump caches).
   - **DO NOT** mutate files inside `\\wsl.localhost\<distro>\...` directly from Windows tools; doing so bypasses Linux inode/permission semantics and risks corrupting the guest rootfs.
   - **DO NOT** run live `ext4.vhdx` compaction while a WSL distribution is running. All `maintenance_advisory` (including legacy `vhd_maintenance`) rules MUST remain `advisory_only: true`.

---

## Step-by-Step WSL Audit Procedure

### Step 1: Verify `TargetProfile`, `BoundaryPosture`, and `SafetyPolicy`

1. Call `system_profile` (or read `sweeprs://profile`) and read `sweeprs://policy/effective`.
2. Confirm which side of the boundary this `sweeprs-mcp` instance runs on:
   - **Guest side:** `target_id == "windows_wsl"`, `boundary == "isolated_guest"`, `attributes["wsl_distro_name"]` populated (e.g., `"Ubuntu-24.04"`), `attributes["host_bridge_prefixes"]` covering `/mnt/<drive>`.
   - **Host side:** `target_id == "windows_native"`, `boundary == "direct_host"`.
3. Confirm `allow_host_bridge == false` in `sweeprs://policy/effective` and state the active `boundary` and `wsl_distro_name` explicitly to the user before scanning.

### Step 2: Inspect Boundary-Compatible Rules

1. Call `list_rules` with `compatible_with_current_profile: true` and `include_advisory: true`.
2. Separate the rules into two buckets:
   - **In-boundary executable rules:** `advisory_only: false` (and `sandbox_compatible: true` when inside `isolated_guest`).
   - **Cross-boundary / `advisory_only` rules:** especially `target_kind: "maintenance_advisory"` (`windows.wsl.vhd-compact`) or host-side WSL cleanup steps.

### Step 3: Run `AnalyzeOnly` Scan Within Boundary

1. Call `scan_cleanup` (`max_risk_tier: "safe"` by default; escalate only if requested).
2. Inspect the returned `ExecutionPlan`:
   - `scan_cleanup` emits matching `advisory_only: true` candidates in `plan.candidates` for visibility (for example, `maintenance_advisory` entries on `windows_native` or if `allow_host_bridge` is enabled), while keeping them blocked from mutation in `apply_cleanup`.
   - Verify every actionable candidate `path` (`advisory_only == false`) lies strictly inside the authorized boundary:
     - Inside `isolated_guest`: reject/report if any actionable path falls under `/mnt/`.
     - On `windows_native`: reject/report if any actionable path targets `\\wsl.localhost\` or `\\wsl$\`.
   - Review `skipped_rules` — `SafetyPolicy::default_for(&profile)` and `PlatformAdapter::authorize_path` automatically skip or block cross-boundary rules (`allow_host_bridge = false`); do NOT attempt to work around those skips with shell commands.

### Step 4: Present Boundary-Separated Report & Confirm

Present two clear sections to the user:

1. **In-Boundary Reclaimable Candidates (`advisory_only == false`):**
   - Group by `target_kind` (`package_cache`, `build_artifact`, `cache`, `temp`, `container_artifact`) and `risk_tier`.
   - Show `total_estimated_bytes`, `plan_id`, `plan_digest`, and active `filter` (`min_age_hours`, `exclude_globs`).
   - Note that deleting files inside `isolated_guest` frees space *inside the virtual ext4 filesystem*, which does **not** automatically shrink `ext4.vhdx` on the Windows NTFS host.
2. **Host-Side / `MaintenanceAdvisory` Actions (`advisory_only == true` — never auto-executed):**
   - Explain clearly that shrinking `ext4.vhdx` requires running on the **Windows host** after shutting down WSL (`wsl --shutdown`), e.g.:
     - Confirming WSL instances are stopped (`wsl --list --running`).
     - Running Windows-native compaction (`Optimize-VHD -Path <path-to-ext4.vhdx> -Mode Full` on Hyper-V-enabled editions, or `diskpart` `compact vdisk`, or WSL sparse VHD settings).
   - Never run `wsl --shutdown` from inside an agent session hosted in WSL, as it terminates the active environment and unsaved processes.

### Step 5: Apply Approved In-Boundary Cleanup (`Quarantine` Mode)

1. After user confirmation (mandatory if `risk_tier > safe`, `total_estimated_bytes > 1 GiB`, or `reversible == false`), call `apply_cleanup` with:
   - `plan`: unmodified `ExecutionPlan`
   - `expected_digest`: `plan.plan_digest`
   - `mode`: `"quarantine"`
2. Confirm no unexpected `blocked_by_policy` boundary violations occurred in `ExecutionReport` (advisory candidates will report `blocked_by_policy` as expected).
3. Provide `quarantine_entry_id` values and `quarantine_restore` instructions so the user can recover any quarantined guest artifacts (and optionally prune aged entries later via `quarantine prune`) before performing Windows host VHD compaction.
