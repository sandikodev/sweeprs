//! Per-tool handlers for `tools/call`, extracted from the dispatcher in
//! [`super`] so each tool's argument/response logic lives in one method.

use std::path::PathBuf;

use serde::Serialize;
use serde_json::Value;
use sweeprs_core::{
    compute_plan_digest, ApplyRequest, BoundaryPosture, CleanerEngine, CleanupCandidate,
    EngineEvent, PlatformAdapter, PrivilegeLevel, QuarantineEntry, RuleDefinition, RuleProvider,
    ScanRequest,
};
use sweeprs_platform::{discover_live_targets, VirtualTarget};

use super::{filter_rules, map_core_error, McpServer, RpcFailure};
use crate::protocol::{
    ApplyCleanupArgs, CallToolResult, DiskAnalyzeArgs, ListRulesArgs, ListTargetsArgs,
    QuarantineListArgs, QuarantinePruneArgs, QuarantineRestoreArgs, ScanCleanupArgs,
    SystemProfileArgs, ToolContent,
};

impl<P: PlatformAdapter, R: RuleProvider> McpServer<P, R> {
    /// Handles the `system_profile` MCP tool.
    pub(super) fn tool_system_profile(
        &self,
        raw_args: Value,
    ) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let args: SystemProfileArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
            let profile = self.resolve_target_profile(args.target.as_deref())?;
            CallToolResult::json_ok(&profile).map_err(|e| RpcFailure::internal(e.to_string()))?
        })
    }

    /// Handles the `list_targets` MCP tool.
    pub(super) fn tool_list_targets(&self, raw_args: Value) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let _args: ListTargetsArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;

            #[derive(Serialize)]
            struct ListTargetsOutput {
                targets: Vec<VirtualTarget>,
            }

            let targets = discover_live_targets();
            CallToolResult::json_ok(&ListTargetsOutput { targets })
                .map_err(|e| RpcFailure::internal(e.to_string()))?
        })
    }

    /// Handles the `list_rules` MCP tool.
    pub(super) fn tool_list_rules(&self, raw_args: Value) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let args: ListRulesArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
            let profile = self.engine.profile().map_err(map_core_error)?;
            let all_rules = self.engine.list_rules().map_err(map_core_error)?;
            let filtered = filter_rules(&all_rules, &profile, &args);

            #[derive(Serialize)]
            struct ProfileSummary {
                target_id: String,
                family_tags: Vec<String>,
                abi: String,
                boundary: BoundaryPosture,
                privilege: PrivilegeLevel,
            }

            #[derive(Serialize)]
            struct ListRulesOutput {
                profile_summary: ProfileSummary,
                rules: Vec<RuleDefinition>,
            }

            let output = ListRulesOutput {
                profile_summary: ProfileSummary {
                    target_id: profile.target_id,
                    family_tags: profile.family_tags,
                    abi: profile.abi,
                    boundary: profile.boundary,
                    privilege: profile.privilege,
                },
                rules: filtered,
            };
            CallToolResult::json_ok(&output).map_err(|e| RpcFailure::internal(e.to_string()))?
        })
    }

    /// Handles the `scan_cleanup` MCP tool.
    pub(super) fn tool_scan_cleanup(&self, raw_args: Value) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let args: ScanCleanupArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
            let (exclude_globs, min_age_hours_floor) = match &self.host_config {
                Some(cfg) => (
                    cfg.general_exclude_globs.clone(),
                    Some(cfg.general_min_age_hours),
                ),
                None => (Vec::new(), None),
            };
            let req = ScanRequest {
                rule_ids: args.rule_ids,
                categories: args.categories,
                max_risk_tier: args.max_risk_tier,
                include_hidden: args.include_hidden,
                exclude_globs,
                min_age_hours_floor,
            };
            let plan = self.run_target_scan(args.target.as_deref(), &req)?;
            let mut result =
                CallToolResult::json_ok(&plan).map_err(|e| RpcFailure::internal(e.to_string()))?;
            let advisory: Vec<&CleanupCandidate> =
                plan.candidates.iter().filter(|c| c.advisory_only).collect();
            if !advisory.is_empty() {
                let lines: Vec<String> = advisory
                    .iter()
                    .map(|c| {
                        format!(
                            "- {} ({}, {}): {} [{} bytes] — {}",
                            c.id,
                            c.rule_id,
                            c.target_kind,
                            c.path.display(),
                            c.estimated_bytes,
                            c.reason
                        )
                    })
                    .collect();
                result.content.push(ToolContent::text(format!(
                "Advisory-only candidates ({} item(s) — manual action required; excluded from automatic mutation):\n{}",
                advisory.len(),
                lines.join("\n")
            )));
            }
            result
        })
    }

    /// Handles the `apply_cleanup` MCP tool.
    pub(super) fn tool_apply_cleanup(&self, raw_args: Value) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let args: ApplyCleanupArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;

            // Phase 2 safety invariant: enforce cryptographic plan_digest binding
            // before invoking the engine.
            if args.expected_digest != args.plan.plan_digest {
                return Err(RpcFailure::invalid_params(format!(
                    "expected_digest '{}' does not match plan.plan_digest '{}'",
                    args.expected_digest, args.plan.plan_digest
                )));
            }
            let recomputed_digest = compute_plan_digest(
                &args.plan.profile,
                args.plan.max_risk_tier,
                &args.plan.candidates,
            )
            .map_err(map_core_error)?;
            if recomputed_digest != args.expected_digest {
                return Err(RpcFailure::invalid_params(format!(
                    "plan integrity check failed: expected_digest '{}' != recomputed '{}'",
                    args.expected_digest, recomputed_digest
                )));
            }

            let request = ApplyRequest {
                plan: args.plan,
                expected_digest: args.expected_digest,
                mode: args.mode,
            };
            let report = self
                .engine
                .apply(&request, self.sink.as_ref())
                .map_err(map_core_error)?;
            CallToolResult::json_ok(&report).map_err(|e| RpcFailure::internal(e.to_string()))?
        })
    }

    /// Handles the `quarantine_list` MCP tool.
    pub(super) fn tool_quarantine_list(
        &self,
        raw_args: Value,
    ) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let args: QuarantineListArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
            let entries = self
                .engine
                .quarantine_manager()
                .list(args.rule_id.as_deref())
                .map_err(map_core_error)?;
            let total_quarantined_bytes = entries
                .iter()
                .map(|e| e.bytes)
                .fold(0u64, u64::saturating_add);

            #[derive(Serialize)]
            struct QuarantineListOutput {
                entries: Vec<QuarantineEntry>,
                total_quarantined_bytes: u64,
            }

            CallToolResult::json_ok(&QuarantineListOutput {
                entries,
                total_quarantined_bytes,
            })
            .map_err(|e| RpcFailure::internal(e.to_string()))?
        })
    }

    /// Handles the `quarantine_restore` MCP tool.
    pub(super) fn tool_quarantine_restore(
        &self,
        raw_args: Value,
    ) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let args: QuarantineRestoreArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
            let entry = self
                .engine
                .quarantine_manager()
                .restore(&args.entry_id, args.overwrite_existing)
                .map_err(map_core_error)?;

            self.sink.emit(EngineEvent::QuarantineRestored {
                entry_id: entry.entry_id.clone(),
                restored_path: entry.original_path.clone(),
            });

            #[derive(Serialize)]
            struct QuarantineRestoreOutput {
                entry_id: String,
                restored_path: PathBuf,
                bytes_restored: u64,
                status: &'static str,
            }

            CallToolResult::json_ok(&QuarantineRestoreOutput {
                entry_id: entry.entry_id,
                restored_path: entry.original_path,
                bytes_restored: entry.bytes,
                status: "restored",
            })
            .map_err(|e| RpcFailure::internal(e.to_string()))?
        })
    }

    /// Handles the `quarantine_prune` MCP tool.
    pub(super) fn tool_quarantine_prune(
        &self,
        raw_args: Value,
    ) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let args: QuarantinePruneArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
            let max_age_secs = args.max_age_days.saturating_mul(86_400);
            let pruned = self
                .engine
                .quarantine_manager()
                .prune_expired(max_age_secs)
                .map_err(map_core_error)?;
            let bytes_purged = pruned
                .iter()
                .map(|e| e.bytes)
                .fold(0u64, u64::saturating_add);

            for entry in &pruned {
                self.sink.emit(EngineEvent::QuarantinePurged {
                    entry_id: entry.entry_id.clone(),
                    bytes_purged: entry.bytes,
                });
            }

            #[derive(Serialize)]
            struct QuarantinePruneOutput {
                pruned_entries: Vec<QuarantineEntry>,
                pruned_count: usize,
                bytes_purged: u64,
                max_age_days: u64,
            }

            CallToolResult::json_ok(&QuarantinePruneOutput {
                pruned_count: pruned.len(),
                pruned_entries: pruned,
                bytes_purged,
                max_age_days: args.max_age_days,
            })
            .map_err(|e| RpcFailure::internal(e.to_string()))?
        })
    }

    /// Handles the `disk_analyze` MCP tool.
    pub(super) fn tool_disk_analyze(&self, raw_args: Value) -> Result<CallToolResult, RpcFailure> {
        Ok({
            let args: DiskAnalyzeArgs = serde_json::from_value(raw_args)
                .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
            let report = self.run_target_analyze(args.target.as_deref(), &args)?;
            CallToolResult::json_ok(&report).map_err(|e| RpcFailure::internal(e.to_string()))?
        })
    }
}
