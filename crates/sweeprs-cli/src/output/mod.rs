//! CLI output formatters (`human`, `json`, `jsonl`) and streaming [`EventSink`].
//!
//! Domain renderers live in focused submodules (`profile`, `targets`, `rules`,
//! `plan`, `quarantine`, `analyze`); this module owns the shared
//! [`OutputFormat`]/[`CatalogFormat`] enums, the [`CliEventSink`], and re-exports.

pub mod analyze;
pub mod plan;
pub mod profile;
pub mod quarantine;
pub mod rules;
pub mod targets;

use std::io::{self, Write};

use clap::ValueEnum;
use serde::Serialize;
use sweeprs_core::{
    AnalyzeReport, EngineEvent, EventSink, ExecutionPlan, ExecutionReport, QuarantineEntry,
    RuleDefinition, TargetProfile,
};
use sweeprs_platform::{
    DuplicateReport, PlatformWarning, SystemInspectionSnapshot, VirtualTarget, WarningSeverity,
};
use sweeprs_rules::{
    build_catalog, render_catalog_markdown, RulePack, RuleValidator, ValidationIssue,
    ValidationSeverity,
};

/// Global `--output` serialization mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
    Jsonl,
}

/// Output format for `sweeprs rules catalog`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum CatalogFormat {
    Markdown,
    Json,
}

/// [`EventSink`] implementation that streams [`EngineEvent`] updates according to [`OutputFormat`].
///
/// - `Human`: prints concise progress lines to `stderr` so `stdout` carries the final formatted view.
/// - `Json`: suppresses incremental output so `stdout` stays a single valid JSON document.
/// - `Jsonl`: streams one compact JSON [`EngineEvent`] line per event to `stdout`.
#[derive(Debug, Clone, Copy)]
pub struct CliEventSink {
    format: OutputFormat,
}

impl CliEventSink {
    pub fn new(format: OutputFormat) -> Self {
        Self { format }
    }
}

impl EventSink for CliEventSink {
    fn emit(&self, event: EngineEvent) {
        match self.format {
            OutputFormat::Human => {
                let mut err = io::stderr().lock();
                match &event {
                    EngineEvent::ScanStarted { request, profile } => {
                        let _ = writeln!(
                            err,
                            "[scan] started on {} ({}) max_risk={}",
                            profile.target_id, profile.boundary, request.max_risk_tier
                        );
                    }
                    EngineEvent::RuleEvaluated {
                        rule_id,
                        matched_candidates,
                    } if *matched_candidates > 0 => {
                        let _ =
                            writeln!(err, "[rule] {rule_id}: {matched_candidates} candidate(s)");
                    }
                    EngineEvent::RuleEvaluated { .. } => {}
                    EngineEvent::RuleSkipped { rule_id, reason } => {
                        let _ = writeln!(err, "[skip] {rule_id}: {reason}");
                    }
                    EngineEvent::CandidateDiscovered { candidate } => {
                        let adv = if candidate.advisory_only {
                            " [advisory_only]"
                        } else {
                            ""
                        };
                        let _ = writeln!(
                            err,
                            "[found] {} [{}]{} {} ({})",
                            candidate.id,
                            candidate.risk_tier,
                            adv,
                            candidate.path.display(),
                            format_bytes(candidate.estimated_bytes)
                        );
                    }
                    EngineEvent::PlanCreated {
                        plan_id,
                        plan_digest,
                        candidate_count,
                        total_estimated_bytes,
                    } => {
                        let _ = writeln!(
                            err,
                            "[plan] {plan_id} digest={plan_digest} candidates={candidate_count} total={}",
                            format_bytes(*total_estimated_bytes)
                        );
                    }
                    EngineEvent::ApplyStarted {
                        plan_id,
                        mode,
                        candidate_count,
                        ..
                    } => {
                        let _ = writeln!(
                            err,
                            "[apply] {plan_id} mode={mode} candidates={candidate_count}"
                        );
                    }
                    EngineEvent::CandidateProcessed { outcome } => {
                        let _ = writeln!(
                            err,
                            "[outcome] {} {} {} reclaimed={}",
                            outcome.candidate_id,
                            outcome.status,
                            outcome.path.display(),
                            format_bytes(outcome.bytes_reclaimed)
                        );
                    }
                    EngineEvent::ApplyCompleted { report } => {
                        let _ = writeln!(
                            err,
                            "[done] {} reclaimed={} blocked={} failed={}",
                            report.plan_id,
                            format_bytes(report.total_reclaimed_bytes),
                            report.blocked_count,
                            report.failed_count
                        );
                    }
                    EngineEvent::QuarantineRestored {
                        entry_id,
                        restored_path,
                    } => {
                        let _ =
                            writeln!(err, "[restore] {entry_id} -> {}", restored_path.display());
                    }
                    EngineEvent::QuarantinePurged {
                        entry_id,
                        bytes_purged,
                    } => {
                        let _ =
                            writeln!(err, "[purge] {entry_id} ({})", format_bytes(*bytes_purged));
                    }
                    EngineEvent::DiskAnalysisCompleted {
                        root,
                        total_bytes,
                        total_files,
                        entry_count,
                    } => {
                        let _ = writeln!(
                            err,
                            "[analyze] {} total={} files={total_files} entries={entry_count}",
                            root.display(),
                            format_bytes(*total_bytes)
                        );
                    }
                }
            }
            OutputFormat::Json => {}
            OutputFormat::Jsonl => {
                if let Ok(line) = serde_json::to_string(&event) {
                    let mut out = io::stdout().lock();
                    let _ = writeln!(out, "{line}");
                    let _ = out.flush();
                }
            }
        }
    }
}

pub use sweeprs_core::format_bytes;

pub(crate) fn to_io_err(err: serde_json::Error) -> io::Error {
    io::Error::other(err)
}

pub use analyze::{print_analyze_report, print_duplicates_report, print_startup_snapshot};
pub use plan::{print_plan, print_report};
pub use profile::print_profile;
pub use quarantine::{
    print_quarantine_list, print_quarantine_prune, print_quarantine_purge, print_quarantine_restore,
};
pub use rules::{print_rules_catalog, print_rules_list, print_validation_issues};
pub use targets::print_targets_list;

#[cfg(test)]
mod tests;
