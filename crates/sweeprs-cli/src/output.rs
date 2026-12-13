//! CLI output formatters (`human`, `json`, `jsonl`) and streaming [`EventSink`].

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

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit_idx = 0usize;
    while value >= 1024.0 && unit_idx + 1 < UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }
    if unit_idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit_idx])
    }
}

pub fn print_profile(
    profile: &TargetProfile,
    warnings: &[PlatformWarning],
    format: OutputFormat,
) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write_profile(&mut out, profile, warnings, format)?;
    out.flush()
}

pub fn write_profile<W: Write>(
    out: &mut W,
    profile: &TargetProfile,
    warnings: &[PlatformWarning],
    format: OutputFormat,
) -> io::Result<()> {
    match format {
        OutputFormat::Human => {
            writeln!(out, "Target Profile")?;
            writeln!(out, "  target_id:      {}", profile.target_id)?;
            if !profile.family_tags.is_empty() {
                writeln!(out, "  family_tags:    {}", profile.family_tags.join(", "))?;
            }
            writeln!(out, "  abi:            {}", profile.abi)?;
            writeln!(
                out,
                "  init_system:    {}",
                profile.init_system.as_deref().unwrap_or("-")
            )?;
            writeln!(out, "  immutable:      {}", profile.is_immutable)?;
            writeln!(out, "  privilege:      {}", profile.privilege)?;
            writeln!(out, "  boundary:       {}", profile.boundary)?;
            writeln!(out, "  arch:           {}", profile.arch)?;
            writeln!(out, "  home_dir:       {}", profile.home_dir.display())?;
            writeln!(out, "  temp_dir:       {}", profile.temp_dir.display())?;
            writeln!(out, "  cache_dir:      {}", profile.cache_dir.display())?;
            if !profile.confined_roots.is_empty() {
                let roots: Vec<String> = profile
                    .confined_roots
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                writeln!(out, "  confined_roots: {}", roots.join(", "))?;
            }
            if !profile.denied_prefixes.is_empty() {
                let prefixes: Vec<String> = profile
                    .denied_prefixes
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                writeln!(out, "  denied_prefix:  {}", prefixes.join(", "))?;
            }
            if !profile.attributes.is_empty() {
                writeln!(out, "  attributes:")?;
                for (key, value) in &profile.attributes {
                    writeln!(out, "    {key}: {value}")?;
                }
            }
            if !warnings.is_empty() {
                writeln!(out, "\nAdvisories:")?;
                for w in warnings {
                    let level = match w.severity {
                        WarningSeverity::Info => "info",
                        WarningSeverity::Advisory => "advisory",
                        WarningSeverity::Warning => "warning",
                    };
                    writeln!(out, "  - [{level}:{}] {}", w.code, w.message)?;
                    if let Some(guidance) = &w.guidance {
                        writeln!(out, "    guidance: {guidance}")?;
                    }
                }
            }
        }
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, profile).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            serde_json::to_writer(&mut *out, profile).map_err(to_io_err)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

pub fn print_targets_list(targets: &[VirtualTarget], format: OutputFormat) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write_targets_list(&mut out, targets, format)?;
    out.flush()
}

pub fn write_targets_list<W: Write>(
    out: &mut W,
    targets: &[VirtualTarget],
    format: OutputFormat,
) -> io::Result<()> {
    match format {
        OutputFormat::Human => {
            writeln!(out, "Discovered Targets ({}):", targets.len())?;
            for target in targets {
                let status = if target.available {
                    "available"
                } else {
                    "unavailable"
                };
                let root = target
                    .root_path
                    .as_ref()
                    .map(|p| format!(" [root={}]", p.display()))
                    .unwrap_or_default();
                writeln!(
                    out,
                    "  - {} | {} | {} | {} | {} | {}{} — {}",
                    target.id,
                    target.kind,
                    target.capability.label(),
                    target.runtime_family,
                    status,
                    target.label,
                    root,
                    target.detail
                )?;
            }
        }
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, targets).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            for target in targets {
                serde_json::to_writer(&mut *out, target).map_err(to_io_err)?;
                writeln!(out)?;
            }
        }
    }
    Ok(())
}

pub fn print_rules_list(rules: &[RuleDefinition], format: OutputFormat) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Human => {
            writeln!(out, "Loaded {} rule(s):", rules.len())?;
            for rule in rules {
                let targets = if rule.target_ids.is_empty() {
                    "*".to_string()
                } else {
                    rule.target_ids.join(",")
                };
                let adv = if rule.advisory_only {
                    " [advisory_only]"
                } else {
                    ""
                };
                writeln!(
                    out,
                    "  - {} | {} | {} | [{}]{} — {}",
                    rule.id, rule.risk_tier, rule.target_kind, targets, adv, rule.title
                )?;
            }
        }
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut out, rules).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            for rule in rules {
                serde_json::to_writer(&mut out, rule).map_err(to_io_err)?;
                writeln!(out)?;
            }
        }
    }
    out.flush()
}

pub fn print_rules_catalog(packs: &[RulePack], format: CatalogFormat) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write_rules_catalog(&mut out, packs, format)?;
    out.flush()
}

pub fn write_rules_catalog<W: Write>(
    out: &mut W,
    packs: &[RulePack],
    format: CatalogFormat,
) -> io::Result<()> {
    match format {
        CatalogFormat::Markdown => {
            let markdown = render_catalog_markdown(packs);
            out.write_all(markdown.as_bytes())?;
        }
        CatalogFormat::Json => {
            let catalog = build_catalog(packs);
            serde_json::to_writer_pretty(&mut *out, &catalog).map_err(to_io_err)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

pub fn print_validation_issues(
    issues: &[ValidationIssue],
    pack_count: usize,
    format: OutputFormat,
) -> io::Result<()> {
    let has_errors = RuleValidator::has_errors(issues);
    let error_count = issues
        .iter()
        .filter(|i| i.severity == ValidationSeverity::Error)
        .count();
    let warning_count = issues
        .iter()
        .filter(|i| i.severity == ValidationSeverity::Warning)
        .count();

    #[derive(Serialize)]
    struct ValidationSummary<'a> {
        pack_count: usize,
        valid: bool,
        error_count: usize,
        warning_count: usize,
        issues: &'a [ValidationIssue],
    }

    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Human => {
            writeln!(
                out,
                "Validated {pack_count} rule pack(s): {error_count} error(s), {warning_count} warning(s)"
            )?;
            for issue in issues {
                let sev = match issue.severity {
                    ValidationSeverity::Error => "ERROR",
                    ValidationSeverity::Warning => "WARN",
                };
                let target = match &issue.rule_id {
                    Some(rule_id) => format!("{}.{rule_id}.{}", issue.pack_id, issue.field),
                    None => format!("{}.{}", issue.pack_id, issue.field),
                };
                writeln!(out, "  [{sev}] {target}: {}", issue.message)?;
            }
        }
        OutputFormat::Json => {
            let summary = ValidationSummary {
                pack_count,
                valid: !has_errors,
                error_count,
                warning_count,
                issues,
            };
            serde_json::to_writer_pretty(&mut out, &summary).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            for issue in issues {
                serde_json::to_writer(&mut out, issue).map_err(to_io_err)?;
                writeln!(out)?;
            }
            if issues.is_empty() {
                let summary = ValidationSummary {
                    pack_count,
                    valid: true,
                    error_count: 0,
                    warning_count: 0,
                    issues: &[],
                };
                serde_json::to_writer(&mut out, &summary).map_err(to_io_err)?;
                writeln!(out)?;
            }
        }
    }
    out.flush()
}

pub fn print_plan(plan: &ExecutionPlan, format: OutputFormat) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write_plan(&mut out, plan, format)?;
    out.flush()
}

pub fn write_plan<W: Write>(
    out: &mut W,
    plan: &ExecutionPlan,
    format: OutputFormat,
) -> io::Result<()> {
    let advisory_count = plan.candidates.iter().filter(|c| c.advisory_only).count();

    match format {
        OutputFormat::Human => {
            writeln!(out, "Execution Plan")?;
            writeln!(out, "  plan_id:       {}", plan.plan_id)?;
            writeln!(out, "  plan_digest:   {}", plan.plan_digest)?;
            writeln!(out, "  max_risk_tier: {}", plan.max_risk_tier)?;
            if advisory_count > 0 {
                writeln!(
                    out,
                    "  candidates:    {} ({advisory_count} advisory_only — manual action required)",
                    plan.candidates.len()
                )?;
            } else {
                writeln!(out, "  candidates:    {}", plan.candidates.len())?;
            }
            writeln!(
                out,
                "  total_size:    {} ({} bytes)",
                format_bytes(plan.total_estimated_bytes),
                plan.total_estimated_bytes
            )?;

            if !plan.candidates.is_empty() {
                writeln!(out, "\nCandidates:")?;
                for c in &plan.candidates {
                    let adv = if c.advisory_only {
                        " [advisory_only: manual action required]"
                    } else {
                        ""
                    };
                    writeln!(
                        out,
                        "  - {} | {} | {} | {} ({} files){} | {}",
                        c.id,
                        c.risk_tier,
                        c.target_kind,
                        format_bytes(c.estimated_bytes),
                        c.file_count,
                        adv,
                        c.path.display()
                    )?;
                }
            }

            if !plan.skipped_rules.is_empty() {
                writeln!(out, "\nSkipped Rules ({}):", plan.skipped_rules.len())?;
                for s in &plan.skipped_rules {
                    writeln!(out, "  - {}: {}", s.rule_id, s.reason)?;
                }
            }
        }
        OutputFormat::Json => {
            #[derive(Serialize)]
            struct JsonPlanOutput<'a> {
                #[serde(flatten)]
                plan: &'a ExecutionPlan,
                advisory_candidate_count: usize,
                #[serde(skip_serializing_if = "Option::is_none")]
                advisory_hint: Option<&'static str>,
            }

            let payload = JsonPlanOutput {
                plan,
                advisory_candidate_count: advisory_count,
                advisory_hint: (advisory_count > 0).then_some(
                    "Advisory-only candidates require manual action and are blocked during automatic apply.",
                ),
            };
            serde_json::to_writer_pretty(&mut *out, &payload).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            // EngineEvents (including PlanCreated) were already streamed by CliEventSink.
        }
    }
    Ok(())
}

pub fn print_report(report: &ExecutionReport, format: OutputFormat) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Human => {
            writeln!(out, "Execution Report")?;
            writeln!(out, "  plan_id:          {}", report.plan_id)?;
            writeln!(out, "  plan_digest:      {}", report.plan_digest)?;
            writeln!(out, "  mode:             {}", report.mode)?;
            writeln!(
                out,
                "  reclaimed:        {} ({} bytes)",
                format_bytes(report.total_reclaimed_bytes),
                report.total_reclaimed_bytes
            )?;
            writeln!(out, "  blocked_count:    {}", report.blocked_count)?;
            writeln!(out, "  failed_count:     {}", report.failed_count)?;
            if !report.outcomes.is_empty() {
                writeln!(out, "\nOutcomes:")?;
                for o in &report.outcomes {
                    let qid = o
                        .quarantine_entry_id
                        .as_deref()
                        .map(|id| format!(" [quarantine:{id}]"))
                        .unwrap_or_default();
                    writeln!(
                        out,
                        "  - {} | {} | {}{} | {} — {}",
                        o.candidate_id,
                        o.status,
                        format_bytes(o.bytes_reclaimed),
                        qid,
                        o.path.display(),
                        o.detail
                    )?;
                }
            }
        }
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut out, report).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            // EngineEvents (including ApplyCompleted) were already streamed by CliEventSink.
        }
    }
    out.flush()
}

pub fn print_quarantine_list(entries: &[QuarantineEntry], format: OutputFormat) -> io::Result<()> {
    let total_bytes = entries
        .iter()
        .map(|e| e.bytes)
        .fold(0u64, u64::saturating_add);

    #[derive(Serialize)]
    struct QuarantineListPayload<'a> {
        entries: &'a [QuarantineEntry],
        total_quarantined_bytes: u64,
    }

    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Human => {
            writeln!(
                out,
                "Quarantine Entries ({} total, {}):",
                entries.len(),
                format_bytes(total_bytes)
            )?;
            for e in entries {
                writeln!(
                    out,
                    "  - {} | {} | {} | {} -> {}",
                    e.entry_id,
                    e.rule_id,
                    format_bytes(e.bytes),
                    e.original_path.display(),
                    e.staged_path.display()
                )?;
            }
        }
        OutputFormat::Json => {
            let payload = QuarantineListPayload {
                entries,
                total_quarantined_bytes: total_bytes,
            };
            serde_json::to_writer_pretty(&mut out, &payload).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            for entry in entries {
                serde_json::to_writer(&mut out, entry).map_err(to_io_err)?;
                writeln!(out)?;
            }
        }
    }
    out.flush()
}

pub fn print_quarantine_restore(entry: &QuarantineEntry, format: OutputFormat) -> io::Result<()> {
    #[derive(Serialize)]
    struct RestorePayload<'a> {
        entry_id: &'a str,
        restored_path: &'a std::path::Path,
        bytes_restored: u64,
        status: &'static str,
    }

    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Human => {
            writeln!(
                out,
                "Restored {} ({}) to {}",
                entry.entry_id,
                format_bytes(entry.bytes),
                entry.original_path.display()
            )?;
        }
        OutputFormat::Json => {
            let payload = RestorePayload {
                entry_id: &entry.entry_id,
                restored_path: &entry.original_path,
                bytes_restored: entry.bytes,
                status: "restored",
            };
            serde_json::to_writer_pretty(&mut out, &payload).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            // QuarantineRestored event already streamed via CliEventSink.
        }
    }
    out.flush()
}

pub fn print_quarantine_purge(entry: &QuarantineEntry, format: OutputFormat) -> io::Result<()> {
    #[derive(Serialize)]
    struct PurgePayload<'a> {
        entry_id: &'a str,
        original_path: &'a std::path::Path,
        bytes_purged: u64,
        status: &'static str,
    }

    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Human => {
            writeln!(
                out,
                "Purged {} ({}) originally at {}",
                entry.entry_id,
                format_bytes(entry.bytes),
                entry.original_path.display()
            )?;
        }
        OutputFormat::Json => {
            let payload = PurgePayload {
                entry_id: &entry.entry_id,
                original_path: &entry.original_path,
                bytes_purged: entry.bytes,
                status: "purged",
            };
            serde_json::to_writer_pretty(&mut out, &payload).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            // QuarantinePurged event already streamed via CliEventSink.
        }
    }
    out.flush()
}

pub fn print_quarantine_prune(
    entries: &[QuarantineEntry],
    max_age_days: u64,
    format: OutputFormat,
) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write_quarantine_prune(&mut out, entries, max_age_days, format)?;
    out.flush()
}

pub fn write_quarantine_prune<W: Write>(
    out: &mut W,
    entries: &[QuarantineEntry],
    max_age_days: u64,
    format: OutputFormat,
) -> io::Result<()> {
    let bytes_purged = entries
        .iter()
        .map(|e| e.bytes)
        .fold(0u64, u64::saturating_add);

    #[derive(Serialize)]
    struct PrunePayload<'a> {
        pruned_entries: &'a [QuarantineEntry],
        pruned_count: usize,
        bytes_purged: u64,
        max_age_days: u64,
        status: &'static str,
    }

    match format {
        OutputFormat::Human => {
            writeln!(
                out,
                "Pruned {} expired quarantine entry/entries older than {} day(s) ({} purged)",
                entries.len(),
                max_age_days,
                format_bytes(bytes_purged)
            )?;
            for e in entries {
                writeln!(
                    out,
                    "  - {} | {} | {} | {}",
                    e.entry_id,
                    e.rule_id,
                    format_bytes(e.bytes),
                    e.original_path.display()
                )?;
            }
        }
        OutputFormat::Json => {
            let payload = PrunePayload {
                pruned_entries: entries,
                pruned_count: entries.len(),
                bytes_purged,
                max_age_days,
                status: "pruned",
            };
            serde_json::to_writer_pretty(&mut *out, &payload).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            // QuarantinePurged events already streamed via CliEventSink.
        }
    }
    Ok(())
}

pub fn print_analyze_report(report: &AnalyzeReport, format: OutputFormat) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write_analyze_report(&mut out, report, format)?;
    out.flush()
}

pub fn write_analyze_report<W: Write>(
    out: &mut W,
    report: &AnalyzeReport,
    format: OutputFormat,
) -> io::Result<()> {
    match format {
        OutputFormat::Human => {
            writeln!(out, "Disk Usage Analysis")?;
            writeln!(out, "  root:            {}", report.root.display())?;
            writeln!(
                out,
                "  total_size:      {} ({} bytes)",
                format_bytes(report.total_bytes),
                report.total_bytes
            )?;
            writeln!(out, "  total_files:     {}", report.total_files)?;
            writeln!(out, "  skipped_entries: {}", report.skipped_entries)?;
            if !report.top_entries.is_empty() {
                writeln!(out, "\nTop Entries ({}):", report.top_entries.len())?;
                for node in &report.top_entries {
                    let kind = if node.is_dir { "dir" } else { "file" };
                    writeln!(
                        out,
                        "  - {:>10} | {:<4} | {} files | {}",
                        format_bytes(node.bytes),
                        kind,
                        node.file_count,
                        node.path.display()
                    )?;
                }
            }
        }
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, report).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            for node in &report.top_entries {
                serde_json::to_writer(&mut *out, node).map_err(to_io_err)?;
                writeln!(out)?;
            }
        }
    }
    Ok(())
}

pub fn print_duplicates_report(report: &DuplicateReport, format: OutputFormat) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Human => {
            writeln!(
                out,
                "Duplicate scan: {} file(s) scanned, {} group(s), {} wasted bytes, {} skipped entry(s)",
                report.scanned_files,
                report.groups.len(),
                report.total_wasted_bytes,
                report.skipped_entries
            )?;
            for group in &report.groups {
                writeln!(
                    out,
                    "  Group '{}' [{} bytes x {} files]:",
                    group.key_label,
                    group.size_bytes,
                    group.files.len()
                )?;
                for f in &group.files {
                    writeln!(out, "    - {}", f.path.display())?;
                }
            }
        }
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut out, report).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            for group in &report.groups {
                serde_json::to_writer(&mut out, group).map_err(to_io_err)?;
                writeln!(out)?;
            }
        }
    }
    out.flush()
}

pub fn print_startup_snapshot(
    snapshot: &SystemInspectionSnapshot,
    format: OutputFormat,
) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match format {
        OutputFormat::Human => {
            writeln!(
                out,
                "Startup entries ({}) | Installed apps ({})",
                snapshot.startup_entries.len(),
                snapshot.installed_apps.len()
            )?;
            for entry in &snapshot.startup_entries {
                writeln!(
                    out,
                    "  [{}] {} ({}) -> {}",
                    if entry.enabled { "enabled" } else { "disabled" },
                    entry.name,
                    entry.publisher,
                    entry.command
                )?;
            }
            for app in &snapshot.installed_apps {
                writeln!(out, "  app: {} {} ({})", app.name, app.version, app.source)?;
            }
        }
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut out, snapshot).map_err(to_io_err)?;
            writeln!(out)?;
        }
        OutputFormat::Jsonl => {
            for entry in &snapshot.startup_entries {
                serde_json::to_writer(&mut out, entry).map_err(to_io_err)?;
                writeln!(out)?;
            }
            for app in &snapshot.installed_apps {
                serde_json::to_writer(&mut out, app).map_err(to_io_err)?;
                writeln!(out)?;
            }
        }
    }
    out.flush()
}

fn to_io_err(err: serde_json::Error) -> io::Error {
    io::Error::other(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use sweeprs_core::{
        BoundaryPosture, CleanupCandidate, CleanupFilter, PrivilegeLevel, RiskTier, TargetKind,
    };

    fn sample_profile() -> TargetProfile {
        let mut attributes = BTreeMap::new();
        attributes.insert("wsl_distro_name".to_string(), "Ubuntu-24.04".to_string());
        TargetProfile {
            target_id: "windows_wsl".to_string(),
            family_tags: vec!["ubuntu".to_string(), "debian".to_string()],
            abi: "gnu".to_string(),
            init_system: Some("systemd".to_string()),
            is_immutable: false,
            privilege: PrivilegeLevel::User,
            boundary: BoundaryPosture::IsolatedGuest,
            arch: "x86_64".to_string(),
            home_dir: PathBuf::from("/home/dev"),
            temp_dir: PathBuf::from("/tmp"),
            cache_dir: PathBuf::from("/home/dev/.cache"),
            confined_roots: Vec::new(),
            denied_prefixes: vec![PathBuf::from("/mnt/wsl")],
            attributes,
        }
    }

    #[test]
    fn write_profile_renders_target_profile_fields() {
        let profile = sample_profile();
        let mut human = Vec::new();
        write_profile(&mut human, &profile, &[], OutputFormat::Human).unwrap();
        let human_str = String::from_utf8(human).unwrap();
        assert!(human_str.contains("target_id:      windows_wsl"));
        assert!(human_str.contains("family_tags:    ubuntu, debian"));
        assert!(human_str.contains("abi:            gnu"));
        assert!(human_str.contains("wsl_distro_name: Ubuntu-24.04"));

        let mut json_buf = Vec::new();
        write_profile(&mut json_buf, &profile, &[], OutputFormat::Json).unwrap();
        let parsed: TargetProfile = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(parsed, profile);
    }

    #[test]
    fn write_plan_surfaces_advisory_only_in_human_and_json() {
        let profile = sample_profile();
        let plan = ExecutionPlan {
            schema_version: sweeprs_core::CURRENT_SCHEMA_VERSION,
            plan_id: "plan-1".to_string(),
            plan_digest: "sha256:test".to_string(),
            created_at_unix: 1,
            profile,
            max_risk_tier: RiskTier::Caution,
            candidates: vec![CleanupCandidate {
                id: "cand-0001".to_string(),
                rule_id: "windows.wsl.vhd-compact".to_string(),
                path: PathBuf::from("/tmp/ext4.vhdx"),
                estimated_bytes: 4096,
                file_count: 1,
                risk_tier: RiskTier::Caution,
                target_kind: TargetKind::MaintenanceAdvisory,
                reason: "Compaction advisory".to_string(),
                reversible: true,
                advisory_only: true,
                filter: CleanupFilter::default(),
            }],
            total_estimated_bytes: 4096,
            skipped_rules: Vec::new(),
        };

        let mut human = Vec::new();
        write_plan(&mut human, &plan, OutputFormat::Human).unwrap();
        let human_str = String::from_utf8(human).unwrap();
        assert!(human_str.contains("1 advisory_only"));
        assert!(human_str.contains("[advisory_only: manual action required]"));

        let mut json_buf = Vec::new();
        write_plan(&mut json_buf, &plan, OutputFormat::Json).unwrap();
        let json_val: serde_json::Value = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(json_val["advisory_candidate_count"], 1);
        assert!(json_val["advisory_hint"].as_str().is_some());
        assert_eq!(json_val["candidates"][0]["advisory_only"], true);
        let roundtrip: ExecutionPlan = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(roundtrip.plan_id, plan.plan_id);
    }

    #[test]
    fn write_analyze_report_renders_human_json_and_jsonl() {
        let report = AnalyzeReport {
            schema_version: sweeprs_core::CURRENT_SCHEMA_VERSION,
            root: PathBuf::from("/tmp/work"),
            total_bytes: 3072,
            total_files: 4,
            skipped_entries: 1,
            top_entries: vec![sweeprs_core::DiskUsageNode {
                path: PathBuf::from("/tmp/work/big"),
                bytes: 2048,
                file_count: 3,
                dir_count: 1,
                is_dir: true,
            }],
        };

        let mut human = Vec::new();
        write_analyze_report(&mut human, &report, OutputFormat::Human).unwrap();
        let human_str = String::from_utf8(human).unwrap();
        assert!(human_str.contains("Disk Usage Analysis"));
        assert!(human_str.contains("/tmp/work"));
        assert!(human_str.contains("2.00 KiB"));
        assert!(human_str.contains("/tmp/work/big"));

        let mut json_buf = Vec::new();
        write_analyze_report(&mut json_buf, &report, OutputFormat::Json).unwrap();
        let roundtrip: AnalyzeReport = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(roundtrip, report);

        let mut jsonl_buf = Vec::new();
        write_analyze_report(&mut jsonl_buf, &report, OutputFormat::Jsonl).unwrap();
        let jsonl_str = String::from_utf8(jsonl_buf).unwrap();
        let lines: Vec<&str> = jsonl_str.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed_node: sweeprs_core::DiskUsageNode = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed_node, report.top_entries[0]);
    }

    #[test]
    fn write_rules_catalog_renders_markdown_and_json() {
        let packs = sweeprs_rules::embedded_default_packs().unwrap();

        let mut md_buf = Vec::new();
        write_rules_catalog(&mut md_buf, &packs, CatalogFormat::Markdown).unwrap();
        let md_str = String::from_utf8(md_buf).unwrap();
        assert!(md_str.contains("## Browsers ("));
        assert!(md_str.contains("## Text Editors & IDEs ("));

        let mut json_buf = Vec::new();
        write_rules_catalog(&mut json_buf, &packs, CatalogFormat::Json).unwrap();
        let catalog: sweeprs_rules::RuleCatalog = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(catalog.pack_count, 13);
        assert_eq!(catalog.sections.len(), 5);
    }

    #[test]
    fn write_targets_list_renders_human_json_and_jsonl() {
        use sweeprs_platform::{TargetCapability, VirtualTargetKind};

        let targets = vec![
            VirtualTarget {
                id: "host".to_string(),
                kind: VirtualTargetKind::Host,
                capability: TargetCapability::FullInspectAndClean,
                label: "Host (linux)".to_string(),
                runtime_family: "linux".to_string(),
                available: true,
                root_path: None,
                detail: "target_id=linux, boundary=direct_host, arch=x86_64".to_string(),
            },
            VirtualTarget {
                id: "docker:api".to_string(),
                kind: VirtualTargetKind::Container,
                capability: TargetCapability::ProfileAndAdvisoryOnly,
                label: "Docker: api".to_string(),
                runtime_family: "docker".to_string(),
                available: true,
                root_path: None,
                detail: "image=alpine:latest".to_string(),
            },
        ];

        let mut human = Vec::new();
        write_targets_list(&mut human, &targets, OutputFormat::Human).unwrap();
        let human_str = String::from_utf8(human).unwrap();
        assert!(human_str.contains("Discovered Targets (2):"));
        assert!(human_str.contains("docker:api"));

        let mut json_buf = Vec::new();
        write_targets_list(&mut json_buf, &targets, OutputFormat::Json).unwrap();
        let parsed: Vec<VirtualTarget> = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(parsed, targets);

        let mut jsonl_buf = Vec::new();
        write_targets_list(&mut jsonl_buf, &targets, OutputFormat::Jsonl).unwrap();
        let jsonl_str = String::from_utf8(jsonl_buf).unwrap();
        assert_eq!(jsonl_str.lines().count(), 2);
    }
}
