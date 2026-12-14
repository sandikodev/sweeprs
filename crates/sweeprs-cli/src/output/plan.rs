use super::*;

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
