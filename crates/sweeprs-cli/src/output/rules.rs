use super::*;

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
