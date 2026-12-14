use super::*;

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
