use super::*;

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
