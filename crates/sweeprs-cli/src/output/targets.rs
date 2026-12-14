use super::*;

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
