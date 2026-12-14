use super::*;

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
