//! `sweeprs` CLI entrypoint driving `sweeprs-core`, `sweeprs-rules`,
//! `sweeprs-platform`, and `sweeprs-mcp`.

mod commands;
mod output;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use sweeprs_core::{CliOutputFormat, ExecutionMode, QuarantineManager, RiskTier, TargetKind};
use sweeprs_platform::{
    config::{discover_policy_override, load_effective_config},
    runtime::{default_quarantine_dir, HostOptions},
    HostPlatformAdapter, PlatformDetector,
};
use sweeprs_rules::{embedded_default_packs, RulePack, RulesError, TomlRuleProvider};

use crate::output::{CatalogFormat, CliEventSink, OutputFormat};

#[derive(Debug, Parser)]
#[command(
    name = "sweeprs",
    version,
    about = "Headless, agent-first, policy-gated cross-platform system cleaner"
)]
struct Cli {
    /// Output format for command results and streaming EngineEvents (defaults to `[cli].default_format`).
    #[arg(long, global = true, value_enum)]
    output: Option<OutputFormat>,

    /// Explicit path to universal config.toml or legacy policy override file (JSON or TOML).
    #[arg(long, alias = "config", global = true, value_name = "PATH")]
    policy_file: Option<PathBuf>,

    /// Allow accessing host-bridge mounts (e.g., WSL /mnt/<drive>) across isolated guest boundaries.
    #[arg(long, global = true)]
    allow_host_bridge: bool,

    /// Virtual target specification (`host`, `path:<dir>`, `docker:<name>`, `podman:<name>`, `wsl:<distro>`).
    #[arg(long, global = true, value_name = "SPEC")]
    target: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Detect and display the active TargetProfile and boundary advisories.
    Profile,
    /// Discover available virtual runtime targets (host, WSL, Docker, Podman).
    Targets {
        #[command(subcommand)]
        command: TargetsCommands,
    },
    /// Inspect and validate declarative TOML rule packs.
    Rules {
        #[command(subcommand)]
        command: RulesCommands,
    },
    /// Phase 1: run an analyze-only scan and emit a digest-bound ExecutionPlan.
    Scan(ScanArgs),
    /// Phase 2: verify plan_digest and apply a previously generated ExecutionPlan.
    Apply(ApplyArgs),
    /// Read-only, boundary-safe disk usage analyzer.
    Analyze(AnalyzeArgs),
    /// Read-only, boundary-safe duplicate file scanner.
    Duplicates(DuplicatesArgs),
    /// Inspect startup entries and installed applications on the host.
    Startup,
    /// Inspect, restore, or purge staged QuarantineManager entries.
    Quarantine {
        #[command(subcommand)]
        command: QuarantineCommands,
    },
    /// Run the stdio JSON-RPC 2.0 MCP server.
    Mcp {
        #[command(subcommand)]
        command: McpCommands,
    },
    /// Inspect or initialize the universal OS configuration file (`config.toml`).
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Print the resolved OS-native configuration path (`config.toml`).
    Path,
    /// Write a default `config.toml` to the OS-native user configuration directory.
    Init {
        /// Overwrite an existing `config.toml`.
        #[arg(long)]
        force: bool,
    },
    /// Display the effective merged configuration.
    Show,
}

#[derive(Debug, Subcommand)]
enum TargetsCommands {
    /// List discovered virtual targets and availability.
    List,
}

#[derive(Debug, Subcommand)]
enum RulesCommands {
    /// List loaded rules from embedded defaults or --rules-dir.
    List {
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
    /// Validate embedded rule packs or a custom TOML file/directory.
    Validate {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Render a domain-grouped catalog of rules from embedded defaults or --rules-dir.
    Catalog {
        #[arg(long)]
        rules_dir: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CatalogFormat::Markdown)]
        format: CatalogFormat,
    },
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Maximum risk tier allowed for candidate discovery.
    #[arg(long = "max-risk", value_enum, default_value_t = CliRiskTier::Safe)]
    max_risk: CliRiskTier,

    /// Optional directory containing custom TOML rule packs.
    #[arg(long)]
    rules_dir: Option<PathBuf>,

    /// Write the resulting ExecutionPlan JSON to this path for later `apply`.
    #[arg(long)]
    out_plan: Option<PathBuf>,

    /// Restrict scan to specific rule IDs (repeatable).
    #[arg(long = "rule-id")]
    rule_ids: Vec<String>,

    /// Restrict scan to specific TargetKind categories (repeatable).
    #[arg(long = "category", value_enum)]
    categories: Vec<CliTargetKind>,

    /// Enumerate dotfiles/hidden entries inside matched target paths.
    #[arg(long)]
    include_hidden: bool,

    /// Override quarantine root directory.
    #[arg(long)]
    quarantine_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct AnalyzeArgs {
    /// Root directory or file to analyze (defaults to current working directory).
    #[arg(value_name = "PATH", default_value = ".")]
    path: PathBuf,

    /// Maximum directory depth relative to PATH to include in top entries.
    #[arg(long, default_value_t = 4)]
    max_depth: usize,

    /// Maximum number of largest entries to display.
    #[arg(long, default_value_t = 20)]
    top: usize,

    /// Minimum entry size in MiB (1 MiB = 1048576 bytes) to include in top entries.
    #[arg(long = "min-mb", default_value_t = 0)]
    min_mb: u64,

    /// Include hidden (dotfile) entries during traversal.
    #[arg(long)]
    include_hidden: bool,
}

#[derive(Debug, Args)]
struct ApplyArgs {
    /// Path to an ExecutionPlan JSON file generated by `sweeprs scan --out-plan`.
    #[arg(long)]
    plan_file: PathBuf,

    /// Expected SHA-256 plan_digest (must match plan.plan_digest).
    #[arg(long)]
    digest: String,

    /// Execution mode (defaults to `[general].use_quarantine`).
    #[arg(long, value_enum)]
    mode: Option<CliExecutionMode>,

    /// Optional directory containing custom TOML rule packs.
    #[arg(long)]
    rules_dir: Option<PathBuf>,

    /// Override quarantine root directory.
    #[arg(long)]
    quarantine_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum QuarantineCommands {
    /// List staged quarantine entries.
    List {
        #[arg(long)]
        rule_id: Option<String>,
        #[arg(long)]
        quarantine_dir: Option<PathBuf>,
    },
    /// Restore a quarantined entry back to its original path.
    Restore {
        entry_id: String,
        /// Overwrite destination if original_path already exists.
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        quarantine_dir: Option<PathBuf>,
    },
    /// Permanently purge a staged quarantine entry and its manifest.
    Purge {
        entry_id: String,
        #[arg(long)]
        quarantine_dir: Option<PathBuf>,
    },
    /// Permanently purge staged quarantine entries older than --max-age-days (defaults to `[general].quarantine_prune_days`).
    Prune {
        #[arg(long)]
        max_age_days: Option<u64>,
        #[arg(long)]
        quarantine_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct DuplicatesArgs {
    /// Root directories to scan (defaults to the active target home directory).
    roots: Vec<PathBuf>,
    #[arg(long)]
    match_name: bool,
    #[arg(long)]
    no_content: bool,
    #[arg(long, default_value_t = 0)]
    min_kb: u64,
    #[arg(long, default_value_t = 12)]
    max_depth: usize,
    #[arg(long)]
    include_hidden: bool,
    #[arg(long)]
    include_zero_byte: bool,
}

#[derive(Debug, Subcommand)]
enum McpCommands {
    /// Serve MCP over newline-delimited stdio JSON-RPC 2.0.
    Serve {
        #[arg(long)]
        rules_dir: Option<PathBuf>,
        #[arg(long)]
        quarantine_dir: Option<PathBuf>,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum CliRiskTier {
    #[value(name = "safe")]
    Safe,
    #[value(name = "moderate")]
    Moderate,
    #[value(name = "caution")]
    Caution,
    #[value(name = "destructive")]
    Destructive,
}

impl From<CliRiskTier> for RiskTier {
    fn from(value: CliRiskTier) -> Self {
        match value {
            CliRiskTier::Safe => RiskTier::Safe,
            CliRiskTier::Moderate => RiskTier::Moderate,
            CliRiskTier::Caution => RiskTier::Caution,
            CliRiskTier::Destructive => RiskTier::Destructive,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
enum CliTargetKind {
    Cache,
    Temp,
    Log,
    BuildArtifact,
    PackageCache,
    BrowserCache,
    ContainerArtifact,
    #[value(name = "maintenance_advisory", alias = "vhd_maintenance")]
    MaintenanceAdvisory,
    OrphanData,
}

impl From<CliTargetKind> for TargetKind {
    fn from(value: CliTargetKind) -> Self {
        match value {
            CliTargetKind::Cache => TargetKind::Cache,
            CliTargetKind::Temp => TargetKind::Temp,
            CliTargetKind::Log => TargetKind::Log,
            CliTargetKind::BuildArtifact => TargetKind::BuildArtifact,
            CliTargetKind::PackageCache => TargetKind::PackageCache,
            CliTargetKind::BrowserCache => TargetKind::BrowserCache,
            CliTargetKind::ContainerArtifact => TargetKind::ContainerArtifact,
            CliTargetKind::MaintenanceAdvisory => TargetKind::MaintenanceAdvisory,
            CliTargetKind::OrphanData => TargetKind::OrphanData,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum CliExecutionMode {
    #[value(name = "analyze_only")]
    AnalyzeOnly,
    #[value(name = "quarantine")]
    Quarantine,
    #[value(name = "permanent", alias = "permanent_delete")]
    Permanent,
}

impl From<CliExecutionMode> for ExecutionMode {
    fn from(value: CliExecutionMode) -> Self {
        match value {
            CliExecutionMode::AnalyzeOnly => ExecutionMode::AnalyzeOnly,
            CliExecutionMode::Quarantine => ExecutionMode::Quarantine,
            CliExecutionMode::Permanent => ExecutionMode::PermanentDelete,
        }
    }
}

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> CliResult<()> {
    let policy_file = cli.policy_file;
    let allow_host_bridge = cli.allow_host_bridge;
    let host_profile = PlatformDetector::new().detect_profile()?;
    let cfg = load_effective_config(&host_profile, policy_file.as_deref())
        .map(|(_, c)| c)
        .unwrap_or_default();

    let output = cli.output.unwrap_or(match cfg.cli.default_format {
        CliOutputFormat::Human => OutputFormat::Human,
        CliOutputFormat::Json => OutputFormat::Json,
        CliOutputFormat::Jsonl => OutputFormat::Jsonl,
    });
    let sink = CliEventSink::new(output);
    let target = cli
        .target
        .unwrap_or_else(|| cfg.general.default_target.clone());

    let ctx = commands::CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    };
    commands::dispatch(ctx, cli.command)
}

/// Builds the shared [`HostOptions`] composition input for CLI engine commands.
pub(crate) fn host_options(
    target: &str,
    quarantine_dir: Option<PathBuf>,
    policy_file: Option<PathBuf>,
    allow_host_bridge: bool,
) -> HostOptions {
    HostOptions {
        target_spec: Some(target.to_string()),
        quarantine_dir,
        config_or_policy: policy_file,
        allow_host_bridge,
        ..Default::default()
    }
}

pub(crate) fn load_rule_provider(rules_dir: Option<&Path>) -> Result<TomlRuleProvider, RulesError> {
    match rules_dir {
        Some(dir) => TomlRuleProvider::from_dir(dir),
        None => TomlRuleProvider::with_embedded_defaults(),
    }
}

pub(crate) fn open_quarantine_manager(
    target_spec: &str,
    quarantine_dir: Option<PathBuf>,
    policy_file: Option<&Path>,
) -> CliResult<QuarantineManager> {
    let profile = HostPlatformAdapter::for_target_spec(target_spec)?.detect_profile()?;
    let policy_ov = discover_policy_override(&profile, policy_file)?;
    let dir = quarantine_dir
        .or_else(|| policy_ov.as_ref().and_then(|ov| ov.quarantine_dir.clone()))
        .unwrap_or_else(|| default_quarantine_dir(&profile));
    match policy_ov
        .as_ref()
        .and_then(|ov| ov.quarantine_max_total_bytes)
    {
        Some(max_bytes) => Ok(QuarantineManager::new_with_budget(dir, max_bytes)?),
        None => Ok(QuarantineManager::new(dir)?),
    }
}

pub(crate) fn load_packs_for_validation(path: Option<&Path>) -> CliResult<Vec<RulePack>> {
    let Some(target) = path else {
        return Ok(embedded_default_packs()?);
    };

    let meta = fs::symlink_metadata(target)?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to follow symlink for validation path: {}",
            target.display()
        )
        .into());
    }
    if meta.is_file() {
        return Ok(vec![RulePack::from_file(target)?]);
    }
    if meta.is_dir() {
        let mut toml_paths = Vec::new();
        let mut visited = HashSet::new();
        collect_toml_paths(target, &mut visited, &mut toml_paths)?;
        toml_paths.sort();
        if toml_paths.is_empty() {
            return Err(RulesError::EmptyDirectory {
                path: target.to_path_buf(),
            }
            .into());
        }
        let mut packs = Vec::with_capacity(toml_paths.len());
        for file in toml_paths {
            packs.push(RulePack::from_file(file)?);
        }
        return Ok(packs);
    }

    Err(format!("unsupported validation path type: {}", target.display()).into())
}

fn collect_toml_paths(
    dir: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> CliResult<()> {
    let canonical = fs::canonicalize(dir)?;
    if !visited.insert(canonical) {
        return Ok(());
    }
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_toml_paths(&path, visited, out)?;
        } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("toml") {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_maintenance_advisory_and_legacy_alias() {
        let cli_new =
            Cli::try_parse_from(["sweeprs", "scan", "--category", "maintenance_advisory"]).unwrap();
        match cli_new.command {
            Commands::Scan(args) => {
                assert_eq!(args.categories, vec![CliTargetKind::MaintenanceAdvisory]);
                assert_eq!(
                    TargetKind::from(args.categories[0]),
                    TargetKind::MaintenanceAdvisory
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_alias =
            Cli::try_parse_from(["sweeprs", "scan", "--category", "vhd_maintenance"]).unwrap();
        match cli_alias.command {
            Commands::Scan(args) => {
                assert_eq!(args.categories, vec![CliTargetKind::MaintenanceAdvisory]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_quarantine_prune_subcommand() {
        let cli = Cli::try_parse_from([
            "sweeprs",
            "--output",
            "json",
            "quarantine",
            "prune",
            "--max-age-days",
            "14",
        ])
        .unwrap();
        assert_eq!(cli.output, Some(OutputFormat::Json));
        match cli.command {
            Commands::Quarantine {
                command: QuarantineCommands::Prune { max_age_days, .. },
            } => {
                assert_eq!(max_age_days, Some(14));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_analyze_and_global_policy_flags() {
        let cli_default = Cli::try_parse_from(["sweeprs", "analyze"]).unwrap();
        assert!(cli_default.policy_file.is_none());
        assert!(!cli_default.allow_host_bridge);
        match cli_default.command {
            Commands::Analyze(args) => {
                assert_eq!(args.path, PathBuf::from("."));
                assert_eq!(args.max_depth, 4);
                assert_eq!(args.top, 20);
                assert_eq!(args.min_mb, 0);
                assert!(!args.include_hidden);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_custom = Cli::try_parse_from([
            "sweeprs",
            "analyze",
            "/tmp/target",
            "--max-depth",
            "2",
            "--top",
            "5",
            "--min-mb",
            "10",
            "--include-hidden",
            "--policy-file",
            "/tmp/policy.toml",
            "--allow-host-bridge",
        ])
        .unwrap();
        assert_eq!(
            cli_custom.policy_file,
            Some(PathBuf::from("/tmp/policy.toml"))
        );
        assert!(cli_custom.allow_host_bridge);
        match cli_custom.command {
            Commands::Analyze(args) => {
                assert_eq!(args.path, PathBuf::from("/tmp/target"));
                assert_eq!(args.max_depth, 2);
                assert_eq!(args.top, 5);
                assert_eq!(args.min_mb, 10);
                assert!(args.include_hidden);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_mcp = Cli::try_parse_from([
            "sweeprs",
            "mcp",
            "serve",
            "--policy-file",
            "/etc/sweeprs/policy.json",
            "--allow-host-bridge",
        ])
        .unwrap();
        assert_eq!(
            cli_mcp.policy_file,
            Some(PathBuf::from("/etc/sweeprs/policy.json"))
        );
        assert!(cli_mcp.allow_host_bridge);
    }

    #[test]
    fn cli_parses_rules_catalog_subcommand() {
        let default_cli = Cli::try_parse_from(["sweeprs", "rules", "catalog"]).unwrap();
        match default_cli.command {
            Commands::Rules {
                command: RulesCommands::Catalog { rules_dir, format },
            } => {
                assert!(rules_dir.is_none());
                assert_eq!(format, CatalogFormat::Markdown);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let custom_cli = Cli::try_parse_from([
            "sweeprs",
            "rules",
            "catalog",
            "--rules-dir",
            "/tmp/custom-rules",
            "--format",
            "json",
        ])
        .unwrap();
        match custom_cli.command {
            Commands::Rules {
                command: RulesCommands::Catalog { rules_dir, format },
            } => {
                assert_eq!(rules_dir, Some(PathBuf::from("/tmp/custom-rules")));
                assert_eq!(format, CatalogFormat::Json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_global_target_flag_and_targets_list_subcommand() {
        let default_cli = Cli::try_parse_from(["sweeprs", "targets", "list"]).unwrap();
        assert_eq!(default_cli.target, None);
        assert!(matches!(
            default_cli.command,
            Commands::Targets {
                command: TargetsCommands::List
            }
        ));

        let scoped_cli = Cli::try_parse_from([
            "sweeprs",
            "--target",
            "path:/tmp/sandbox",
            "scan",
            "--max-risk",
            "safe",
        ])
        .unwrap();
        assert_eq!(scoped_cli.target.as_deref(), Some("path:/tmp/sandbox"));
        assert!(matches!(scoped_cli.command, Commands::Scan(_)));

        let mcp_cli =
            Cli::try_parse_from(["sweeprs", "--target", "wsl:Ubuntu-24.04", "mcp", "serve"])
                .unwrap();
        assert_eq!(mcp_cli.target.as_deref(), Some("wsl:Ubuntu-24.04"));
        assert!(matches!(
            mcp_cli.command,
            Commands::Mcp {
                command: McpCommands::Serve { .. }
            }
        ));
    }
}
