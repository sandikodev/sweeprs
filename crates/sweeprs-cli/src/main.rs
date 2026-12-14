//! `sweeprs` CLI entrypoint driving `sweeprs-core`, `sweeprs-rules`,
//! `sweeprs-platform`, and `sweeprs-mcp`.

mod output;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use sweeprs_core::{
    AnalyzeRequest, CleanerEngine, CliOutputFormat, EngineEvent, EventSink, ExecutionMode,
    ExecutionPlan, QuarantineManager, RiskTier, SafetyPolicy, ScanRequest, TargetKind,
};
use sweeprs_mcp::McpServer;
use sweeprs_platform::{
    config::{discover_policy_override, load_effective_config},
    discover_live_targets, inspect_startup_and_apps,
    runtime::{build_host_engine_with_options, default_quarantine_dir, HostOptions},
    scan_duplicates, DuplicateScanRequest, HostPlatformAdapter, PlatformDetector,
};
use sweeprs_rules::{
    embedded_default_packs, RulePack, RuleValidator, RulesError, TomlRuleProvider,
};

use crate::output::{
    print_analyze_report, print_duplicates_report, print_plan, print_profile,
    print_quarantine_list, print_quarantine_prune, print_quarantine_purge,
    print_quarantine_restore, print_report, print_rules_catalog, print_rules_list,
    print_startup_snapshot, print_targets_list, print_validation_issues, CatalogFormat,
    CliEventSink, OutputFormat,
};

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

    match cli.command {
        Commands::Profile => {
            let policy_ov = discover_policy_override(&host_profile, policy_file.as_deref())?;
            let effective_bridge = allow_host_bridge
                || policy_ov
                    .as_ref()
                    .and_then(|ov| ov.allow_host_bridge)
                    .unwrap_or(false);
            let platform = HostPlatformAdapter::for_target_spec(&target)?
                .with_wsl_host_bridge(effective_bridge);
            let profile = platform.detect_profile()?;
            let warnings = platform.warnings_for(&profile);
            print_profile(&profile, &warnings, output)?;
        }
        Commands::Targets { command } => match command {
            TargetsCommands::List => {
                let targets = discover_live_targets();
                print_targets_list(&targets, output)?;
            }
        },
        Commands::Rules { command } => match command {
            RulesCommands::List { rules_dir } => {
                let provider = load_rule_provider(rules_dir.as_deref())?;
                print_rules_list(provider.rules(), output)?;
            }
            RulesCommands::Validate { path } => {
                let packs = load_packs_for_validation(path.as_deref())?;
                let issues = RuleValidator::validate_packs(&packs);
                print_validation_issues(&issues, packs.len(), output)?;
                if RuleValidator::has_errors(&issues) {
                    return Err("rule validation failed with one or more errors".into());
                }
            }
            RulesCommands::Catalog { rules_dir, format } => {
                let provider = load_rule_provider(rules_dir.as_deref())?;
                print_rules_catalog(provider.packs(), format)?;
            }
        },
        Commands::Scan(args) => {
            let rules = load_rule_provider(args.rules_dir.as_deref())?;
            let engine = build_host_engine_with_options(
                rules,
                &host_options(
                    &target,
                    args.quarantine_dir.clone(),
                    policy_file.clone(),
                    allow_host_bridge,
                ),
            )?;

            let req = ScanRequest {
                rule_ids: args.rule_ids,
                categories: args.categories.into_iter().map(Into::into).collect(),
                max_risk_tier: args.max_risk.into(),
                include_hidden: args.include_hidden || cfg.general.include_hidden,
            };
            let plan = engine.scan(&req, &sink)?;

            if let Some(out_path) = args.out_plan {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let json = serde_json::to_string_pretty(&plan)?;
                fs::write(&out_path, json)?;
            }

            print_plan(&plan, output)?;
        }
        Commands::Apply(args) => {
            let raw_plan = fs::read_to_string(&args.plan_file)?;
            let plan: ExecutionPlan = serde_json::from_str(&raw_plan)?;

            let rules = load_rule_provider(args.rules_dir.as_deref())?;
            let engine = build_host_engine_with_options(
                rules,
                &host_options(
                    &target,
                    args.quarantine_dir.clone(),
                    policy_file.clone(),
                    allow_host_bridge,
                ),
            )?;

            let mode = args
                .mode
                .map(Into::into)
                .unwrap_or(if cfg.general.use_quarantine {
                    ExecutionMode::Quarantine
                } else {
                    ExecutionMode::PermanentDelete
                });
            let request = sweeprs_core::ApplyRequest {
                plan,
                expected_digest: args.digest,
                mode,
            };
            let report = engine.apply(&request, &sink)?;
            print_report(&report, output)?;
        }
        Commands::Analyze(args) => {
            let rules = load_rule_provider(None)?;
            let engine = build_host_engine_with_options(
                rules,
                &host_options(&target, None, policy_file.clone(), allow_host_bridge),
            )?;
            let profile = engine.profile()?;
            let root = if args.path == Path::new(".")
                && profile
                    .attributes
                    .get("virtual_target_kind")
                    .map(String::as_str)
                    == Some("scoped_directory")
                && !profile.confined_roots.is_empty()
            {
                profile.confined_roots[0].clone()
            } else {
                args.path
            };
            let request = AnalyzeRequest {
                root,
                max_depth: args.max_depth,
                top_n: args.top,
                min_bytes: args.min_mb.saturating_mul(1024 * 1024),
                include_hidden: args.include_hidden || cfg.general.include_hidden,
            };
            let report = engine.analyze(&request, &sink)?;
            print_analyze_report(&report, output)?;
        }
        Commands::Duplicates(args) => {
            let profile = HostPlatformAdapter::for_target_spec(&target)?.detect_profile()?;
            let mut policy = SafetyPolicy::default_for(&profile);
            if let Some(ov) = discover_policy_override(&profile, policy_file.as_deref())? {
                policy = policy.with_override(&ov);
            }
            let roots = if args.roots.is_empty() {
                vec![profile.home_dir.clone()]
            } else {
                args.roots
            };
            let req = DuplicateScanRequest {
                roots,
                match_by_name: args.match_name,
                match_by_size: true,
                match_by_content: !args.no_content,
                ignore_zero_byte: !args.include_zero_byte,
                ignore_hidden: !args.include_hidden,
                min_bytes: args.min_kb.saturating_mul(1024),
                max_depth: args.max_depth,
            };
            let report = scan_duplicates(&req, &profile, &policy, allow_host_bridge)?;
            print_duplicates_report(&report, output)?;
        }
        Commands::Startup => {
            let snapshot = inspect_startup_and_apps();
            print_startup_snapshot(&snapshot, output)?;
        }
        Commands::Quarantine { command } => match command {
            QuarantineCommands::List {
                rule_id,
                quarantine_dir,
            } => {
                let manager =
                    open_quarantine_manager(&target, quarantine_dir, policy_file.as_deref())?;
                let entries = manager.list(rule_id.as_deref())?;
                print_quarantine_list(&entries, output)?;
            }
            QuarantineCommands::Restore {
                entry_id,
                overwrite,
                quarantine_dir,
            } => {
                let manager =
                    open_quarantine_manager(&target, quarantine_dir, policy_file.as_deref())?;
                let entry = manager.restore(&entry_id, overwrite)?;
                sink.emit(EngineEvent::QuarantineRestored {
                    entry_id: entry.entry_id.clone(),
                    restored_path: entry.original_path.clone(),
                });
                print_quarantine_restore(&entry, output)?;
            }
            QuarantineCommands::Purge {
                entry_id,
                quarantine_dir,
            } => {
                let manager =
                    open_quarantine_manager(&target, quarantine_dir, policy_file.as_deref())?;
                let entry = manager.purge(&entry_id)?;
                sink.emit(EngineEvent::QuarantinePurged {
                    entry_id: entry.entry_id.clone(),
                    bytes_purged: entry.bytes,
                });
                print_quarantine_purge(&entry, output)?;
            }
            QuarantineCommands::Prune {
                max_age_days,
                quarantine_dir,
            } => {
                let manager =
                    open_quarantine_manager(&target, quarantine_dir, policy_file.as_deref())?;
                let max_age_days =
                    max_age_days.unwrap_or(u64::from(cfg.general.quarantine_prune_days));
                let max_age_secs = max_age_days.saturating_mul(86_400);
                let pruned = manager.prune_expired(max_age_secs)?;
                for entry in &pruned {
                    sink.emit(EngineEvent::QuarantinePurged {
                        entry_id: entry.entry_id.clone(),
                        bytes_purged: entry.bytes,
                    });
                }
                print_quarantine_prune(&pruned, max_age_days, output)?;
            }
        },
        Commands::Mcp { command } => match command {
            McpCommands::Serve {
                rules_dir,
                quarantine_dir,
            } => {
                let mut server = McpServer::from_host_options(
                    rules_dir.as_deref(),
                    &sweeprs_platform::runtime::HostOptions {
                        target_spec: Some(target.clone()),
                        quarantine_dir: quarantine_dir.clone(),
                        config_or_policy: policy_file.clone(),
                        allow_host_bridge,
                        ..Default::default()
                    },
                )?;
                server.serve_stdio()?;
            }
        },
        Commands::Config { command } => match command {
            ConfigCommands::Path => {
                let (path, _) = load_effective_config(&host_profile, policy_file.as_deref())?;
                match output {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        println!("{}", serde_json::json!({ "config_path": path }));
                    }
                    OutputFormat::Human => {
                        println!("{}", path.display());
                    }
                }
            }
            ConfigCommands::Init { force } => {
                let target_path = match policy_file.as_deref() {
                    Some(p) => p.to_path_buf(),
                    None => sweeprs_platform::config::default_user_config_path(&host_profile),
                };
                if target_path.exists() && !force {
                    return Err(format!(
                        "config already exists at {} (pass --force to overwrite)",
                        target_path.display()
                    )
                    .into());
                }
                let default_cfg = sweeprs_core::SweeprsConfig::default();
                sweeprs_platform::config::save_config_file(&target_path, &default_cfg)?;
                match output {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        println!(
                            "{}",
                            serde_json::json!({ "initialized": true, "path": target_path })
                        );
                    }
                    OutputFormat::Human => {
                        println!("Initialized config at {}", target_path.display());
                    }
                }
            }
            ConfigCommands::Show => {
                let (path, effective_cfg) =
                    load_effective_config(&host_profile, policy_file.as_deref())?;
                match output {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "path": path,
                                "config": effective_cfg,
                            }))?
                        );
                    }
                    OutputFormat::Human => {
                        println!("# Active config: {}", path.display());
                        println!(
                            "{}",
                            sweeprs_platform::config::render_config_toml(&effective_cfg)?
                        );
                    }
                }
            }
        },
    }

    Ok(())
}

/// Builds the shared [`HostOptions`] composition input for CLI engine commands.
fn host_options(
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

fn load_rule_provider(rules_dir: Option<&Path>) -> Result<TomlRuleProvider, RulesError> {
    match rules_dir {
        Some(dir) => TomlRuleProvider::from_dir(dir),
        None => TomlRuleProvider::with_embedded_defaults(),
    }
}

fn open_quarantine_manager(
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

fn load_packs_for_validation(path: Option<&Path>) -> CliResult<Vec<RulePack>> {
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
