//! Per-command handlers extracted from the CLI `run()` dispatcher.
//!
//! Each handler receives the shared [`CommandContext`] (resolved target,
//! policy file, output format, event sink, config, host profile) plus its
//! own typed arguments, keeping `main.rs` to parsing and dispatch only.

use std::fs;
use std::path::{Path, PathBuf};

use sweeprs_core::{
    AnalyzeRequest, CleanerEngine, EngineEvent, EventSink, ExecutionMode, ExecutionPlan,
    SafetyPolicy, ScanRequest, SweeprsConfig, TargetProfile,
};
use sweeprs_mcp::McpServer;
use sweeprs_platform::{
    config::{discover_policy_override, load_effective_config},
    discover_live_targets, inspect_startup_and_apps,
    runtime::build_host_engine_with_options,
    scan_duplicates, DuplicateScanRequest, HostPlatformAdapter,
};
use sweeprs_rules::RuleValidator;

use crate::host_options;
use crate::open_quarantine_manager;
use crate::output::{
    print_analyze_report, print_duplicates_report, print_plan, print_profile,
    print_quarantine_list, print_quarantine_prune, print_quarantine_purge,
    print_quarantine_restore, print_report, print_rules_catalog, print_rules_list,
    print_startup_snapshot, print_targets_list, print_validation_issues, CliEventSink,
    OutputFormat,
};
use crate::{
    load_packs_for_validation, load_rule_provider, AnalyzeArgs, ApplyArgs, CliResult, Commands,
    ConfigCommands, DuplicatesArgs, McpCommands, QuarantineCommands, RulesCommands, ScanArgs,
    TargetsCommands,
};

/// Resolved globals shared by every command handler.
pub(crate) struct CommandContext {
    pub target: String,
    pub policy_file: Option<PathBuf>,
    pub allow_host_bridge: bool,
    pub output: OutputFormat,
    pub sink: CliEventSink,
    pub cfg: SweeprsConfig,
    pub host_profile: TargetProfile,
}

/// Dispatches a parsed [`Commands`] value to its handler.
pub(crate) fn dispatch(ctx: CommandContext, command: Commands) -> CliResult<()> {
    match command {
        Commands::Profile => run_profile(ctx),
        Commands::Targets { command } => run_targets(ctx, command),
        Commands::Rules { command } => run_rules(ctx, command),
        Commands::Scan(args) => run_scan(ctx, args),
        Commands::Apply(args) => run_apply(ctx, args),
        Commands::Analyze(args) => run_analyze(ctx, args),
        Commands::Duplicates(args) => run_duplicates(ctx, args),
        Commands::Startup => run_startup(ctx),
        Commands::Quarantine { command } => run_quarantine(ctx, command),
        Commands::Mcp { command } => run_mcp(ctx, command),
        Commands::Config { command } => run_config(ctx, command),
    }
}

#[allow(unused_variables)]
fn run_profile(ctx: CommandContext) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
    let policy_ov = discover_policy_override(&host_profile, policy_file.as_deref())?;
    let effective_bridge = allow_host_bridge
        || policy_ov
            .as_ref()
            .and_then(|ov| ov.allow_host_bridge)
            .unwrap_or(false);
    let platform =
        HostPlatformAdapter::for_target_spec(&target)?.with_wsl_host_bridge(effective_bridge);
    let profile = platform.detect_profile()?;
    let warnings = platform.warnings_for(&profile);
    print_profile(&profile, &warnings, output)?;
    Ok(())
}

#[allow(unused_variables)]
fn run_targets(ctx: CommandContext, command: TargetsCommands) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
    match command {
        TargetsCommands::List => {
            let targets = discover_live_targets();
            print_targets_list(&targets, output)?;
        }
    }
    Ok(())
}

#[allow(unused_variables)]
fn run_rules(ctx: CommandContext, command: RulesCommands) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
    match command {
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
    }
    Ok(())
}

#[allow(unused_variables)]
fn run_scan(ctx: CommandContext, args: ScanArgs) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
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
        // Global [general] filter wiring (P0-3): union globs + age floor.
        exclude_globs: cfg.general.exclude_globs.clone(),
        min_age_hours_floor: Some(cfg.general.min_age_hours_temp),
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
    Ok(())
}

#[allow(unused_variables)]
fn run_apply(ctx: CommandContext, args: ApplyArgs) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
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
    Ok(())
}

#[allow(unused_variables)]
fn run_analyze(ctx: CommandContext, args: AnalyzeArgs) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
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
    Ok(())
}

#[allow(unused_variables)]
fn run_duplicates(ctx: CommandContext, args: DuplicatesArgs) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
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
    Ok(())
}

#[allow(unused_variables)]
fn run_startup(ctx: CommandContext) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
    let snapshot = inspect_startup_and_apps();
    print_startup_snapshot(&snapshot, output)?;
    Ok(())
}

#[allow(unused_variables)]
fn run_quarantine(ctx: CommandContext, command: QuarantineCommands) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
    match command {
        QuarantineCommands::List {
            rule_id,
            quarantine_dir,
        } => {
            let manager = open_quarantine_manager(&target, quarantine_dir, policy_file.as_deref())?;
            let entries = manager.list(rule_id.as_deref())?;
            print_quarantine_list(&entries, output)?;
        }
        QuarantineCommands::Restore {
            entry_id,
            overwrite,
            quarantine_dir,
        } => {
            let manager = open_quarantine_manager(&target, quarantine_dir, policy_file.as_deref())?;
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
            let manager = open_quarantine_manager(&target, quarantine_dir, policy_file.as_deref())?;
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
            let manager = open_quarantine_manager(&target, quarantine_dir, policy_file.as_deref())?;
            let max_age_days = max_age_days.unwrap_or(u64::from(cfg.general.quarantine_prune_days));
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
    }
    Ok(())
}

#[allow(unused_variables)]
fn run_mcp(ctx: CommandContext, command: McpCommands) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
    match command {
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
    }
    Ok(())
}

#[allow(unused_variables)]
fn run_config(ctx: CommandContext, command: ConfigCommands) -> CliResult<()> {
    let CommandContext {
        target,
        policy_file,
        allow_host_bridge,
        output,
        sink,
        cfg,
        host_profile,
    } = ctx;
    match command {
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
    }
    Ok(())
}
