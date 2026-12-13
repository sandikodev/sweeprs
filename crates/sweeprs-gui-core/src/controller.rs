//! Framework-agnostic GUI application controller wrapping `CleanerEngine`,
//! `QuarantineManager`, active `target_spec`, and `GuiBootstrap` snapshots.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, ApplyRequest, BoundaryPosture, CleanerEngine, CleanupCandidate,
    CleanupFilter, CoreError, DefaultCleanerEngine, EngineEvent, EventSink, ExecutionPlan,
    ExecutionReport, NoopSink, PlatformAdapter, PolicyOverride, QuarantineEntry, QuarantineManager,
    RiskTier, RuleDefinition, SafetyPolicy, ScanRequest, TargetKind, TargetProfile,
    CURRENT_SCHEMA_VERSION,
};
use sweeprs_platform::{
    default_system_policy_paths_with_env, discover_targets_with_runner, HostPlatformAdapter,
    OsTargetCommandRunner, PlatformDetector, PlatformError, TargetCommandRunner, VirtualTarget,
};
use sweeprs_rules::{
    build_catalog, load_policy_override_file, CatalogMode, CatalogSection, RuleCatalog, RulesError,
    TomlRuleProvider,
};
use thiserror::Error;

use crate::duplicates::{scan_duplicates, DuplicateReport, DuplicateScanRequest};
use crate::inspector::{
    detect_running_browsers, inspect_startup_and_apps, RunningProgram, SystemInspectionSnapshot,
};
use crate::tray::{TrayCapability, TrayMenuModel};
use crate::GuiTab;

/// Errors returned by [`GuiAppController`] initialization, target switching, or operations.
#[derive(Debug, Error)]
pub enum GuiError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core engine error: {0}")]
    Core(#[from] CoreError),

    #[error("rule provider error: {0}")]
    Rules(#[from] RulesError),

    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),

    #[error("invalid policy file '{path}': {reason}")]
    PolicyFile { path: PathBuf, reason: String },
}

/// Crate-local result alias for [`GuiError`].
pub type Result<T> = std::result::Result<T, GuiError>;

/// Configuration used to initialize [`GuiAppController`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuiConfig {
    pub target_spec: String,
    pub rules_dir: Option<PathBuf>,
    pub quarantine_dir: Option<PathBuf>,
    pub policy_file: Option<PathBuf>,
    pub allow_host_bridge: bool,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            target_spec: "host".to_string(),
            rules_dir: None,
            quarantine_dir: None,
            policy_file: None,
            allow_host_bridge: false,
        }
    }
}

/// Initial state snapshot pushed to a desktop GUI frontend on launch or target switch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiBootstrap {
    pub target_spec: String,
    pub profile: TargetProfile,
    pub available_targets: Vec<VirtualTarget>,
    pub app_catalog: RuleCatalog,
    pub effective_policy: SafetyPolicy,
    pub tray_model: TrayMenuModel,
    pub quarantine_entries: Vec<QuarantineEntry>,
}

/// Groups a [`RuleCatalog`] according to the semantics of a [`GuiTab`].
///
/// - [`GuiTab::HealthCheck`] keeps safe, reversible (`Quarantine`) rules grouped by domain.
/// - [`GuiTab::CustomClean`] returns the full domain-grouped catalog across all risk tiers.
/// - Non-rule tabs ([`GuiTab::DiskAnalyzer`], [`GuiTab::Quarantine`], [`GuiTab::VirtualTargets`])
///   return an empty section list.
#[must_use]
pub fn group_catalog_for_tab(catalog: &RuleCatalog, tab: GuiTab) -> RuleCatalog {
    match tab {
        GuiTab::HealthCheck => {
            let mut sections = Vec::new();
            let mut rule_count = 0usize;
            for section in &catalog.sections {
                let rules: Vec<_> = section
                    .rules
                    .iter()
                    .filter(|entry| {
                        entry.risk_tier == sweeprs_core::RiskTier::Safe
                            && entry.mode == CatalogMode::Quarantine
                    })
                    .cloned()
                    .collect();
                if rules.is_empty() {
                    continue;
                }
                rule_count += rules.len();
                sections.push(CatalogSection {
                    domain: section.domain,
                    title: section.title.clone(),
                    rules,
                });
            }
            RuleCatalog {
                pack_count: catalog.pack_count,
                rule_count,
                sections,
            }
        }
        GuiTab::CustomClean => catalog.clone(),
        GuiTab::DiskAnalyzer
        | GuiTab::DuplicateFinder
        | GuiTab::StartupAndApps
        | GuiTab::Quarantine
        | GuiTab::VirtualTargets
        | GuiTab::Settings => RuleCatalog {
            pack_count: catalog.pack_count,
            rule_count: 0,
            sections: Vec::new(),
        },
    }
}

/// Stateful desktop GUI controller orchestrating [`DefaultCleanerEngine`],
/// [`QuarantineManager`], target switching, and tray menu modeling.
pub struct GuiAppController {
    config: GuiConfig,
    engine: DefaultCleanerEngine<HostPlatformAdapter, TomlRuleProvider>,
    sink: Arc<dyn EventSink>,
    env_overrides: Option<HashMap<String, String>>,
    command_runner: Arc<dyn TargetCommandRunner>,
    os_name: String,
    active_plan: Option<ExecutionPlan>,
    last_report: Option<ExecutionReport>,
}

impl GuiAppController {
    /// Creates a [`GuiAppController`] with default configuration and a [`NoopSink`].
    ///
    /// # Errors
    ///
    /// Returns [`GuiError`] if host detection, rule loading, policy discovery, or
    /// quarantine initialization fails.
    pub fn new() -> Result<Self> {
        Self::with_config(GuiConfig::default(), Arc::new(NoopSink))
    }

    /// Creates a [`GuiAppController`] from `config` and an [`EventSink`] for streaming
    /// [`EngineEvent`] notifications.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError`] if the target specification, rules, policy, or quarantine
    /// directory fails validation.
    pub fn with_config(config: GuiConfig, sink: Arc<dyn EventSink>) -> Result<Self> {
        Self::build_with_env_and_runner(
            config,
            sink,
            None,
            Arc::new(OsTargetCommandRunner),
            std::env::consts::OS.to_string(),
        )
    }

    /// Creates a [`GuiAppController`] backed by a synthetic environment map, command runner,
    /// and OS name for deterministic offline testing.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError`] if target setup, rule loading, or quarantine setup fails.
    pub fn with_env_and_runner(
        config: GuiConfig,
        sink: Arc<dyn EventSink>,
        env: HashMap<String, String>,
        command_runner: Arc<dyn TargetCommandRunner>,
        os_name: impl Into<String>,
    ) -> Result<Self> {
        Self::build_with_env_and_runner(config, sink, Some(env), command_runner, os_name.into())
    }

    fn build_with_env_and_runner(
        config: GuiConfig,
        sink: Arc<dyn EventSink>,
        env_overrides: Option<HashMap<String, String>>,
        command_runner: Arc<dyn TargetCommandRunner>,
        os_name: String,
    ) -> Result<Self> {
        let engine = build_engine(&config, env_overrides.as_ref())?;
        Ok(Self {
            config,
            engine,
            sink,
            env_overrides,
            command_runner,
            os_name,
            active_plan: None,
            last_report: None,
        })
    }

    /// Returns the active target specification string (e.g. `"host"` or `"path:/tmp/..."`).
    #[must_use]
    pub fn target_spec(&self) -> &str {
        &self.config.target_spec
    }

    /// Returns the active [`TargetProfile`] detected for the current target.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if the underlying platform adapter fails to detect the profile.
    pub fn profile(&self) -> Result<TargetProfile> {
        Ok(self.engine.profile()?)
    }

    /// Returns the effective [`SafetyPolicy`] governing the active target.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if profile detection fails.
    pub fn effective_policy(&self) -> Result<SafetyPolicy> {
        let profile = self.engine.profile()?;
        Ok(self.engine.effective_policy(&profile))
    }

    /// Lists all [`RuleDefinition`] entries loaded by the engine's rule provider.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if the rule provider fails to load rules.
    pub fn list_rules(&self) -> Result<Vec<RuleDefinition>> {
        Ok(self.engine.list_rules()?)
    }

    /// Builds the full domain-grouped [`RuleCatalog`] from loaded rule packs.
    #[must_use]
    pub fn app_catalog(&self) -> RuleCatalog {
        build_catalog(self.engine.rule_provider().packs())
    }

    /// Returns the [`RuleCatalog`] filtered and grouped for the requested [`GuiTab`].
    #[must_use]
    pub fn tab_catalog(&self, tab: GuiTab) -> RuleCatalog {
        let catalog = self.app_catalog();
        group_catalog_for_tab(&catalog, tab)
    }

    /// Returns the most recent [`ExecutionPlan`] produced by [`Self::scan`], if any.
    #[must_use]
    pub fn active_plan(&self) -> Option<&ExecutionPlan> {
        self.active_plan.as_ref()
    }

    /// Returns the most recent [`ExecutionReport`] produced by [`Self::apply`], if any.
    #[must_use]
    pub fn last_report(&self) -> Option<&ExecutionReport> {
        self.last_report.as_ref()
    }

    /// Returns a reference to the underlying [`QuarantineManager`].
    #[must_use]
    pub fn quarantine_manager(&self) -> &QuarantineManager {
        self.engine.quarantine_manager()
    }

    /// Produces a complete [`GuiBootstrap`] snapshot for frontend initialization or refresh.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError`] if profile detection or quarantine listing fails.
    pub fn bootstrap(&self) -> Result<GuiBootstrap> {
        let profile = self.engine.profile()?;
        let effective_policy = self.engine.effective_policy(&profile);
        let available_targets = self.list_targets();
        let app_catalog = self.app_catalog();
        let quarantine_entries = self.quarantine_list()?;
        let tray_model = self.build_tray_model(&available_targets, quarantine_entries.len());

        Ok(GuiBootstrap {
            target_spec: self.config.target_spec.clone(),
            profile,
            available_targets,
            app_catalog,
            effective_policy,
            tray_model,
            quarantine_entries,
        })
    }

    /// Discovers available [`VirtualTarget`] instances (`host`, WSL, Docker, Podman).
    #[must_use]
    pub fn list_targets(&self) -> Vec<VirtualTarget> {
        let env = self.current_env();
        discover_targets_with_runner(self.command_runner.as_ref(), &env)
    }

    /// Switches the active virtual target specification (`host`, `path:<dir>`, `docker:<name>`,
    /// `podman:<name>`, `wsl:<distro>`) and returns a refreshed [`GuiBootstrap`] snapshot.
    ///
    /// If the new target fails validation, the existing controller state remains unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError`] if `spec` is invalid or fails boundary/profile validation.
    pub fn switch_target(&mut self, spec: &str) -> Result<GuiBootstrap> {
        let mut next_config = self.config.clone();
        next_config.target_spec = spec.trim().to_string();

        let next_engine = build_engine(&next_config, self.env_overrides.as_ref())?;
        let _ = next_engine.profile()?;

        self.config = next_config;
        self.engine = next_engine;
        self.active_plan = None;
        self.last_report = None;

        self.bootstrap()
    }

    /// Runs a read-only disk usage analysis via [`CleanerEngine::analyze`], emitting
    /// [`EngineEvent::DiskAnalysisCompleted`].
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if boundary checks or filesystem traversal fail.
    pub fn analyze(&self, request: &AnalyzeRequest) -> Result<AnalyzeReport> {
        Ok(self.engine.analyze(request, self.sink.as_ref())?)
    }

    /// Runs a phase-1 analyze-only scan via [`CleanerEngine::scan`], storing the resulting
    /// [`ExecutionPlan`] so [`Self::tray_model`] reflects current plan status.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if rule loading, profile detection, or path scanning fails.
    pub fn scan(&mut self, request: &ScanRequest) -> Result<ExecutionPlan> {
        let plan = self.engine.scan(request, self.sink.as_ref())?;
        self.active_plan = Some(plan.clone());
        Ok(plan)
    }

    /// Executes phase-2 digest-verified cleanup via [`CleanerEngine::apply`] and updates
    /// controller report state for tray status reporting.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if digest verification or profile compatibility fails.
    pub fn apply(&mut self, request: &ApplyRequest) -> Result<ExecutionReport> {
        let report = self.engine.apply(request, self.sink.as_ref())?;
        self.last_report = Some(report.clone());
        Ok(report)
    }

    /// Lists all persisted [`QuarantineEntry`] records in the active quarantine store.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if reading quarantine manifests fails.
    pub fn quarantine_list(&self) -> Result<Vec<QuarantineEntry>> {
        Ok(self.engine.quarantine_manager().list(None)?)
    }

    /// Restores a staged quarantine entry back to its original path and emits
    /// [`EngineEvent::QuarantineRestored`].
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if the entry is missing, conflicts without `overwrite`,
    /// or violates symlink safety.
    pub fn quarantine_restore(&self, entry_id: &str, overwrite: bool) -> Result<QuarantineEntry> {
        let entry = self
            .engine
            .quarantine_manager()
            .restore(entry_id, overwrite)?;
        self.sink.emit(EngineEvent::QuarantineRestored {
            entry_id: entry.entry_id.clone(),
            restored_path: entry.original_path.clone(),
        });
        Ok(entry)
    }

    /// Permanently removes a single staged quarantine entry by `entry_id` and emits
    /// [`EngineEvent::QuarantinePurged`].
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if the entry does not exist or manifest removal fails.
    pub fn quarantine_purge(&self, entry_id: &str) -> Result<QuarantineEntry> {
        let purged = self.engine.quarantine_manager().purge(entry_id)?;
        self.sink.emit(EngineEvent::QuarantinePurged {
            entry_id: purged.entry_id.clone(),
            bytes_purged: purged.bytes,
        });
        Ok(purged)
    }

    /// Scans `request.roots` read-only for duplicate files honoring active target boundaries.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError`] if validation or traversal fails.
    pub fn find_duplicates(&self, request: &DuplicateScanRequest) -> Result<DuplicateReport> {
        let profile = self.engine.profile()?;
        let policy = self.engine.effective_policy(&profile);
        Ok(scan_duplicates(
            request,
            &profile,
            &policy,
            self.config.allow_host_bridge,
        )?)
    }

    /// Safely stages individual selected file paths into [`QuarantineManager`] after validating
    /// every path against [`SafetyPolicy`] and [`PlatformAdapter::authorize_path`].
    ///
    /// # Errors
    ///
    /// Returns [`GuiError`] if a path fails policy/boundary validation or quarantine staging fails.
    pub fn quarantine_files(
        &self,
        paths: &[PathBuf],
        rule_id: &str,
    ) -> Result<Vec<QuarantineEntry>> {
        let profile = self.engine.profile()?;
        let policy = self.engine.effective_policy(&profile);
        let platform = self.engine.platform();
        let qm = self.engine.quarantine_manager();
        let filter = CleanupFilter {
            include_hidden: true,
            ..CleanupFilter::default()
        };

        let mut staged = Vec::new();
        for (idx, path) in paths.iter().enumerate() {
            let (bytes, file_count) = platform.measure_path(path, &filter)?;
            let candidate = CleanupCandidate {
                id: format!("manual-{idx:04}"),
                rule_id: rule_id.to_string(),
                path: path.clone(),
                estimated_bytes: bytes,
                file_count,
                risk_tier: RiskTier::Moderate,
                target_kind: TargetKind::Cache,
                reason: "User-selected duplicate cleanup".to_string(),
                reversible: true,
                advisory_only: false,
                filter: filter.clone(),
            };
            policy.validate_candidate(&candidate, &profile)?;
            platform.authorize_path(path, &profile, &policy)?;
            let entry = qm.stage_with(path, rule_id, bytes, |src, dest| {
                platform.quarantine_path(src, dest, &filter, &profile)
            })?;
            staged.push(entry);
        }
        Ok(staged)
    }

    /// Lists running web browser processes on the host for pre-clean lock confirmation.
    #[must_use]
    pub fn running_browsers(&self) -> Vec<RunningProgram> {
        detect_running_browsers()
    }

    /// Inspects startup entries and installed packages safely (read-only).
    #[must_use]
    pub fn inspect_system(&self) -> SystemInspectionSnapshot {
        inspect_startup_and_apps()
    }

    /// Permanently prunes staged quarantine entries at least `max_age_days` old and emits
    /// [`EngineEvent::QuarantinePurged`] for each removed entry.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if listing or purging quarantine entries fails.
    pub fn quarantine_prune(&self, max_age_days: u64) -> Result<Vec<QuarantineEntry>> {
        let max_age_secs = max_age_days.saturating_mul(86_400);
        let pruned = self
            .engine
            .quarantine_manager()
            .prune_expired(max_age_secs)?;
        for entry in &pruned {
            self.sink.emit(EngineEvent::QuarantinePurged {
                entry_id: entry.entry_id.clone(),
                bytes_purged: entry.bytes,
            });
        }
        Ok(pruned)
    }

    /// Builds a fresh [`TrayMenuModel`] reflecting current desktop capability, discovered
    /// virtual targets, active [`ExecutionPlan`] status, and quarantine entry count.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError::Core`] if listing quarantine entries fails.
    pub fn tray_model(&self) -> Result<TrayMenuModel> {
        let targets = self.list_targets();
        let quarantine_count = self.quarantine_list()?.len();
        Ok(self.build_tray_model(&targets, quarantine_count))
    }

    fn build_tray_model(
        &self,
        targets: &[VirtualTarget],
        quarantine_count: usize,
    ) -> TrayMenuModel {
        let env = self.current_env();
        let capability = TrayCapability::detect_from_env(&self.os_name, &env);
        TrayMenuModel::build(
            capability,
            &self.config.target_spec,
            targets,
            self.active_plan.as_ref(),
            self.last_report.as_ref(),
            quarantine_count,
        )
    }

    fn current_env(&self) -> HashMap<String, String> {
        match &self.env_overrides {
            Some(map) => map.clone(),
            None => std::env::vars().collect(),
        }
    }
}

fn build_engine(
    config: &GuiConfig,
    env_overrides: Option<&HashMap<String, String>>,
) -> Result<DefaultCleanerEngine<HostPlatformAdapter, TomlRuleProvider>> {
    let base_adapter = match env_overrides {
        Some(env) => {
            HostPlatformAdapter::for_target_spec_with_env(&config.target_spec, env.clone())?
        }
        None => HostPlatformAdapter::for_target_spec(&config.target_spec)?,
    };

    let env_map = match env_overrides {
        Some(env) => env.clone(),
        None => std::env::vars().collect(),
    };
    let host_profile = PlatformDetector::with_env(env_map.clone()).detect_profile()?;
    let policy_override =
        discover_policy_override(&host_profile, &env_map, config.policy_file.as_deref())?;

    let effective_bridge = config.allow_host_bridge
        || policy_override
            .as_ref()
            .and_then(|ov| ov.allow_host_bridge)
            .unwrap_or(false);

    let platform = base_adapter.with_wsl_host_bridge(effective_bridge);
    let profile = platform.detect_profile()?;

    let mut policy = SafetyPolicy::default_for(&profile);
    if let Some(ov) = &policy_override {
        policy = policy.with_override(ov);
    }
    if effective_bridge {
        policy.allow_host_bridge = true;
    }

    let rules = match &config.rules_dir {
        Some(dir) => TomlRuleProvider::from_dir(dir)?,
        None => TomlRuleProvider::with_embedded_defaults()?,
    };

    let quarantine_profile = if matches!(
        profile.boundary,
        BoundaryPosture::Container | BoundaryPosture::IsolatedGuest
    ) {
        &host_profile
    } else {
        &profile
    };

    let qdir = config
        .quarantine_dir
        .clone()
        .or_else(|| {
            policy_override
                .as_ref()
                .and_then(|ov| ov.quarantine_dir.clone())
        })
        .unwrap_or_else(|| default_quarantine_dir(quarantine_profile, &env_map));

    let quarantine = match policy_override
        .as_ref()
        .and_then(|ov| ov.quarantine_max_total_bytes)
    {
        Some(max_bytes) => QuarantineManager::new_with_budget(qdir, max_bytes)?,
        None => QuarantineManager::new(qdir)?,
    };

    let engine = if policy_override.is_some() || effective_bridge {
        DefaultCleanerEngine::with_policy(platform, rules, quarantine, policy)
    } else {
        DefaultCleanerEngine::new(platform, rules, quarantine)
    };
    Ok(engine)
}

fn discover_policy_override(
    host_profile: &TargetProfile,
    env: &HashMap<String, String>,
    explicit_policy_file: Option<&Path>,
) -> Result<Option<PolicyOverride>> {
    if let Some(path) = explicit_policy_file {
        return load_policy_override(path).map(Some);
    }

    for candidate in default_system_policy_paths_with_env(host_profile, env) {
        if fs::metadata(&candidate).is_ok_and(|meta| meta.is_file()) {
            return load_policy_override(&candidate).map(Some);
        }
    }

    Ok(None)
}

fn load_policy_override(path: &Path) -> Result<PolicyOverride> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    let parsed = match ext.as_deref() {
        Some("json") => {
            let raw = fs::read_to_string(path).map_err(|err| GuiError::PolicyFile {
                path: path.to_path_buf(),
                reason: err.to_string(),
            })?;
            serde_json::from_str::<PolicyOverride>(&raw).map_err(|err| GuiError::PolicyFile {
                path: path.to_path_buf(),
                reason: err.to_string(),
            })?
        }
        Some("toml") => load_policy_override_file(path)?,
        _ => {
            let raw = fs::read_to_string(path).map_err(|err| GuiError::PolicyFile {
                path: path.to_path_buf(),
                reason: err.to_string(),
            })?;
            if raw.trim_start().starts_with('{') {
                serde_json::from_str::<PolicyOverride>(&raw).map_err(|err| {
                    GuiError::PolicyFile {
                        path: path.to_path_buf(),
                        reason: err.to_string(),
                    }
                })?
            } else {
                load_policy_override_file(path)?
            }
        }
    };

    if parsed.schema_version == 0 || parsed.schema_version > CURRENT_SCHEMA_VERSION {
        return Err(GuiError::PolicyFile {
            path: path.to_path_buf(),
            reason: format!(
                "unsupported schema_version {} (supported: 1..={CURRENT_SCHEMA_VERSION})",
                parsed.schema_version
            ),
        });
    }

    Ok(parsed)
}

fn default_quarantine_dir(profile: &TargetProfile, env: &HashMap<String, String>) -> PathBuf {
    if profile.target_id == "windows_native" {
        if let Some(local_app_data) = env
            .get("LOCALAPPDATA")
            .map(String::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return PathBuf::from(local_app_data)
                .join("sweeprs")
                .join("quarantine");
        }
        return profile.cache_dir.join("sweeprs").join("quarantine");
    }

    if let Some(xdg_data_home) = env
        .get("XDG_DATA_HOME")
        .map(String::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return PathBuf::from(xdg_data_home)
            .join("sweeprs")
            .join("quarantine");
    }

    profile
        .home_dir
        .join(".local")
        .join("share")
        .join("sweeprs")
        .join("quarantine")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use sweeprs_core::{ExecutionMode, OutcomeStatus, RiskTier, VecSink};
    use sweeprs_platform::CommandOutput;
    use sweeprs_rules::CatalogDomain;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct MockRunner {
        wsl_stdout: Option<String>,
        docker_stdout: Option<String>,
    }

    impl TargetCommandRunner for MockRunner {
        fn run(&self, program: &str, _args: &[&str]) -> sweeprs_platform::Result<CommandOutput> {
            match program {
                "wsl.exe" => match &self.wsl_stdout {
                    Some(stdout) => Ok(CommandOutput {
                        status_code: 0,
                        stdout: stdout.clone(),
                        stderr: String::new(),
                    }),
                    None => Err(PlatformError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "wsl.exe not found",
                    ))),
                },
                "docker" => match &self.docker_stdout {
                    Some(stdout) => Ok(CommandOutput {
                        status_code: 0,
                        stdout: stdout.clone(),
                        stderr: String::new(),
                    }),
                    None => Err(PlatformError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "docker not found",
                    ))),
                },
                _ => Err(PlatformError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "not found",
                ))),
            }
        }
    }

    fn temp_workspace(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "sweeprs-gui-core-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("temp workspace dir should be created");
        fs::canonicalize(&root).unwrap_or(root)
    }

    fn base_env(home: &Path) -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
        env.insert(
            "XDG_CACHE_HOME".to_string(),
            home.join(".cache").to_string_lossy().into_owned(),
        );
        env.insert(
            "XDG_DATA_HOME".to_string(),
            home.join(".local/share").to_string_lossy().into_owned(),
        );
        env.insert("XDG_CURRENT_DESKTOP".to_string(), "KDE".to_string());
        env.insert("XDG_SESSION_TYPE".to_string(), "wayland".to_string());
        env.insert("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string());
        env
    }

    #[test]
    fn bootstrap_and_target_switching_preserve_safety_and_update_tray() {
        let root = temp_workspace("switch");
        let home = root.join("home");
        let sandbox = root.join("sandbox");
        let quarantine = root.join("quarantine");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&sandbox).unwrap();

        let runner = Arc::new(MockRunner {
            wsl_stdout: Some("Ubuntu-24.04\n".to_string()),
            docker_stdout: Some("dev-box\tubuntu:24.04\tUp 1 hour\n".to_string()),
        });
        let sink = Arc::new(VecSink::new());
        let config = GuiConfig {
            target_spec: "host".to_string(),
            rules_dir: None,
            quarantine_dir: Some(quarantine),
            policy_file: None,
            allow_host_bridge: false,
        };

        let mut controller =
            GuiAppController::with_env_and_runner(config, sink, base_env(&home), runner, "linux")
                .expect("controller should initialize");

        let boot = controller.bootstrap().expect("bootstrap should succeed");
        assert_eq!(boot.target_spec, "host");
        assert!(boot.app_catalog.rule_count > 0);
        assert!(boot
            .available_targets
            .iter()
            .any(|t| t.id == "wsl:Ubuntu-24.04"));
        assert!(boot
            .available_targets
            .iter()
            .any(|t| t.id == "docker:dev-box"));

        let path_spec = format!("path:{}", sandbox.display());
        let switched = controller
            .switch_target(&path_spec)
            .expect("switching to path target should succeed");
        assert_eq!(switched.target_spec, path_spec);
        assert_eq!(switched.profile.boundary, BoundaryPosture::ScopedSandbox);
        assert_eq!(switched.profile.confined_roots, vec![sandbox.clone()]);
        assert_eq!(switched.tray_model.active_target_spec, path_spec);

        let wsl_switched = controller
            .switch_target("wsl:Ubuntu-24.04")
            .expect("switching to wsl target should succeed");
        assert_eq!(wsl_switched.profile.target_id, "windows_wsl");
        assert_eq!(
            wsl_switched.profile.boundary,
            BoundaryPosture::IsolatedGuest
        );

        // Invalid target switch must fail cleanly without corrupting current active target.
        let err = controller
            .switch_target("path:/definitely/missing/sweeprs/dir")
            .expect_err("missing directory target should fail");
        assert!(matches!(err, GuiError::Platform(_)));
        assert_eq!(controller.target_spec(), "wsl:Ubuntu-24.04");
    }

    #[test]
    fn scan_apply_quarantine_and_restore_roundtrip_emits_events() {
        let root = temp_workspace("roundtrip");
        let home = root.join("home");
        let rules_dir = root.join("rules");
        let quarantine_dir = root.join("quarantine");
        let cache_dir = home.join(".cache").join("demo-app");
        let cached_file = cache_dir.join("cache.bin");
        let active_lock = cache_dir.join("active.lock");

        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(&cached_file, b"synthetic-cache-payload").unwrap();
        fs::write(&active_lock, b"locked").unwrap();

        let rule_toml = r#"
[pack]
id = "gui.test.pack"
title = "GUI Test Pack"
description = "Synthetic test rules for gui-core roundtrip"
version = "0.1.0"

[[rules]]
id = "common.gui.demo-cache"
title = "Demo Cache"
description = "Synthetic user cache"
target_ids = ["linux", "mac_os", "android", "windows_native", "windows_wsl"]
family_tags = []
abi_allowlist = []
requires_privilege = "user"
sandbox_compatible = true
risk_tier = "safe"
target_kind = "cache"
paths = ["${HOME}/.cache/demo-app"]
exclude_globs = ["*.lock"]
reversible = true
advisory_only = false
maintainers = ["tests"]
verification_notes = "synthetic test"
"#;
        fs::write(rules_dir.join("test.toml"), rule_toml).unwrap();

        let sink = Arc::new(VecSink::new());
        let runner = Arc::new(MockRunner {
            wsl_stdout: None,
            docker_stdout: None,
        });
        let config = GuiConfig {
            target_spec: format!("path:{}", home.display()),
            rules_dir: Some(rules_dir),
            quarantine_dir: Some(quarantine_dir),
            policy_file: None,
            allow_host_bridge: false,
        };

        let mut controller = GuiAppController::with_env_and_runner(
            config,
            sink.clone(),
            base_env(&home),
            runner,
            "linux",
        )
        .expect("controller should build");

        let analyze_report = controller
            .analyze(&AnalyzeRequest {
                root: home.clone(),
                max_depth: 3,
                top_n: 10,
                min_bytes: 0,
                include_hidden: true,
            })
            .expect("analyze should succeed");
        assert!(analyze_report.total_bytes > 0);

        let plan = controller
            .scan(&ScanRequest {
                rule_ids: vec!["common.gui.demo-cache".to_string()],
                categories: Vec::new(),
                max_risk_tier: RiskTier::Safe,
                include_hidden: false,
            })
            .expect("scan should succeed");
        assert_eq!(plan.candidates.len(), 1);

        let tray_after_scan = controller.tray_model().expect("tray_model should build");
        assert!(tray_after_scan.status_label.contains("1 candidate(s)"));

        let report = controller
            .apply(&ApplyRequest {
                plan: plan.clone(),
                expected_digest: plan.plan_digest.clone(),
                mode: ExecutionMode::Quarantine,
            })
            .expect("apply quarantine should succeed");
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].status, OutcomeStatus::Quarantined);
        assert!(
            !cached_file.exists(),
            "cache file should be moved to quarantine"
        );
        assert!(
            active_lock.exists(),
            "excluded lockfile must remain untouched"
        );

        let entry_id = report.outcomes[0]
            .quarantine_entry_id
            .clone()
            .expect("quarantine entry id should be present");
        let entries = controller.quarantine_list().expect("list should succeed");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].entry_id, entry_id);

        let restored = controller
            .quarantine_restore(&entry_id, false)
            .expect("restore should succeed");
        assert_eq!(restored.entry_id, entry_id);
        assert!(cached_file.exists(), "cache file should be restored");
        assert!(controller.quarantine_list().unwrap().is_empty());

        let events = sink.events();
        assert!(events
            .iter()
            .any(|e| matches!(e, EngineEvent::DiskAnalysisCompleted { .. })));
        assert!(events
            .iter()
            .any(|e| matches!(e, EngineEvent::PlanCreated { .. })));
        assert!(events
            .iter()
            .any(|e| matches!(e, EngineEvent::ApplyCompleted { .. })));
        assert!(events
            .iter()
            .any(|e| matches!(e, EngineEvent::QuarantineRestored { .. })));
    }

    #[test]
    fn quarantine_prune_purges_aged_entries_and_updates_tray_status() {
        let root = temp_workspace("prune");
        let home = root.join("home");
        let rules_dir = root.join("rules");
        let quarantine_dir = root.join("quarantine");
        let cache_dir = home.join(".cache").join("prune-app");
        let cached_file = cache_dir.join("stale.bin");

        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(&cached_file, b"stale-cache-data").unwrap();

        let rule_toml = r#"
[pack]
id = "gui.test.prune"
title = "GUI Test Prune Pack"
description = "Synthetic test rule for prune"
version = "0.1.0"

[[rules]]
id = "common.gui.prune-cache"
title = "Prune Cache"
description = "Synthetic user cache"
target_ids = ["linux", "mac_os", "android", "windows_native", "windows_wsl"]
family_tags = []
abi_allowlist = []
requires_privilege = "user"
sandbox_compatible = true
risk_tier = "safe"
target_kind = "cache"
paths = ["${HOME}/.cache/prune-app"]
exclude_globs = ["*.lock"]
reversible = true
advisory_only = false
maintainers = ["tests"]
verification_notes = "synthetic test"
"#;
        fs::write(rules_dir.join("prune.toml"), rule_toml).unwrap();

        let sink = Arc::new(VecSink::new());
        let mut controller = GuiAppController::with_env_and_runner(
            GuiConfig {
                target_spec: format!("path:{}", home.display()),
                rules_dir: Some(rules_dir),
                quarantine_dir: Some(quarantine_dir),
                policy_file: None,
                allow_host_bridge: false,
            },
            sink.clone(),
            base_env(&home),
            Arc::new(MockRunner {
                wsl_stdout: None,
                docker_stdout: None,
            }),
            "linux",
        )
        .expect("controller should build");

        let plan = controller
            .scan(&ScanRequest {
                rule_ids: vec!["common.gui.prune-cache".to_string()],
                categories: Vec::new(),
                max_risk_tier: RiskTier::Safe,
                include_hidden: false,
            })
            .expect("scan should succeed");

        let report = controller
            .apply(&ApplyRequest {
                plan: plan.clone(),
                expected_digest: plan.plan_digest.clone(),
                mode: ExecutionMode::Quarantine,
            })
            .expect("apply should succeed");
        assert_eq!(report.outcomes.len(), 1);

        let tray_after_apply = controller.tray_model().expect("tray_model should build");
        assert!(matches!(
            tray_after_apply.plan_summary,
            crate::TrayPlanSummary::Applied { .. }
        ));
        assert!(tray_after_apply.status_label.contains("reclaimed"));

        let pruned = controller
            .quarantine_prune(0)
            .expect("prune with 0 days should purge staged entry");
        assert_eq!(pruned.len(), 1);
        assert!(controller.quarantine_list().unwrap().is_empty());
        assert!(sink
            .events()
            .iter()
            .any(|e| matches!(e, EngineEvent::QuarantinePurged { .. })));
    }

    #[test]
    fn health_check_and_custom_clean_group_catalog_correctly() {
        let root = temp_workspace("catalog");
        let home = root.join("home");
        let quarantine = root.join("quarantine");
        fs::create_dir_all(&home).unwrap();

        let controller = GuiAppController::with_env_and_runner(
            GuiConfig {
                target_spec: "host".to_string(),
                rules_dir: None,
                quarantine_dir: Some(quarantine),
                policy_file: None,
                allow_host_bridge: false,
            },
            Arc::new(NoopSink),
            base_env(&home),
            Arc::new(MockRunner {
                wsl_stdout: None,
                docker_stdout: None,
            }),
            "linux",
        )
        .expect("controller should initialize");

        let custom = controller.tab_catalog(GuiTab::CustomClean);
        let health = controller.tab_catalog(GuiTab::HealthCheck);
        let analyzer = controller.tab_catalog(GuiTab::DiskAnalyzer);

        assert_eq!(custom.sections.len(), CatalogDomain::ALL.len());
        assert!(health.rule_count > 0);
        assert!(health.rule_count < custom.rule_count);
        assert!(analyzer.sections.is_empty());

        for section in &health.sections {
            for rule in &section.rules {
                assert_eq!(rule.risk_tier, RiskTier::Safe);
                assert_eq!(rule.mode, CatalogMode::Quarantine);
            }
        }
    }

    #[test]
    fn duplicate_quarantine_and_purge_roundtrip_works() {
        let root = temp_workspace("dup-roundtrip");
        let home = root.join("home");
        let docs = home.join("docs");
        let quarantine = root.join("quarantine");
        fs::create_dir_all(&docs).unwrap();
        let dup_a = docs.join("file_a.dat");
        let dup_b = docs.join("file_b.dat");
        fs::write(&dup_a, b"duplicate-content-payload").unwrap();
        fs::write(&dup_b, b"duplicate-content-payload").unwrap();

        let controller = GuiAppController::with_env_and_runner(
            GuiConfig {
                target_spec: format!("path:{}", home.display()),
                rules_dir: None,
                quarantine_dir: Some(quarantine),
                policy_file: None,
                allow_host_bridge: false,
            },
            Arc::new(NoopSink),
            base_env(&home),
            Arc::new(MockRunner {
                wsl_stdout: None,
                docker_stdout: None,
            }),
            "linux",
        )
        .expect("controller should initialize");

        let report = controller
            .find_duplicates(&DuplicateScanRequest {
                roots: vec![docs],
                ..DuplicateScanRequest::default()
            })
            .unwrap();
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].files.len(), 2);

        let staged = controller
            .quarantine_files(std::slice::from_ref(&dup_b), "tools.duplicate-finder")
            .unwrap();
        assert_eq!(staged.len(), 1);
        assert!(!dup_b.exists());
        assert!(dup_a.exists());

        controller.quarantine_purge(&staged[0].entry_id).unwrap();
        assert!(controller.quarantine_list().unwrap().is_empty());
    }
}
