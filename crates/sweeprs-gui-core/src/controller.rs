//! Framework-agnostic GUI application controller wrapping `CleanerEngine`,
//! `QuarantineManager`, active `target_spec`, and `GuiBootstrap` snapshots.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
#[cfg(test)]
use sweeprs_core::BoundaryPosture;
use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, ApplyRequest, CleanerEngine, CleanupCandidate, CleanupFilter,
    CoreError, DefaultCleanerEngine, EngineEvent, EventSink, ExecutionPlan, ExecutionReport,
    NoopSink, PlatformAdapter, QuarantineEntry, QuarantineManager, RiskTier, RuleDefinition,
    SafetyPolicy, ScanRequest, TargetKind, TargetProfile,
};
use sweeprs_platform::{
    discover_targets_with_runner,
    runtime::{
        build_host_runtime_for_target_with_options, platform_error_for_engine_error, HostOptions,
    },
    HostPlatformAdapter, OsTargetCommandRunner, PlatformError, TargetCommandRunner, VirtualTarget,
};
use sweeprs_rules::{
    build_catalog, CatalogMode, CatalogSection, RuleCatalog, RulesError, TomlRuleProvider,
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
pub struct GuiLaunchConfig {
    pub target_spec: String,
    pub rules_dir: Option<PathBuf>,
    pub quarantine_dir: Option<PathBuf>,
    pub policy_file: Option<PathBuf>,
    pub allow_host_bridge: bool,
}

impl Default for GuiLaunchConfig {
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
    config: GuiLaunchConfig,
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
        Self::with_config(GuiLaunchConfig::default(), Arc::new(NoopSink))
    }

    /// Creates a [`GuiAppController`] from `config` and an [`EventSink`] for streaming
    /// [`EngineEvent`] notifications.
    ///
    /// # Errors
    ///
    /// Returns [`GuiError`] if the target specification, rules, policy, or quarantine
    /// directory fails validation.
    pub fn with_config(config: GuiLaunchConfig, sink: Arc<dyn EventSink>) -> Result<Self> {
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
        config: GuiLaunchConfig,
        sink: Arc<dyn EventSink>,
        env: HashMap<String, String>,
        command_runner: Arc<dyn TargetCommandRunner>,
        os_name: impl Into<String>,
    ) -> Result<Self> {
        Self::build_with_env_and_runner(config, sink, Some(env), command_runner, os_name.into())
    }

    fn build_with_env_and_runner(
        config: GuiLaunchConfig,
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
    config: &GuiLaunchConfig,
    env_overrides: Option<&HashMap<String, String>>,
) -> Result<DefaultCleanerEngine<HostPlatformAdapter, TomlRuleProvider>> {
    let rules = match &config.rules_dir {
        Some(dir) => TomlRuleProvider::from_dir(dir)?,
        None => TomlRuleProvider::with_embedded_defaults()?,
    };
    let options = HostOptions {
        target_spec: Some(config.target_spec.clone()),
        quarantine_dir: config.quarantine_dir.clone(),
        config_or_policy: config.policy_file.clone(),
        allow_host_bridge: config.allow_host_bridge,
        env_overrides: env_overrides.cloned(),
    };
    let runtime = build_host_runtime_for_target_with_options(rules, &options).map_err(|err| {
        match platform_error_for_engine_error(&err) {
            Some(platform_err) => GuiError::Platform(platform_err),
            None => GuiError::Core(err),
        }
    })?;
    Ok(runtime.engine)
}

#[cfg(test)]
mod tests;
