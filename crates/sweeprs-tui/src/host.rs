//! Host orchestration: drives the engine and folds events into the view model.

use std::sync::{Arc, Mutex};

use sweeprs_core::{
    format_bytes, AnalyzeRequest, ApplyRequest, CleanerEngine, CoreError, DefaultCleanerEngine,
    EngineEvent, EventSink, ExecutionMode, ExecutionPlan, ExecutionReport, PlatformAdapter,
    QuarantineEntry, Result, RuleProvider, ScanRequest, TargetProfile,
};

use crate::command::TuiCommand;
use crate::model::{TuiPanel, TuiViewModel};

/// Thread-safe [`EventSink`] adapter feeding [`EngineEvent`] updates into [`TuiViewModel`].
#[derive(Clone, Debug)]
pub struct TuiEventConsumer {
    model: Arc<Mutex<TuiViewModel>>,
}

impl TuiEventConsumer {
    /// Creates a [`TuiEventConsumer`] backed by an existing shared [`TuiViewModel`].
    pub fn new(model: Arc<Mutex<TuiViewModel>>) -> Self {
        Self { model }
    }

    /// Allocates a paired `(TuiEventConsumer, Arc<Mutex<TuiViewModel>>)`.
    pub fn shared() -> (Self, Arc<Mutex<TuiViewModel>>) {
        let model = Arc::new(Mutex::new(TuiViewModel::new()));
        (Self::new(Arc::clone(&model)), model)
    }

    /// Returns a reference to the shared [`TuiViewModel`] handle.
    pub fn view_model(&self) -> &Arc<Mutex<TuiViewModel>> {
        &self.model
    }
}

impl EventSink for TuiEventConsumer {
    fn emit(&self, event: EngineEvent) {
        if let Ok(mut guard) = self.model.lock() {
            guard.apply_event(&event);
        }
    }
}

/// Decoupled TUI host orchestrating [`DefaultCleanerEngine`] via [`TuiEventConsumer`].
pub struct TuiHost<P, R> {
    engine: DefaultCleanerEngine<P, R>,
    consumer: TuiEventConsumer,
    model: Arc<Mutex<TuiViewModel>>,
    last_scan_request: Mutex<ScanRequest>,
}

impl<P: PlatformAdapter, R: RuleProvider> TuiHost<P, R> {
    /// Creates a [`TuiHost`] wrapping `engine` with a fresh [`TuiViewModel`] and [`TuiEventConsumer`].
    pub fn new(engine: DefaultCleanerEngine<P, R>) -> Self {
        let (consumer, model) = TuiEventConsumer::shared();
        Self {
            engine,
            consumer,
            model,
            last_scan_request: Mutex::new(ScanRequest::default()),
        }
    }

    /// Returns a cloned snapshot of the current [`TuiViewModel`].
    pub fn snapshot(&self) -> TuiViewModel {
        self.model
            .lock()
            .expect("TuiViewModel mutex poisoned")
            .clone()
    }

    /// Provides mutable access to the view model for UI navigation actions.
    pub fn update_view<F, T>(&self, f: F) -> T
    where
        F: FnOnce(&mut TuiViewModel) -> T,
    {
        let mut guard = self.model.lock().expect("TuiViewModel mutex poisoned");
        f(&mut guard)
    }

    /// Runs an analyze-only scan through `CleanerEngine::scan`, streaming events into [`TuiViewModel`].
    pub fn scan(&self, request: &ScanRequest) -> Result<ExecutionPlan> {
        // Remember the request so rescan repeats it exactly (e.g. a configured
        // `include_hidden` from the initial scan) instead of falling back to defaults.
        if let Ok(mut slot) = self.last_scan_request.lock() {
            *slot = request.clone();
        }
        match self.engine.scan(request, &self.consumer) {
            Ok(plan) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_plan(plan.clone());
                }
                Ok(plan)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Probes the active [`TargetProfile`] and updates [`TuiViewModel::profile`].
    pub fn probe_profile(&self) -> Result<TargetProfile> {
        match self.engine.profile() {
            Ok(profile) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.status_message =
                        format!("Profiled {} ({})", profile.target_id, profile.boundary);
                    guard.profile = Some(profile.clone());
                }
                Ok(profile)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Runs disk analysis on the target home directory (or `.`) and streams events into [`TuiViewModel`].
    pub fn analyze_default(&self) -> Result<()> {
        let root = self
            .engine
            .profile()
            .map(|p| p.home_dir)
            .unwrap_or_else(|_| std::path::PathBuf::from("."));
        let req = AnalyzeRequest {
            root,
            ..AnalyzeRequest::default()
        };
        match self.engine.analyze(&req, &self.consumer) {
            Ok(_) => Ok(()),
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Executes the currently loaded [`ExecutionPlan`] using its verified `plan_digest`.
    pub fn apply_current_plan(&self, mode: ExecutionMode) -> Result<ExecutionReport> {
        let plan = {
            let guard = self.model.lock().expect("TuiViewModel mutex poisoned");
            guard.plan.clone()
        };
        let Some(plan) = plan else {
            let err =
                CoreError::InvalidArgument("no ExecutionPlan loaded in TuiViewModel".to_string());
            if let Ok(mut guard) = self.model.lock() {
                guard.set_error(err.to_string());
            }
            return Err(err);
        };
        let expected_digest = plan.plan_digest.clone();
        let req = ApplyRequest {
            plan,
            expected_digest,
            mode,
        };
        match self.engine.apply(&req, &self.consumer) {
            Ok(report) => Ok(report),
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Refreshes the list of quarantined entries from the engine's [`QuarantineManager`].
    pub fn refresh_quarantine(&self) -> Result<Vec<QuarantineEntry>> {
        match self.engine.quarantine_manager().list(None) {
            Ok(entries) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.quarantine_entries = entries.clone();
                    guard.clamp_selection();
                }
                Ok(entries)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Restores a quarantined entry by `entry_id`, or the currently selected entry on
    /// [`TuiPanel::Quarantine`] when `entry_id` is `None`.
    pub fn restore_quarantine(&self, entry_id: Option<&str>) -> Result<QuarantineEntry> {
        let id = self.resolve_quarantine_entry_id(entry_id, "restore")?;
        match self.engine.quarantine_manager().restore(&id, false) {
            Ok(entry) => {
                if let Ok(mut guard) = self.model.lock() {
                    let msg = format!("Restored {id} -> {}", entry.original_path.display());
                    guard.status_message = msg.clone();
                    guard.push_log(msg);
                }
                let _ = self.refresh_quarantine();
                Ok(entry)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Permanently purges a quarantined entry by `entry_id`, or the currently selected entry on
    /// [`TuiPanel::Quarantine`] when `entry_id` is `None`.
    pub fn purge_quarantine(&self, entry_id: Option<&str>) -> Result<QuarantineEntry> {
        let id = self.resolve_quarantine_entry_id(entry_id, "purge")?;
        match self.engine.quarantine_manager().purge(&id) {
            Ok(entry) => {
                if let Ok(mut guard) = self.model.lock() {
                    let msg = format!("Purged {id} ({})", format_bytes(entry.bytes));
                    guard.status_message = msg.clone();
                    guard.push_log(msg);
                }
                let _ = self.refresh_quarantine();
                Ok(entry)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    fn resolve_quarantine_entry_id(&self, explicit: Option<&str>, verb: &str) -> Result<String> {
        if let Some(id) = explicit.map(str::trim).filter(|id| !id.is_empty()) {
            return Ok(id.to_string());
        }
        let mut guard = self.model.lock().expect("TuiViewModel mutex poisoned");
        if let Some(entry) = guard.selected_quarantine_entry() {
            return Ok(entry.entry_id.clone());
        }
        let msg = format!("Switch to [5] Quarantine and select an entry, or pass '{verb} <id>'");
        guard.status_message = msg.clone();
        Err(CoreError::InvalidArgument(msg))
    }

    /// Parses and executes a single interactive command line against the host.
    pub fn handle_command(&self, raw_input: &str) -> CommandAction {
        match TuiCommand::parse(raw_input) {
            Ok(TuiCommand::Noop) => CommandAction::Ignored,
            Ok(TuiCommand::Quit) => CommandAction::Exit,
            Ok(TuiCommand::NextItem) => {
                self.update_view(|vm| vm.select_next());
                CommandAction::Redraw
            }
            Ok(TuiCommand::PrevItem) => {
                self.update_view(|vm| vm.select_prev());
                CommandAction::Redraw
            }
            Ok(TuiCommand::SwitchPanel(panel)) => {
                self.update_view(|vm| vm.switch_panel(panel));
                if panel == TuiPanel::Quarantine {
                    let _ = self.refresh_quarantine();
                }
                CommandAction::Redraw
            }
            Ok(TuiCommand::NextPanel) => {
                let next_panel = self.update_view(|vm| {
                    vm.next_panel();
                    vm.active_panel
                });
                if next_panel == TuiPanel::Quarantine {
                    let _ = self.refresh_quarantine();
                }
                CommandAction::Redraw
            }
            Ok(TuiCommand::Rescan) => {
                let request = self
                    .last_scan_request
                    .lock()
                    .map(|guard| guard.clone())
                    .unwrap_or_default();
                let _ = self.scan(&request);
                let _ = self.refresh_quarantine();
                CommandAction::Redraw
            }
            Ok(TuiCommand::Profile) => {
                let _ = self.probe_profile();
                CommandAction::Redraw
            }
            Ok(TuiCommand::Analyze) => {
                let _ = self.analyze_default();
                CommandAction::Redraw
            }
            Ok(TuiCommand::ApplyQuarantine) => {
                let _ = self.apply_current_plan(ExecutionMode::Quarantine);
                let _ = self.refresh_quarantine();
                CommandAction::Redraw
            }
            Ok(TuiCommand::Restore(id)) => {
                let _ = self.restore_quarantine(id.as_deref());
                CommandAction::Redraw
            }
            Ok(TuiCommand::Purge(id)) => {
                let _ = self.purge_quarantine(id.as_deref());
                CommandAction::Redraw
            }
            Ok(TuiCommand::Help) => {
                self.update_view(|vm| {
                    let help = "Help: n/j=next p/k=prev 1-5=panel tab=next-panel r=rescan a=apply restore [id] purge [id] target <spec> profile analyze q=quit";
                    vm.status_message = help.to_string();
                    vm.push_log(help.to_string());
                });
                CommandAction::Redraw
            }
            Err(unknown) => {
                self.update_view(|vm| {
                    vm.status_message =
                        format!("Unknown command '{unknown}' (type 'help' + Enter)");
                });
                CommandAction::Redraw
            }
        }
    }
}

/// Loop control action returned by [`TuiHost::handle_command`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CommandAction {
    Ignored,
    Redraw,
    Exit,
}
