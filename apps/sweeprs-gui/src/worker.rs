//! Non-blocking background worker executing `GuiAppController` operations
//! off the `cpui` UI thread and waking the window via `cpui::Waker`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use cpui::Waker;
use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, ApplyRequest, EngineEvent, EventSink, ExecutionMode,
    ExecutionPlan, ExecutionReport, QuarantineEntry, RiskTier, ScanRequest,
};
use sweeprs_gui_core::{
    DuplicateReport, DuplicateScanRequest, GuiAppController, GuiBootstrap, GuiLaunchConfig,
    RunningProgram, SystemInspectionSnapshot, TrayMenuModel,
};

/// Source context identifying which view initiated a scan.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScanOrigin {
    HealthCheck,
    CustomClean,
    TrayQuickScan,
}

/// Commands dispatched from the `cpui` UI thread to the background engine thread.
#[derive(Debug)]
pub enum WorkerCommand {
    Bootstrap,
    SwitchTarget(String),
    Scan {
        origin: ScanOrigin,
        rule_ids: Vec<String>,
        max_risk_tier: RiskTier,
        include_hidden: bool,
        exclude_globs: Vec<String>,
        min_age_hours_floor: Option<u64>,
    },
    Apply {
        plan: Box<ExecutionPlan>,
        mode: ExecutionMode,
    },
    Analyze(AnalyzeRequest),
    DuplicateScan(DuplicateScanRequest),
    QuarantineFiles(Vec<PathBuf>),
    QuarantineRestore {
        entry_id: String,
        overwrite: bool,
    },
    QuarantinePurge(String),
    QuarantinePrune(u64),
    InspectSystem,
    DetectRunningBrowsers,
    RefreshTray,
    ToggleAllowHostBridge(bool),
}

/// Asynchronous events streamed back to the `cpui` UI thread.
#[derive(Debug)]
pub enum WorkerEvent {
    Bootstrapped(GuiBootstrap),
    EngineEvent(EngineEvent),
    PlanReady {
        origin: ScanOrigin,
        plan: ExecutionPlan,
        tray_model: TrayMenuModel,
    },
    ApplyCompleted {
        report: ExecutionReport,
        quarantine_entries: Vec<QuarantineEntry>,
        tray_model: TrayMenuModel,
    },
    AnalyzeReady(AnalyzeReport),
    DuplicateReady(DuplicateReport),
    FilesQuarantined {
        staged: Vec<QuarantineEntry>,
        quarantine_entries: Vec<QuarantineEntry>,
        tray_model: TrayMenuModel,
    },
    QuarantineUpdated {
        entries: Vec<QuarantineEntry>,
        tray_model: TrayMenuModel,
        message: String,
    },
    SystemInspected(SystemInspectionSnapshot),
    RunningBrowsers(Vec<RunningProgram>),
    TrayModelUpdated(TrayMenuModel),
    Error(String),
}

/// Handle held by the UI thread to submit jobs and poll worker events.
pub struct WorkerHandle {
    tx: Sender<WorkerCommand>,
    rx: Receiver<WorkerEvent>,
}

impl WorkerHandle {
    /// Spawns the dedicated background engine thread bound to `waker`.
    #[must_use]
    pub fn spawn(initial_config: GuiLaunchConfig, waker: Waker) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();

        thread::Builder::new()
            .name("sweeprs-engine-worker".to_string())
            .spawn(move || run_worker_loop(initial_config, cmd_rx, evt_tx, waker))
            .expect("failed to spawn sweeprs background worker thread");

        Self {
            tx: cmd_tx,
            rx: evt_rx,
        }
    }

    /// Sends a command to the worker thread cleanly.
    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.tx.send(cmd);
    }

    /// Drains all pending worker events without blocking the UI frame.
    pub fn drain(&self) -> Vec<WorkerEvent> {
        let mut out = Vec::new();
        while let Ok(evt) = self.rx.try_recv() {
            out.push(evt);
        }
        out
    }
}

struct WorkerSink {
    tx: Sender<WorkerEvent>,
    waker: Waker,
}

impl EventSink for WorkerSink {
    fn emit(&self, event: EngineEvent) {
        let _ = self.tx.send(WorkerEvent::EngineEvent(event));
        self.waker.wake();
    }
}

fn emit_and_wake(tx: &Sender<WorkerEvent>, waker: &Waker, evt: WorkerEvent) {
    let _ = tx.send(evt);
    waker.wake();
}

fn run_worker_loop(
    mut config: GuiLaunchConfig,
    cmd_rx: Receiver<WorkerCommand>,
    evt_tx: Sender<WorkerEvent>,
    waker: Waker,
) {
    let sink: Arc<dyn EventSink> = Arc::new(WorkerSink {
        tx: evt_tx.clone(),
        waker: waker.clone(),
    });

    let mut controller = match GuiAppController::with_config(config.clone(), Arc::clone(&sink)) {
        Ok(ctrl) => ctrl,
        Err(err) => {
            emit_and_wake(
                &evt_tx,
                &waker,
                WorkerEvent::Error(format!("Failed to initialize engine: {err}")),
            );
            return;
        }
    };

    if let Ok(boot) = controller.bootstrap() {
        emit_and_wake(&evt_tx, &waker, WorkerEvent::Bootstrapped(boot));
    }

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            WorkerCommand::Bootstrap => match controller.bootstrap() {
                Ok(boot) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Bootstrapped(boot)),
                Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
            },
            WorkerCommand::SwitchTarget(spec) => match controller.switch_target(&spec) {
                Ok(boot) => {
                    config.target_spec = spec;
                    emit_and_wake(&evt_tx, &waker, WorkerEvent::Bootstrapped(boot));
                }
                Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
            },
            WorkerCommand::ToggleAllowHostBridge(allow) => {
                let mut next = config.clone();
                next.allow_host_bridge = allow;
                match GuiAppController::with_config(next.clone(), Arc::clone(&sink))
                    .and_then(|c| c.bootstrap().map(|b| (c, b)))
                {
                    Ok((ctrl, boot)) => {
                        config = next;
                        controller = ctrl;
                        emit_and_wake(&evt_tx, &waker, WorkerEvent::Bootstrapped(boot));
                    }
                    Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
                }
            }
            WorkerCommand::Scan {
                origin,
                rule_ids,
                max_risk_tier,
                include_hidden,
                exclude_globs,
                min_age_hours_floor,
            } => {
                let req = ScanRequest {
                    rule_ids,
                    categories: Vec::new(),
                    max_risk_tier,
                    include_hidden,
                    exclude_globs,
                    min_age_hours_floor,
                };
                match controller.scan(&req) {
                    Ok(plan) => {
                        let tray_model = controller
                            .tray_model()
                            .unwrap_or_else(|_| fallback_tray(&controller));
                        emit_and_wake(
                            &evt_tx,
                            &waker,
                            WorkerEvent::PlanReady {
                                origin,
                                plan,
                                tray_model,
                            },
                        );
                    }
                    Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
                }
            }
            WorkerCommand::Apply { plan, mode } => {
                let expected_digest = plan.plan_digest.clone();
                let req = ApplyRequest {
                    plan: *plan,
                    expected_digest,
                    mode,
                };
                match controller.apply(&req) {
                    Ok(report) => {
                        let quarantine_entries = controller.quarantine_list().unwrap_or_default();
                        let tray_model = controller
                            .tray_model()
                            .unwrap_or_else(|_| fallback_tray(&controller));
                        emit_and_wake(
                            &evt_tx,
                            &waker,
                            WorkerEvent::ApplyCompleted {
                                report,
                                quarantine_entries,
                                tray_model,
                            },
                        );
                    }
                    Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
                }
            }
            WorkerCommand::Analyze(req) => match controller.analyze(&req) {
                Ok(report) => emit_and_wake(&evt_tx, &waker, WorkerEvent::AnalyzeReady(report)),
                Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
            },
            WorkerCommand::DuplicateScan(req) => match controller.find_duplicates(&req) {
                Ok(report) => emit_and_wake(&evt_tx, &waker, WorkerEvent::DuplicateReady(report)),
                Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
            },
            WorkerCommand::QuarantineFiles(paths) => {
                match controller.quarantine_files(&paths, "tools.duplicate-finder") {
                    Ok(staged) => {
                        let quarantine_entries = controller.quarantine_list().unwrap_or_default();
                        let tray_model = controller
                            .tray_model()
                            .unwrap_or_else(|_| fallback_tray(&controller));
                        emit_and_wake(
                            &evt_tx,
                            &waker,
                            WorkerEvent::FilesQuarantined {
                                staged,
                                quarantine_entries,
                                tray_model,
                            },
                        );
                    }
                    Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
                }
            }
            WorkerCommand::QuarantineRestore {
                entry_id,
                overwrite,
            } => match controller.quarantine_restore(&entry_id, overwrite) {
                Ok(restored) => {
                    let entries = controller.quarantine_list().unwrap_or_default();
                    let tray_model = controller
                        .tray_model()
                        .unwrap_or_else(|_| fallback_tray(&controller));
                    emit_and_wake(
                        &evt_tx,
                        &waker,
                        WorkerEvent::QuarantineUpdated {
                            entries,
                            tray_model,
                            message: format!(
                                "Restored '{}' to {}",
                                restored.entry_id,
                                restored.original_path.display()
                            ),
                        },
                    );
                }
                Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
            },
            WorkerCommand::QuarantinePurge(entry_id) => {
                match controller.quarantine_purge(&entry_id) {
                    Ok(purged) => {
                        let entries = controller.quarantine_list().unwrap_or_default();
                        let tray_model = controller
                            .tray_model()
                            .unwrap_or_else(|_| fallback_tray(&controller));
                        emit_and_wake(
                            &evt_tx,
                            &waker,
                            WorkerEvent::QuarantineUpdated {
                                entries,
                                tray_model,
                                message: format!("Purged staged entry '{}'", purged.entry_id),
                            },
                        );
                    }
                    Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
                }
            }
            WorkerCommand::QuarantinePrune(days) => match controller.quarantine_prune(days) {
                Ok(pruned) => {
                    let entries = controller.quarantine_list().unwrap_or_default();
                    let tray_model = controller
                        .tray_model()
                        .unwrap_or_else(|_| fallback_tray(&controller));
                    emit_and_wake(
                        &evt_tx,
                        &waker,
                        WorkerEvent::QuarantineUpdated {
                            entries,
                            tray_model,
                            message: format!(
                                "Pruned {} quarantine entry(ies) older than {days} day(s)",
                                pruned.len()
                            ),
                        },
                    );
                }
                Err(err) => emit_and_wake(&evt_tx, &waker, WorkerEvent::Error(err.to_string())),
            },
            WorkerCommand::InspectSystem => {
                let snapshot = controller.inspect_system();
                emit_and_wake(&evt_tx, &waker, WorkerEvent::SystemInspected(snapshot));
            }
            WorkerCommand::DetectRunningBrowsers => {
                let browsers = controller.running_browsers();
                emit_and_wake(&evt_tx, &waker, WorkerEvent::RunningBrowsers(browsers));
            }
            WorkerCommand::RefreshTray => {
                if let Ok(model) = controller.tray_model() {
                    emit_and_wake(&evt_tx, &waker, WorkerEvent::TrayModelUpdated(model));
                }
            }
        }
    }
}

fn fallback_tray(controller: &GuiAppController) -> TrayMenuModel {
    controller
        .bootstrap()
        .map(|b| b.tray_model)
        .expect("bootstrap tray fallback")
}
