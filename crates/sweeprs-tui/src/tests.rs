use super::*;

use sweeprs_core::{
    CleanupCandidate, DefaultCleanerEngine, EngineEvent, EventSink, ExecutionMode,
    ExecutionOutcome, ExecutionReport, PlatformAdapter, Result, RiskTier, RuleProvider,
    ScanRequest, TargetProfile,
};

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sweeprs_core::{
    BoundaryPosture, CleanupFilter, OutcomeStatus, PrivilegeLevel, QuarantineManager,
    RuleDefinition, TargetKind,
};

static TUI_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct MockPlatform {
    profile: TargetProfile,
    resolved: HashMap<String, Vec<PathBuf>>,
}

impl PlatformAdapter for MockPlatform {
    fn detect_profile(&self) -> Result<TargetProfile> {
        Ok(self.profile.clone())
    }

    fn resolve_paths(
        &self,
        _profile: &TargetProfile,
        rule: &RuleDefinition,
        _include_hidden: bool,
    ) -> Result<Vec<PathBuf>> {
        Ok(self
            .resolved
            .get(&rule.id)
            .cloned()
            .unwrap_or_else(|| rule.paths.iter().map(PathBuf::from).collect()))
    }
}

struct RecordingPlatform {
    profile: TargetProfile,
    resolved: HashMap<String, Vec<PathBuf>>,
    seen_include_hidden: Arc<Mutex<Vec<bool>>>,
}

impl PlatformAdapter for RecordingPlatform {
    fn detect_profile(&self) -> Result<TargetProfile> {
        Ok(self.profile.clone())
    }

    fn resolve_paths(
        &self,
        _profile: &TargetProfile,
        rule: &RuleDefinition,
        include_hidden: bool,
    ) -> Result<Vec<PathBuf>> {
        self.seen_include_hidden
            .lock()
            .unwrap()
            .push(include_hidden);
        Ok(self
            .resolved
            .get(&rule.id)
            .cloned()
            .unwrap_or_else(|| rule.paths.iter().map(PathBuf::from).collect()))
    }
}

struct MockRules {
    rules: Vec<RuleDefinition>,
}

impl RuleProvider for MockRules {
    fn load_rules(&self) -> Result<Vec<RuleDefinition>> {
        Ok(self.rules.clone())
    }
}

fn temp_workspace(label: &str) -> PathBuf {
    let id = TUI_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sweeprs-tui-test-{label}-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_profile(root: &Path) -> TargetProfile {
    TargetProfile {
        target_id: "linux".to_string(),
        family_tags: vec!["ubuntu".to_string(), "debian".to_string()],
        abi: "gnu".to_string(),
        init_system: Some("systemd".to_string()),
        is_immutable: false,
        privilege: PrivilegeLevel::User,
        boundary: BoundaryPosture::DirectHost,
        arch: "x86_64".to_string(),
        home_dir: root.to_path_buf(),
        temp_dir: root.join("tmp"),
        cache_dir: root.join(".cache"),
        confined_roots: Vec::new(),
        denied_prefixes: Vec::new(),
        attributes: BTreeMap::new(),
    }
}

#[test]
fn view_model_transitions_through_scan_and_apply_events() {
    let root = temp_workspace("events");
    let profile = sample_profile(&root);
    let mut vm = TuiViewModel::new();
    assert_eq!(vm.phase, TuiPhase::Idle);

    vm.apply_event(&EngineEvent::ScanStarted {
        request: ScanRequest::default(),
        profile: profile.clone(),
    });
    assert_eq!(vm.phase, TuiPhase::Scanning);
    assert_eq!(vm.profile, Some(profile));

    vm.apply_event(&EngineEvent::RuleSkipped {
        rule_id: "windows.wsl.vhd-compact".to_string(),
        reason: "target mismatch".to_string(),
    });
    assert_eq!(vm.skipped_rules.len(), 1);

    let cand = CleanupCandidate {
        id: "cand-0001".to_string(),
        rule_id: "common.test.cache".to_string(),
        path: root.join(".cache/demo"),
        estimated_bytes: 2048,
        file_count: 3,
        risk_tier: RiskTier::Safe,
        target_kind: TargetKind::Cache,
        reason: "Matched test rule".to_string(),
        reversible: true,
        advisory_only: false,
        filter: CleanupFilter::default(),
    };
    let advisory_cand = CleanupCandidate {
        id: "cand-0002".to_string(),
        rule_id: "common.test.advisory".to_string(),
        path: root.join(".cache/ext4.vhdx"),
        estimated_bytes: 4096,
        file_count: 1,
        risk_tier: RiskTier::Safe,
        target_kind: TargetKind::MaintenanceAdvisory,
        reason: "Advisory only".to_string(),
        reversible: true,
        advisory_only: true,
        filter: CleanupFilter::default(),
    };
    vm.apply_event(&EngineEvent::CandidateDiscovered {
        candidate: cand.clone(),
    });
    vm.apply_event(&EngineEvent::CandidateDiscovered {
        candidate: advisory_cand,
    });
    vm.apply_event(&EngineEvent::RuleEvaluated {
        rule_id: "common.test.cache".to_string(),
        matched_candidates: 2,
    });
    assert_eq!(vm.evaluated_rule_count, 1);
    assert_eq!(vm.candidates.len(), 2);
    assert_eq!(vm.total_estimated_bytes, 6144);

    vm.apply_event(&EngineEvent::PlanCreated {
        plan_id: "plan-1".to_string(),
        plan_digest: "sha256:abc".to_string(),
        candidate_count: 2,
        total_estimated_bytes: 6144,
    });
    assert_eq!(vm.phase, TuiPhase::PlanReady);
    assert_eq!(vm.selected_candidate(), Some(&cand));

    let pre_apply_frame = vm.render_frame();
    assert!(pre_apply_frame.contains("Host: linux [ubuntu,debian] (abi=gnu)"));
    assert!(pre_apply_frame.contains("cand-0002"));
    assert!(pre_apply_frame.contains("[advisory_only]"));

    vm.apply_event(&EngineEvent::ApplyStarted {
        plan_id: "plan-1".to_string(),
        plan_digest: "sha256:abc".to_string(),
        mode: ExecutionMode::Quarantine,
        candidate_count: 1,
    });
    assert_eq!(vm.phase, TuiPhase::Applying);
    assert_eq!(vm.active_panel, TuiPanel::Outcomes);

    let outcome = ExecutionOutcome {
        candidate_id: "cand-0001".to_string(),
        path: cand.path.clone(),
        rule_id: cand.rule_id.clone(),
        status: OutcomeStatus::Quarantined,
        bytes_reclaimed: 2048,
        quarantine_entry_id: Some("q-1".to_string()),
        detail: "Staged".to_string(),
    };
    vm.apply_event(&EngineEvent::CandidateProcessed {
        outcome: outcome.clone(),
    });
    assert_eq!(vm.apply_progress_ratio(), 1.0);

    let report = ExecutionReport {
        schema_version: sweeprs_core::CURRENT_SCHEMA_VERSION,
        plan_id: "plan-1".to_string(),
        plan_digest: "sha256:abc".to_string(),
        mode: ExecutionMode::Quarantine,
        outcomes: vec![outcome],
        total_reclaimed_bytes: 2048,
        blocked_count: 0,
        failed_count: 0,
    };
    vm.apply_event(&EngineEvent::ApplyCompleted {
        report: report.clone(),
    });
    assert_eq!(vm.phase, TuiPhase::Completed);
    assert_eq!(vm.report, Some(report));

    let rendered = vm.render_frame();
    assert!(rendered.contains("plan-1"));
    assert!(rendered.contains("Completed"));
    assert!(rendered.contains("cand-0001"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn tui_event_consumer_and_host_drive_real_engine_without_duplicating_logic() {
    let root = temp_workspace("host");
    let cache_dir = root.join(".cache").join("tool");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("data.bin"), b"abcdef").unwrap();

    let profile = sample_profile(&root);
    let rule = RuleDefinition {
        id: "common.test.tui".to_string(),
        title: "TUI Test Cache".to_string(),
        description: "Synthetic cache target for TuiHost integration unit test.".to_string(),
        target_ids: vec!["linux".to_string()],
        family_tags: Vec::new(),
        abi_allowlist: Vec::new(),
        requires_privilege: PrivilegeLevel::User,
        sandbox_compatible: true,
        risk_tier: RiskTier::Safe,
        target_kind: TargetKind::Cache,
        paths: vec![cache_dir.to_string_lossy().into_owned()],
        exclude_globs: vec!["*.lock".to_string()],
        min_age_hours: None,
        reversible: true,
        advisory_only: false,
        maintainers: vec!["sweeprs-test".to_string()],
        verification_notes: "Synthetic directory created in TUI unit test.".to_string(),
    };

    let mut resolved = HashMap::new();
    resolved.insert(rule.id.clone(), vec![cache_dir.clone()]);

    let quarantine = QuarantineManager::new(root.join(".quarantine")).unwrap();
    let engine = DefaultCleanerEngine::new(
        MockPlatform { profile, resolved },
        MockRules { rules: vec![rule] },
        quarantine,
    );
    let host = TuiHost::new(engine);

    let plan = host.scan(&ScanRequest::default()).unwrap();
    assert_eq!(plan.candidates.len(), 1);
    let snap1 = host.snapshot();
    assert_eq!(snap1.phase, TuiPhase::PlanReady);
    assert_eq!(snap1.candidates.len(), 1);

    let report = host.apply_current_plan(ExecutionMode::Quarantine).unwrap();
    assert_eq!(report.total_reclaimed_bytes, 6);
    assert!(!cache_dir.exists());

    let snap2 = host.snapshot();
    assert_eq!(snap2.phase, TuiPhase::Completed);
    assert_eq!(snap2.outcomes[0].status, OutcomeStatus::Quarantined);

    host.update_view(|vm| {
        vm.switch_panel(TuiPanel::EventLog);
        vm.select_next();
    });
    let snap3 = host.snapshot();
    assert_eq!(snap3.active_panel, TuiPanel::EventLog);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ansi_renderer_emits_vt100_sequences_badges_tabs_and_highlight() {
    let root = temp_workspace("ansi");
    let mut vm = TuiViewModel::new();
    vm.apply_event(&EngineEvent::ScanStarted {
        request: ScanRequest::default(),
        profile: sample_profile(&root),
    });
    let tiers = [
        (
            RiskTier::Safe,
            "cand-0001",
            false,
            "\x1b[1;32m[SAFE]\x1b[0m",
        ),
        (
            RiskTier::Moderate,
            "cand-0002",
            false,
            "\x1b[1;33m[MODERATE]\x1b[0m",
        ),
        (
            RiskTier::Caution,
            "cand-0003",
            true,
            "\x1b[1;35m[CAUTION]\x1b[0m",
        ),
        (
            RiskTier::Destructive,
            "cand-0004",
            false,
            "\x1b[1;31m[DESTRUCTIVE]\x1b[0m",
        ),
    ];
    for (tier, id, advisory, _) in tiers {
        vm.apply_event(&EngineEvent::CandidateDiscovered {
            candidate: CleanupCandidate {
                id: id.to_string(),
                rule_id: format!("common.test.{id}"),
                path: root.join(".cache").join(id),
                estimated_bytes: 1024,
                file_count: 1,
                risk_tier: tier,
                target_kind: if advisory {
                    TargetKind::MaintenanceAdvisory
                } else {
                    TargetKind::Cache
                },
                reason: "Synthetic test candidate".to_string(),
                reversible: !matches!(tier, RiskTier::Destructive),
                advisory_only: advisory,
                filter: CleanupFilter::default(),
            },
        });
    }
    vm.apply_event(&EngineEvent::PlanCreated {
        plan_id: "plan-ansi".to_string(),
        plan_digest: "sha256:ansi".to_string(),
        candidate_count: 4,
        total_estimated_bytes: 4096,
    });
    vm.select_next(); // Highlight cand-0002 (Moderate)

    let ansi = AnsiRenderer::new();
    let frame = vm.render_with(&ansi);

    // Clear screen + bold header
    assert!(frame.starts_with("\x1b[2J\x1b[H"));
    assert!(frame.contains("\x1b[1;36m=== sweeprs TUI ===\x1b[0m"));

    // Color-coded RiskTier badges and [ADVISORY] tag
    assert!(frame.contains("[SAFE]"));
    assert!(frame.contains("\x1b[1;32m[SAFE]"));
    assert!(frame.contains("[MODERATE]"));
    assert!(frame.contains("[CAUTION]"));
    assert!(frame.contains("\x1b[1;35m[CAUTION]\x1b[0m"));
    assert!(frame.contains("[DESTRUCTIVE]"));
    assert!(frame.contains("\x1b[1;31m[DESTRUCTIVE]\x1b[0m"));
    assert!(frame.contains("\x1b[1;36m[ADVISORY]\x1b[0m"));

    // Selected row highlight (reverse video around cand-0002)
    assert!(frame.contains("\x1b[7m> cand-0002"));

    // Panel tab bar and bottom status/keybinding bar
    assert!(frame.contains("\x1b[1;7m [1] Candidates (4) \x1b[0m"));
    assert!(frame.contains("\x1b[2m [2] Skipped (0) \x1b[0m"));
    assert!(frame.contains("\x1b[2m [5] Quarantine (0) \x1b[0m"));
    assert!(frame.contains("\x1b[1;37;44m STATUS: PlanReady | Candidates |"));
    assert!(frame.contains("Commands (+Enter): \x1b[1mn\x1b[0m|\x1b[1mj\x1b[0m=next"));
    assert!(frame.contains("\x1b[1mq\x1b[0m=quit"));

    // PlainTextRenderer remains free of ANSI escape sequences
    let plain = PlainTextRenderer::new().render(&vm);
    assert!(!plain.contains('\x1b'));
    assert!(plain.contains("[advisory_only]"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn interactive_command_handling_drives_navigation_panels_and_engine() {
    let root = temp_workspace("commands");
    let dir_a = root.join(".cache").join("alpha");
    let dir_b = root.join(".cache").join("beta");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::write(dir_a.join("a.bin"), b"1234").unwrap();
    fs::write(dir_b.join("b.bin"), b"5678").unwrap();

    let profile = sample_profile(&root);
    let rule = RuleDefinition {
        id: "common.test.cmd".to_string(),
        title: "Command Test Cache".to_string(),
        description: "Synthetic cache rule for interactive command tests.".to_string(),
        target_ids: vec!["linux".to_string()],
        family_tags: Vec::new(),
        abi_allowlist: Vec::new(),
        requires_privilege: PrivilegeLevel::User,
        sandbox_compatible: true,
        risk_tier: RiskTier::Safe,
        target_kind: TargetKind::Cache,
        paths: vec![
            dir_a.to_string_lossy().into_owned(),
            dir_b.to_string_lossy().into_owned(),
        ],
        exclude_globs: vec!["*.lock".to_string()],
        min_age_hours: None,
        reversible: true,
        advisory_only: false,
        maintainers: vec!["sweeprs-test".to_string()],
        verification_notes: "Synthetic directory created in TUI command unit test.".to_string(),
    };
    let mut resolved = HashMap::new();
    resolved.insert(rule.id.clone(), vec![dir_a.clone(), dir_b.clone()]);

    let quarantine = QuarantineManager::new(root.join(".quarantine")).unwrap();
    let engine = DefaultCleanerEngine::new(
        MockPlatform { profile, resolved },
        MockRules { rules: vec![rule] },
        quarantine,
    );
    let host = TuiHost::new(engine);

    assert_eq!(host.handle_command("   "), CommandAction::Ignored);
    assert_eq!(host.handle_command("profile"), CommandAction::Redraw);
    assert!(host.snapshot().profile.is_some());
    assert_eq!(host.handle_command("r"), CommandAction::Redraw);
    assert_eq!(host.snapshot().candidates.len(), 2);
    assert_eq!(host.snapshot().selected_index, 0);

    assert_eq!(host.handle_command("n"), CommandAction::Redraw);
    assert_eq!(host.snapshot().selected_index, 1);
    assert_eq!(host.handle_command("p"), CommandAction::Redraw);
    assert_eq!(host.snapshot().selected_index, 0);

    assert_eq!(host.handle_command("tab"), CommandAction::Redraw);
    assert_eq!(host.snapshot().active_panel, TuiPanel::SkippedRules);
    assert_eq!(host.handle_command("4"), CommandAction::Redraw);
    assert_eq!(host.snapshot().active_panel, TuiPanel::EventLog);
    assert_eq!(host.handle_command("1"), CommandAction::Redraw);
    assert_eq!(host.snapshot().active_panel, TuiPanel::Candidates);

    assert_eq!(host.handle_command("bogus"), CommandAction::Redraw);
    assert_eq!(
        host.snapshot().status_message,
        "Unknown command 'bogus' (type 'help' + Enter)"
    );

    assert_eq!(host.handle_command("help"), CommandAction::Redraw);
    assert!(host.snapshot().status_message.starts_with("Help:"));

    assert_eq!(host.handle_command("a"), CommandAction::Redraw);
    let after_apply = host.snapshot();
    assert_eq!(after_apply.phase, TuiPhase::Completed);
    assert_eq!(after_apply.active_panel, TuiPanel::Outcomes);
    assert_eq!(after_apply.outcomes.len(), 2);
    assert_eq!(after_apply.quarantine_entries.len(), 2);
    assert!(!dir_a.exists());
    assert!(!dir_b.exists());

    // Switch to Quarantine panel and restore the first entry interactively
    assert_eq!(host.handle_command("5"), CommandAction::Redraw);
    let q_snap = host.snapshot();
    assert_eq!(q_snap.active_panel, TuiPanel::Quarantine);
    assert_eq!(q_snap.quarantine_entries.len(), 2);
    let first_restored_path = q_snap.quarantine_entries[0].original_path.clone();

    assert_eq!(host.handle_command("restore"), CommandAction::Redraw);
    let after_restore = host.snapshot();
    assert_eq!(after_restore.quarantine_entries.len(), 1);
    assert!(first_restored_path.exists());

    // Purge the remaining quarantined entry interactively
    assert_eq!(host.handle_command("purge"), CommandAction::Redraw);
    assert!(host.snapshot().quarantine_entries.is_empty());

    assert_eq!(host.handle_command("q"), CommandAction::Exit);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn tui_event_consumer_handles_disk_analysis_completed() {
    let (consumer, model) = TuiEventConsumer::shared();
    let root = PathBuf::from("/tmp/sweeprs-analyze-demo");
    consumer.emit(EngineEvent::DiskAnalysisCompleted {
        root: root.clone(),
        total_bytes: 2048,
        total_files: 7,
        entry_count: 3,
    });

    let snapshot = model.lock().expect("TuiViewModel mutex poisoned").clone();
    assert_eq!(snapshot.phase, TuiPhase::Idle);
    assert!(snapshot
        .status_message
        .contains("/tmp/sweeprs-analyze-demo"));
    assert!(snapshot.status_message.contains("2.00 KiB"));
    assert!(snapshot.status_message.contains("7 file(s)"));
    assert!(snapshot.status_message.contains("3 entry(s)"));
    assert_eq!(snapshot.event_log.len(), 1);
    assert_eq!(snapshot.event_log[0], snapshot.status_message);
    let frame = snapshot.render_frame();
    assert!(frame.contains("2.00 KiB"));
}

#[test]
fn apply_without_plan_reports_explicit_error() {
    let root = temp_workspace("apply-no-plan");
    let quarantine = QuarantineManager::new(root.join(".quarantine")).unwrap();
    let engine = DefaultCleanerEngine::new(
        MockPlatform {
            profile: sample_profile(&root),
            resolved: HashMap::new(),
        },
        MockRules { rules: Vec::new() },
        quarantine,
    );
    let host = TuiHost::new(engine);

    assert_eq!(host.handle_command("a"), CommandAction::Redraw);
    let snapshot = host.snapshot();
    assert!(
        snapshot.status_message.contains("no ExecutionPlan loaded"),
        "status: {}",
        snapshot.status_message
    );
    assert!(matches!(snapshot.phase, TuiPhase::Error(_)));
    assert_eq!(
        snapshot.event_log.last().map(String::as_str),
        Some(format!("Error: {}", snapshot.status_message).as_str())
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rescan_reuses_last_scan_request_include_hidden() {
    let root = temp_workspace("rescan-request");
    let cache_dir = root.join(".cache").join("tool");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("data.bin"), b"abcdef").unwrap();

    let rule = RuleDefinition {
        id: "common.test.rescan".to_string(),
        title: "Rescan Test Cache".to_string(),
        description: "Synthetic cache rule for rescan request reuse test.".to_string(),
        target_ids: vec!["linux".to_string()],
        family_tags: Vec::new(),
        abi_allowlist: Vec::new(),
        requires_privilege: PrivilegeLevel::User,
        sandbox_compatible: true,
        risk_tier: RiskTier::Safe,
        target_kind: TargetKind::Cache,
        paths: vec![cache_dir.to_string_lossy().into_owned()],
        exclude_globs: vec!["*.lock".to_string()],
        min_age_hours: None,
        reversible: true,
        advisory_only: false,
        maintainers: vec!["sweeprs-test".to_string()],
        verification_notes: "Synthetic directory created in TUI unit test.".to_string(),
    };
    let mut resolved = HashMap::new();
    resolved.insert(rule.id.clone(), vec![cache_dir.clone()]);
    let seen_include_hidden = Arc::new(Mutex::new(Vec::new()));
    let quarantine = QuarantineManager::new(root.join(".quarantine")).unwrap();
    let engine = DefaultCleanerEngine::new(
        RecordingPlatform {
            profile: sample_profile(&root),
            resolved,
            seen_include_hidden: Arc::clone(&seen_include_hidden),
        },
        MockRules { rules: vec![rule] },
        quarantine,
    );
    let host = TuiHost::new(engine);

    host.scan(&ScanRequest {
        include_hidden: true,
        ..ScanRequest::default()
    })
    .unwrap();
    assert_eq!(host.handle_command("r"), CommandAction::Redraw);
    assert_eq!(host.snapshot().candidates.len(), 1);

    let seen = seen_include_hidden.lock().unwrap();
    assert!(seen.len() >= 2, "seen include_hidden flags: {seen:?}");
    assert!(
        seen.iter().all(|flag| *flag),
        "rescan must reuse include_hidden=true, seen: {seen:?}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn footers_advertise_target_and_optional_quarantine_ids() {
    let vm = TuiViewModel::new();
    let plain = PlainTextRenderer::new().render(&vm);
    assert!(plain.contains("restore [id] purge [id]"));
    assert!(plain.contains("help target q=quit"));

    let ansi = AnsiRenderer::new().render(&vm);
    assert!(ansi.contains("\x1b[1mrestore [id]\x1b[0m"));
    assert!(ansi.contains("\x1b[1mpurge [id]\x1b[0m"));
    assert!(ansi.contains("\x1b[1mtarget\x1b[0m"));
    assert!(ansi.contains("\x1b[1mq\x1b[0m=quit"));
}
