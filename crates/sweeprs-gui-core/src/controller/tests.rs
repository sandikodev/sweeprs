use std::fs;
use std::path::Path;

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
    let canonical = fs::canonicalize(&root).unwrap_or(root);
    #[cfg(windows)]
    if let Some(stripped) = canonical.to_string_lossy().strip_prefix(r"\\?\") {
        return PathBuf::from(stripped);
    }
    canonical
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
    let config = GuiLaunchConfig {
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
    let config = GuiLaunchConfig {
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
            ..ScanRequest::default()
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
        GuiLaunchConfig {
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
            ..ScanRequest::default()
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
        GuiLaunchConfig {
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
        GuiLaunchConfig {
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
