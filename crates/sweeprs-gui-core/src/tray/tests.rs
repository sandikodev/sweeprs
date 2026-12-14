use super::*;
use std::collections::BTreeMap;
use std::path::PathBuf;
use sweeprs_core::{
    BoundaryPosture, CleanupCandidate, CleanupFilter, PrivilegeLevel, RiskTier, TargetKind,
    TargetProfile, CURRENT_SCHEMA_VERSION,
};
use sweeprs_platform::{TargetCapability, VirtualTargetKind};

fn env_from(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn sample_targets() -> Vec<VirtualTarget> {
    vec![
        VirtualTarget {
            id: "host".to_string(),
            kind: VirtualTargetKind::Host,
            capability: TargetCapability::FullInspectAndClean,
            label: "Host (linux)".to_string(),
            runtime_family: "linux".to_string(),
            available: true,
            root_path: None,
            detail: "target_id=linux".to_string(),
        },
        VirtualTarget {
            id: "wsl:Ubuntu-24.04".to_string(),
            kind: VirtualTargetKind::IsolatedGuest,
            capability: TargetCapability::ProfileAndAdvisoryOnly,
            label: "WSL Guest (Ubuntu-24.04)".to_string(),
            runtime_family: "windows_wsl".to_string(),
            available: true,
            root_path: None,
            detail: "WSL distro".to_string(),
        },
        VirtualTarget {
            id: "docker:api-srv".to_string(),
            kind: VirtualTargetKind::Container,
            capability: TargetCapability::ProfileAndAdvisoryOnly,
            label: "Docker: api-srv".to_string(),
            runtime_family: "docker".to_string(),
            available: false,
            root_path: None,
            detail: "exited".to_string(),
        },
    ]
}

fn sample_plan() -> ExecutionPlan {
    let profile = TargetProfile {
        target_id: "linux".to_string(),
        family_tags: vec!["debian".to_string()],
        abi: "gnu".to_string(),
        init_system: Some("systemd".to_string()),
        is_immutable: false,
        privilege: PrivilegeLevel::User,
        boundary: BoundaryPosture::DirectHost,
        arch: "x86_64".to_string(),
        home_dir: PathBuf::from("/home/tester"),
        temp_dir: PathBuf::from("/tmp"),
        cache_dir: PathBuf::from("/home/tester/.cache"),
        confined_roots: Vec::new(),
        denied_prefixes: Vec::new(),
        attributes: BTreeMap::new(),
    };
    ExecutionPlan {
        schema_version: CURRENT_SCHEMA_VERSION,
        plan_id: "plan-100-0001".to_string(),
        plan_digest: "sha256:abc".to_string(),
        created_at_unix: 100,
        profile,
        max_risk_tier: RiskTier::Safe,
        candidates: vec![CleanupCandidate {
            id: "cand-0001".to_string(),
            rule_id: "common.pip.cache".to_string(),
            path: PathBuf::from("/home/tester/.cache/pip"),
            estimated_bytes: 2048,
            file_count: 2,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::PackageCache,
            reason: "Matched pip cache".to_string(),
            reversible: true,
            advisory_only: false,
            filter: CleanupFilter::default(),
        }],
        total_estimated_bytes: 2048,
        skipped_rules: Vec::new(),
    }
}

#[test]
fn detects_tray_backend_across_desktop_environment_fixtures() {
    let win_cap = TrayCapability::detect_from_env("windows", &HashMap::new());
    assert_eq!(win_cap.desktop_environment, DesktopEnvironment::Windows);
    assert_eq!(win_cap.backend, TrayBackendSupport::WindowsShellTray);
    assert!(win_cap.supported);

    let mac_cap = TrayCapability::detect_from_env("macos", &HashMap::new());
    assert_eq!(mac_cap.desktop_environment, DesktopEnvironment::MacOs);
    assert_eq!(mac_cap.backend, TrayBackendSupport::MacOsStatusBar);
    assert!(mac_cap.supported);

    let gnome_cap = TrayCapability::detect_from_env(
        "linux",
        &env_from(&[
            ("XDG_CURRENT_DESKTOP", "ubuntu:GNOME"),
            ("XDG_SESSION_TYPE", "wayland"),
            ("WAYLAND_DISPLAY", "wayland-0"),
        ]),
    );
    assert_eq!(gnome_cap.desktop_environment, DesktopEnvironment::Gnome);
    assert_eq!(gnome_cap.backend, TrayBackendSupport::LinuxStatusNotifier);
    assert!(gnome_cap.supported);
    assert!(gnome_cap.requires_appindicator_extension);

    let kde_cap = TrayCapability::detect_from_env(
        "linux",
        &env_from(&[
            ("XDG_CURRENT_DESKTOP", "KDE"),
            ("XDG_SESSION_TYPE", "x11"),
            ("DISPLAY", ":0"),
        ]),
    );
    assert_eq!(kde_cap.desktop_environment, DesktopEnvironment::Kde);
    assert_eq!(kde_cap.backend, TrayBackendSupport::LinuxStatusNotifier);
    assert!(!kde_cap.requires_appindicator_extension);

    let xfce_cap = TrayCapability::detect_from_env(
        "linux",
        &env_from(&[
            ("XDG_CURRENT_DESKTOP", "XFCE"),
            ("XDG_SESSION_TYPE", "x11"),
            ("DISPLAY", ":0"),
        ]),
    );
    assert_eq!(xfce_cap.desktop_environment, DesktopEnvironment::Xfce);
    assert_eq!(xfce_cap.backend, TrayBackendSupport::LinuxStatusNotifier);

    for (raw, expected) in [
        ("Hyprland", DesktopEnvironment::Hyprland),
        ("sway", DesktopEnvironment::Sway),
        ("i3", DesktopEnvironment::I3),
    ] {
        let cap = TrayCapability::detect_from_env(
            "linux",
            &env_from(&[
                ("XDG_CURRENT_DESKTOP", raw),
                ("WAYLAND_DISPLAY", "wayland-1"),
            ]),
        );
        assert_eq!(cap.desktop_environment, expected, "desktop {raw}");
        assert_eq!(cap.backend, TrayBackendSupport::LinuxStatusNotifier);
        assert!(cap.supported);
    }

    let headless_cap =
        TrayCapability::detect_from_env("linux", &env_from(&[("XDG_SESSION_TYPE", "tty")]));
    assert_eq!(
        headless_cap.desktop_environment,
        DesktopEnvironment::Headless
    );
    assert_eq!(headless_cap.backend, TrayBackendSupport::HeadlessNoTray);
    assert!(!headless_cap.supported);
}

#[test]
fn generates_dynamic_tray_menu_from_targets_and_execution_plan() {
    let cap = TrayCapability::detect_from_env(
        "linux",
        &env_from(&[("XDG_CURRENT_DESKTOP", "KDE"), ("DISPLAY", ":0")]),
    );
    let targets = sample_targets();

    let idle_model = TrayMenuModel::build(cap.clone(), "host", &targets, None, None, 0);
    assert_eq!(idle_model.plan_summary, TrayPlanSummary::Idle);
    assert!(idle_model.status_label.contains("Ready (no scan yet)"));

    let plan = sample_plan();
    let active_model =
        TrayMenuModel::build(cap, "wsl:Ubuntu-24.04", &targets, Some(&plan), None, 2);
    assert!(matches!(
        active_model.plan_summary,
        TrayPlanSummary::PlanReady {
            candidate_count: 1,
            total_estimated_bytes: 2048,
            ..
        }
    ));
    assert!(active_model
        .status_label
        .contains("1 candidate(s), 2.0 KiB"));

    let actions: Vec<_> = active_model.action_items().collect();
    assert!(actions.iter().any(|(_, label, _, _, action)| {
        *action == &TrayMenuAction::OpenQuarantine && label.contains("2 items")
    }));
    assert!(actions.iter().any(|(_, _, enabled, checked, action)| {
        *action == &TrayMenuAction::SwitchTarget("wsl:Ubuntu-24.04".to_string())
            && *enabled
            && *checked
    }));
    assert!(actions.iter().any(|(_, _, enabled, checked, action)| {
        *action == &TrayMenuAction::SwitchTarget("docker:api-srv".to_string())
            && !*enabled
            && !*checked
    }));
    assert!(actions
        .iter()
        .any(|(_, _, _, _, action)| *action == &TrayMenuAction::Quit));
}
