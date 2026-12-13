//! WSL distribution discovery (`wsl:<distro>`), profile construction, and
//! read-only guest disk inspection via `wsl.exe` without shell interpolation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, BoundaryPosture, PrivilegeLevel, SafetyPolicy, TargetProfile,
};

use crate::{windows_wsl, Result};

use super::{
    analyze_posix_guest_du, unix_guest_dirs, TargetCapability, TargetCommandRunner, VirtualTarget,
    VirtualTargetKind,
};

pub(crate) fn discover_wsl_targets(
    runner: &dyn TargetCommandRunner,
    seen_ids: &mut HashSet<String>,
) -> Vec<VirtualTarget> {
    let mut targets = Vec::new();
    if let Ok(output) = runner.run("wsl.exe", &["-l", "-q"]) {
        if output.success() {
            for distro in parse_wsl_distro_lines(&output.stdout) {
                let id = format!("wsl:{distro}");
                if seen_ids.insert(id.clone()) {
                    targets.push(VirtualTarget {
                        id,
                        kind: VirtualTargetKind::IsolatedGuest,
                        capability: TargetCapability::ReadOnlyGuestInspect,
                        label: format!("WSL Guest ({distro})"),
                        runtime_family: "windows_wsl".to_string(),
                        available: true,
                        root_path: None,
                        detail: format!(
                            "WSL distribution '{distro}' (read-only guest inspect; isolated boundary)"
                        ),
                    });
                }
            }
        }
    }
    targets
}

pub(crate) fn parse_wsl_distro_lines(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|line| line.replace(['\0', '\u{feff}'], "").trim().to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

pub(crate) fn build_wsl_profile(
    spec: &str,
    distro: &str,
    env: &HashMap<String, String>,
) -> TargetProfile {
    let (home_dir, temp_dir, cache_dir) = unix_guest_dirs(env);
    let mut attributes = BTreeMap::new();
    attributes.insert("virtual_target".to_string(), spec.to_string());
    attributes.insert("wsl_distro_name".to_string(), distro.to_string());
    attributes.insert(
        "host_bridge_prefixes".to_string(),
        windows_wsl::wsl_host_bridge_prefixes_value(),
    );
    attributes.insert(
        "advisory_guidance".to_string(),
        format!(
            "WSL guest '{distro}' runs under IsolatedGuest; /mnt/<drive> host mounts stay blocked unless allow_host_bridge is enabled, and ext4.vhdx compaction requires Windows host `wsl --shutdown` + `Optimize-VHD`."
        ),
    );
    TargetProfile {
        target_id: "windows_wsl".to_string(),
        family_tags: vec!["wsl".to_string(), "linux".to_string()],
        abi: "gnu".to_string(),
        init_system: Some("systemd".to_string()),
        is_immutable: false,
        privilege: PrivilegeLevel::User,
        boundary: BoundaryPosture::IsolatedGuest,
        arch: std::env::consts::ARCH.to_string(),
        home_dir,
        temp_dir,
        cache_dir,
        confined_roots: Vec::new(),
        denied_prefixes: vec![PathBuf::from("/mnt/wsl"), PathBuf::from("/mnt/wslg")],
        attributes,
    }
}

/// Inspects disk usage inside a WSL distribution via `wsl.exe -d <distro> -- du -sk`.
pub(crate) fn analyze_wsl_guest_with_runner(
    runner: &dyn TargetCommandRunner,
    distro: &str,
    request: &AnalyzeRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
) -> Result<AnalyzeReport> {
    analyze_posix_guest_du(request, profile, policy, |root_str| {
        let mut out = runner.run(
            "wsl.exe",
            &["-d", distro, "--", "du", "-sk", "-d", "1", root_str],
        )?;
        if !out.success() {
            out = runner.run("wsl.exe", &["-d", distro, "--", "du", "-sk", root_str])?;
        }
        Ok(out)
    })
}
