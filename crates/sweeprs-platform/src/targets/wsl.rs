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

pub(crate) fn probe_wsl_home_with_runner(
    runner: &dyn TargetCommandRunner,
    distro: &str,
) -> Option<PathBuf> {
    let out = runner
        .run(
            "wsl.exe",
            &["-d", distro, "--", "sh", "-c", "printf %s \"$HOME\""],
        )
        .ok()?;
    super::parse_guest_home_stdout(&out)
}

pub(crate) fn build_wsl_profile(
    spec: &str,
    distro: &str,
    env: &HashMap<String, String>,
    home_override: Option<&std::path::Path>,
) -> TargetProfile {
    let (fallback_home, temp_dir, fallback_cache) = unix_guest_dirs(env);
    let home_dir = home_override
        .map(std::path::Path::to_path_buf)
        .unwrap_or(fallback_home);
    let cache_dir = if home_override.is_some() {
        // Build POSIX-style: PathBuf::join on a Windows host would mix separators.
        PathBuf::from(format!(
            "{}/.cache",
            home_dir
                .to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
        ))
    } else {
        fallback_cache
    };
    let mut attributes = BTreeMap::new();
    attributes.insert("virtual_target".to_string(), spec.to_string());
    attributes.insert("wsl_distro_name".to_string(), distro.to_string());
    attributes.insert(
        "host_bridge_prefixes".to_string(),
        windows_wsl::wsl_host_bridge_prefixes_value(),
    );
    attributes.insert(
        "execution_capability".to_string(),
        "read_only_guest_inspect".to_string(),
    );
    attributes.insert(
        "advisory_guidance".to_string(),
        format!(
            "WSL guest '{distro}' runs under IsolatedGuest (read-only guest scan/analyze via `wsl.exe -d {distro} -- du`); /mnt/<drive> host mounts stay blocked unless allow_host_bridge is enabled, and ext4.vhdx compaction requires Windows host `wsl --shutdown` + `Optimize-VHD`."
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

/// Measures (`bytes`, `file_count`) for one POSIX path inside a WSL distro via
/// `wsl.exe -d <distro> -- du -sk` plus a read-only `find -type f` count.
/// `exclude_globs`/`min_age_hours` filters are not evaluated inside the guest in
/// this read-only mode; mutations are blocked regardless (see `SafetyPolicy`).
pub(crate) fn measure_wsl_guest_with_runner(
    runner: &dyn TargetCommandRunner,
    distro: &str,
    posix_path: &str,
) -> Result<(u64, u64)> {
    let du = runner.run("wsl.exe", &["-d", distro, "--", "du", "-sk", posix_path])?;
    let bytes = super::parse_guest_du_kib(&du, posix_path)?;
    let files = runner
        .run(
            "wsl.exe",
            &["-d", distro, "--", "find", posix_path, "-type", "f"],
        )
        .map(|out| {
            if out.success() {
                out.stdout.lines().filter(|l| !l.trim().is_empty()).count() as u64
            } else {
                0
            }
        })
        .unwrap_or(0);
    Ok((bytes, files))
}

/// Lists one directory inside a WSL distro via `wsl.exe -d <distro> -- ls -1 [-a] <dir>`.
pub(crate) fn list_wsl_guest_dir_with_runner(
    runner: &dyn TargetCommandRunner,
    distro: &str,
    posix_dir: &str,
    include_hidden: bool,
) -> Result<Vec<String>> {
    let mut args: Vec<&str> = vec!["-d", distro, "--", "ls", "-1"];
    if include_hidden {
        args.push("-a");
    }
    args.push(posix_dir);
    let out = runner.run("wsl.exe", &args)?;
    super::parse_guest_ls(&out)
}

/// Inspects disk usage inside a WSL distribution via `wsl.exe -d <distro> -- du -k -d 1`
/// (falls back to `du -sk` on older `du` builds without `-d`).
pub(crate) fn analyze_wsl_guest_with_runner(
    runner: &dyn TargetCommandRunner,
    distro: &str,
    request: &AnalyzeRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
) -> Result<AnalyzeReport> {
    analyze_posix_guest_du(request, profile, policy, |root_str| {
        // `-s` must not be combined with `-d`: `du -s` summarizes and drops the
        // per-child lines that `top_entries` needs.
        let mut out = runner.run(
            "wsl.exe",
            &["-d", distro, "--", "du", "-k", "-d", "1", root_str],
        )?;
        if !out.success() {
            out = runner.run("wsl.exe", &["-d", distro, "--", "du", "-sk", root_str])?;
        }
        Ok(out)
    })
}
