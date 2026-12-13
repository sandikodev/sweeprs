//! Windows Subsystem for Linux (WSL1 / WSL2) isolated guest detection,
//! `/proc/version` parsing, `/mnt/<drive>` host-bridge guards, and guest-safe
//! placeholder expansion.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use sweeprs_core::{BoundaryPosture, TargetProfile};

use crate::linux::{self, LinuxProbeSnapshot};
use crate::{PlatformError, PlatformWarning, Result, WarningSeverity};

/// Parsed WSL guest detection signals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WslDetection {
    pub is_wsl: bool,
    pub wsl_version: Option<u8>,
    pub distro_name: Option<String>,
    pub has_wsl_interop: bool,
}

/// Parses `/proc/version` and detects WSL1 / WSL2 kernel signatures
/// (`microsoft`, `WSL2`, `WSL`).
pub fn parse_proc_version_wsl(proc_version: &str) -> (bool, Option<u8>) {
    let lower = proc_version.to_ascii_lowercase();
    if lower.contains("wsl2") || lower.contains("microsoft-standard-wsl2") {
        return (true, Some(2));
    }
    if lower.contains("microsoft") || lower.contains("-wsl") {
        return (true, Some(1));
    }
    (false, None)
}

/// Detects whether the runtime is a WSL guest from `/proc/version`, environment
/// variables (`WSL_DISTRO_NAME`, `WSL_INTEROP`), and WSL interop markers.
pub fn detect_wsl_from_inputs(
    proc_version: Option<&str>,
    env: &HashMap<String, String>,
    has_binfmt_interop: bool,
    has_run_wsl: bool,
) -> WslDetection {
    let (proc_is_wsl, proc_ver) = proc_version
        .map(parse_proc_version_wsl)
        .unwrap_or((false, None));

    let distro_name = env
        .get("WSL_DISTRO_NAME")
        .filter(|v| !v.trim().is_empty())
        .cloned();

    let has_env_interop = env.get("WSL_INTEROP").is_some_and(|v| !v.trim().is_empty());

    let has_wsl_interop = has_env_interop || has_binfmt_interop || has_run_wsl;
    let is_wsl = proc_is_wsl || distro_name.is_some() || has_wsl_interop;

    let wsl_version = if proc_ver.is_some() {
        proc_ver
    } else if has_env_interop || has_run_wsl {
        Some(2)
    } else if is_wsl {
        Some(1)
    } else {
        None
    };

    WslDetection {
        is_wsl,
        wsl_version,
        distro_name,
        has_wsl_interop,
    }
}

/// Probes the live system for WSL guest indicators.
pub fn probe_live_wsl(env: &HashMap<String, String>) -> WslDetection {
    let proc_version = fs::read_to_string("/proc/version").ok();
    let has_binfmt_interop = Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists();
    let has_run_wsl = Path::new("/run/WSL").exists();
    detect_wsl_from_inputs(
        proc_version.as_deref(),
        env,
        has_binfmt_interop,
        has_run_wsl,
    )
}

pub(crate) fn wsl_host_bridge_prefixes_value() -> String {
    let mut prefixes: Vec<String> = ('a'..='z').map(|letter| format!("/mnt/{letter}")).collect();
    prefixes.push("/mnt/wsl".to_string());
    prefixes.push("/mnt/wslg".to_string());
    prefixes.join(",")
}

/// Builds a `windows_wsl` [`TargetProfile`] with [`BoundaryPosture::IsolatedGuest`]
/// from synthetic Linux + WSL inputs.
pub fn build_profile_from_inputs(
    linux_snapshot: &LinuxProbeSnapshot,
    wsl: &WslDetection,
    env: &HashMap<String, String>,
    arch: &str,
) -> TargetProfile {
    let mut profile = linux::build_profile_from_snapshot(linux_snapshot, env, arch);
    profile.target_id = "windows_wsl".to_string();
    profile.boundary = BoundaryPosture::IsolatedGuest;

    for internal_mount in ["/mnt/wsl", "/mnt/wslg"] {
        let p = PathBuf::from(internal_mount);
        if !profile.denied_prefixes.contains(&p) {
            profile.denied_prefixes.push(p);
        }
    }

    profile.attributes.insert(
        "host_bridge_prefixes".to_string(),
        wsl_host_bridge_prefixes_value(),
    );
    if let Some(distro) = &wsl.distro_name {
        profile
            .attributes
            .insert("wsl_distro_name".to_string(), distro.clone());
    }

    profile
}

/// Returns the WSL distribution name recorded in `profile.attributes`, if any.
pub fn wsl_distro_name_from_profile(profile: &TargetProfile) -> Option<&str> {
    profile
        .attributes
        .get("wsl_distro_name")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
}

/// Detects the live WSL guest [`TargetProfile`].
pub fn detect_profile(env: &HashMap<String, String>, wsl: &WslDetection) -> TargetProfile {
    let snapshot = linux::probe_live_snapshot();
    build_profile_from_inputs(&snapshot, wsl, env, std::env::consts::ARCH)
}

/// Returns `true` if `path` points into a Windows DrvFS host mount under
/// `/mnt/<drive-letter>` (e.g., `/mnt/c`, `/mnt/d/Users`) or a Windows UNC/VHDX target.
pub fn is_wsl_host_mount(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    is_wsl_host_mount_str(&raw)
}

/// String-based helper checking for `/mnt/<drive-letter>` or `/mnt/wsl` host bridge paths.
pub fn is_wsl_host_mount_str(raw: &str) -> bool {
    let norm = raw.trim().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();

    if let Some(rest) = lower.strip_prefix("/mnt/") {
        let segment = rest.split('/').next().unwrap_or("");
        // Any single-letter Windows drive mount `/mnt/c`, `/mnt/d`, ...
        if segment.len() == 1 && segment.as_bytes()[0].is_ascii_alphabetic() {
            return true;
        }
        if segment == "wsl" || segment == "wslg" {
            return true;
        }
    }

    false
}

/// Validates that `path` respects WSL guest isolation when `allow_wsl_host_bridge`
/// is `false`, returning a structured [`PlatformWarning`] if blocked.
pub fn check_wsl_host_bridge_boundary(
    path: &Path,
    allow_wsl_host_bridge: bool,
) -> Option<PlatformWarning> {
    if !allow_wsl_host_bridge && is_wsl_host_mount(path) {
        return Some(PlatformWarning {
            code: "wsl_host_bridge_blocked".to_string(),
            severity: WarningSeverity::Warning,
            message: format!(
                "Blocked Windows host mount path inside WslIsolatedGuest (allow_wsl_host_bridge = false): {}",
                path.display()
            ),
            guidance: Some("Keep cleanup strictly inside the Linux guest rootfs or enable explicit host-bridge policy if authorized.".to_string()),
        });
    }
    None
}

/// Expands WSL guest path placeholders safely (`$HOME`, `${HOME}`, `~`,
/// `$XDG_CACHE_HOME`, `$TMPDIR`) and rejects `/mnt/<drive>` when
/// `allow_wsl_host_bridge` is `false`.
pub fn expand_wsl_placeholders(
    template: &str,
    profile: &TargetProfile,
    allow_wsl_host_bridge: bool,
) -> Result<PathBuf> {
    let expanded = crate::expand_common_unix_tokens(template, profile)?;
    if !allow_wsl_host_bridge && is_wsl_host_mount(&expanded) {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing /mnt/<drive> Windows host path under IsolatedGuest (allow_wsl_host_bridge = false): {}",
            expanded.display()
        )));
    }
    if profile.is_immutable && linux::is_immutable_protected_path(&expanded) {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing immutable path: {}",
            expanded.display()
        )));
    }
    Ok(expanded)
}

/// Emits WSL guest isolation and `ext4.vhdx` compaction advisory warnings.
pub fn wsl_warnings(profile: &TargetProfile, allow_wsl_host_bridge: bool) -> Vec<PlatformWarning> {
    let distro = wsl_distro_name_from_profile(profile).unwrap_or("<unknown-distro>");

    let mut warnings = Vec::new();
    if !allow_wsl_host_bridge {
        warnings.push(PlatformWarning {
            code: "wsl_isolated_guest_boundary".to_string(),
            severity: WarningSeverity::Info,
            message: format!(
                "WSL guest '{distro}' running with allow_wsl_host_bridge = false; /mnt/<drive> paths are blocked."
            ),
            guidance: Some("Clean only Linux guest caches inside the distro rootfs.".to_string()),
        });
    }

    warnings.push(PlatformWarning {
        code: "wsl_vhdx_compaction_advisory".to_string(),
        severity: WarningSeverity::Advisory,
        message: "Deleting files inside WSL2 frees guest ext4 blocks only; the Windows host ext4.vhdx does not shrink automatically.".to_string(),
        guidance: Some("From elevated Windows PowerShell run `wsl --shutdown`, then `Optimize-VHD -Path \"$env:LOCALAPPDATA\\Packages\\<DistroPackage>\\LocalState\\ext4.vhdx\" -Mode Full` (or `diskpart` `compact vdisk`).".to_string()),
    });

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wsl_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), "/home/dev".to_string());
        env.insert("TMPDIR".to_string(), "/tmp".to_string());
        env.insert("WSL_DISTRO_NAME".to_string(), "Ubuntu-24.04".to_string());
        env.insert(
            "WSL_INTEROP".to_string(),
            "/run/WSL/123_interop".to_string(),
        );
        env
    }

    #[test]
    fn detects_wsl2_from_proc_version_and_env() {
        let proc_ver =
            "Linux version 5.15.153.1-microsoft-standard-WSL2 (root@1234) (gcc 11.2.0) #1 SMP";
        let env = wsl_env();
        let wsl = detect_wsl_from_inputs(Some(proc_ver), &env, true, true);

        assert!(wsl.is_wsl);
        assert_eq!(wsl.wsl_version, Some(2));
        assert_eq!(wsl.distro_name.as_deref(), Some("Ubuntu-24.04"));
        assert!(wsl.has_wsl_interop);

        let linux_snap = LinuxProbeSnapshot {
            os_release_raw: Some("ID=ubuntu\nID_LIKE=debian\n".to_string()),
            lib_entries: vec!["/lib/x86_64-linux-gnu/libc.so.6".to_string()],
            has_systemd_run: true,
            ..Default::default()
        };
        let profile = build_profile_from_inputs(&linux_snap, &wsl, &env, "x86_64");
        assert_eq!(profile.target_id, "windows_wsl");
        assert_eq!(profile.family_tags, vec!["ubuntu", "debian"]);
        assert_eq!(profile.abi, "gnu");
        assert_eq!(profile.boundary, BoundaryPosture::IsolatedGuest);
        assert_eq!(wsl_distro_name_from_profile(&profile), Some("Ubuntu-24.04"));
        assert!(profile.attributes.contains_key("host_bridge_prefixes"));
        assert!(profile.denied_prefixes.contains(&PathBuf::from("/mnt/wsl")));
    }

    #[test]
    fn detects_wsl1_and_rejects_native_linux_kernel() {
        let wsl1_ver = "Linux version 4.4.0-19041-Microsoft (Microsoft@Microsoft.com)";
        let wsl1 = detect_wsl_from_inputs(Some(wsl1_ver), &HashMap::new(), false, false);
        assert!(wsl1.is_wsl);
        assert_eq!(wsl1.wsl_version, Some(1));

        let native_ver = "Linux version 6.8.0-45-generic (buildd@lcy02-amd64-044)";
        let native = detect_wsl_from_inputs(Some(native_ver), &HashMap::new(), false, false);
        assert!(!native.is_wsl);
        assert_eq!(native.wsl_version, None);
    }

    #[test]
    fn enforces_mnt_drive_boundary_when_bridge_disabled() {
        let env = wsl_env();
        let wsl = detect_wsl_from_inputs(
            Some("Linux version 5.15.153.1-microsoft-standard-WSL2"),
            &env,
            true,
            true,
        );
        let profile =
            build_profile_from_inputs(&LinuxProbeSnapshot::default(), &wsl, &env, "x86_64");

        assert!(is_wsl_host_mount(Path::new(
            "/mnt/c/Users/dev/AppData/Local/Temp"
        )));
        assert!(is_wsl_host_mount(Path::new("/mnt/D")));
        assert!(!is_wsl_host_mount(Path::new("/mnt/custom_guest_disk")));

        let warn = check_wsl_host_bridge_boundary(Path::new("/mnt/c/Windows/Temp"), false);
        assert!(warn.is_some());
        assert_eq!(warn.unwrap().code, "wsl_host_bridge_blocked");

        assert!(expand_wsl_placeholders("/mnt/c/Users/dev/temp", &profile, false).is_err());
        assert!(expand_wsl_placeholders("/mnt/c/Users/dev/temp", &profile, true).is_ok());
        assert_eq!(
            expand_wsl_placeholders("${HOME}/.cache/pip", &profile, false).unwrap(),
            PathBuf::from("/home/dev/.cache/pip")
        );
        assert!(expand_wsl_placeholders("${HOME}/../../mnt/c", &profile, false).is_err());
    }
}
