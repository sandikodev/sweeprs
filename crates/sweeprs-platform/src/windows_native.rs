//! Windows native host detection, placeholder expansion (`{TEMP}`,
//! `{LOCALAPPDATA}`, `{HOME}`, `%...%`), NTFS reparse-point/junction guards,
//! and host-side WSL2 `ext4.vhdx` compaction advisories.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sweeprs_core::{BoundaryPosture, LockGuard, PrivilegeLevel, TargetProfile};

use crate::{PlatformError, PlatformWarning, Result, WarningSeverity};

/// Win32 `FILE_ATTRIBUTE_REPARSE_POINT` bitflag (`0x0400`).
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Resolved native Windows environment directories from `cmd.exe` / PowerShell
/// environment variables (`USERPROFILE`, `TEMP`/`TMP`, `LOCALAPPDATA`, `APPDATA`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsEnvPaths {
    pub home_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub local_app_data: PathBuf,
    pub app_data: Option<PathBuf>,
    pub system_root: PathBuf,
}

/// Host-side advisory payload for compacting WSL2 `ext4.vhdx` virtual disks
/// safely offline on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhdxCompactionAdvisory {
    pub distro_hint: Option<String>,
    pub vhdx_glob_hint: String,
    pub discovered_vhdx_paths: Vec<PathBuf>,
    pub shutdown_command: &'static str,
    pub optimize_vhd_command: String,
    pub diskpart_steps: Vec<&'static str>,
    pub notes: String,
}

fn env_case_insensitive<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(val) = env.get(key) {
        if !val.trim().is_empty() {
            return Some(val.as_str());
        }
    }
    let lower = key.to_ascii_lowercase();
    env.iter().find_map(|(k, v)| {
        if k.to_ascii_lowercase() == lower && !v.trim().is_empty() {
            Some(v.as_str())
        } else {
            None
        }
    })
}

/// Resolves Windows user/system directories from a synthetic or live env map.
pub fn detect_windows_paths_from_env(env: &HashMap<String, String>) -> WindowsEnvPaths {
    let home_str = env_case_insensitive(env, "USERPROFILE")
        .map(str::to_string)
        .or_else(|| {
            let drive = env_case_insensitive(env, "HOMEDRIVE")?;
            let path = env_case_insensitive(env, "HOMEPATH")?;
            Some(format!("{drive}{path}"))
        })
        .or_else(|| env_case_insensitive(env, "HOME").map(str::to_string))
        .unwrap_or_else(|| r"C:\Users\Default".to_string());

    let local_app_data_str = env_case_insensitive(env, "LOCALAPPDATA")
        .map(str::to_string)
        .unwrap_or_else(|| format!(r"{home_str}\AppData\Local"));

    let temp_str = env_case_insensitive(env, "TEMP")
        .or_else(|| env_case_insensitive(env, "TMP"))
        .map(str::to_string)
        .unwrap_or_else(|| format!(r"{local_app_data_str}\Temp"));

    let app_data = env_case_insensitive(env, "APPDATA").map(PathBuf::from);

    let system_root = env_case_insensitive(env, "SystemRoot")
        .or_else(|| env_case_insensitive(env, "WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));

    WindowsEnvPaths {
        home_dir: PathBuf::from(home_str),
        temp_dir: PathBuf::from(temp_str),
        local_app_data: PathBuf::from(local_app_data_str),
        app_data,
        system_root,
    }
}

/// Builds a Windows [`TargetProfile`] from an environment map and elevation flag.
pub fn build_profile_from_env(
    env: &HashMap<String, String>,
    is_elevated: bool,
    arch: &str,
) -> TargetProfile {
    let paths = detect_windows_paths_from_env(env);
    let mut denied_prefixes = vec![
        paths.system_root.clone(),
        PathBuf::from(r"C:\Program Files"),
        PathBuf::from(r"C:\Program Files (x86)"),
    ];
    let default_win = PathBuf::from(r"C:\Windows");
    if !paths
        .system_root
        .to_string_lossy()
        .eq_ignore_ascii_case(r"C:\Windows")
    {
        denied_prefixes.push(default_win);
    }

    TargetProfile {
        target_id: "windows_native".to_string(),
        family_tags: vec!["windows".to_string()],
        abi: "msvc".to_string(),
        init_system: Some("windows-scm".to_string()),
        is_immutable: false,
        privilege: if is_elevated {
            PrivilegeLevel::Elevated
        } else {
            PrivilegeLevel::User
        },
        boundary: BoundaryPosture::DirectHost,
        arch: arch.to_string(),
        home_dir: paths.home_dir,
        temp_dir: paths.temp_dir,
        cache_dir: paths.local_app_data,
        confined_roots: Vec::new(),
        denied_prefixes,
        attributes: BTreeMap::new(),
    }
}

/// Probes whether the current Windows process holds elevated privileges.
///
/// Honors explicit `SWEEPRS_TEST_ELEVATED=1` / `SWEEPRS_TEST_ELEVATED=0`
/// overrides for deterministic testing. On live Windows hosts, queries the
/// current process token via Win32 `OpenProcessToken` + `GetTokenInformation`
/// (`TokenElevation`). On non-Windows hosts without an override, returns
/// `false` (`PrivilegeLevel::User`).
pub fn probe_live_elevation(env: &HashMap<String, String>) -> bool {
    if let Some(override_val) = env_case_insensitive(env, "SWEEPRS_TEST_ELEVATED") {
        if override_val == "1" {
            return true;
        }
        if override_val == "0" {
            return false;
        }
    }

    #[cfg(windows)]
    {
        query_process_token_elevation().unwrap_or(false)
    }

    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
struct Win32Handle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for Win32Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid non-null Win32 handle opened by
            // `OpenProcessToken` and has not been closed previously.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn query_process_token_elevation() -> io::Result<bool> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle to the current
    // process that does not need closing, and `token` is a valid out-pointer.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    let _token_guard = Win32Handle(token);

    // SAFETY: `TOKEN_ELEVATION` is a plain C-repr POD struct of `u32`.
    let mut elevation: TOKEN_ELEVATION = unsafe { zeroed() };
    let mut returned_len: u32 = 0;
    let buf_size = u32::try_from(size_of::<TOKEN_ELEVATION>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "struct size overflow"))?;

    // SAFETY: `token` is a valid handle opened with `TOKEN_QUERY`; `elevation`
    // is properly aligned and `buf_size` matches its exact byte size.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            std::ptr::addr_of_mut!(elevation).cast(),
            buf_size,
            &mut returned_len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(elevation.TokenIsElevated != 0)
}

/// Returns available free space in bytes for the volume containing `path` using
/// Win32 `GetDiskFreeSpaceExW` on Windows, or `Ok(None)` on non-Windows hosts.
pub fn available_space(path: &Path) -> Result<Option<u64>> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let query_path = if path.is_file() {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        let wide: Vec<u16> = query_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut free_bytes_to_caller: u64 = 0;

        // SAFETY: `wide` is a NUL-terminated UTF-16 string and
        // `free_bytes_to_caller` is a valid aligned out-pointer.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_bytes_to_caller,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(PlatformError::Io(io::Error::last_os_error()));
        }
        Ok(Some(free_bytes_to_caller))
    }

    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(None)
    }
}

/// RAII lock file created exclusively via `OpenOptions::create_new(true)`,
/// removing the lock file when dropped.
#[derive(Debug)]
pub struct CreateNewLock {
    path: PathBuf,
    _file: fs::File,
}

impl Drop for CreateNewLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Acquires an exclusive lock file at `lock_path` using atomic `create_new(true)`.
pub fn acquire_lock(lock_path: &Path) -> Result<LockGuard> {
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)?;
    Ok(LockGuard::new(CreateNewLock {
        path: lock_path.to_path_buf(),
        _file: file,
    }))
}

/// Detects the live Windows native [`TargetProfile`].
pub fn detect_profile(env: &HashMap<String, String>) -> TargetProfile {
    let elevated = probe_live_elevation(env);
    build_profile_from_env(env, elevated, std::env::consts::ARCH)
}

/// Returns `true` when Win32 `file_attributes` has `FILE_ATTRIBUTE_REPARSE_POINT` set.
pub fn is_reparse_point_attributes(file_attributes: u32) -> bool {
    (file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Inspects `path` without following symlinks or junctions, returning `true` if
/// it is a symlink or NTFS reparse point (`FILE_ATTRIBUTE_REPARSE_POINT`).
pub fn is_reparse_point_or_symlink(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if is_reparse_point_attributes(meta.file_attributes()) {
            return Ok(true);
        }
    }

    Ok(meta.file_type().is_symlink())
}

/// Checks if a Windows path targets protected OS roots or cross-WSL UNC shares
/// (`\\wsl.localhost\`, `\\wsl$\`).
pub fn is_protected_windows_path(raw: &str) -> bool {
    let norm = raw.trim().replace('/', "\\").to_ascii_lowercase();
    if norm.starts_with(r"\\wsl.localhost\") || norm.starts_with(r"\\wsl$\") {
        return true;
    }
    let stripped = norm.trim_end_matches('\\');
    if stripped.len() == 2 && stripped.as_bytes()[1] == b':' {
        // Bare drive root like "C:" or "C:\"
        return true;
    }
    for prefix in [
        r"c:\windows",
        r"c:\program files",
        r"c:\program files (x86)",
    ] {
        if stripped == prefix || stripped.starts_with(&format!(r"{prefix}\")) {
            return true;
        }
    }
    stripped == r"c:\users"
}

/// Expands Windows path placeholders (`{TEMP}`, `{LOCALAPPDATA}`, `{HOME}`,
/// `{APPDATA}`, `{USERPROFILE}`, `{SYSTEMROOT}`, plus `%...%` and `${...}`
/// equivalents) and verifies path safety against protected roots and traversal.
pub fn expand_windows_placeholders(template: &str, paths: &WindowsEnvPaths) -> Result<PathBuf> {
    let home = paths.home_dir.to_string_lossy();
    let temp = paths.temp_dir.to_string_lossy();
    let local_app_data = paths.local_app_data.to_string_lossy();
    let app_data = paths
        .app_data
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!(r"{home}\AppData\Roaming"));
    let sys_root = paths.system_root.to_string_lossy();

    let mut out = template.trim().to_string();
    let replacements: &[(&str, &str)] = &[
        // Order `${...}` before `{...}` so `{HOME}` does not partially match `${HOME}`.
        ("${TEMP}", &temp),
        ("{TEMP}", &temp),
        ("%TEMP%", &temp),
        ("{TMP}", &temp),
        ("%TMP%", &temp),
        ("${LOCALAPPDATA}", &local_app_data),
        ("{LOCALAPPDATA}", &local_app_data),
        ("%LOCALAPPDATA%", &local_app_data),
        ("${APPDATA}", &app_data),
        ("{APPDATA}", &app_data),
        ("%APPDATA%", &app_data),
        ("${HOME}", &home),
        ("{HOME}", &home),
        ("$HOME", &home),
        ("${USERPROFILE}", &home),
        ("{USERPROFILE}", &home),
        ("%USERPROFILE%", &home),
        ("{SYSTEMROOT}", &sys_root),
        ("%SystemRoot%", &sys_root),
        ("%SYSTEMROOT%", &sys_root),
    ];

    for (token, value) in replacements {
        if out.contains(token) {
            out = out.replace(token, value);
        }
    }

    if out.contains("..") {
        return Err(PlatformError::InvalidPath(format!(
            "refusing parent traversal in Windows path: {out}"
        )));
    }

    if is_protected_windows_path(&out) {
        return Err(PlatformError::BoundaryViolation(format!(
            "refusing protected Windows or WSL UNC path: {out}"
        )));
    }

    Ok(PathBuf::from(out))
}

/// Discovers read-only candidate `ext4.vhdx` files under `%LOCALAPPDATA%`
/// (`Packages\*\LocalState\ext4.vhdx` and Docker WSL data disks).
pub fn discover_vhdx_candidates(local_app_data: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let packages_dir = local_app_data.join("Packages");
    if let Ok(entries) = fs::read_dir(packages_dir) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("LocalState").join("ext4.vhdx");
            if candidate.is_file() {
                found.push(candidate);
            }
        }
    }

    let docker_vhdx = local_app_data
        .join("Docker")
        .join("wsl")
        .join("disk")
        .join("docker_data.vhdx");
    if docker_vhdx.is_file() {
        found.push(docker_vhdx);
    }

    found
}

/// Produces an advisory-only WSL2 `ext4.vhdx` compaction guide for Windows hosts.
/// Never executes `wsl --shutdown` or mutates `.vhdx` files.
pub fn wsl_vhdx_compaction_advisory(
    paths: &WindowsEnvPaths,
    distro_hint: Option<&str>,
) -> VhdxCompactionAdvisory {
    let discovered = discover_vhdx_candidates(&paths.local_app_data);
    let vhdx_glob_hint = format!(
        r"{}\Packages\*\LocalState\ext4.vhdx",
        paths.local_app_data.display()
    );
    let sample_target = discovered
        .first()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| vhdx_glob_hint.clone());

    VhdxCompactionAdvisory {
        distro_hint: distro_hint.map(str::to_string),
        vhdx_glob_hint,
        discovered_vhdx_paths: discovered,
        shutdown_command: "wsl --shutdown",
        optimize_vhd_command: format!(r#"Optimize-VHD -Path "{sample_target}" -Mode Full"#),
        diskpart_steps: vec![
            "diskpart",
            r#"select vdisk file="<path-to-ext4.vhdx>""#,
            "attach vdisk readonly",
            "compact vdisk",
            "detach vdisk",
            "exit",
        ],
        notes: "WSL2 ext4.vhdx compaction is advisory_only: run `wsl --shutdown` from an elevated Windows PowerShell prompt and ensure all distributions are stopped before compacting.".to_string(),
    }
}

/// Returns NTFS reparse-point/junction safety and WSL host-boundary warnings.
pub fn windows_native_warnings(paths: &WindowsEnvPaths) -> Vec<PlatformWarning> {
    vec![
        PlatformWarning {
            code: "windows_ntfs_reparse_guard".to_string(),
            severity: WarningSeverity::Info,
            message: "NTFS junctions, directory symlinks, and OneDrive cloud placeholders (FILE_ATTRIBUTE_REPARSE_POINT) are never traversed recursively.".to_string(),
            guidance: Some("Reparse points encountered during scan or cleanup are skipped or rejected by SafetyPolicy.".to_string()),
        },
        PlatformWarning {
            code: "windows_wsl_vhdx_advisory".to_string(),
            severity: WarningSeverity::Advisory,
            message: format!(
                "WSL2 guest rootfs disks (under {}\\Packages\\*\\LocalState\\ext4.vhdx) and \\\\wsl.localhost\\ shares are excluded from automated deletion.",
                paths.local_app_data.display()
            ),
            guidance: Some("Use advisory MaintenanceAdvisory guidance (`wsl --shutdown` followed by `Optimize-VHD` or `diskpart compact vdisk`) to reclaim host VHDX space.".to_string()),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn win_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert("USERPROFILE".to_string(), r"C:\Users\dev".to_string());
        env.insert(
            "TEMP".to_string(),
            r"C:\Users\dev\AppData\Local\Temp".to_string(),
        );
        env.insert(
            "LOCALAPPDATA".to_string(),
            r"C:\Users\dev\AppData\Local".to_string(),
        );
        env.insert(
            "APPDATA".to_string(),
            r"C:\Users\dev\AppData\Roaming".to_string(),
        );
        env.insert("SystemRoot".to_string(), r"C:\Windows".to_string());
        env
    }

    #[test]
    fn resolves_windows_env_vars_and_placeholders() {
        let env = win_env();
        let paths = detect_windows_paths_from_env(&env);
        assert_eq!(paths.home_dir, PathBuf::from(r"C:\Users\dev"));
        assert_eq!(
            paths.temp_dir,
            PathBuf::from(r"C:\Users\dev\AppData\Local\Temp")
        );
        assert_eq!(
            paths.local_app_data,
            PathBuf::from(r"C:\Users\dev\AppData\Local")
        );

        assert_eq!(
            expand_windows_placeholders(r"{TEMP}\pip-cache", &paths).unwrap(),
            PathBuf::from(r"C:\Users\dev\AppData\Local\Temp\pip-cache")
        );
        assert_eq!(
            expand_windows_placeholders(r"{LOCALAPPDATA}\NuGet\v3-cache", &paths).unwrap(),
            PathBuf::from(r"C:\Users\dev\AppData\Local\NuGet\v3-cache")
        );
        assert_eq!(
            expand_windows_placeholders(r"{HOME}\.cargo\registry\cache", &paths).unwrap(),
            PathBuf::from(r"C:\Users\dev\.cargo\registry\cache")
        );
        assert_eq!(
            expand_windows_placeholders(r"%LOCALAPPDATA%\pip\Cache", &paths).unwrap(),
            PathBuf::from(r"C:\Users\dev\AppData\Local\pip\Cache")
        );
    }

    #[test]
    fn rejects_protected_windows_and_wsl_unc_paths() {
        let paths = detect_windows_paths_from_env(&win_env());
        assert!(expand_windows_placeholders(r"C:\Windows\System32", &paths).is_err());
        assert!(expand_windows_placeholders(r"\\wsl.localhost\Ubuntu\tmp", &paths).is_err());
        assert!(expand_windows_placeholders(r"{TEMP}\..\Desktop", &paths).is_err());
    }

    #[test]
    fn detects_reparse_point_bitflag_and_builds_vhdx_advisory() {
        assert!(is_reparse_point_attributes(0x0400));
        assert!(is_reparse_point_attributes(0x0410));
        assert!(!is_reparse_point_attributes(0x0010));

        let paths = detect_windows_paths_from_env(&win_env());
        let advisory = wsl_vhdx_compaction_advisory(&paths, Some("Ubuntu-24.04"));
        assert_eq!(advisory.shutdown_command, "wsl --shutdown");
        assert!(advisory.optimize_vhd_command.contains("Optimize-VHD"));
        assert!(advisory.vhdx_glob_hint.contains("ext4.vhdx"));

        let warnings = windows_native_warnings(&paths);
        assert!(warnings
            .iter()
            .any(|w| w.code == "windows_ntfs_reparse_guard"));
        assert!(warnings
            .iter()
            .any(|w| w.code == "windows_wsl_vhdx_advisory"));

        let mut env = win_env();
        #[cfg(not(windows))]
        assert!(!probe_live_elevation(&env));
        #[cfg(windows)]
        let _ = probe_live_elevation(&env);

        let user_profile = build_profile_from_env(&env, false, "x86_64");
        assert_eq!(user_profile.target_id, "windows_native");
        assert_eq!(user_profile.abi, "msvc");
        assert_eq!(user_profile.boundary, BoundaryPosture::DirectHost);
        assert_eq!(user_profile.privilege, PrivilegeLevel::User);
        assert!(user_profile
            .denied_prefixes
            .contains(&PathBuf::from(r"C:\Windows")));

        env.insert("SWEEPRS_TEST_ELEVATED".to_string(), "0".to_string());
        assert!(!probe_live_elevation(&env));

        env.insert("SWEEPRS_TEST_ELEVATED".to_string(), "1".to_string());
        assert!(probe_live_elevation(&env));

        #[cfg(not(windows))]
        assert_eq!(available_space(Path::new(".")).unwrap(), None);

        #[cfg(windows)]
        {
            let free = available_space(&std::env::temp_dir()).unwrap();
            assert!(free.is_some_and(|b| b > 0));
        }

        let lock_dir = std::env::temp_dir().join(format!("sweeprs-winlock-{}", std::process::id()));
        let lock_path = lock_dir.join("test.lock");
        let guard = acquire_lock(&lock_path).unwrap();
        assert!(acquire_lock(&lock_path).is_err());
        drop(guard);
        assert!(acquire_lock(&lock_path).is_ok());
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[test]
    fn scoped_windows_placeholders_and_temp_subpaths_expand_cleanly() {
        let paths = WindowsEnvPaths {
            home_dir: PathBuf::from(r"C:\Users\VIVOBOOK PRO\AppData\Local\Temp\ntfs-test2"),
            temp_dir: PathBuf::from(r"C:\Users\VIVOBOOK PRO\AppData\Local\Temp\ntfs-test2"),
            local_app_data: PathBuf::from(r"C:\Users\VIVOBOOK PRO\AppData\Local\Temp\ntfs-test2"),
            app_data: Some(PathBuf::from(
                r"C:\Users\VIVOBOOK PRO\AppData\Local\Temp\ntfs-test2",
            )),
            system_root: PathBuf::from(r"C:\Windows"),
        };

        assert_eq!(
            expand_windows_placeholders(r"%TEMP%\TempCache\*.tmp", &paths).unwrap(),
            PathBuf::from(r"C:\Users\VIVOBOOK PRO\AppData\Local\Temp\ntfs-test2\TempCache\*.tmp")
        );
        assert_eq!(
            expand_windows_placeholders(r"{TEMP}/TempCache", &paths).unwrap(),
            PathBuf::from(r"C:\Users\VIVOBOOK PRO\AppData\Local\Temp\ntfs-test2/TempCache")
        );
        assert!(expand_windows_placeholders(r"%SystemRoot%\Temp", &paths).is_err());
    }
}
