//! Android and Termux sandbox detection, `$PREFIX` / `$HOME` scoping, and
//! advisory-only root (`su`) detection.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use sweeprs_core::{BoundaryPosture, PrivilegeLevel, TargetProfile};

use crate::{PlatformError, PlatformWarning, Result, WarningSeverity};

/// Default Termux `$PREFIX` location when `TERMUX_VERSION` is set without `PREFIX`.
pub const DEFAULT_TERMUX_PREFIX: &str = "/data/data/com.termux/files/usr";

/// Default Termux `$HOME` location.
pub const DEFAULT_TERMUX_HOME: &str = "/data/data/com.termux/files/home";

/// Standard Android `su` / root manager indicator paths probed read-only.
pub const ROOT_INDICATOR_PATHS: &[&str] = &[
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/su/bin/su",
    "/data/adb/magisk",
    "/data/adb/ksu",
];

/// Detailed Termux and Android root-indicator detection result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermuxDetection {
    pub is_termux: bool,
    pub termux_version: Option<String>,
    pub prefix: Option<PathBuf>,
    pub home_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub su_detected: bool,
    pub su_indicator: Option<PathBuf>,
    /// Always `false` from platform detection: `su` presence is strictly
    /// advisory and never auto-enables rooted Android mutations.
    pub allow_rooted_android: bool,
}

/// Returns `true` if `env` indicates an active Termux environment.
pub fn is_termux_env(env: &HashMap<String, String>) -> bool {
    let has_version = env
        .get("TERMUX_VERSION")
        .is_some_and(|v| !v.trim().is_empty());
    let has_termux_prefix = env
        .get("PREFIX")
        .or_else(|| env.get("TERMUX_PREFIX"))
        .is_some_and(|v| v.contains("com.termux"));
    let has_termux_home = env.get("HOME").is_some_and(|v| v.contains("com.termux"));

    has_version || has_termux_prefix || has_termux_home
}

/// Detects Termux sandbox paths and advisory `su` indicators from synthetic
/// environment variables and an explicit list of existing root-indicator paths.
pub fn detect_termux_from_env(
    env: &HashMap<String, String>,
    existing_su_paths: &[&str],
) -> TermuxDetection {
    let is_termux = is_termux_env(env);
    let termux_version = env
        .get("TERMUX_VERSION")
        .filter(|v| !v.trim().is_empty())
        .cloned();

    let prefix = if is_termux {
        Some(
            env.get("PREFIX")
                .or_else(|| env.get("TERMUX_PREFIX"))
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_TERMUX_PREFIX)),
        )
    } else {
        None
    };

    let home_dir = env
        .get("HOME")
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if is_termux {
                PathBuf::from(DEFAULT_TERMUX_HOME)
            } else {
                PathBuf::from("/data/local/tmp")
            }
        });

    let temp_dir = env
        .get("TMPDIR")
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| match &prefix {
            Some(p) => p.join("tmp"),
            None => PathBuf::from("/data/local/tmp"),
        });

    let cache_dir = env
        .get("XDG_CACHE_HOME")
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join(".cache"));

    let su_indicator = existing_su_paths
        .iter()
        .find(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| find_su_in_path(env.get("PATH").map(String::as_str)));

    TermuxDetection {
        is_termux,
        termux_version,
        prefix,
        home_dir,
        temp_dir,
        cache_dir,
        su_detected: su_indicator.is_some(),
        su_indicator,
        allow_rooted_android: false,
    }
}

fn find_su_in_path(path_var: Option<&str>) -> Option<PathBuf> {
    let raw = path_var?;
    for dir in raw.split(':').filter(|d| !d.is_empty()) {
        let candidate = Path::new(dir).join("su");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Builds an Android [`TargetProfile`] alongside its [`TermuxDetection`] summary.
pub fn build_profile_from_env(
    env: &HashMap<String, String>,
    existing_su_paths: &[&str],
    is_root_uid: bool,
    arch: &str,
) -> (TargetProfile, TermuxDetection) {
    let detection = detect_termux_from_env(env, existing_su_paths);

    let (privilege, boundary, family_tags) = if detection.is_termux {
        (
            PrivilegeLevel::ScopedSandbox,
            BoundaryPosture::ScopedSandbox,
            vec!["termux".to_string(), "android".to_string()],
        )
    } else if is_root_uid {
        (
            PrivilegeLevel::Root,
            BoundaryPosture::PrivilegedOverride,
            vec!["android".to_string()],
        )
    } else {
        (
            PrivilegeLevel::ScopedSandbox,
            BoundaryPosture::ScopedSandbox,
            vec!["android".to_string()],
        )
    };

    let mut confined_roots = Vec::new();
    if boundary == BoundaryPosture::ScopedSandbox {
        confined_roots.push(detection.home_dir.clone());
        if let Some(prefix) = &detection.prefix {
            if !confined_roots.contains(prefix) {
                confined_roots.push(prefix.clone());
            }
        }
    }

    let denied_prefixes = vec![
        PathBuf::from("/system"),
        PathBuf::from("/vendor"),
        PathBuf::from("/apex"),
        PathBuf::from("/data/adb"),
    ];

    let mut attributes = BTreeMap::new();
    if let Some(prefix) = &detection.prefix {
        attributes.insert(
            "termux_prefix".to_string(),
            prefix.to_string_lossy().into_owned(),
        );
    }

    let profile = TargetProfile {
        target_id: "android".to_string(),
        family_tags,
        abi: "bionic".to_string(),
        init_system: Some("unknown".to_string()),
        is_immutable: false,
        privilege,
        boundary,
        arch: arch.to_string(),
        home_dir: detection.home_dir.clone(),
        temp_dir: detection.temp_dir.clone(),
        cache_dir: detection.cache_dir.clone(),
        confined_roots,
        denied_prefixes,
        attributes,
    };

    (profile, detection)
}

/// Returns the Termux `$PREFIX` recorded in `profile.attributes`, if any.
pub fn termux_prefix_from_profile(profile: &TargetProfile) -> Option<&Path> {
    profile
        .attributes
        .get("termux_prefix")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(Path::new)
}

/// Probes the live Android/Termux host environment.
pub fn probe_live_su_indicators() -> Vec<&'static str> {
    ROOT_INDICATOR_PATHS
        .iter()
        .copied()
        .filter(|path| Path::new(path).exists())
        .collect()
}

/// Detects the live Android/Termux [`TargetProfile`] and [`TermuxDetection`].
pub fn detect_profile(env: &HashMap<String, String>) -> (TargetProfile, TermuxDetection) {
    let su_paths = probe_live_su_indicators();
    let is_root_uid = env.get("EUID").map(String::as_str) == Some("0")
        || env.get("UID").map(String::as_str) == Some("0");
    build_profile_from_env(env, &su_paths, is_root_uid, std::env::consts::ARCH)
}

/// Returns `true` if `path` resides strictly within `$HOME` or `$PREFIX`.
pub fn is_within_termux_sandbox(path: &Path, home_dir: &Path, prefix: Option<&Path>) -> bool {
    if path.starts_with(home_dir) {
        return true;
    }
    if let Some(pref) = prefix {
        if path.starts_with(pref) {
            return true;
        }
    }
    false
}

/// Expands Termux rule templates (`$PREFIX`, `${PREFIX}`, `$TERMUX_PREFIX`,
/// `${TERMUX_PREFIX}`, `$HOME`, `${HOME}`, `$XDG_CACHE_HOME`, `$TMPDIR`, `~`)
/// and verifies sandbox containment under `ScopedSandbox`.
pub fn expand_android_placeholder(template: &str, profile: &TargetProfile) -> Result<PathBuf> {
    let profile_prefix = termux_prefix_from_profile(profile);
    let prefix = profile_prefix.unwrap_or_else(|| Path::new(DEFAULT_TERMUX_PREFIX));

    let expanded = if let Some(rest) = template.strip_prefix("${TERMUX_PREFIX}") {
        join_suffix(prefix, rest)
    } else if let Some(rest) = template.strip_prefix("$TERMUX_PREFIX") {
        join_suffix(prefix, rest)
    } else if let Some(rest) = template.strip_prefix("${PREFIX}") {
        join_suffix(prefix, rest)
    } else if let Some(rest) = template.strip_prefix("$PREFIX") {
        join_suffix(prefix, rest)
    } else {
        crate::expand_common_unix_tokens(template, profile)?
    };

    if profile.boundary == BoundaryPosture::ScopedSandbox
        && !is_within_termux_sandbox(&expanded, &profile.home_dir, profile_prefix)
    {
        return Err(PlatformError::BoundaryViolation(format!(
            "path escapes ScopedSandbox ($PREFIX / $HOME): {}",
            expanded.display()
        )));
    }

    Ok(expanded)
}

fn join_suffix(base: &Path, rest: &str) -> PathBuf {
    let trimmed = rest.trim_start_matches('/');
    if trimmed.is_empty() {
        base.to_path_buf()
    } else {
        base.join(trimmed)
    }
}

/// Structured output returned by a [`CommandRunner`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    /// Returns `true` when the command exited with status `0`.
    pub fn success(&self) -> bool {
        self.status_code == 0
    }
}

/// Narrow command-execution port enabling unit-testable, shell-free Android
/// probes (`getprop`, `pm path`, `adb shell getprop`, etc.).
pub trait CommandRunner: Send + Sync {
    /// Executes `program` with discrete `args` (never via an arbitrary shell string).
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;
}

/// Default [`CommandRunner`] backed by `std::process::Command` without shell
/// interpolation.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdCommandRunner;

impl CommandRunner for StdCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        let output = Command::new(program).args(args).output()?;
        Ok(CommandOutput {
            status_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Transport mode describing how Android probes and capabilities are accessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AndroidTransport {
    /// Unprivileged local Termux / Android sandbox execution.
    TermuxLocal,
    /// Host-side ADB bridge targeting an optional device serial.
    AdbHostBridge { serial: Option<String> },
    /// Shizuku binder/app_process capability posture (advisory only; no raw shell
    /// execution is performed).
    ShizukuBridge,
}

impl AndroidTransport {
    /// Returns `true` when operating strictly inside the local sandbox.
    pub fn is_sandboxed(&self) -> bool {
        matches!(self, Self::TermuxLocal)
    }

    /// Returns a stable identifier for this transport posture.
    pub fn label(&self) -> &'static str {
        match self {
            Self::TermuxLocal => "termux_local",
            Self::AdbHostBridge { .. } => "adb_host_bridge",
            Self::ShizukuBridge => "shizuku_bridge",
        }
    }
}

/// Capability report produced by [`AdbBridge::probe_capability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidCapabilityReport {
    pub transport: AndroidTransport,
    pub reachable: bool,
    pub android_release: Option<String>,
    pub sdk_int: Option<String>,
    pub advisory_note: String,
}

/// Strictly allowlisted read-only Android probe commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistedProbeCommand {
    /// `getprop <key>` (read-only system property lookup).
    GetProp { key: String },
    /// `pm path <package>` (read-only APK install-path lookup).
    PmPath { package: String },
}

fn is_valid_prop_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_package_name(package: &str) -> bool {
    !package.is_empty()
        && package.len() <= 255
        && package.contains('.')
        && !package.starts_with('.')
        && !package.ends_with('.')
        && !package.contains("..")
        && package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
}

fn is_valid_adb_serial(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= 128
        && serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

/// Safe Android / ADB capability bridge executing only strictly allowlisted
/// read-only probes (`getprop`, `pm path`) with validated arguments.
#[derive(Debug, Clone)]
pub struct AdbBridge<R> {
    runner: R,
    transport: AndroidTransport,
}

impl<R: CommandRunner> AdbBridge<R> {
    /// Creates an [`AdbBridge`] using the given `runner` and `transport`.
    pub fn new(runner: R, transport: AndroidTransport) -> Result<Self> {
        if let AndroidTransport::AdbHostBridge {
            serial: Some(serial),
        } = &transport
        {
            if !is_valid_adb_serial(serial) {
                return Err(PlatformError::InvalidPath(format!(
                    "invalid ADB device serial: {serial}"
                )));
            }
        }
        Ok(Self { runner, transport })
    }

    /// Returns the configured [`AndroidTransport`].
    pub fn transport(&self) -> &AndroidTransport {
        &self.transport
    }

    /// Executes a strictly validated [`AllowlistedProbeCommand`] without shell
    /// interpretation.
    pub fn run_probe(&self, cmd: &AllowlistedProbeCommand) -> Result<CommandOutput> {
        let (program, owned_args): (&str, Vec<String>) = match cmd {
            AllowlistedProbeCommand::GetProp { key } => {
                if !is_valid_prop_key(key) {
                    return Err(PlatformError::BoundaryViolation(format!(
                        "rejected non-allowlisted Android property key: {key}"
                    )));
                }
                ("getprop", vec![key.clone()])
            }
            AllowlistedProbeCommand::PmPath { package } => {
                if !is_valid_package_name(package) {
                    return Err(PlatformError::BoundaryViolation(format!(
                        "rejected invalid Android package name: {package}"
                    )));
                }
                ("pm", vec!["path".to_string(), package.clone()])
            }
        };

        match &self.transport {
            AndroidTransport::TermuxLocal => {
                let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
                self.runner.run(program, &arg_refs)
            }
            AndroidTransport::AdbHostBridge { serial } => {
                let mut adb_args: Vec<String> = Vec::with_capacity(owned_args.len() + 4);
                if let Some(dev) = serial {
                    adb_args.push("-s".to_string());
                    adb_args.push(dev.clone());
                }
                adb_args.push("shell".to_string());
                adb_args.push(program.to_string());
                adb_args.extend(owned_args);
                let arg_refs: Vec<&str> = adb_args.iter().map(String::as_str).collect();
                self.runner.run("adb", &arg_refs)
            }
            AndroidTransport::ShizukuBridge => Err(PlatformError::Unsupported(
                "ShizukuBridge requires dedicated binder IPC and never executes raw shell strings"
                    .to_string(),
            )),
        }
    }

    /// Validates a raw `(program, args)` invocation against the strict read-only
    /// allowlist (`getprop <key>` or `pm path <package>`) and executes it via
    /// [`Self::run_probe`]. Rejects arbitrary shells (`sh`, `su`, `pm clear`, etc.).
    pub fn run_allowlisted(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        let cmd = match (program, args) {
            ("getprop", [key]) => AllowlistedProbeCommand::GetProp {
                key: (*key).to_string(),
            },
            ("pm", ["path", package]) => AllowlistedProbeCommand::PmPath {
                package: (*package).to_string(),
            },
            _ => {
                return Err(PlatformError::BoundaryViolation(format!(
                    "command '{program}' with args {:?} is not in Android read-only probe allowlist",
                    args
                )));
            }
        };
        self.run_probe(&cmd)
    }

    /// Queries a single read-only Android property via `getprop <key>`.
    pub fn get_prop(&self, key: &str) -> Result<Option<String>> {
        let out = self.run_probe(&AllowlistedProbeCommand::GetProp {
            key: key.to_string(),
        })?;
        if !out.success() {
            return Ok(None);
        }
        let val = out.stdout.trim();
        if val.is_empty() {
            Ok(None)
        } else {
            Ok(Some(val.to_string()))
        }
    }

    /// Resolves the installed APK path of `package` via `pm path <package>`.
    pub fn pm_path(&self, package: &str) -> Result<Option<PathBuf>> {
        let out = self.run_probe(&AllowlistedProbeCommand::PmPath {
            package: package.to_string(),
        })?;
        if !out.success() {
            return Ok(None);
        }
        for line in out.stdout.lines() {
            if let Some(raw_path) = line.trim().strip_prefix("package:") {
                let trimmed = raw_path.trim();
                if !trimmed.is_empty() {
                    return Ok(Some(PathBuf::from(trimmed)));
                }
            }
        }
        Ok(None)
    }

    /// Probes device readiness and Android release/SDK properties read-only.
    pub fn probe_capability(&self) -> AndroidCapabilityReport {
        if matches!(self.transport, AndroidTransport::ShizukuBridge) {
            return AndroidCapabilityReport {
                transport: self.transport.clone(),
                reachable: false,
                android_release: None,
                sdk_int: None,
                advisory_note: "ShizukuBridge is advisory-only; binder IPC adapter not active."
                    .to_string(),
            };
        }

        let android_release = self.get_prop("ro.build.version.release").ok().flatten();
        let sdk_int = self.get_prop("ro.build.version.sdk").ok().flatten();
        let reachable = android_release.is_some() || sdk_int.is_some();

        AndroidCapabilityReport {
            transport: self.transport.clone(),
            reachable,
            android_release,
            sdk_int,
            advisory_note: if reachable {
                "Read-only Android probe succeeded.".to_string()
            } else {
                "Android transport unavailable or returned no device properties.".to_string()
            },
        }
    }
}

/// Generates Android/Termux boundary and advisory `su` warnings.
pub fn android_warnings(
    detection: &TermuxDetection,
    profile: &TargetProfile,
) -> Vec<PlatformWarning> {
    let mut warnings = Vec::new();

    if detection.su_detected {
        let indicator = detection
            .su_indicator
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "su".to_string());
        warnings.push(PlatformWarning {
            code: "android_root_su_advisory".to_string(),
            severity: WarningSeverity::Advisory,
            message: format!(
                "Root binary/indicator detected ({indicator}); reported as advisory only with allow_rooted_android = false."
            ),
            guidance: Some("Operations remain restricted to ScopedSandbox ($PREFIX and $HOME) unless explicitly overridden in policy.".to_string()),
        });
    }

    if profile.boundary == BoundaryPosture::PrivilegedOverride {
        warnings.push(PlatformWarning {
            code: "android_rooted_device_blocked".to_string(),
            severity: WarningSeverity::Warning,
            message: "Running in PrivilegedOverride boundary mode; system and cross-app /data paths are blocked by default SafetyPolicy.".to_string(),
            guidance: Some("Prefer unprivileged Termux execution with BoundaryPosture::ScopedSandbox.".to_string()),
        });
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn termux_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert("TERMUX_VERSION".to_string(), "0.118.1".to_string());
        env.insert(
            "PREFIX".to_string(),
            "/data/data/com.termux/files/usr".to_string(),
        );
        env.insert(
            "HOME".to_string(),
            "/data/data/com.termux/files/home".to_string(),
        );
        env.insert(
            "TMPDIR".to_string(),
            "/data/data/com.termux/files/usr/tmp".to_string(),
        );
        env
    }

    #[test]
    fn detects_termux_sandbox_and_scoped_privilege() {
        let env = termux_env();
        let (profile, detection) = build_profile_from_env(&env, &[], false, "aarch64");

        assert!(detection.is_termux);
        assert!(!detection.su_detected);
        assert!(!detection.allow_rooted_android);
        assert_eq!(profile.target_id, "android");
        assert_eq!(profile.family_tags, vec!["termux", "android"]);
        assert_eq!(profile.abi, "bionic");
        assert_eq!(profile.boundary, BoundaryPosture::ScopedSandbox);
        assert_eq!(profile.privilege, PrivilegeLevel::ScopedSandbox);
        assert_eq!(
            termux_prefix_from_profile(&profile),
            Some(Path::new("/data/data/com.termux/files/usr"))
        );
        assert_eq!(
            profile.confined_roots,
            vec![
                PathBuf::from("/data/data/com.termux/files/home"),
                PathBuf::from("/data/data/com.termux/files/usr"),
            ]
        );
        assert_eq!(
            profile.home_dir,
            PathBuf::from("/data/data/com.termux/files/home")
        );
    }

    #[test]
    fn su_indicator_is_advisory_and_keeps_allow_rooted_disabled() {
        let env = termux_env();
        let (profile, detection) =
            build_profile_from_env(&env, &["/system/xbin/su"], false, "aarch64");

        assert!(detection.su_detected);
        assert_eq!(
            detection.su_indicator,
            Some(PathBuf::from("/system/xbin/su"))
        );
        assert!(!detection.allow_rooted_android);
        assert_eq!(profile.boundary, BoundaryPosture::ScopedSandbox);
        assert_eq!(profile.privilege, PrivilegeLevel::ScopedSandbox);

        let warnings = android_warnings(&detection, &profile);
        assert!(warnings.iter().any(|w| w.code == "android_root_su_advisory"
            && w.message.contains("allow_rooted_android = false")));
    }

    #[test]
    fn expands_prefix_tokens_and_blocks_sandbox_escapes() {
        let env = termux_env();
        let (profile, _) = build_profile_from_env(&env, &[], false, "aarch64");

        let apt_cache =
            expand_android_placeholder("${TERMUX_PREFIX}/var/cache/apt/archives", &profile)
                .unwrap();
        assert_eq!(
            apt_cache,
            PathBuf::from("/data/data/com.termux/files/usr/var/cache/apt/archives")
        );

        let cargo_cache =
            expand_android_placeholder("$HOME/.cargo/registry/cache", &profile).unwrap();
        assert_eq!(
            cargo_cache,
            PathBuf::from("/data/data/com.termux/files/home/.cargo/registry/cache")
        );

        assert!(expand_android_placeholder("/data/data/com.other.app/cache", &profile).is_err());
        assert!(expand_android_placeholder("/system/priv-app", &profile).is_err());
    }

    #[derive(Default)]
    struct MockRunner {
        calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
        responses: HashMap<(String, Vec<String>), CommandOutput>,
    }

    impl MockRunner {
        fn with_response(
            mut self,
            program: &str,
            args: &[&str],
            stdout: &str,
            status_code: i32,
        ) -> Self {
            self.responses.insert(
                (
                    program.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect(),
                ),
                CommandOutput {
                    status_code,
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                },
            );
            self
        }

        fn recorded_calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().expect("mock lock poisoned").clone()
        }
    }

    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            let key = (
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
            );
            self.calls
                .lock()
                .expect("mock lock poisoned")
                .push(key.clone());
            Ok(self.responses.get(&key).cloned().unwrap_or(CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "not mocked".to_string(),
            }))
        }
    }

    #[test]
    fn adb_bridge_runs_allowlisted_probes_via_mock_runner() {
        let runner = MockRunner::default()
            .with_response("getprop", &["ro.build.version.release"], "14\n", 0)
            .with_response("getprop", &["ro.build.version.sdk"], "34\n", 0)
            .with_response(
                "pm",
                &["path", "com.termux"],
                "package:/data/app/~~abc/com.termux/base.apk\n",
                0,
            );

        let local = AdbBridge::new(runner, AndroidTransport::TermuxLocal).unwrap();
        let cap = local.probe_capability();
        assert!(cap.reachable);
        assert_eq!(cap.android_release.as_deref(), Some("14"));
        assert_eq!(cap.sdk_int.as_deref(), Some("34"));
        assert_eq!(
            local.pm_path("com.termux").unwrap(),
            Some(PathBuf::from("/data/app/~~abc/com.termux/base.apk"))
        );

        let adb_runner = MockRunner::default().with_response(
            "adb",
            &[
                "-s",
                "emulator-5554",
                "shell",
                "getprop",
                "ro.product.model",
            ],
            "Pixel_8\n",
            0,
        );
        let adb = AdbBridge::new(
            adb_runner,
            AndroidTransport::AdbHostBridge {
                serial: Some("emulator-5554".to_string()),
            },
        )
        .unwrap();
        assert_eq!(
            adb.get_prop("ro.product.model").unwrap().as_deref(),
            Some("Pixel_8")
        );
    }

    #[test]
    fn adb_bridge_rejects_arbitrary_shells_and_injection_before_running() {
        let runner = MockRunner::default();
        let bridge = AdbBridge::new(runner, AndroidTransport::TermuxLocal).unwrap();

        assert!(bridge.run_allowlisted("sh", &["-c", "id"]).is_err());
        assert!(bridge.run_allowlisted("su", &["-c", "rm -rf /"]).is_err());
        assert!(bridge
            .run_allowlisted("pm", &["clear", "com.termux"])
            .is_err());
        assert!(bridge.get_prop("ro.build; rm -rf /").is_err());
        assert!(bridge.pm_path("com.termux && id").is_err());
        assert!(bridge.pm_path("../etc/passwd").is_err());
        assert!(bridge.runner.recorded_calls().is_empty());

        let bad_serial = AdbBridge::new(
            MockRunner::default(),
            AndroidTransport::AdbHostBridge {
                serial: Some("dev;id".to_string()),
            },
        );
        assert!(bad_serial.is_err());

        let shizuku =
            AdbBridge::new(MockRunner::default(), AndroidTransport::ShizukuBridge).unwrap();
        assert!(shizuku.get_prop("ro.build.version.sdk").is_err());
        let cap = shizuku.probe_capability();
        assert!(!cap.reachable);
        assert_eq!(cap.transport.label(), "shizuku_bridge");
    }
}
