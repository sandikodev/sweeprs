//! Virtual target discovery (`host`, `wsl:<distro>`, `docker:<name>`, `podman:<name>`,
//! `path:<dir>`), target-scoped [`TargetProfile`] construction, and read-only guest inspection.

mod container;
mod host;
mod scoped_path;
mod wsl;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, BoundaryPosture, DiskUsageNode, SafetyPolicy, TargetProfile,
    CURRENT_SCHEMA_VERSION,
};

use crate::{
    check_analyze_boundary, has_parent_dir_component, linux, PlatformDetector, PlatformError,
    PlatformWarning, Result,
};

/// Classification of a discovered or selectable runtime target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualTargetKind {
    Host,
    IsolatedGuest,
    Container,
    ScopedDirectory,
}

impl VirtualTargetKind {
    /// Returns the `snake_case` identifier for this virtual target kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::IsolatedGuest => "isolated_guest",
            Self::Container => "container",
            Self::ScopedDirectory => "scoped_directory",
        }
    }
}

impl fmt::Display for VirtualTargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Honest execution capability of a discovered or selected [`VirtualTarget`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetCapability {
    /// Target filesystem can be directly scanned, analyzed, and cleaned (`host`, `path:<dir>`).
    #[default]
    FullInspectAndClean,
    /// Target supports read-only disk inspection via runtime probe (`wsl:`, `docker:`, `podman:`),
    /// while mutations remain advisory/explicit.
    ReadOnlyGuestInspect,
    /// Target currently provides an isolated `TargetProfile` and advisory guidance only.
    ProfileAndAdvisoryOnly,
}

impl TargetCapability {
    /// Returns a concise human-readable label for UI/CLI badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::FullInspectAndClean => "Full Inspect",
            Self::ReadOnlyGuestInspect => "Guest Inspect (RO)",
            Self::ProfileAndAdvisoryOnly => "Advisory Only",
        }
    }
}

/// Metadata describing a discovered runtime target eligible for `--target` switching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualTarget {
    pub id: String,
    pub kind: VirtualTargetKind,
    #[serde(default)]
    pub capability: TargetCapability,
    pub label: String,
    pub runtime_family: String,
    pub available: bool,
    pub root_path: Option<PathBuf>,
    pub detail: String,
}

/// Captured stdout, stderr, and exit code from a [`TargetCommandRunner`] probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    /// Returns `true` when the subprocess exited with status `0`.
    pub fn success(&self) -> bool {
        self.status_code == 0
    }
}

/// Abstraction over subprocess invocation for unit-testable virtual target discovery
/// and read-only guest inspection.
pub trait TargetCommandRunner: Send + Sync {
    /// Executes `program` directly with discrete `args` (without shell interpolation).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `program` cannot be spawned or awaited.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;
}

/// Live OS [`TargetCommandRunner`] backed by `std::process::Command`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsTargetCommandRunner;

impl TargetCommandRunner for OsTargetCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        let output = Command::new(program).args(args).output()?;
        Ok(CommandOutput {
            status_code: output.status.code().unwrap_or(-1),
            stdout: decode_command_bytes(&output.stdout),
            stderr: decode_command_bytes(&output.stderr),
        })
    }
}

/// Decodes UTF-8 or UTF-16LE process output (`wsl.exe` emits UTF-16LE on Windows by default).
fn decode_command_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16_le(&bytes[2..]);
    }
    // Heuristic: alternating NUL bytes indicate UTF-16LE ASCII text from Windows tools.
    if bytes.len() >= 2 && bytes.len() % 2 == 0 && bytes[1] == 0 {
        return decode_utf16_le(bytes);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Discovers the live host target plus reachable WSL distros and Docker/Podman containers
/// using the supplied [`TargetCommandRunner`] and environment map.
///
/// Missing binaries or unreachable daemons are ignored gracefully without failing or panicking.
pub fn discover_targets_with_runner(
    runner: &dyn TargetCommandRunner,
    env: &HashMap<String, String>,
) -> Vec<VirtualTarget> {
    let mut targets = Vec::new();
    let mut seen_ids = HashSet::new();

    if let Some(host_target) = host::discover_host_target(env) {
        seen_ids.insert(host_target.id.clone());
        targets.push(host_target);
    }

    targets.extend(wsl::discover_wsl_targets(runner, &mut seen_ids));
    targets.extend(container::discover_container_targets(runner, &mut seen_ids));

    targets
}

/// Discovers live runtime targets (`host`, WSL distributions, Docker/Podman containers).
pub fn discover_live_targets() -> Vec<VirtualTarget> {
    let env: HashMap<String, String> = std::env::vars().collect();
    discover_targets_with_runner(&OsTargetCommandRunner, &env)
}

/// Parsed virtual target selector used by [`crate::HostPlatformAdapter::for_target_spec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VirtualTargetSpec {
    Host,
    ScopedDirectory {
        spec: String,
        root: PathBuf,
    },
    Container {
        spec: String,
        runtime: &'static str,
        name: String,
    },
    Wsl {
        spec: String,
        distro: String,
    },
}

pub(crate) fn parse_target_spec(raw_spec: &str) -> Result<VirtualTargetSpec> {
    let trimmed = raw_spec.trim();
    if trimmed.is_empty() {
        return Err(PlatformError::InvalidPath(
            "target specification cannot be empty".to_string(),
        ));
    }

    if trimmed == "host" {
        return Ok(VirtualTargetSpec::Host);
    }

    if let Some(raw_dir) = trimmed.strip_prefix("path:") {
        return scoped_path::parse_scoped_dir_spec(raw_dir);
    }

    if let Some(raw_name) = trimmed.strip_prefix("docker:") {
        let name = validate_target_name("docker", raw_name)?;
        return Ok(VirtualTargetSpec::Container {
            spec: trimmed.to_string(),
            runtime: "docker",
            name,
        });
    }

    if let Some(raw_name) = trimmed.strip_prefix("podman:") {
        let name = validate_target_name("podman", raw_name)?;
        return Ok(VirtualTargetSpec::Container {
            spec: trimmed.to_string(),
            runtime: "podman",
            name,
        });
    }

    if let Some(raw_distro) = trimmed.strip_prefix("wsl:") {
        let distro = validate_target_name("wsl", raw_distro)?;
        return Ok(VirtualTargetSpec::Wsl {
            spec: trimmed.to_string(),
            distro,
        });
    }

    Err(PlatformError::Unsupported(format!(
        "unsupported target specification '{trimmed}' (expected 'host', 'path:<dir>', 'docker:<name>', 'podman:<name>', or 'wsl:<distro>')"
    )))
}

fn validate_target_name(kind: &str, raw_name: &str) -> Result<String> {
    let name = raw_name.trim();
    if name.is_empty() {
        return Err(PlatformError::InvalidPath(format!(
            "{kind} target requires a non-empty name after '{kind}:'"
        )));
    }
    if name.contains("..")
        || name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(PlatformError::InvalidPath(format!(
            "invalid {kind} target name '{name}'"
        )));
    }
    Ok(name.to_string())
}

pub(crate) fn unix_guest_dirs(env: &HashMap<String, String>) -> (PathBuf, PathBuf, PathBuf) {
    let (mut home, mut temp, mut cache) = linux::resolve_linux_dirs(env);
    let looks_windows = |p: &Path| {
        let s = p.to_string_lossy();
        let bytes = s.as_bytes();
        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' || s.contains('\\')
    };
    if looks_windows(&home) || !home.is_absolute() {
        home = PathBuf::from("/home/user");
    }
    if looks_windows(&temp) || !temp.is_absolute() {
        temp = PathBuf::from("/tmp");
    }
    if looks_windows(&cache) || !cache.is_absolute() {
        // Build POSIX-style: PathBuf::join on a Windows host would mix separators.
        cache = PathBuf::from(format!(
            "{}/.cache",
            home.to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
        ));
    }
    (home, temp, cache)
}

/// Parses a probed guest `$HOME` (`sh -c 'printf %s "$HOME"'` stdout):
/// must be an absolute POSIX path without traversal or control characters.
pub(crate) fn parse_guest_home_stdout(out: &CommandOutput) -> Option<PathBuf> {
    if !out.success() {
        return None;
    }
    let raw = out.stdout.trim();
    if raw.is_empty() || !raw.starts_with('/') || raw == "/" {
        return None;
    }
    let path = PathBuf::from(raw.replace('\\', "/"));
    if has_parent_dir_component(&path) || raw.chars().any(char::is_control) {
        return None;
    }
    Some(path)
}

/// Best-effort one-shot probe of the guest user's `$HOME` via a fixed,
/// input-free guest command. Returns `None` when the runtime/guest is
/// unreachable so callers fall back to env-derived guest directories.
pub(crate) fn probe_guest_home(
    runner: &dyn TargetCommandRunner,
    spec: &VirtualTargetSpec,
) -> Option<PathBuf> {
    match spec {
        VirtualTargetSpec::Container { runtime, name, .. } => {
            container::probe_container_home_with_runner(runner, runtime, name)
        }
        VirtualTargetSpec::Wsl { distro, .. } => wsl::probe_wsl_home_with_runner(runner, distro),
        _ => None,
    }
}

pub(crate) fn build_profile_for_spec(
    spec: &VirtualTargetSpec,
    detector: &PlatformDetector,
    env: &HashMap<String, String>,
    guest_home_override: Option<&Path>,
) -> Result<TargetProfile> {
    match spec {
        VirtualTargetSpec::Host => detector.detect_profile(),
        VirtualTargetSpec::ScopedDirectory { spec, root } => {
            scoped_path::build_scoped_dir_profile(spec, root, detector)
        }
        VirtualTargetSpec::Container {
            spec,
            runtime,
            name,
        } => Ok(container::build_container_profile(
            spec,
            runtime,
            name,
            env,
            guest_home_override,
        )),
        VirtualTargetSpec::Wsl { spec, distro } => Ok(wsl::build_wsl_profile(
            spec,
            distro,
            env,
            guest_home_override,
        )),
    }
}

pub(crate) fn virtual_target_warnings(
    profile: &TargetProfile,
    _allow_wsl_host_bridge: bool,
) -> Vec<PlatformWarning> {
    let Some(vt) = profile.attributes.get("virtual_target") else {
        return Vec::new();
    };

    if profile.boundary == BoundaryPosture::Container {
        container::container_warnings(profile, vt)
    } else if profile
        .attributes
        .get("virtual_target_kind")
        .map(String::as_str)
        == Some("scoped_directory")
    {
        scoped_path::scoped_dir_warnings(profile, vt)
    } else {
        Vec::new()
    }
}

/// Returns `true` when `profile` represents a virtual guest target (`docker:`, `podman:`,
/// or `wsl:`) whose filesystem lives behind a runtime command boundary rather than direct host I/O.
pub(crate) fn is_virtual_guest_profile(profile: &TargetProfile) -> bool {
    profile.attributes.get("virtual_target").is_some_and(|vt| {
        vt.starts_with("docker:") || vt.starts_with("podman:") || vt.starts_with("wsl:")
    })
}

/// Performs read-only disk usage analysis inside a virtual guest (`docker:`, `podman:`, `wsl:`)
/// using discrete non-shell arguments via [`TargetCommandRunner`].
pub fn analyze_virtual_guest_with_runner(
    runner: &dyn TargetCommandRunner,
    request: &AnalyzeRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
) -> Result<AnalyzeReport> {
    if let (Some(runtime), Some(name)) = (
        profile.attributes.get("container_runtime"),
        profile.attributes.get("container_name"),
    ) {
        return container::analyze_container_guest_with_runner(
            runner, runtime, name, request, profile, policy,
        );
    }

    if let Some(distro) = profile.attributes.get("wsl_distro_name") {
        return wsl::analyze_wsl_guest_with_runner(runner, distro, request, profile, policy);
    }

    Err(PlatformError::Unsupported(
        "profile is not a virtual container or WSL guest target".to_string(),
    ))
}

impl VirtualTargetSpec {
    /// Returns `true` for guest specs whose filesystem lives behind a runtime
    /// command boundary (`docker:`, `podman:`, `wsl:`).
    pub(crate) fn is_virtual_guest(&self) -> bool {
        matches!(
            self,
            VirtualTargetSpec::Container { .. } | VirtualTargetSpec::Wsl { .. }
        )
    }
}

/// Validates and normalizes a POSIX guest path for read-only guest probes:
/// absolute, no `..` traversal, no control characters.
pub(crate) fn validate_guest_posix_path(path: &Path) -> Result<String> {
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(PlatformError::InvalidPath(format!(
            "virtual guest path '{}' must be an absolute POSIX path",
            path.display()
        )));
    }
    if has_parent_dir_component(Path::new(&raw)) || raw.chars().any(char::is_control) {
        return Err(PlatformError::InvalidPath(format!(
            "refusing unsafe virtual guest path: {}",
            path.display()
        )));
    }
    Ok(raw)
}

/// Parses `du -sk <single-path>` output (`<KiB>\t<path>`) into bytes.
pub(crate) fn parse_guest_du_kib(output: &CommandOutput, posix_path: &str) -> Result<u64> {
    if !output.success() {
        return Err(PlatformError::Unsupported(format!(
            "guest disk inspection failed (exit {}): {}",
            output.status_code,
            output.stderr.trim()
        )));
    }
    for line in output.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((kib_str, found_path)) = trimmed.split_once('\t') else {
            continue;
        };
        if found_path.trim().trim_end_matches('/') == posix_path.trim_end_matches('/') {
            if let Ok(kib) = kib_str.trim().parse::<u64>() {
                return Ok(kib.saturating_mul(1024));
            }
        }
    }
    Err(PlatformError::Unsupported(format!(
        "guest disk inspection returned no size for '{posix_path}'"
    )))
}

/// Measures one path inside a virtual guest profile via discrete read-only
/// runner probes. Errors are returned verbatim; callers that feed engine
/// `scan` map them to `NotFound` so one missing guest path does not abort
/// the whole scan.
pub fn measure_virtual_guest_with_runner(
    runner: &dyn TargetCommandRunner,
    profile: &TargetProfile,
    path: &Path,
) -> Result<(u64, u64)> {
    let posix_path = validate_guest_posix_path(path)?;
    if let (Some(runtime), Some(name)) = (
        profile.attributes.get("container_runtime"),
        profile.attributes.get("container_name"),
    ) {
        return container::measure_container_guest_with_runner(runner, runtime, name, &posix_path);
    }
    if let Some(distro) = profile.attributes.get("wsl_distro_name") {
        return wsl::measure_wsl_guest_with_runner(runner, distro, &posix_path);
    }
    Err(PlatformError::Unsupported(
        "profile is not a virtual container or WSL guest target".to_string(),
    ))
}

/// Spec-based variant of [`measure_virtual_guest_with_runner`] for adapters
/// that carry their `VirtualTargetSpec` instead of a resolved profile.
pub(crate) fn measure_virtual_guest_spec_with_runner(
    runner: &dyn TargetCommandRunner,
    spec: &VirtualTargetSpec,
    path: &Path,
) -> Result<(u64, u64)> {
    let posix_path = validate_guest_posix_path(path)?;
    match spec {
        VirtualTargetSpec::Container { runtime, name, .. } => {
            container::measure_container_guest_with_runner(runner, runtime, name, &posix_path)
        }
        VirtualTargetSpec::Wsl { distro, .. } => {
            wsl::measure_wsl_guest_with_runner(runner, distro, &posix_path)
        }
        _ => Err(PlatformError::Unsupported(
            "spec is not a virtual container or WSL guest target".to_string(),
        )),
    }
}

/// Parses `ls -1 [-a]` stdout into entry names (excluding `.`/`..`).
pub(crate) fn parse_guest_ls(output: &CommandOutput) -> Result<Vec<String>> {
    if !output.success() {
        return Err(PlatformError::Unsupported(format!(
            "guest directory listing failed (exit {}): {}",
            output.status_code,
            output.stderr.trim()
        )));
    }
    Ok(output
        .stdout
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty() && *name != "." && *name != "..")
        .map(ToOwned::to_owned)
        .collect())
}

/// Lists one guest directory by profile attributes (read-only probe).
pub(crate) fn list_virtual_guest_dir_with_runner(
    runner: &dyn TargetCommandRunner,
    profile: &TargetProfile,
    posix_dir: &str,
    include_hidden: bool,
) -> Result<Vec<String>> {
    if let (Some(runtime), Some(name)) = (
        profile.attributes.get("container_runtime"),
        profile.attributes.get("container_name"),
    ) {
        return container::list_container_guest_dir_with_runner(
            runner,
            runtime,
            name,
            posix_dir,
            include_hidden,
        );
    }
    if let Some(distro) = profile.attributes.get("wsl_distro_name") {
        return wsl::list_wsl_guest_dir_with_runner(runner, distro, posix_dir, include_hidden);
    }
    Err(PlatformError::Unsupported(
        "profile is not a virtual container or WSL guest target".to_string(),
    ))
}

pub(crate) fn analyze_posix_guest_du<F>(
    request: &AnalyzeRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
    run_du: F,
) -> Result<AnalyzeReport>
where
    F: FnOnce(&str) -> Result<CommandOutput>,
{
    let raw = request.root.to_string_lossy().replace('\\', "/");
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(PlatformError::InvalidPath(format!(
            "virtual guest path '{}' must be an absolute POSIX path",
            request.root.display()
        )));
    }
    if has_parent_dir_component(&request.root) || raw.chars().any(char::is_control) {
        return Err(PlatformError::InvalidPath(format!(
            "refusing unsafe virtual guest path: {}",
            request.root.display()
        )));
    }

    let posix_root = PathBuf::from(&raw);
    check_analyze_boundary(&posix_root, profile, policy)?;

    let output = run_du(&raw)?;
    if !output.success() {
        return Err(PlatformError::Unsupported(format!(
            "guest disk inspection failed (exit {}): {}",
            output.status_code,
            output.stderr.trim()
        )));
    }

    let mut nodes: Vec<DiskUsageNode> = Vec::new();
    let mut root_bytes: Option<u64> = None;
    let norm_root = raw.trim_end_matches('/');
    let norm_root = if norm_root.is_empty() { "/" } else { norm_root };

    for line in output.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((kib_str, path_str)) = trimmed.split_once('\t') else {
            continue;
        };
        let Ok(kib) = kib_str.trim().parse::<u64>() else {
            continue;
        };
        let bytes = kib.saturating_mul(1024);
        let clean_path = path_str.trim().trim_end_matches('/');
        let clean_path = if clean_path.is_empty() {
            "/"
        } else {
            clean_path
        };

        if clean_path == norm_root {
            root_bytes = Some(bytes);
        } else if bytes >= request.min_bytes {
            nodes.push(DiskUsageNode {
                path: PathBuf::from(clean_path),
                bytes,
                file_count: 0,
                dir_count: 1,
                is_dir: true,
            });
        }
    }

    nodes.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    if request.top_n > 0 && nodes.len() > request.top_n {
        nodes.truncate(request.top_n);
    } else if request.top_n == 0 {
        nodes.clear();
    }

    let total_bytes = root_bytes.unwrap_or_else(|| nodes.iter().map(|n| n.bytes).sum());

    Ok(AnalyzeReport {
        schema_version: CURRENT_SCHEMA_VERSION,
        root: posix_root,
        total_bytes,
        total_files: 0,
        skipped_entries: 0,
        top_entries: nodes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io;
    use std::sync::atomic::{AtomicU64, Ordering};
    use sweeprs_core::{
        AnalyzeRequest, ApplyRequest, CleanupFilter, DefaultCleanerEngine, ExecutionMode, NoopSink,
        OutcomeStatus, PlatformAdapter, PrivilegeLevel, QuarantineManager, RiskTier,
        RuleDefinition, RuleProvider, SafetyPolicy, ScanRequest, TargetKind,
    };

    use crate::HostPlatformAdapter;

    static TARGET_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct MockTargetCommandRunner {
        responses: HashMap<String, Result<CommandOutput>>,
    }

    impl MockTargetCommandRunner {
        fn new() -> Self {
            Self {
                responses: HashMap::new(),
            }
        }

        fn with_ok(mut self, program: &str, stdout: &str) -> Self {
            self.responses.insert(
                program.to_string(),
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                }),
            );
            self
        }

        fn with_exit(mut self, program: &str, status_code: i32, stderr: &str) -> Self {
            self.responses.insert(
                program.to_string(),
                Ok(CommandOutput {
                    status_code,
                    stdout: String::new(),
                    stderr: stderr.to_string(),
                }),
            );
            self
        }

        fn with_missing(mut self, program: &str) -> Self {
            self.responses.insert(
                program.to_string(),
                Err(PlatformError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{program} not found"),
                ))),
            );
            self
        }
    }

    impl TargetCommandRunner for MockTargetCommandRunner {
        fn run(&self, program: &str, _args: &[&str]) -> Result<CommandOutput> {
            match self.responses.get(program) {
                Some(Ok(out)) => Ok(out.clone()),
                Some(Err(err)) => Err(PlatformError::Io(io::Error::other(err.to_string()))),
                None => Err(PlatformError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("unmocked command {program}"),
                ))),
            }
        }
    }

    /// Records the exact argv of every guest probe so tests can assert the
    /// command shape (e.g. that `-s` is never combined with `-d`).
    struct RecordingTargetCommandRunner {
        calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
        stdout: String,
    }

    impl RecordingTargetCommandRunner {
        fn new(stdout: &str) -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                stdout: stdout.to_string(),
            }
        }

        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl TargetCommandRunner for RecordingTargetCommandRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            self.calls.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|arg| arg.to_string()).collect(),
            ));
            Ok(CommandOutput {
                status_code: 0,
                stdout: self.stdout.clone(),
                stderr: String::new(),
            })
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let id = TARGET_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeprs-targets-test-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let canonical = fs::canonicalize(&dir).unwrap_or(dir);
        #[cfg(windows)]
        if let Some(stripped) = canonical.to_string_lossy().strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
        canonical
    }

    #[test]
    fn discovers_host_wsl_docker_and_podman_targets_with_mock_runner() {
        let runner = MockTargetCommandRunner::new()
            .with_ok(
                "wsl.exe",
                "\u{feff}Ubuntu-24.04\r\n\0Debian\r\n\r\ndocker-desktop\r\n",
            )
            .with_ok(
                "docker",
                "web-app\tnginx:1.27\tUp 3 hours\nworker\tubuntu:24.04\tUp 10 minutes\n",
            )
            .with_ok("podman", "dev-toolbox\tfedora:41\tUp 1 day\n");

        let mut env = HashMap::new();
        env.insert("HOME".to_string(), "/home/tester".to_string());

        let targets = discover_targets_with_runner(&runner, &env);
        let ids: Vec<&str> = targets.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "host",
                "wsl:Ubuntu-24.04",
                "wsl:Debian",
                "wsl:docker-desktop",
                "docker:web-app",
                "docker:worker",
                "podman:dev-toolbox",
            ]
        );
        assert_eq!(targets[0].kind, VirtualTargetKind::Host);
        assert_eq!(targets[0].capability, TargetCapability::FullInspectAndClean);
        assert_eq!(targets[1].kind, VirtualTargetKind::IsolatedGuest);
        assert_eq!(
            targets[1].capability,
            TargetCapability::ReadOnlyGuestInspect
        );
        assert_eq!(targets[4].kind, VirtualTargetKind::Container);
        assert_eq!(
            targets[4].capability,
            TargetCapability::ReadOnlyGuestInspect
        );
        assert!(targets[4].detail.contains("nginx:1.27"));
    }

    #[test]
    fn discovery_handles_missing_binaries_and_unreachable_daemons_gracefully() {
        let runner = MockTargetCommandRunner::new()
            .with_missing("wsl.exe")
            .with_exit("docker", 1, "Cannot connect to the Docker daemon")
            .with_missing("podman");

        let targets = discover_targets_with_runner(&runner, &HashMap::new());
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "host");
    }

    #[test]
    fn decodes_utf16le_wsl_output_cleanly() {
        let mut raw = vec![0xFFu8, 0xFE];
        for unit in "Ubuntu\r\nAlpine\r\n".encode_utf16() {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_command_bytes(&raw);
        assert_eq!(
            wsl::parse_wsl_distro_lines(&decoded),
            vec!["Ubuntu".to_string(), "Alpine".to_string()]
        );
    }

    #[test]
    fn for_target_spec_builds_profiles_for_path_docker_podman_and_wsl() {
        let dir = temp_dir("scoped");
        let path_spec = format!("path:{}", dir.display());
        let path_adapter = HostPlatformAdapter::for_target_spec(&path_spec).unwrap();
        let path_profile = PlatformAdapter::detect_profile(&path_adapter).unwrap();
        assert_eq!(path_profile.boundary, BoundaryPosture::ScopedSandbox);
        assert_eq!(path_profile.home_dir, dir);
        assert_eq!(path_profile.confined_roots, vec![dir.clone()]);
        assert_eq!(
            path_profile
                .attributes
                .get("virtual_target_kind")
                .map(String::as_str),
            Some("scoped_directory")
        );

        let docker_adapter = HostPlatformAdapter::for_target_spec("docker:web-app").unwrap();
        let docker_profile = PlatformAdapter::detect_profile(&docker_adapter).unwrap();
        assert_eq!(docker_profile.boundary, BoundaryPosture::Container);
        assert_eq!(docker_profile.target_id, "linux");
        assert_eq!(
            docker_profile
                .attributes
                .get("container_runtime")
                .map(String::as_str),
            Some("docker")
        );

        let podman_adapter = HostPlatformAdapter::for_target_spec("podman:toolbox").unwrap();
        let podman_profile = PlatformAdapter::detect_profile(&podman_adapter).unwrap();
        assert_eq!(podman_profile.boundary, BoundaryPosture::Container);
        assert_eq!(
            podman_profile
                .attributes
                .get("container_runtime")
                .map(String::as_str),
            Some("podman")
        );

        let wsl_adapter = HostPlatformAdapter::for_target_spec("wsl:Ubuntu-24.04").unwrap();
        let wsl_profile = PlatformAdapter::detect_profile(&wsl_adapter).unwrap();
        assert_eq!(wsl_profile.boundary, BoundaryPosture::IsolatedGuest);
        assert_eq!(wsl_profile.target_id, "windows_wsl");
        assert_eq!(
            wsl_profile
                .attributes
                .get("wsl_distro_name")
                .map(String::as_str),
            Some("Ubuntu-24.04")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_inspection_analyzes_docker_and_wsl_and_enforces_boundaries() {
        let runner = MockTargetCommandRunner::new()
            .with_ok(
                "docker",
                "120\t/var/cache/apt\n400\t/var/cache\n280\t/var/cache/pip\n",
            )
            .with_ok(
                "wsl.exe",
                "512\t/home/user/.cache\n128\t/home/user/.cache/pip\n",
            );

        let docker_adapter = HostPlatformAdapter::for_target_spec("docker:web-app").unwrap();
        let docker_profile = PlatformAdapter::detect_profile(&docker_adapter).unwrap();
        let docker_policy = SafetyPolicy::default_for(&docker_profile);
        let report = analyze_virtual_guest_with_runner(
            &runner,
            &AnalyzeRequest {
                root: PathBuf::from("/var/cache"),
                max_depth: 2,
                top_n: 5,
                min_bytes: 0,
                include_hidden: true,
            },
            &docker_profile,
            &docker_policy,
        )
        .unwrap();
        assert_eq!(report.total_bytes, 400 * 1024);
        assert_eq!(report.top_entries.len(), 2);
        assert_eq!(report.top_entries[0].path, PathBuf::from("/var/cache/pip"));
        assert_eq!(report.top_entries[0].bytes, 280 * 1024);

        let wsl_adapter = HostPlatformAdapter::for_target_spec("wsl:Ubuntu-24.04").unwrap();
        let wsl_profile = PlatformAdapter::detect_profile(&wsl_adapter).unwrap();
        let wsl_policy = SafetyPolicy::default_for(&wsl_profile);

        // /mnt/c remains blocked under IsolatedGuest unless allow_host_bridge is enabled.
        assert!(analyze_virtual_guest_with_runner(
            &runner,
            &AnalyzeRequest {
                root: PathBuf::from("/mnt/c/Users/dev"),
                ..AnalyzeRequest::default()
            },
            &wsl_profile,
            &wsl_policy,
        )
        .is_err());

        let wsl_report = analyze_virtual_guest_with_runner(
            &runner,
            &AnalyzeRequest {
                root: PathBuf::from("/home/user/.cache"),
                ..AnalyzeRequest::default()
            },
            &wsl_profile,
            &wsl_policy,
        )
        .unwrap();
        assert_eq!(wsl_report.total_bytes, 512 * 1024);
        assert_eq!(wsl_report.top_entries.len(), 1);
    }

    #[test]
    fn guest_analyze_requests_max_depth_without_summarize_flag() {
        // `du -s` summarizes and drops the per-child lines `top_entries` needs,
        // so `-s`/`-sk` must never be combined with `-d`.
        let runner = RecordingTargetCommandRunner::new("400\t/var/cache\n280\t/var/cache/pip\n");

        let docker_adapter = HostPlatformAdapter::for_target_spec("docker:web-app").unwrap();
        let docker_profile = PlatformAdapter::detect_profile(&docker_adapter).unwrap();
        let docker_policy = SafetyPolicy::default_for(&docker_profile);
        analyze_virtual_guest_with_runner(
            &runner,
            &AnalyzeRequest {
                root: PathBuf::from("/var/cache"),
                ..AnalyzeRequest::default()
            },
            &docker_profile,
            &docker_policy,
        )
        .unwrap();

        let wsl_adapter = HostPlatformAdapter::for_target_spec("wsl:Ubuntu-24.04").unwrap();
        let wsl_profile = PlatformAdapter::detect_profile(&wsl_adapter).unwrap();
        let wsl_policy = SafetyPolicy::default_for(&wsl_profile);
        analyze_virtual_guest_with_runner(
            &runner,
            &AnalyzeRequest {
                root: PathBuf::from("/home/user/.cache"),
                ..AnalyzeRequest::default()
            },
            &wsl_profile,
            &wsl_policy,
        )
        .unwrap();

        let calls = runner.calls();
        assert_eq!(
            calls[0].1,
            vec!["exec", "web-app", "du", "-k", "-d", "1", "/var/cache"]
        );
        assert_eq!(
            calls[1].1,
            vec![
                "-d",
                "Ubuntu-24.04",
                "--",
                "du",
                "-k",
                "-d",
                "1",
                "/home/user/.cache"
            ]
        );
        for (_, args) in &calls {
            assert!(
                !args.iter().any(|arg| arg == "-s" || arg == "-sk"),
                "guest analyze must not use du -s: {args:?}"
            );
        }
    }

    #[test]
    fn for_target_spec_rejects_invalid_specs_and_unsafe_paths() {
        assert!(HostPlatformAdapter::for_target_spec("").is_err());
        assert!(HostPlatformAdapter::for_target_spec("docker:bad/name").is_err());
        assert!(HostPlatformAdapter::for_target_spec("docker:../escape").is_err());
        assert!(HostPlatformAdapter::for_target_spec("podman:   ").is_err());
        assert!(HostPlatformAdapter::for_target_spec("wsl:bad/name").is_err());
        assert!(HostPlatformAdapter::for_target_spec("unknown:foo").is_err());
        assert!(HostPlatformAdapter::for_target_spec("path:").is_err());
        assert!(HostPlatformAdapter::for_target_spec("path:/nonexistent/sweeprs/target").is_err());
        #[cfg(unix)]
        assert!(HostPlatformAdapter::for_target_spec("path:/").is_err());
        #[cfg(windows)]
        assert!(HostPlatformAdapter::for_target_spec(r"path:C:\").is_err());

        #[cfg(unix)]
        {
            let dir = temp_dir("symlink");
            let real = dir.join("real");
            let link = dir.join("link");
            fs::create_dir_all(&real).unwrap();
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = HostPlatformAdapter::for_target_spec(&format!("path:{}", link.display()))
                .unwrap_err();
            assert!(matches!(err, PlatformError::SymlinkOrReparsePoint(_)));
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn path_target_spec_scans_inside_sandbox_and_blocks_outside_paths() {
        let sandbox = temp_dir("sandbox-scan");
        let outside = temp_dir("outside-scan");
        let cache_dir = sandbox.join(".cache").join("sample");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("old.bin"), vec![b'x'; 256]).unwrap();
        fs::write(outside.join("secret.bin"), vec![b'y'; 512]).unwrap();

        let adapter =
            HostPlatformAdapter::for_target_spec(&format!("path:{}", sandbox.display())).unwrap();
        let profile = PlatformAdapter::detect_profile(&adapter).unwrap();
        let policy = SafetyPolicy::default_for(&profile);

        let inside_rule = RuleDefinition {
            id: "test.scoped.cache".to_string(),
            title: "Scoped Cache".to_string(),
            description: "Synthetic cache rule inside scoped target".to_string(),
            target_ids: vec![profile.target_id.clone()],
            family_tags: Vec::new(),
            abi_allowlist: Vec::new(),
            requires_privilege: PrivilegeLevel::User,
            sandbox_compatible: true,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::Cache,
            paths: vec![
                "${HOME}/.cache/sample".to_string(),
                outside.to_string_lossy().into_owned(),
            ],
            exclude_globs: Vec::new(),
            min_age_hours: None,
            reversible: true,
            advisory_only: false,
            maintainers: vec!["sweeprs-test".to_string()],
            verification_notes: "Scoped directory unit test".to_string(),
        };

        let resolved = adapter
            .resolve_paths(&profile, &inside_rule, false)
            .unwrap();
        assert_eq!(resolved, vec![cache_dir.clone()]);

        let (bytes, files) = adapter
            .measure_path(&cache_dir, &CleanupFilter::default())
            .unwrap();
        assert_eq!(bytes, 256);
        assert_eq!(files, 1);

        assert!(adapter
            .authorize_path(&cache_dir, &profile, &policy)
            .is_ok());
        assert!(adapter.authorize_path(&outside, &profile, &policy).is_err());

        let analyze_ok = adapter
            .analyze_disk(
                &AnalyzeRequest {
                    root: sandbox.clone(),
                    max_depth: 2,
                    top_n: 10,
                    min_bytes: 0,
                    include_hidden: true,
                },
                &profile,
                &policy,
            )
            .unwrap();
        assert_eq!(analyze_ok.total_bytes, 256);

        let analyze_outside = adapter.analyze_disk(
            &AnalyzeRequest {
                root: outside.clone(),
                max_depth: 2,
                top_n: 10,
                min_bytes: 0,
                include_hidden: true,
            },
            &profile,
            &policy,
        );
        assert!(analyze_outside.is_err());

        let _ = fs::remove_dir_all(&sandbox);
        let _ = fs::remove_dir_all(&outside);
    }

    /// Argument-aware guest probe: `du -sk <path>` answers from `du_map`,
    /// `find <path> -type f` answers with `find_files` lines.
    struct GuestProbeRunner {
        du_map: HashMap<String, String>,
        find_files: Vec<String>,
        home_stdout: String,
        ls_map: HashMap<String, Vec<String>>,
    }

    impl TargetCommandRunner for GuestProbeRunner {
        fn run(&self, _program: &str, args: &[&str]) -> Result<CommandOutput> {
            if args.contains(&"sh") {
                return Ok(if self.home_stdout.is_empty() {
                    CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr: "sh unavailable".to_string(),
                    }
                } else {
                    CommandOutput {
                        status_code: 0,
                        stdout: self.home_stdout.clone(),
                        stderr: String::new(),
                    }
                });
            }
            if args.contains(&"ls") {
                let path = args.last().copied().unwrap_or_default();
                return Ok(match self.ls_map.get(path) {
                    Some(names) => CommandOutput {
                        status_code: 0,
                        stdout: format!("{}\n", names.join("\n")),
                        stderr: String::new(),
                    },
                    None => CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr: format!("ls: cannot access '{path}': No such file or directory"),
                    },
                });
            }
            if args.contains(&"du") {
                let path = args.last().copied().unwrap_or_default();
                return Ok(match self.du_map.get(path) {
                    Some(stdout) => CommandOutput {
                        status_code: 0,
                        stdout: stdout.clone(),
                        stderr: String::new(),
                    },
                    None => CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr: format!("du: cannot access '{path}': No such file or directory"),
                    },
                });
            }
            if args.contains(&"find") {
                let stdout = if self.find_files.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", self.find_files.join("\n"))
                };
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout,
                    stderr: String::new(),
                });
            }
            Err(PlatformError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "unmocked guest probe",
            )))
        }
    }

    fn guest_cache_rule(profile: &TargetProfile) -> RuleDefinition {
        RuleDefinition {
            id: "test.guest.cache".to_string(),
            title: "Guest Cache".to_string(),
            description: "Synthetic cache rule inside virtual guest target".to_string(),
            target_ids: vec![profile.target_id.clone()],
            family_tags: Vec::new(),
            abi_allowlist: Vec::new(),
            requires_privilege: PrivilegeLevel::User,
            sandbox_compatible: true,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::Cache,
            paths: vec!["${HOME}/.cache/pip".to_string()],
            exclude_globs: Vec::new(),
            min_age_hours: None,
            reversible: true,
            advisory_only: false,
            maintainers: vec!["sweeprs-test".to_string()],
            verification_notes: "Virtual guest read-only scan unit test".to_string(),
        }
    }

    struct StaticRules(Vec<RuleDefinition>);

    impl RuleProvider for StaticRules {
        fn load_rules(&self) -> sweeprs_core::Result<Vec<RuleDefinition>> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn guest_scan_produces_candidates_and_apply_is_blocked() {
        use sweeprs_core::CleanerEngine;

        // Discover the adapter's guest HOME first so the du fixture key matches
        // the expanded template on any host OS.
        let probe_adapter = HostPlatformAdapter::for_target_spec("docker:web-app").unwrap();
        let profile = PlatformAdapter::detect_profile(&probe_adapter).unwrap();
        let expected_path = format!(
            "{}/.cache/pip",
            profile.home_dir.to_string_lossy().replace('\\', "/")
        );

        let runner = std::sync::Arc::new(GuestProbeRunner {
            du_map: HashMap::from([(expected_path.clone(), format!("120\t{expected_path}\n"))]),
            find_files: vec![
                "a.whl".to_string(),
                "b.whl".to_string(),
                "c.whl".to_string(),
            ],
            home_stdout: String::new(),
            ls_map: HashMap::new(),
        });
        let adapter =
            HostPlatformAdapter::for_target_spec_with_runner("docker:web-app", runner).unwrap();
        let quarantine = QuarantineManager::new(temp_dir("guest-scan-q")).unwrap();
        let engine = DefaultCleanerEngine::new(
            adapter,
            StaticRules(vec![guest_cache_rule(&profile)]),
            quarantine,
        );

        let plan = engine
            .scan(
                &ScanRequest {
                    max_risk_tier: RiskTier::Safe,
                    ..ScanRequest::default()
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].estimated_bytes, 120 * 1024);
        assert_eq!(plan.candidates[0].file_count, 3);
        assert!(plan.candidates[0]
            .path
            .to_string_lossy()
            .replace('\\', "/")
            .ends_with("/.cache/pip"));

        let report = engine
            .apply(
                &ApplyRequest {
                    plan: plan.clone(),
                    expected_digest: plan.plan_digest.clone(),
                    mode: ExecutionMode::Quarantine,
                },
                &NoopSink,
            )
            .unwrap();
        assert_eq!(report.blocked_count, 1);
        assert_eq!(report.total_reclaimed_bytes, 0);
        assert_eq!(report.outcomes[0].status, OutcomeStatus::BlockedByPolicy);
    }

    #[test]
    fn guest_home_probe_overrides_env_derived_home() {
        let runner = std::sync::Arc::new(GuestProbeRunner {
            du_map: HashMap::new(),
            find_files: Vec::new(),
            home_stdout: "/root".to_string(),
            ls_map: HashMap::new(),
        });
        let adapter =
            HostPlatformAdapter::for_target_spec_with_runner("docker:web-app", runner).unwrap();
        let profile = PlatformAdapter::detect_profile(&adapter).unwrap();
        assert_eq!(profile.home_dir, PathBuf::from("/root"));
        assert_eq!(profile.cache_dir, PathBuf::from("/root/.cache"));
    }

    #[test]
    fn wsl_guest_resolve_expands_wildcards_and_skips_host_bridge_paths() {
        // Discover the guest HOME the adapter will use, then fixture the
        // guest `ls` listing of `<home>/.cache` accordingly.
        let probe_adapter = HostPlatformAdapter::for_target_spec("wsl:Ubuntu").unwrap();
        let probe_profile = PlatformAdapter::detect_profile(&probe_adapter).unwrap();
        let cache_posix = format!(
            "{}/.cache",
            probe_profile.home_dir.to_string_lossy().replace('\\', "/")
        );

        let runner = std::sync::Arc::new(GuestProbeRunner {
            du_map: HashMap::new(),
            find_files: Vec::new(),
            home_stdout: String::new(),
            ls_map: HashMap::from([(
                cache_posix,
                vec!["pip".to_string(), "npm".to_string(), ".hidden".to_string()],
            )]),
        });
        let adapter =
            HostPlatformAdapter::for_target_spec_with_runner("wsl:Ubuntu", runner).unwrap();
        let profile = PlatformAdapter::detect_profile(&adapter).unwrap();

        let mut rule = guest_cache_rule(&profile);
        rule.paths = vec![
            "${HOME}/.cache/pip".to_string(),
            "/mnt/c/Users/dev/Temp".to_string(),
            "${HOME}/.cache/*".to_string(),
        ];
        let resolved = PlatformAdapter::resolve_paths(&adapter, &profile, &rule, false).unwrap();
        let resolved_posix: Vec<String> = resolved
            .iter()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(resolved_posix.len(), 2);
        assert!(resolved_posix.iter().any(|p| p.ends_with("/.cache/pip")));
        assert!(resolved_posix.iter().any(|p| p.ends_with("/.cache/npm")));
        assert!(!resolved_posix.iter().any(|p| p.contains(".hidden")));

        // Missing guest path measures as an error (engine scan maps it to a skip).
        assert!(adapter
            .measure_candidate_path(
                Path::new("/definitely/missing/cache"),
                &CleanupFilter::default(),
            )
            .is_err());
    }
}
