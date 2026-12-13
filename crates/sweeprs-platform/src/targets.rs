//! Virtual target discovery (`host`, `wsl:<distro>`, `docker:<name>`, `podman:<name>`,
//! `path:<dir>`) and target-scoped [`TargetProfile`] construction.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sweeprs_core::{BoundaryPosture, PrivilegeLevel, TargetProfile};

use crate::{
    has_parent_dir_component, is_protected_root, linux, metadata_is_link_or_reparse,
    normalize_lexical, windows_wsl, PlatformDetector, PlatformError, PlatformWarning, Result,
    WarningSeverity,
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
    /// Target currently provides an isolated `TargetProfile` and advisory guidance only.
    ProfileAndAdvisoryOnly,
}

impl TargetCapability {
    /// Returns a concise human-readable label for UI/CLI badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::FullInspectAndClean => "Full Inspect",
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

/// Abstraction over subprocess invocation for unit-testable virtual target discovery.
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

    if let Ok(profile) = PlatformDetector::with_env(env.clone()).detect_profile() {
        let host_target = VirtualTarget {
            id: "host".to_string(),
            kind: VirtualTargetKind::Host,
            capability: TargetCapability::FullInspectAndClean,
            label: format!("Host ({})", profile.target_id),
            runtime_family: profile.target_id.clone(),
            available: true,
            root_path: None,
            detail: format!(
                "target_id={}, boundary={}, arch={}",
                profile.target_id, profile.boundary, profile.arch
            ),
        };
        seen_ids.insert(host_target.id.clone());
        targets.push(host_target);
    }

    if let Ok(output) = runner.run("wsl.exe", &["-l", "-q"]) {
        if output.success() {
            for distro in parse_wsl_distro_lines(&output.stdout) {
                let id = format!("wsl:{distro}");
                if seen_ids.insert(id.clone()) {
                    targets.push(VirtualTarget {
                        id,
                        kind: VirtualTargetKind::IsolatedGuest,
                        capability: TargetCapability::ProfileAndAdvisoryOnly,
                        label: format!("WSL Guest ({distro})"),
                        runtime_family: "windows_wsl".to_string(),
                        available: true,
                        root_path: None,
                        detail: format!("WSL distribution '{distro}' (isolated guest boundary)"),
                    });
                }
            }
        }
    }

    for (program, runtime_label) in [("docker", "Docker"), ("podman", "Podman")] {
        if let Ok(output) = runner.run(
            program,
            &["ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"],
        ) {
            if output.success() {
                for entry in parse_container_ps_lines(&output.stdout) {
                    let id = format!("{program}:{}", entry.name);
                    if seen_ids.insert(id.clone()) {
                        let detail = match (&entry.image, &entry.status) {
                            (Some(img), Some(status)) => {
                                format!("image={img}, status={status}")
                            }
                            (Some(img), None) => format!("image={img}"),
                            (None, Some(status)) => format!("status={status}"),
                            (None, None) => format!("running {program} container"),
                        };
                        targets.push(VirtualTarget {
                            id,
                            kind: VirtualTargetKind::Container,
                            capability: TargetCapability::ProfileAndAdvisoryOnly,
                            label: format!("{runtime_label}: {}", entry.name),
                            runtime_family: program.to_string(),
                            available: true,
                            root_path: None,
                            detail,
                        });
                    }
                }
            }
        }
    }

    targets
}

/// Discovers live runtime targets (`host`, WSL distributions, Docker/Podman containers).
pub fn discover_live_targets() -> Vec<VirtualTarget> {
    let env: HashMap<String, String> = std::env::vars().collect();
    discover_targets_with_runner(&OsTargetCommandRunner, &env)
}

fn parse_wsl_distro_lines(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|line| line.replace(['\0', '\u{feff}'], "").trim().to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

struct ContainerPsEntry {
    name: String,
    image: Option<String>,
    status: Option<String>,
}

fn parse_container_ps_lines(stdout: &str) -> Vec<ContainerPsEntry> {
    let mut entries = Vec::new();
    for raw_line in stdout.lines() {
        let cleaned = raw_line.replace(['\0', '\u{feff}'], "");
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(name) = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        let image = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let status = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        entries.push(ContainerPsEntry {
            name,
            image,
            status,
        });
    }
    entries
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
        let dir_trimmed = raw_dir.trim();
        if dir_trimmed.is_empty() {
            return Err(PlatformError::InvalidPath(
                "scoped path target requires a directory after 'path:'".to_string(),
            ));
        }
        let raw_path = Path::new(dir_trimmed);
        if has_parent_dir_component(raw_path) {
            return Err(PlatformError::InvalidPath(format!(
                "refusing parent directory traversal ('..') in target path: {dir_trimmed}"
            )));
        }

        let meta = fs::symlink_metadata(raw_path).map_err(|err| {
            PlatformError::InvalidPath(format!(
                "scoped target directory '{}' is not accessible: {err}",
                raw_path.display()
            ))
        })?;
        if metadata_is_link_or_reparse(&meta) {
            return Err(PlatformError::SymlinkOrReparsePoint(
                raw_path.display().to_string(),
            ));
        }
        if !meta.is_dir() {
            return Err(PlatformError::InvalidPath(format!(
                "scoped target path '{}' is not a directory",
                raw_path.display()
            )));
        }

        let canonical = canonicalize_scoped_dir(raw_path)?;
        if is_protected_root(&canonical) {
            return Err(PlatformError::BoundaryViolation(format!(
                "refusing protected root directory as scoped target: {}",
                canonical.display()
            )));
        }

        return Ok(VirtualTargetSpec::ScopedDirectory {
            spec: format!("path:{}", canonical.display()),
            root: canonical,
        });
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

fn canonicalize_scoped_dir(raw_path: &Path) -> Result<PathBuf> {
    let canonical = match fs::canonicalize(raw_path) {
        Ok(p) => p,
        Err(_) => {
            if raw_path.is_absolute() {
                normalize_lexical(raw_path)
            } else {
                normalize_lexical(&std::env::current_dir()?.join(raw_path))
            }
        }
    };

    #[cfg(windows)]
    {
        let text = canonical.to_string_lossy();
        if let Some(stripped) = text.strip_prefix(r"\\?\") {
            return Ok(PathBuf::from(stripped));
        }
    }

    Ok(canonical)
}

fn unix_guest_dirs(env: &HashMap<String, String>) -> (PathBuf, PathBuf, PathBuf) {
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
        cache = home.join(".cache");
    }
    (home, temp, cache)
}

pub(crate) fn build_profile_for_spec(
    spec: &VirtualTargetSpec,
    detector: &PlatformDetector,
    env: &HashMap<String, String>,
) -> Result<TargetProfile> {
    match spec {
        VirtualTargetSpec::Host => detector.detect_profile(),
        VirtualTargetSpec::ScopedDirectory { spec, root } => {
            let mut profile = detector.detect_profile()?;
            profile.is_immutable = false;
            profile.privilege = PrivilegeLevel::ScopedSandbox;
            profile.boundary = BoundaryPosture::ScopedSandbox;
            profile.home_dir = root.clone();
            profile.temp_dir = root.clone();
            profile.cache_dir = root.clone();
            profile.confined_roots = vec![root.clone()];
            profile.denied_prefixes.clear();
            profile
                .attributes
                .insert("virtual_target".to_string(), spec.clone());
            profile.attributes.insert(
                "virtual_target_kind".to_string(),
                "scoped_directory".to_string(),
            );
            profile.attributes.insert(
                "scoped_root".to_string(),
                root.to_string_lossy().into_owned(),
            );
            Ok(profile)
        }
        VirtualTargetSpec::Container {
            spec,
            runtime,
            name,
        } => {
            let (home_dir, temp_dir, cache_dir) = unix_guest_dirs(env);
            let mut attributes = BTreeMap::new();
            attributes.insert("virtual_target".to_string(), spec.clone());
            attributes.insert("container_runtime".to_string(), (*runtime).to_string());
            attributes.insert("container_name".to_string(), name.clone());
            attributes.insert(
                "advisory_guidance".to_string(),
                format!(
                    "Virtual container target '{spec}' ({runtime}); run maintenance inside the container (`{runtime} exec {name} ...`) or prune runtime artifacts with `{runtime} system prune`."
                ),
            );
            Ok(TargetProfile {
                target_id: "linux".to_string(),
                family_tags: vec![(*runtime).to_string(), "container".to_string()],
                abi: "gnu".to_string(),
                init_system: Some("container".to_string()),
                is_immutable: false,
                privilege: PrivilegeLevel::User,
                boundary: BoundaryPosture::Container,
                arch: std::env::consts::ARCH.to_string(),
                home_dir,
                temp_dir,
                cache_dir,
                confined_roots: Vec::new(),
                denied_prefixes: Vec::new(),
                attributes,
            })
        }
        VirtualTargetSpec::Wsl { spec, distro } => {
            let (home_dir, temp_dir, cache_dir) = unix_guest_dirs(env);
            let mut attributes = BTreeMap::new();
            attributes.insert("virtual_target".to_string(), spec.clone());
            attributes.insert("wsl_distro_name".to_string(), distro.clone());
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
            Ok(TargetProfile {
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
            })
        }
    }
}

pub(crate) fn virtual_target_warnings(
    profile: &TargetProfile,
    _allow_wsl_host_bridge: bool,
) -> Vec<PlatformWarning> {
    let mut warnings = Vec::new();
    let Some(vt) = profile.attributes.get("virtual_target") else {
        return warnings;
    };

    if profile.boundary == BoundaryPosture::Container {
        let runtime = profile
            .attributes
            .get("container_runtime")
            .map(String::as_str)
            .unwrap_or("container");
        let name = profile
            .attributes
            .get("container_name")
            .map(String::as_str)
            .unwrap_or("<unknown>");
        warnings.push(PlatformWarning {
            code: "virtual_container_advisory".to_string(),
            severity: WarningSeverity::Advisory,
            message: format!(
                "Virtual container target '{vt}' is active in Container boundary mode without a mounted host rootfs."
            ),
            guidance: Some(format!(
                "Inspect or clean inside the container via `{runtime} exec {name} ...`, or use `{runtime} system prune` / `{runtime} builder prune` on the host."
            )),
        });
    } else if profile
        .attributes
        .get("virtual_target_kind")
        .map(String::as_str)
        == Some("scoped_directory")
    {
        warnings.push(PlatformWarning {
            code: "scoped_directory_boundary".to_string(),
            severity: WarningSeverity::Info,
            message: format!(
                "Target '{vt}' is confined strictly to '{}'.",
                profile.home_dir.display()
            ),
            guidance: Some(
                "Only paths inside confined_roots are eligible for analysis, scan, or cleanup."
                    .to_string(),
            ),
        });
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::atomic::{AtomicU64, Ordering};
    use sweeprs_core::{
        AnalyzeRequest, CleanupFilter, PlatformAdapter, RiskTier, RuleDefinition, SafetyPolicy,
        TargetKind,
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
        assert!(targets[0].available);

        assert_eq!(targets[1].kind, VirtualTargetKind::IsolatedGuest);
        assert_eq!(targets[1].runtime_family, "windows_wsl");
        assert!(targets[1].detail.contains("Ubuntu-24.04"));

        assert_eq!(targets[4].kind, VirtualTargetKind::Container);
        assert_eq!(targets[4].runtime_family, "docker");
        assert!(targets[4].detail.contains("nginx:1.27"));

        assert_eq!(targets[6].kind, VirtualTargetKind::Container);
        assert_eq!(targets[6].runtime_family, "podman");
        assert!(targets[6].detail.contains("fedora:41"));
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
        assert_eq!(targets[0].kind, VirtualTargetKind::Host);
    }

    #[test]
    fn decodes_utf16le_wsl_output_cleanly() {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "Ubuntu-24.04\r\nAlpine\r\n".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_command_bytes(&bytes);
        let distros = parse_wsl_distro_lines(&decoded);
        assert_eq!(distros, vec!["Ubuntu-24.04", "Alpine"]);
    }

    #[test]
    fn for_target_spec_builds_profiles_for_path_docker_podman_and_wsl() {
        let dir = temp_dir("profiles");

        let host_adapter = HostPlatformAdapter::for_target_spec("host").unwrap();
        let host_profile = host_adapter.detect_profile().unwrap();
        assert!(!host_profile.target_id.is_empty());

        let path_spec = format!("path:{}", dir.display());
        let path_adapter = HostPlatformAdapter::for_target_spec(&path_spec).unwrap();
        let path_profile = path_adapter.detect_profile().unwrap();
        assert_eq!(path_profile.boundary, BoundaryPosture::ScopedSandbox);
        assert_eq!(path_profile.privilege, PrivilegeLevel::ScopedSandbox);
        assert_eq!(path_profile.home_dir, dir);
        assert_eq!(path_profile.temp_dir, dir);
        assert_eq!(path_profile.cache_dir, dir);
        assert_eq!(path_profile.confined_roots, vec![dir.clone()]);
        assert_eq!(
            path_profile
                .attributes
                .get("virtual_target")
                .map(String::as_str),
            Some(path_spec.as_str())
        );

        let docker_adapter = HostPlatformAdapter::for_target_spec("docker:api-srv").unwrap();
        let docker_profile = docker_adapter.detect_profile().unwrap();
        assert_eq!(docker_profile.boundary, BoundaryPosture::Container);
        assert_eq!(
            docker_profile
                .attributes
                .get("virtual_target")
                .map(String::as_str),
            Some("docker:api-srv")
        );
        let docker_warnings = docker_adapter.warnings_for(&docker_profile);
        assert!(docker_warnings
            .iter()
            .any(|w| w.code == "virtual_container_advisory"));

        let podman_adapter = HostPlatformAdapter::for_target_spec("podman:toolbox").unwrap();
        let podman_profile = podman_adapter.detect_profile().unwrap();
        assert_eq!(podman_profile.boundary, BoundaryPosture::Container);
        assert_eq!(
            podman_profile
                .attributes
                .get("virtual_target")
                .map(String::as_str),
            Some("podman:toolbox")
        );

        let wsl_adapter = HostPlatformAdapter::for_target_spec("wsl:Ubuntu-24.04").unwrap();
        let wsl_profile = wsl_adapter.detect_profile().unwrap();
        assert_eq!(wsl_profile.target_id, "windows_wsl");
        assert_eq!(wsl_profile.boundary, BoundaryPosture::IsolatedGuest);
        assert_eq!(
            wsl_profile
                .attributes
                .get("wsl_distro_name")
                .map(String::as_str),
            Some("Ubuntu-24.04")
        );
        let wsl_warnings = wsl_adapter.warnings_for(&wsl_profile);
        assert!(wsl_warnings
            .iter()
            .any(|w| w.code == "wsl_isolated_guest_boundary"));
        assert!(wsl_warnings
            .iter()
            .any(|w| w.code == "wsl_vhdx_compaction_advisory"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn for_target_spec_rejects_invalid_specs_and_unsafe_paths() {
        assert!(HostPlatformAdapter::for_target_spec("").is_err());
        assert!(HostPlatformAdapter::for_target_spec("docker:").is_err());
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
}
