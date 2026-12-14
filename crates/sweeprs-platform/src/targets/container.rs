//! Docker & Podman container discovery (`docker:<name>`, `podman:<name>`),
//! profile construction, and read-only guest disk inspection via `<runtime> exec`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use sweeprs_core::{
    AnalyzeReport, AnalyzeRequest, BoundaryPosture, PrivilegeLevel, SafetyPolicy, TargetProfile,
};

use crate::{PlatformWarning, Result, WarningSeverity};

use super::{
    analyze_posix_guest_du, unix_guest_dirs, TargetCapability, TargetCommandRunner, VirtualTarget,
    VirtualTargetKind,
};

pub(crate) struct ContainerPsEntry {
    pub(crate) name: String,
    pub(crate) image: Option<String>,
    pub(crate) status: Option<String>,
}

pub(crate) fn discover_container_targets(
    runner: &dyn TargetCommandRunner,
    seen_ids: &mut HashSet<String>,
) -> Vec<VirtualTarget> {
    let mut targets = Vec::new();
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
                            capability: TargetCapability::ReadOnlyGuestInspect,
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

pub(crate) fn parse_container_ps_lines(stdout: &str) -> Vec<ContainerPsEntry> {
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

pub(crate) fn probe_container_home_with_runner(
    runner: &dyn TargetCommandRunner,
    runtime: &str,
    name: &str,
) -> Option<std::path::PathBuf> {
    let out = runner
        .run(runtime, &["exec", name, "sh", "-c", "printf %s \"$HOME\""])
        .ok()?;
    super::parse_guest_home_stdout(&out)
}

pub(crate) fn build_container_profile(
    spec: &str,
    runtime: &'static str,
    name: &str,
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
    attributes.insert("container_runtime".to_string(), runtime.to_string());
    attributes.insert("container_name".to_string(), name.to_string());
    attributes.insert(
        "execution_capability".to_string(),
        "read_only_guest_inspect".to_string(),
    );
    attributes.insert(
        "advisory_guidance".to_string(),
        format!(
            "Virtual container target '{spec}' ({runtime}); disk analysis and scan inspect read-only via `{runtime} exec`, while mutations/pruning remain `{runtime} system prune` or `{runtime} exec {name} ...`."
        ),
    );
    TargetProfile {
        target_id: "linux".to_string(),
        family_tags: vec![runtime.to_string(), "container".to_string()],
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
    }
}

pub(crate) fn container_warnings(profile: &TargetProfile, vt: &str) -> Vec<PlatformWarning> {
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
    vec![PlatformWarning {
        code: "virtual_container_advisory".to_string(),
        severity: WarningSeverity::Advisory,
        message: format!(
            "Virtual container target '{vt}' is active in Container boundary mode (read-only disk inspection enabled; mutations require explicit container commands)."
        ),
        guidance: Some(format!(
            "Inspect inside '{name}' via `sweeprs --target {vt} analyze ...`, or clean/prune via `{runtime} system prune` / `{runtime} builder prune`."
        )),
    }]
}

/// Measures (`bytes`, `file_count`) for one POSIX path inside a container via
/// `<runtime> exec <name> du -sk` plus a read-only `find -type f` count.
/// `exclude_globs`/`min_age_hours` filters are not evaluated inside the guest in
/// this read-only mode; mutations are blocked regardless (see `SafetyPolicy`).
pub(crate) fn measure_container_guest_with_runner(
    runner: &dyn TargetCommandRunner,
    runtime: &str,
    name: &str,
    posix_path: &str,
) -> Result<(u64, u64)> {
    let du = runner.run(runtime, &["exec", name, "du", "-sk", posix_path])?;
    let bytes = super::parse_guest_du_kib(&du, posix_path)?;
    let files = runner
        .run(runtime, &["exec", name, "find", posix_path, "-type", "f"])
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

/// Lists one directory inside a container via `<runtime> exec <name> ls -1 [-a] <dir>`.
pub(crate) fn list_container_guest_dir_with_runner(
    runner: &dyn TargetCommandRunner,
    runtime: &str,
    name: &str,
    posix_dir: &str,
    include_hidden: bool,
) -> Result<Vec<String>> {
    let mut args: Vec<&str> = vec!["exec", name, "ls", "-1"];
    if include_hidden {
        args.push("-a");
    }
    args.push(posix_dir);
    let out = runner.run(runtime, &args)?;
    super::parse_guest_ls(&out)
}

/// Inspects disk usage inside a running Docker/Podman container via
/// `<runtime> exec <name> du -k -d 1` (falls back to `du -sk` on older `du` builds).
pub(crate) fn analyze_container_guest_with_runner(
    runner: &dyn TargetCommandRunner,
    runtime: &str,
    name: &str,
    request: &AnalyzeRequest,
    profile: &TargetProfile,
    policy: &SafetyPolicy,
) -> Result<AnalyzeReport> {
    analyze_posix_guest_du(request, profile, policy, |root_str| {
        // `-s` must not be combined with `-d`: `du -s` summarizes and drops the
        // per-child lines that `top_entries` needs.
        let mut out = runner.run(runtime, &["exec", name, "du", "-k", "-d", "1", root_str])?;
        if !out.success() {
            out = runner.run(runtime, &["exec", name, "du", "-sk", root_str])?;
        }
        Ok(out)
    })
}
