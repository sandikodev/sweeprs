//! Host target discovery (`host`).

use std::collections::HashMap;

use crate::PlatformDetector;

use super::{TargetCapability, VirtualTarget, VirtualTargetKind};

/// Discovers the local host OS target from `env`.
pub(crate) fn discover_host_target(env: &HashMap<String, String>) -> Option<VirtualTarget> {
    let profile = PlatformDetector::with_env(env.clone())
        .detect_profile()
        .ok()?;
    Some(VirtualTarget {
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
    })
}
