//! Deterministic Markdown and structured JSON catalog generation for [`RulePack`] collections.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sweeprs_core::{PrivilegeLevel, RiskTier, RuleDefinition, TargetKind};

use crate::loader::RulePack;

/// Application and ecosystem domain categories used to group rules in the catalog.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogDomain {
    Browsers,
    TextEditorsAndIdes,
    PackageManagersAndToolchains,
    ContainersVirtualizationAndCloud,
    OperatingSystemTempCachesAndLogs,
}

impl CatalogDomain {
    /// Ordered list of all catalog domains.
    pub const ALL: [Self; 5] = [
        Self::Browsers,
        Self::TextEditorsAndIdes,
        Self::PackageManagersAndToolchains,
        Self::ContainersVirtualizationAndCloud,
        Self::OperatingSystemTempCachesAndLogs,
    ];

    /// Human-readable section heading for this domain.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Browsers => "Browsers",
            Self::TextEditorsAndIdes => "Text Editors & IDEs",
            Self::PackageManagersAndToolchains => "Package Managers & Developer Toolchains",
            Self::ContainersVirtualizationAndCloud => "Containers, Virtualization & Cloud Tooling",
            Self::OperatingSystemTempCachesAndLogs => "Operating System Temp, Caches & Logs",
        }
    }

    /// Classifies a [`RuleDefinition`] into its primary catalog domain.
    pub fn classify(rule: &RuleDefinition) -> Self {
        if rule.target_kind == TargetKind::BrowserCache || rule.id.contains(".browser.") {
            Self::Browsers
        } else if rule.id.contains(".editor.") {
            Self::TextEditorsAndIdes
        } else if matches!(
            rule.target_kind,
            TargetKind::PackageCache | TargetKind::BuildArtifact
        ) {
            Self::PackageManagersAndToolchains
        } else if matches!(
            rule.target_kind,
            TargetKind::ContainerArtifact | TargetKind::MaintenanceAdvisory
        ) {
            Self::ContainersVirtualizationAndCloud
        } else {
            Self::OperatingSystemTempCachesAndLogs
        }
    }
}

/// Execution mode surfaced in the catalog (`Quarantine` vs `Advisory`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogMode {
    Quarantine,
    Advisory,
}

impl CatalogMode {
    /// Human-readable label matching the catalog table header.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Quarantine => "Quarantine",
            Self::Advisory => "Advisory",
        }
    }
}

/// Single rule row in a [`CatalogSection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogRuleEntry {
    pub id: String,
    pub title: String,
    pub pack_id: String,
    pub target_ids: Vec<String>,
    pub family_tags: Vec<String>,
    pub abi_allowlist: Vec<String>,
    pub paths: Vec<String>,
    pub risk_tier: RiskTier,
    pub requires_privilege: PrivilegeLevel,
    pub target_kind: TargetKind,
    pub mode: CatalogMode,
    pub reversible: bool,
    pub min_age_hours: Option<u64>,
}

impl CatalogRuleEntry {
    fn from_rule(pack_id: &str, rule: &RuleDefinition) -> Self {
        Self {
            id: rule.id.clone(),
            title: rule.title.clone(),
            pack_id: pack_id.to_string(),
            target_ids: rule.target_ids.clone(),
            family_tags: rule.family_tags.clone(),
            abi_allowlist: rule.abi_allowlist.clone(),
            paths: rule.paths.clone(),
            risk_tier: rule.risk_tier,
            requires_privilege: rule.requires_privilege,
            target_kind: rule.target_kind,
            mode: if rule.advisory_only {
                CatalogMode::Advisory
            } else {
                CatalogMode::Quarantine
            },
            reversible: rule.reversible,
            min_age_hours: rule.min_age_hours,
        }
    }
}

/// Domain-grouped section within a [`RuleCatalog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogSection {
    pub domain: CatalogDomain,
    pub title: String,
    pub rules: Vec<CatalogRuleEntry>,
}

/// Deterministic, domain-grouped view of loaded [`RulePack`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCatalog {
    pub pack_count: usize,
    pub rule_count: usize,
    pub sections: Vec<CatalogSection>,
}

/// Builds a deterministic [`RuleCatalog`] grouped by [`CatalogDomain`].
pub fn build_catalog(packs: &[RulePack]) -> RuleCatalog {
    let mut buckets: [Vec<CatalogRuleEntry>; 5] = Default::default();
    let mut rule_count = 0usize;

    for pack in packs {
        for rule in &pack.rules {
            let domain = CatalogDomain::classify(rule);
            let idx = domain_index(domain);
            buckets[idx].push(CatalogRuleEntry::from_rule(&pack.pack.id, rule));
            rule_count += 1;
        }
    }

    let mut sections = Vec::new();
    for domain in CatalogDomain::ALL {
        let mut rules = std::mem::take(&mut buckets[domain_index(domain)]);
        if rules.is_empty() {
            continue;
        }
        rules.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.pack_id.cmp(&b.pack_id)));
        sections.push(CatalogSection {
            domain,
            title: domain.title().to_string(),
            rules,
        });
    }

    RuleCatalog {
        pack_count: packs.len(),
        rule_count,
        sections,
    }
}

/// Renders a deterministic, GitHub-Flavored Markdown catalog grouped by
/// application and ecosystem domain.
pub fn render_catalog_markdown(packs: &[RulePack]) -> String {
    let catalog = build_catalog(packs);
    let mut out = String::new();

    out.push_str("# `sweeprs` Rule Catalog\n\n");
    out.push_str(
        "> **Note:** `CATALOG.md` is auto-generated from `rules/**/*.toml` via `sweeprs rules catalog --format markdown`. Do not edit manually.\n\n",
    );
    let _ = writeln!(out, "- **Embedded / Loaded Packs:** {}", catalog.pack_count);
    let _ = writeln!(out, "- **Total Rules:** {}", catalog.rule_count);
    let _ = writeln!(out, "- **Domain Categories:** {}", catalog.sections.len());
    out.push_str(
        "- **Documentation:** [README.md](README.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [docs/RULE_AUTHORING_AND_GOVERNANCE.md](docs/RULE_AUTHORING_AND_GOVERNANCE.md)\n\n",
    );

    for section in &catalog.sections {
        let _ = writeln!(out, "## {} ({})\n", section.title, section.rules.len());
        out.push_str(
            "| Rule ID | Title | Target OS / Distro / ABI | Paths | Risk | Privilege | Mode (Quarantine / Advisory) | Pack |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- |\n");

        for entry in &section.rules {
            let id = escape_table_code(&entry.id);
            let title = escape_table_text(&entry.title);
            let scope = escape_table_text(&format_target_scope(entry));
            let paths = format_paths(&entry.paths);
            let pack = escape_table_code(&entry.pack_id);
            let _ = writeln!(
                out,
                "| `{id}` | {title} | {scope} | {paths} | `{}` | `{}` | {} | `{pack}` |",
                entry.risk_tier,
                entry.requires_privilege,
                entry.mode.label(),
            );
        }
        out.push('\n');
    }

    out
}

const fn domain_index(domain: CatalogDomain) -> usize {
    match domain {
        CatalogDomain::Browsers => 0,
        CatalogDomain::TextEditorsAndIdes => 1,
        CatalogDomain::PackageManagersAndToolchains => 2,
        CatalogDomain::ContainersVirtualizationAndCloud => 3,
        CatalogDomain::OperatingSystemTempCachesAndLogs => 4,
    }
}

fn format_target_scope(entry: &CatalogRuleEntry) -> String {
    let targets = if entry.target_ids.is_empty() {
        "*".to_string()
    } else {
        entry.target_ids.join(", ")
    };

    let mut qualifiers = Vec::new();
    if !entry.family_tags.is_empty() {
        qualifiers.push(format!("distro: {}", entry.family_tags.join(", ")));
    }
    if !entry.abi_allowlist.is_empty() {
        qualifiers.push(format!("abi: {}", entry.abi_allowlist.join(", ")));
    }

    if qualifiers.is_empty() {
        targets
    } else {
        format!("{targets} ({})", qualifiers.join("; "))
    }
}

fn format_paths(paths: &[String]) -> String {
    paths
        .iter()
        .map(|p| format!("`{}`", escape_table_code(p)))
        .collect::<Vec<_>>()
        .join("<br>")
}

fn escape_table_text(input: &str) -> String {
    input
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

fn escape_table_code(input: &str) -> String {
    input
        .replace('|', "\\|")
        .replace('`', "'")
        .replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::embedded_default_packs;

    #[test]
    fn render_catalog_markdown_groups_all_five_categories_deterministically() {
        let packs = embedded_default_packs().expect("embedded packs should parse");
        assert_eq!(packs.len(), 13);

        let md = render_catalog_markdown(&packs);
        assert!(md.contains("auto-generated from `rules/**/*.toml`"));
        assert!(md.contains("sweeprs rules catalog"));
        assert!(md.contains("[README.md](README.md)"));
        assert!(md.contains("[ARCHITECTURE.md](ARCHITECTURE.md)"));
        assert!(md.contains(
            "[docs/RULE_AUTHORING_AND_GOVERNANCE.md](docs/RULE_AUTHORING_AND_GOVERNANCE.md)"
        ));

        for domain in CatalogDomain::ALL {
            assert!(
                md.contains(&format!("## {} (", domain.title())),
                "missing catalog section for {}",
                domain.title()
            );
        }

        // Spot-check representative rules from every category.
        assert!(md.contains("`common.browser.chrome-cache`"));
        assert!(md.contains("`common.editor.vscode-cache`"));
        assert!(md.contains("`common.editor.neovim-logs`"));
        assert!(md.contains("`common.cargo.registry-cache`"));
        assert!(md.contains("`linux.flatpak.unused-runtimes-advisory`"));
        assert!(md.contains("`linux.server.docker-overlay-advisory`"));
        assert!(md.contains("`windows.wsl.vhd-compact`"));
        assert!(md.contains("`linux.flatpak.app-caches`"));
        assert!(md.contains("`linux.snap.user-cache`"));

        // Verify deterministic output regardless of pack order.
        let mut reversed = packs.clone();
        reversed.reverse();
        assert_eq!(md, render_catalog_markdown(&reversed));
    }
}
