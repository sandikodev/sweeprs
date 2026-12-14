use super::analyze::write_analyze_report;
use super::plan::write_plan;
use super::profile::write_profile;
use super::rules::write_rules_catalog;
use super::targets::write_targets_list;
use super::*;

use std::collections::BTreeMap;
use std::path::PathBuf;
use sweeprs_core::{
    BoundaryPosture, CleanupCandidate, CleanupFilter, PrivilegeLevel, RiskTier, TargetKind,
};

fn sample_profile() -> TargetProfile {
    let mut attributes = BTreeMap::new();
    attributes.insert("wsl_distro_name".to_string(), "Ubuntu-24.04".to_string());
    TargetProfile {
        target_id: "windows_wsl".to_string(),
        family_tags: vec!["ubuntu".to_string(), "debian".to_string()],
        abi: "gnu".to_string(),
        init_system: Some("systemd".to_string()),
        is_immutable: false,
        privilege: PrivilegeLevel::User,
        boundary: BoundaryPosture::IsolatedGuest,
        arch: "x86_64".to_string(),
        home_dir: PathBuf::from("/home/dev"),
        temp_dir: PathBuf::from("/tmp"),
        cache_dir: PathBuf::from("/home/dev/.cache"),
        confined_roots: Vec::new(),
        denied_prefixes: vec![PathBuf::from("/mnt/wsl")],
        attributes,
    }
}

#[test]
fn write_profile_renders_target_profile_fields() {
    let profile = sample_profile();
    let mut human = Vec::new();
    write_profile(&mut human, &profile, &[], OutputFormat::Human).unwrap();
    let human_str = String::from_utf8(human).unwrap();
    assert!(human_str.contains("target_id:      windows_wsl"));
    assert!(human_str.contains("family_tags:    ubuntu, debian"));
    assert!(human_str.contains("abi:            gnu"));
    assert!(human_str.contains("wsl_distro_name: Ubuntu-24.04"));

    let mut json_buf = Vec::new();
    write_profile(&mut json_buf, &profile, &[], OutputFormat::Json).unwrap();
    let parsed: TargetProfile = serde_json::from_slice(&json_buf).unwrap();
    assert_eq!(parsed, profile);
}

#[test]
fn write_plan_surfaces_advisory_only_in_human_and_json() {
    let profile = sample_profile();
    let plan = ExecutionPlan {
        schema_version: sweeprs_core::CURRENT_SCHEMA_VERSION,
        plan_id: "plan-1".to_string(),
        plan_digest: "sha256:test".to_string(),
        created_at_unix: 1,
        profile,
        max_risk_tier: RiskTier::Caution,
        candidates: vec![CleanupCandidate {
            id: "cand-0001".to_string(),
            rule_id: "windows.wsl.vhd-compact".to_string(),
            path: PathBuf::from("/tmp/ext4.vhdx"),
            estimated_bytes: 4096,
            file_count: 1,
            risk_tier: RiskTier::Caution,
            target_kind: TargetKind::MaintenanceAdvisory,
            reason: "Compaction advisory".to_string(),
            reversible: true,
            advisory_only: true,
            filter: CleanupFilter::default(),
        }],
        total_estimated_bytes: 4096,
        skipped_rules: Vec::new(),
    };

    let mut human = Vec::new();
    write_plan(&mut human, &plan, OutputFormat::Human).unwrap();
    let human_str = String::from_utf8(human).unwrap();
    assert!(human_str.contains("1 advisory_only"));
    assert!(human_str.contains("[advisory_only: manual action required]"));

    let mut json_buf = Vec::new();
    write_plan(&mut json_buf, &plan, OutputFormat::Json).unwrap();
    let json_val: serde_json::Value = serde_json::from_slice(&json_buf).unwrap();
    assert_eq!(json_val["advisory_candidate_count"], 1);
    assert!(json_val["advisory_hint"].as_str().is_some());
    assert_eq!(json_val["candidates"][0]["advisory_only"], true);
    let roundtrip: ExecutionPlan = serde_json::from_slice(&json_buf).unwrap();
    assert_eq!(roundtrip.plan_id, plan.plan_id);
}

#[test]
fn write_analyze_report_renders_human_json_and_jsonl() {
    let report = AnalyzeReport {
        schema_version: sweeprs_core::CURRENT_SCHEMA_VERSION,
        root: PathBuf::from("/tmp/work"),
        total_bytes: 3072,
        total_files: 4,
        skipped_entries: 1,
        top_entries: vec![sweeprs_core::DiskUsageNode {
            path: PathBuf::from("/tmp/work/big"),
            bytes: 2048,
            file_count: 3,
            dir_count: 1,
            is_dir: true,
        }],
    };

    let mut human = Vec::new();
    write_analyze_report(&mut human, &report, OutputFormat::Human).unwrap();
    let human_str = String::from_utf8(human).unwrap();
    assert!(human_str.contains("Disk Usage Analysis"));
    assert!(human_str.contains("/tmp/work"));
    assert!(human_str.contains("2.00 KiB"));
    assert!(human_str.contains("/tmp/work/big"));

    let mut json_buf = Vec::new();
    write_analyze_report(&mut json_buf, &report, OutputFormat::Json).unwrap();
    let roundtrip: AnalyzeReport = serde_json::from_slice(&json_buf).unwrap();
    assert_eq!(roundtrip, report);

    let mut jsonl_buf = Vec::new();
    write_analyze_report(&mut jsonl_buf, &report, OutputFormat::Jsonl).unwrap();
    let jsonl_str = String::from_utf8(jsonl_buf).unwrap();
    let lines: Vec<&str> = jsonl_str.lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed_node: sweeprs_core::DiskUsageNode = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed_node, report.top_entries[0]);
}

#[test]
fn write_rules_catalog_renders_markdown_and_json() {
    let packs = sweeprs_rules::embedded_default_packs().unwrap();

    let mut md_buf = Vec::new();
    write_rules_catalog(&mut md_buf, &packs, CatalogFormat::Markdown).unwrap();
    let md_str = String::from_utf8(md_buf).unwrap();
    assert!(md_str.contains("## Browsers ("));
    assert!(md_str.contains("## Text Editors & IDEs ("));

    let mut json_buf = Vec::new();
    write_rules_catalog(&mut json_buf, &packs, CatalogFormat::Json).unwrap();
    let catalog: sweeprs_rules::RuleCatalog = serde_json::from_slice(&json_buf).unwrap();
    assert_eq!(catalog.pack_count, 13);
    assert_eq!(catalog.sections.len(), 5);
}

#[test]
fn write_targets_list_renders_human_json_and_jsonl() {
    use sweeprs_platform::{TargetCapability, VirtualTargetKind};

    let targets = vec![
        VirtualTarget {
            id: "host".to_string(),
            kind: VirtualTargetKind::Host,
            capability: TargetCapability::FullInspectAndClean,
            label: "Host (linux)".to_string(),
            runtime_family: "linux".to_string(),
            available: true,
            root_path: None,
            detail: "target_id=linux, boundary=direct_host, arch=x86_64".to_string(),
        },
        VirtualTarget {
            id: "docker:api".to_string(),
            kind: VirtualTargetKind::Container,
            capability: TargetCapability::ProfileAndAdvisoryOnly,
            label: "Docker: api".to_string(),
            runtime_family: "docker".to_string(),
            available: true,
            root_path: None,
            detail: "image=alpine:latest".to_string(),
        },
    ];

    let mut human = Vec::new();
    write_targets_list(&mut human, &targets, OutputFormat::Human).unwrap();
    let human_str = String::from_utf8(human).unwrap();
    assert!(human_str.contains("Discovered Targets (2):"));
    assert!(human_str.contains("docker:api"));

    let mut json_buf = Vec::new();
    write_targets_list(&mut json_buf, &targets, OutputFormat::Json).unwrap();
    let parsed: Vec<VirtualTarget> = serde_json::from_slice(&json_buf).unwrap();
    assert_eq!(parsed, targets);

    let mut jsonl_buf = Vec::new();
    write_targets_list(&mut jsonl_buf, &targets, OutputFormat::Jsonl).unwrap();
    let jsonl_str = String::from_utf8(jsonl_buf).unwrap();
    assert_eq!(jsonl_str.lines().count(), 2);
}
