use super::*;
use sweeprs_platform::VirtualTarget;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use sweeprs_core::{
    BoundaryPosture, ExecutionMode, ExecutionPlan, ExecutionReport, NoopSink, OutcomeStatus,
    RiskTier, TargetKind, VecSink,
};

static MCP_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct MockPlatform {
    profile: TargetProfile,
    resolved: HashMap<String, Vec<PathBuf>>,
}

impl PlatformAdapter for MockPlatform {
    fn detect_profile(&self) -> sweeprs_core::Result<TargetProfile> {
        Ok(self.profile.clone())
    }

    fn resolve_paths(
        &self,
        _profile: &TargetProfile,
        rule: &RuleDefinition,
        _include_hidden: bool,
    ) -> sweeprs_core::Result<Vec<PathBuf>> {
        Ok(self
            .resolved
            .get(&rule.id)
            .cloned()
            .unwrap_or_else(|| rule.paths.iter().map(PathBuf::from).collect()))
    }
}

struct MockRules {
    rules: Vec<RuleDefinition>,
}

impl RuleProvider for MockRules {
    fn load_rules(&self) -> sweeprs_core::Result<Vec<RuleDefinition>> {
        Ok(self.rules.clone())
    }
}

fn temp_workspace(label: &str) -> PathBuf {
    let id = MCP_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sweeprs-mcp-test-{label}-{}-{id}",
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

fn sample_profile(root: &Path, target_id: &str, boundary: BoundaryPosture) -> TargetProfile {
    let mut attributes = BTreeMap::new();
    if target_id == "windows_wsl" {
        attributes.insert("wsl_distro_name".to_string(), "Ubuntu-24.04".to_string());
    }
    TargetProfile {
        target_id: target_id.to_string(),
        family_tags: vec!["ubuntu".to_string(), "debian".to_string()],
        abi: "gnu".to_string(),
        init_system: Some("systemd".to_string()),
        is_immutable: false,
        privilege: PrivilegeLevel::User,
        boundary,
        arch: "x86_64".to_string(),
        home_dir: root.to_path_buf(),
        temp_dir: root.join("tmp"),
        cache_dir: root.join(".cache"),
        confined_roots: Vec::new(),
        denied_prefixes: Vec::new(),
        attributes,
    }
}

fn sample_rule(id: &str, path: &Path, target_id: &str) -> RuleDefinition {
    RuleDefinition {
        id: id.to_string(),
        title: "Test Cache".to_string(),
        description: "Synthetic test cache directory for sweeprs-mcp unit tests.".to_string(),
        target_ids: vec![target_id.to_string()],
        family_tags: Vec::new(),
        abi_allowlist: Vec::new(),
        requires_privilege: PrivilegeLevel::User,
        sandbox_compatible: true,
        risk_tier: RiskTier::Safe,
        target_kind: TargetKind::Cache,
        paths: vec![path.to_string_lossy().into_owned()],
        exclude_globs: vec!["*.lock".to_string()],
        min_age_hours: None,
        reversible: true,
        advisory_only: false,
        maintainers: vec!["sweeprs-test".to_string()],
        verification_notes: "Synthetic temporary directory created during test execution."
            .to_string(),
    }
}

fn build_test_server(
    root: &Path,
    profile: TargetProfile,
    rules: Vec<RuleDefinition>,
    resolved: HashMap<String, Vec<PathBuf>>,
) -> (McpServer<MockPlatform, MockRules>, Arc<VecSink>) {
    let quarantine = QuarantineManager::new(root.join(".quarantine")).unwrap();
    let engine = DefaultCleanerEngine::new(
        MockPlatform { profile, resolved },
        MockRules { rules },
        quarantine,
    );
    let sink = Arc::new(VecSink::new());
    let server = McpServer::with_sink(engine, sink.clone());
    (server, sink)
}

#[test]
fn default_quarantine_dir_uses_target_id() {
    let root = temp_workspace("qdir");
    let linux_profile = sample_profile(&root, "linux", BoundaryPosture::DirectHost);
    let qdir = sweeprs_platform::runtime::default_quarantine_dir(&linux_profile);
    assert!(qdir.ends_with(Path::new("sweeprs").join("quarantine")));

    let win_profile = sample_profile(&root, "windows_native", BoundaryPosture::DirectHost);
    let win_qdir = sweeprs_platform::runtime::default_quarantine_dir(&win_profile);
    assert!(win_qdir.ends_with(Path::new("sweeprs").join("quarantine")));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn json_rpc_initialize_tools_list_and_system_profile() {
    let root = temp_workspace("init");
    let profile = sample_profile(&root, "linux", BoundaryPosture::DirectHost);
    let (mut server, _) = build_test_server(&root, profile.clone(), Vec::new(), HashMap::new());

    let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#;
    let init_resp = server
        .handle_line(init_line)
        .expect("initialize returns response");
    assert!(init_resp.error.is_none());
    let init_result = init_resp.result.unwrap();
    assert_eq!(init_result["protocolVersion"], PROTOCOL_VERSION);
    assert_eq!(init_result["serverInfo"]["name"], "sweeprs-mcp");
    assert_eq!(init_result["capabilities"]["tools"]["listChanged"], false);

    // Notification must not produce a response.
    let notif_line = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert!(server.handle_line(notif_line).is_none());
    assert!(server.is_initialized());

    let ping_resp = server
        .handle_line(r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#)
        .unwrap();
    assert_eq!(ping_resp.result.unwrap(), json!({}));

    let list_resp = server
        .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .unwrap();
    let tools = list_resp.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .clone();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "system_profile",
            "list_targets",
            "list_rules",
            "scan_cleanup",
            "apply_cleanup",
            "quarantine_list",
            "quarantine_restore",
            "quarantine_prune",
            "disk_analyze",
        ]
    );

    let prof_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"system_profile","arguments":{}}}"#,
        )
        .unwrap();
    assert!(prof_resp.error.is_none());
    let structured = &prof_resp.result.unwrap()["structuredContent"];
    let parsed_profile: TargetProfile = serde_json::from_value(structured.clone()).unwrap();
    assert_eq!(parsed_profile, profile);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn json_rpc_list_rules_and_advisory_scan_surface() {
    let root = temp_workspace("advisory");
    let cache_dir = root.join(".cache").join("sample-tool");
    let adv_dir = root.join(".cache").join("disk-image");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&adv_dir).unwrap();
    fs::write(cache_dir.join("blob.bin"), b"1234").unwrap();
    fs::write(adv_dir.join("ext4.vhdx"), b"123456").unwrap();

    let profile = sample_profile(&root, "linux", BoundaryPosture::DirectHost);
    let normal_rule = sample_rule("common.test.cache", &cache_dir, "linux");
    let mut advisory_rule = sample_rule("common.test.advisory", &adv_dir, "linux");
    advisory_rule.target_kind = TargetKind::MaintenanceAdvisory;
    advisory_rule.advisory_only = true;

    let mut resolved = HashMap::new();
    resolved.insert(normal_rule.id.clone(), vec![cache_dir.clone()]);
    resolved.insert(advisory_rule.id.clone(), vec![adv_dir.clone()]);

    let (mut server, _) =
        build_test_server(&root, profile, vec![normal_rule, advisory_rule], resolved);

    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "list_rules",
            "arguments": {
                "target_ids": ["linux"],
                "categories": ["maintenance_advisory"],
                "include_advisory": true
            }
        }
    });
    let list_resp = server
        .handle_line(&serde_json::to_string(&list_req).unwrap())
        .unwrap();
    assert!(list_resp.error.is_none());
    let list_sc = &list_resp.result.unwrap()["structuredContent"];
    assert_eq!(list_sc["profile_summary"]["target_id"], "linux");
    assert_eq!(list_sc["profile_summary"]["abi"], "gnu");
    assert_eq!(list_sc["rules"].as_array().unwrap().len(), 1);
    assert_eq!(list_sc["rules"][0]["id"], "common.test.advisory");

    let scan_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "scan_cleanup",
            "arguments": { "max_risk_tier": "safe" }
        }
    });
    let scan_resp = server
        .handle_line(&serde_json::to_string(&scan_req).unwrap())
        .unwrap();
    assert!(scan_resp.error.is_none());
    let scan_result = scan_resp.result.unwrap();
    let content_blocks = scan_result["content"].as_array().unwrap();
    assert_eq!(content_blocks.len(), 2);
    assert!(content_blocks[1]["text"]
        .as_str()
        .unwrap()
        .contains("Advisory-only candidates (1 item(s)"));

    let plan: ExecutionPlan =
        serde_json::from_value(scan_result["structuredContent"].clone()).unwrap();
    assert_eq!(plan.candidates.len(), 2);
    assert!(plan
        .candidates
        .iter()
        .any(|c| c.rule_id == "common.test.advisory" && c.advisory_only));

    let apply_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "apply_cleanup",
            "arguments": {
                "plan": &plan,
                "expected_digest": &plan.plan_digest,
                "mode": "quarantine"
            }
        }
    });
    let apply_resp = server
        .handle_line(&serde_json::to_string(&apply_req).unwrap())
        .unwrap();
    let report: ExecutionReport =
        serde_json::from_value(apply_resp.result.unwrap()["structuredContent"].clone()).unwrap();
    assert_eq!(report.blocked_count, 1);
    assert!(adv_dir.join("ext4.vhdx").exists());
    assert!(!cache_dir.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn json_rpc_scan_apply_digest_check_and_quarantine_roundtrip() {
    let root = temp_workspace("scan_apply");
    let cache_dir = root.join(".cache").join("sample-tool");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("blob.bin"), b"0123456789").unwrap();

    let profile = sample_profile(&root, "linux", BoundaryPosture::DirectHost);
    let rule = sample_rule("common.test.cache", &cache_dir, "linux");
    let mut resolved = HashMap::new();
    resolved.insert(rule.id.clone(), vec![cache_dir.clone()]);

    let (mut server, sink) = build_test_server(&root, profile, vec![rule], resolved);

    let scan_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "scan_cleanup",
            "arguments": { "max_risk_tier": "safe" }
        }
    });
    let scan_resp = server
        .handle_line(&serde_json::to_string(&scan_req).unwrap())
        .unwrap();
    assert!(scan_resp.error.is_none());
    let plan: ExecutionPlan =
        serde_json::from_value(scan_resp.result.unwrap()["structuredContent"].clone()).unwrap();
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.total_estimated_bytes, 10);
    assert!(plan.plan_digest.starts_with("sha256:"));

    // Digest mismatch must be rejected with -32602 without mutating disk.
    let bad_apply = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "apply_cleanup",
            "arguments": {
                "plan": &plan,
                "expected_digest": "sha256:0000",
                "mode": "quarantine"
            }
        }
    });
    let bad_resp = server
        .handle_line(&serde_json::to_string(&bad_apply).unwrap())
        .unwrap();
    assert_eq!(bad_resp.error.unwrap().code, INVALID_PARAMS);
    assert!(cache_dir.join("blob.bin").exists());

    // Matching digest quarantines cleanly.
    let good_apply = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "apply_cleanup",
            "arguments": {
                "plan": &plan,
                "expected_digest": &plan.plan_digest,
                "mode": "quarantine"
            }
        }
    });
    let apply_resp = server
        .handle_line(&serde_json::to_string(&good_apply).unwrap())
        .unwrap();
    assert!(apply_resp.error.is_none());
    let report: ExecutionReport =
        serde_json::from_value(apply_resp.result.unwrap()["structuredContent"].clone()).unwrap();
    assert_eq!(report.mode, ExecutionMode::Quarantine);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].status, OutcomeStatus::Quarantined);
    let entry_id = report.outcomes[0].quarantine_entry_id.clone().unwrap();
    assert!(!cache_dir.exists());

    // quarantine_list returns staged entry.
    let qlist_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"quarantine_list","arguments":{}}}"#,
        )
        .unwrap();
    let qlist = &qlist_resp.result.unwrap()["structuredContent"];
    assert_eq!(qlist["entries"].as_array().unwrap().len(), 1);
    assert_eq!(qlist["total_quarantined_bytes"], 10);

    // quarantine_prune with max_age_days=1 preserves fresh entries.
    let prune_keep_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":130,"method":"tools/call","params":{"name":"quarantine_prune","arguments":{"max_age_days":1}}}"#,
        )
        .unwrap();
    assert_eq!(
        prune_keep_resp.result.unwrap()["structuredContent"]["pruned_count"],
        0
    );

    // quarantine_restore brings it back.
    let restore_req = json!({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "tools/call",
        "params": {
            "name": "quarantine_restore",
            "arguments": { "entry_id": entry_id, "overwrite_existing": false }
        }
    });
    let restore_resp = server
        .handle_line(&serde_json::to_string(&restore_req).unwrap())
        .unwrap();
    assert!(restore_resp.error.is_none());
    assert_eq!(
        restore_resp.result.unwrap()["structuredContent"]["status"],
        "restored"
    );
    assert_eq!(fs::read(cache_dir.join("blob.bin")).unwrap(), b"0123456789");

    // Re-quarantine via scan+apply, then prune with max_age_days=0 to purge.
    let scan2 = server
        .handle_line(&serde_json::to_string(&scan_req).unwrap())
        .unwrap();
    let plan2: ExecutionPlan =
        serde_json::from_value(scan2.result.unwrap()["structuredContent"].clone()).unwrap();
    let apply2 = json!({
        "jsonrpc": "2.0",
        "id": 15,
        "method": "tools/call",
        "params": {
            "name": "apply_cleanup",
            "arguments": {
                "plan": &plan2,
                "expected_digest": &plan2.plan_digest,
                "mode": "quarantine"
            }
        }
    });
    server
        .handle_line(&serde_json::to_string(&apply2).unwrap())
        .unwrap();
    let prune_zero_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"quarantine_prune","arguments":{"max_age_days":0}}}"#,
        )
        .unwrap();
    let prune_sc = &prune_zero_resp.result.unwrap()["structuredContent"];
    assert_eq!(prune_sc["pruned_count"], 1);
    assert_eq!(prune_sc["bytes_purged"], 10);
    assert!(!sink.is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stdio_loop_streams_resources_and_prompts() {
    let root = temp_workspace("stdio_loop");
    let profile = sample_profile(&root, "windows_wsl", BoundaryPosture::IsolatedGuest);
    let (mut server, _) = build_test_server(&root, profile, Vec::new(), HashMap::new());
    let _ = NoopSink;

    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"sweeprs://policy/effective"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"prompts/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"wsl-boundary-audit","arguments":{"inspect_host_vhd":true}}}"#,
        "\n",
    );

    let mut out = Vec::new();
    server
        .serve_reader_writer(Cursor::new(input.as_bytes()), &mut out)
        .unwrap();

    let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
    assert_eq!(lines.len(), 4);

    let r1: JsonRpcResponse = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r1.result.unwrap()["resources"].as_array().unwrap().len(), 3);

    let r2: JsonRpcResponse = serde_json::from_str(lines[1]).unwrap();
    let policy_text = r2.result.unwrap()["contents"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(policy_text.contains("\"allow_host_bridge\": false"));

    let r3: JsonRpcResponse = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(r3.result.unwrap()["prompts"].as_array().unwrap().len(), 3);

    let r4: JsonRpcResponse = serde_json::from_str(lines[3]).unwrap();
    let prompt_text = r4.result.unwrap()["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(prompt_text.contains("isolated_guest"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn json_rpc_disk_analyze_returns_usage_and_rejects_symlinks() {
    let root = temp_workspace("disk_analyze");
    let scan_dir = root.join("workspace");
    let sub_big = scan_dir.join("big");
    let sub_small = scan_dir.join("small");
    fs::create_dir_all(&sub_big).unwrap();
    fs::create_dir_all(&sub_small).unwrap();
    fs::write(sub_big.join("large.bin"), vec![1u8; 2048]).unwrap();
    fs::write(sub_small.join("tiny.bin"), vec![2u8; 128]).unwrap();
    fs::write(scan_dir.join(".hidden.bin"), vec![3u8; 4096]).unwrap();

    let quarantine_dir = root.join(".quarantine");
    let engine = build_host_runtime_for_target_with_options(
        TomlRuleProvider::with_embedded_defaults().unwrap(),
        &HostOptions {
            quarantine_dir: Some(quarantine_dir.clone()),
            ..Default::default()
        },
    )
    .unwrap()
    .engine;
    let sink = Arc::new(VecSink::new());
    let mut server = McpServer::with_sink(engine, sink.clone());

    let analyze_req = json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": {
            "name": "disk_analyze",
            "arguments": {
                "root": scan_dir,
                "max_depth": 2,
                "top_n": 10,
                "min_bytes": 100,
                "include_hidden": false
            }
        }
    });
    let resp = server
        .handle_line(&serde_json::to_string(&analyze_req).unwrap())
        .unwrap();
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let sc = &resp.result.unwrap()["structuredContent"];
    assert_eq!(sc["total_bytes"], 2176);
    assert_eq!(sc["total_files"], 2);
    let top = sc["top_entries"].as_array().unwrap();
    assert!(!top.is_empty());
    assert_eq!(top[0]["path"], sub_big.to_string_lossy().as_ref());
    assert_eq!(top[0]["bytes"], 2048);

    assert!(sink.events().iter().any(|ev| matches!(
        ev,
        EngineEvent::DiskAnalysisCompleted {
            total_bytes: 2176,
            ..
        }
    )));

    #[cfg(unix)]
    {
        let link_root = root.join("link_root");
        std::os::unix::fs::symlink(&scan_dir, &link_root).unwrap();
        let link_req = json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "disk_analyze",
                "arguments": { "root": link_root }
            }
        });
        let link_resp = server
            .handle_line(&serde_json::to_string(&link_req).unwrap())
            .unwrap();
        assert_eq!(link_resp.error.unwrap().code, POLICY_VIOLATION);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn from_host_options_loads_policy_file_budget_and_host_bridge() {
    let root = temp_workspace("host_config");
    let qdir = root.join("policy_quarantine");
    let policy_toml = root.join("policy.toml");
    let qdir_escaped = qdir.to_string_lossy().replace('\\', "\\\\");
    let protected_dir = root.join("protected");
    let protected_escaped = protected_dir.to_string_lossy().replace('\\', "\\\\");
    fs::write(
        &policy_toml,
        format!(
            "schema_version = 1\n\
             max_risk_tier = \"moderate\"\n\
             quarantine_dir = \"{qdir_escaped}\"\n\
             quarantine_max_total_bytes = 65536\n\
             extra_protected_prefixes = [\"{protected_escaped}\"]\n",
        ),
    )
    .unwrap();

    let mut server = McpServer::from_host_options(
        None,
        &HostOptions {
            config_or_policy: Some(policy_toml.clone()),
            allow_host_bridge: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        server.engine().quarantine_manager().root_dir(),
        qdir.as_path()
    );
    assert_eq!(
        server.engine().quarantine_manager().max_total_bytes(),
        Some(65536)
    );

    let policy_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"sweeprs://policy/effective"}}"#,
        )
        .unwrap();
    let text = policy_resp.result.unwrap()["contents"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let policy: SafetyPolicy = serde_json::from_str(&text).unwrap();
    assert_eq!(policy.max_risk_tier, RiskTier::Moderate);
    assert!(policy.allow_host_bridge);
    assert!(policy.protected_prefixes.contains(&root.join("protected")));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn json_rpc_list_targets_and_target_switching() {
    let root = temp_workspace("target_switch");
    let sandbox = root.join("sandbox");
    let cache_dir = sandbox.join(".cache").join("sample-tool");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("cached.bin"), vec![b'z'; 320]).unwrap();

    let outside = root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.bin"), vec![b'k'; 128]).unwrap();

    let rules_dir = root.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("scoped.toml"),
        r#"[pack]
id = "mcp-target-switch"
title = "MCP Target Switch Test Pack"
description = "Rule pack for testing MCP target switching."
version = "0.1.0"
schema_version = 1
license = "MIT OR Apache-2.0"
maintainers = ["sweeprs-test"]

[[rules]]
id = "common.mcp.scoped-cache"
title = "Scoped Cache"
description = "Synthetic cache under ${HOME}/.cache/sample-tool"
target_ids = ["linux", "mac_os", "windows_native", "windows_wsl", "android"]
requires_privilege = "user"
sandbox_compatible = true
risk_tier = "safe"
target_kind = "cache"
paths = ["${HOME}/.cache/sample-tool"]
exclude_globs = ["*.lock"]
reversible = true
advisory_only = false
maintainers = ["sweeprs-test"]
verification_notes = "Temporary unit test rule."
"#,
    )
    .unwrap();

    let qdir = root.join("quarantine");
    // The fixture files are brand-new, so drop the global temp age floor
    // to 0 for this test: with the default floor (24) the age filter would
    // legitimately exclude every fresh fixture file (P0-3 wiring).
    let config_toml = root.join("config.toml");
    fs::write(&config_toml, "[general]\nmin_age_hours_temp = 0\n").unwrap();
    let mut server = McpServer::from_host_options(
        Some(&rules_dir),
        &HostOptions {
            quarantine_dir: Some(qdir.clone()),
            config_or_policy: Some(config_toml.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. list_targets returns at least the "host" entry.
    let list_resp = server
        .handle_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_targets","arguments":{}}}"#,
        )
        .unwrap();
    assert!(
        list_resp.error.is_none(),
        "unexpected error: {:?}",
        list_resp.error
    );
    let targets: Vec<VirtualTarget> =
        serde_json::from_value(list_resp.result.unwrap()["structuredContent"]["targets"].clone())
            .unwrap();
    assert!(targets.iter().any(|t| t.id == "host" && t.available));

    // 2. system_profile with path:<sandbox>, docker:<name>, and wsl:<distro>.
    let path_spec = format!("path:{}", sandbox.display());
    let path_prof_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "system_profile",
            "arguments": { "target": path_spec }
        }
    });
    let path_prof_resp = server
        .handle_line(&serde_json::to_string(&path_prof_req).unwrap())
        .unwrap();
    assert!(path_prof_resp.error.is_none());
    let path_prof: TargetProfile =
        serde_json::from_value(path_prof_resp.result.unwrap()["structuredContent"].clone())
            .unwrap();
    assert_eq!(path_prof.boundary, BoundaryPosture::ScopedSandbox);
    assert_eq!(path_prof.home_dir, sandbox);
    assert_eq!(path_prof.confined_roots, vec![sandbox.clone()]);

    let docker_prof_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "system_profile",
            "arguments": { "target": "docker:web-app" }
        }
    });
    let docker_prof_resp = server
        .handle_line(&serde_json::to_string(&docker_prof_req).unwrap())
        .unwrap();
    assert!(docker_prof_resp.error.is_none());
    let docker_prof: TargetProfile =
        serde_json::from_value(docker_prof_resp.result.unwrap()["structuredContent"].clone())
            .unwrap();
    assert_eq!(docker_prof.boundary, BoundaryPosture::Container);
    assert_eq!(
        docker_prof
            .attributes
            .get("virtual_target")
            .map(String::as_str),
        Some("docker:web-app")
    );

    let wsl_prof_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "system_profile",
            "arguments": { "target": "wsl:Ubuntu-24.04" }
        }
    });
    let wsl_prof_resp = server
        .handle_line(&serde_json::to_string(&wsl_prof_req).unwrap())
        .unwrap();
    assert!(wsl_prof_resp.error.is_none());
    let wsl_prof: TargetProfile =
        serde_json::from_value(wsl_prof_resp.result.unwrap()["structuredContent"].clone()).unwrap();
    assert_eq!(wsl_prof.boundary, BoundaryPosture::IsolatedGuest);
    assert_eq!(
        wsl_prof
            .attributes
            .get("wsl_distro_name")
            .map(String::as_str),
        Some("Ubuntu-24.04")
    );

    // 3. scan_cleanup with target="path:<sandbox>" resolves inside sandbox only.
    let scan_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "scan_cleanup",
            "arguments": {
                "target": path_spec,
                "max_risk_tier": "safe"
            }
        }
    });
    let scan_resp = server
        .handle_line(&serde_json::to_string(&scan_req).unwrap())
        .unwrap();
    assert!(
        scan_resp.error.is_none(),
        "scan failed: {:?}",
        scan_resp.error
    );
    let plan: ExecutionPlan =
        serde_json::from_value(scan_resp.result.unwrap()["structuredContent"].clone()).unwrap();
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.total_estimated_bytes, 320);
    assert_eq!(plan.candidates[0].path, cache_dir);

    // 4. disk_analyze with target="path:<sandbox>" defaults root to sandbox and blocks outside root.
    let analyze_ok_req = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "disk_analyze",
            "arguments": {
                "target": path_spec,
                "include_hidden": true
            }
        }
    });
    let analyze_ok_resp = server
        .handle_line(&serde_json::to_string(&analyze_ok_req).unwrap())
        .unwrap();
    assert!(analyze_ok_resp.error.is_none());
    let analyze_sc = &analyze_ok_resp.result.unwrap()["structuredContent"];
    assert_eq!(analyze_sc["total_bytes"], 320);

    let analyze_escape_req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "disk_analyze",
            "arguments": {
                "target": path_spec,
                "root": outside
            }
        }
    });
    let analyze_escape_resp = server
        .handle_line(&serde_json::to_string(&analyze_escape_req).unwrap())
        .unwrap();
    assert_eq!(analyze_escape_resp.error.unwrap().code, POLICY_VIOLATION);

    // 5. Invalid target specs are cleanly rejected with INVALID_PARAMS.
    let bad_target_req = json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "system_profile",
            "arguments": { "target": "bogus:nope" }
        }
    });
    let bad_resp = server
        .handle_line(&serde_json::to_string(&bad_target_req).unwrap())
        .unwrap();
    assert_eq!(bad_resp.error.unwrap().code, INVALID_PARAMS);

    let _ = fs::remove_dir_all(&root);
}
