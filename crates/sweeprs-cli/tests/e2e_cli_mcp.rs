//! End-to-end tests spawning the compiled `sweeprs` binary in isolated
//! temporary directories via `--rules-dir` and `--quarantine-dir`.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};

static WORKSPACE_COUNTER: AtomicU64 = AtomicU64::new(1);

const BIN_PATH: &str = env!("CARGO_BIN_EXE_sweeprs");

struct IsolatedWorkspace {
    root: PathBuf,
    home_dir: PathBuf,
    tmp_dir: PathBuf,
    rules_dir: PathBuf,
    quarantine_dir: PathBuf,
    plan_file: PathBuf,
    old_cache_file: PathBuf,
    lock_file: PathBuf,
    fresh_file: PathBuf,
    old_log_file: PathBuf,
}

impl IsolatedWorkspace {
    fn new(label: &str) -> Self {
        let id = WORKSPACE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let raw_root =
            std::env::temp_dir().join(format!("sweeprs-e2e-{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(&raw_root).unwrap();
        let canonical = fs::canonicalize(&raw_root).unwrap_or(raw_root);
        let root = canonical
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .map(PathBuf::from)
            .unwrap_or(canonical);

        let home_dir = root.join("home");
        let cache_root = home_dir.join(".cache");
        let app_cache = cache_root.join("e2e-app");
        let log_cache = cache_root.join("e2e-logs");
        let tmp_dir = root.join("tmp");
        let rules_dir = root.join("rules");
        let quarantine_dir = root.join("quarantine");
        let plan_file = root.join("plans").join("scan-plan.json");

        fs::create_dir_all(&app_cache).unwrap();
        fs::create_dir_all(&log_cache).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&quarantine_dir).unwrap();

        let pack_toml = r#"[pack]
id = "e2e-test-pack"
title = "E2E Test Rule Pack"
description = "Isolated synthetic rule pack for spawned binary CLI and MCP E2E tests."
version = "0.1.0"
schema_version = 1
license = "MIT OR Apache-2.0"
maintainers = ["sweeprs-test"]

[[rules]]
id = "common.e2e.cache"
title = "E2E Synthetic App Cache"
description = "Aged synthetic app cache files with lock and recency exclusions."
target_ids = ["linux", "windows_native", "windows_wsl", "mac_os", "android"]
requires_privilege = "user"
sandbox_compatible = true
risk_tier = "safe"
target_kind = "cache"
paths = ["${HOME}/.cache/e2e-app"]
exclude_globs = ["*.lock", "*.keep"]
min_age_hours = 24
reversible = true
advisory_only = false
maintainers = ["sweeprs-test"]
verification_notes = "Isolated temporary directory created by e2e_cli_mcp integration test."

[[rules]]
id = "common.e2e.logs"
title = "E2E Synthetic App Logs"
description = "Aged synthetic log files under isolated test home directory."
target_ids = ["linux", "windows_native", "windows_wsl", "mac_os", "android"]
requires_privilege = "user"
sandbox_compatible = true
risk_tier = "safe"
target_kind = "log"
paths = ["${HOME}/.cache/e2e-logs"]
exclude_globs = ["*.lock"]
min_age_hours = 24
reversible = true
advisory_only = false
maintainers = ["sweeprs-test"]
verification_notes = "Isolated temporary directory created by e2e_cli_mcp integration test."
"#;
        fs::write(rules_dir.join("e2e-pack.toml"), pack_toml).unwrap();

        let two_days_ago = SystemTime::now()
            .checked_sub(Duration::from_secs(48 * 3600))
            .unwrap();

        let old_cache_file = app_cache.join("old_cache.bin");
        write_with_mtime(&old_cache_file, &[b'A'; 128], Some(two_days_ago));

        let lock_file = app_cache.join("active.lock");
        write_with_mtime(&lock_file, &[b'L'; 32], Some(two_days_ago));

        let fresh_file = app_cache.join("fresh.bin");
        write_with_mtime(&fresh_file, &[b'F'; 64], None);

        let old_log_file = log_cache.join("old.log");
        write_with_mtime(&old_log_file, &[b'G'; 96], Some(two_days_ago));

        Self {
            root,
            home_dir,
            tmp_dir,
            rules_dir,
            quarantine_dir,
            plan_file,
            old_cache_file,
            lock_file,
            fresh_file,
            old_log_file,
        }
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new(BIN_PATH);
        cmd.env("HOME", &self.home_dir)
            .env("USERPROFILE", &self.home_dir)
            .env("APPDATA", self.home_dir.join("AppData").join("Roaming"))
            .env("LOCALAPPDATA", self.home_dir.join(".cache"))
            .env("XDG_CACHE_HOME", self.home_dir.join(".cache"))
            .env("XDG_CONFIG_HOME", self.home_dir.join(".config"))
            .env("XDG_DATA_HOME", self.home_dir.join(".local/share"))
            .env("TMPDIR", &self.tmp_dir)
            .env("TEMP", &self.tmp_dir)
            .env("TMP", &self.tmp_dir)
            .current_dir(&self.root);
        cmd
    }

    fn run_cli(&self, args: &[&str]) -> Output {
        let output = self.base_command().args(args).output().unwrap();
        assert!(
            output.status.success(),
            "command `sweeprs {}` failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn run_cli_json(&self, args: &[&str]) -> Value {
        let output = self.run_cli(args);
        serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
            panic!(
                "invalid JSON from `sweeprs {}`: {err}\nstdout:\n{}\nstderr:\n{}",
                args.join(" "),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }
}

impl Drop for IsolatedWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_with_mtime(path: &Path, bytes: &[u8], mtime: Option<SystemTime>) {
    let mut file = File::create(path).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    if let Some(ts) = mtime {
        file.set_modified(ts).unwrap();
    }
}

fn send_json_line(stdin: &mut impl Write, payload: &Value) {
    let serialized = serde_json::to_string(payload).unwrap();
    writeln!(stdin, "{serialized}").unwrap();
    stdin.flush().unwrap();
}

fn read_json_line(reader: &mut impl BufRead) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(
        n > 0,
        "unexpected EOF while waiting for MCP JSON-RPC response"
    );
    serde_json::from_str(line.trim()).unwrap_or_else(|err| {
        panic!("invalid JSON-RPC response line `{line}`: {err}");
    })
}

#[test]
fn cli_end_to_end_scan_apply_quarantine_restore_and_prune() {
    let ws = IsolatedWorkspace::new("cli");
    let rules_dir = ws.rules_dir.to_str().unwrap();
    let quarantine_dir = ws.quarantine_dir.to_str().unwrap();
    let plan_file = ws.plan_file.to_str().unwrap();

    // 1. profile --output json
    let profile = ws.run_cli_json(&["profile", "--output", "json"]);
    assert!(profile["target_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(
        PathBuf::from(profile["home_dir"].as_str().unwrap()),
        ws.home_dir
    );

    // 2. rules validate --output json (embedded defaults + custom rules pack)
    let embedded_validation = ws.run_cli_json(&["rules", "validate", "--output", "json"]);
    assert_eq!(embedded_validation["valid"], true);
    assert_eq!(embedded_validation["error_count"], 0);

    let custom_validation =
        ws.run_cli_json(&["rules", "validate", "--path", rules_dir, "--output", "json"]);
    assert_eq!(custom_validation["valid"], true);
    assert_eq!(custom_validation["pack_count"], 1);
    assert_eq!(custom_validation["error_count"], 0);

    // 2b. analyze --policy-file (default include_hidden=false skips .cache; --include-hidden sees 320 bytes)
    let policy_file_path = ws.root.join("cli-policy.json");
    fs::write(
        &policy_file_path,
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "max_risk_tier": "safe",
            "quarantine_max_total_bytes": 1024
        }))
        .unwrap(),
    )
    .unwrap();
    let policy_file_arg = policy_file_path.to_str().unwrap();
    let home_arg = ws.home_dir.to_str().unwrap();

    let analyze_no_hidden = ws.run_cli_json(&[
        "analyze",
        home_arg,
        "--policy-file",
        policy_file_arg,
        "--output",
        "json",
    ]);
    assert_eq!(analyze_no_hidden["total_bytes"], 0);
    assert_eq!(analyze_no_hidden["total_files"], 0);

    let analyze_report = ws.run_cli_json(&[
        "analyze",
        home_arg,
        "--max-depth",
        "4",
        "--top",
        "10",
        "--min-mb",
        "0",
        "--include-hidden",
        "--policy-file",
        policy_file_arg,
        "--output",
        "json",
    ]);
    assert_eq!(analyze_report["schema_version"], 1);
    assert_eq!(analyze_report["total_bytes"], 320);
    assert_eq!(analyze_report["total_files"], 4);
    let top_entries = analyze_report["top_entries"].as_array().unwrap();
    assert!(!top_entries.is_empty());
    assert_eq!(top_entries[0]["bytes"], 320);

    // 3. scan --rules-dir ... --quarantine-dir ... --out-plan ... --policy-file ...
    let scan_plan = ws.run_cli_json(&[
        "scan",
        "--rules-dir",
        rules_dir,
        "--quarantine-dir",
        quarantine_dir,
        "--policy-file",
        policy_file_arg,
        "--out-plan",
        plan_file,
        "--output",
        "json",
    ]);
    assert!(ws.plan_file.exists());
    let digest = scan_plan["plan_digest"].as_str().unwrap();
    assert!(digest.starts_with("sha256:"));
    assert_eq!(scan_plan["total_estimated_bytes"], 224);
    assert_eq!(scan_plan["candidates"].as_array().unwrap().len(), 2);

    // 4. apply --plan-file ... --digest ... --mode quarantine
    let report = ws.run_cli_json(&[
        "apply",
        "--plan-file",
        plan_file,
        "--digest",
        digest,
        "--mode",
        "quarantine",
        "--rules-dir",
        rules_dir,
        "--quarantine-dir",
        quarantine_dir,
        "--output",
        "json",
    ]);
    assert_eq!(report["mode"], "quarantine");
    assert_eq!(report["total_reclaimed_bytes"], 224);
    assert_eq!(report["blocked_count"], 0);
    assert_eq!(report["failed_count"], 0);

    // Aged/matching files moved to quarantine; excluded (*.lock) & fresh files untouched!
    assert!(!ws.old_cache_file.exists());
    assert!(!ws.old_log_file.exists());
    assert_eq!(fs::read(&ws.lock_file).unwrap(), vec![b'L'; 32]);
    assert_eq!(fs::read(&ws.fresh_file).unwrap(), vec![b'F'; 64]);

    // 5. quarantine list
    let q_list = ws.run_cli_json(&[
        "quarantine",
        "list",
        "--quarantine-dir",
        quarantine_dir,
        "--output",
        "json",
    ]);
    let entries = q_list["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(q_list["total_quarantined_bytes"], 224);

    let cache_entry_id = entries
        .iter()
        .find(|e| e["rule_id"] == "common.e2e.cache")
        .unwrap()["entry_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 6. quarantine restore <id>
    let restored = ws.run_cli_json(&[
        "quarantine",
        "restore",
        &cache_entry_id,
        "--quarantine-dir",
        quarantine_dir,
        "--output",
        "json",
    ]);
    assert_eq!(restored["status"], "restored");
    assert_eq!(restored["entry_id"], cache_entry_id);
    assert_eq!(fs::read(&ws.old_cache_file).unwrap(), vec![b'A'; 128]);
    assert_eq!(fs::read(&ws.lock_file).unwrap(), vec![b'L'; 32]);
    assert_eq!(fs::read(&ws.fresh_file).unwrap(), vec![b'F'; 64]);

    // 7. quarantine prune --max-age-days 0 (purges remaining log entry)
    let pruned = ws.run_cli_json(&[
        "quarantine",
        "prune",
        "--max-age-days",
        "0",
        "--quarantine-dir",
        quarantine_dir,
        "--output",
        "json",
    ]);
    assert_eq!(pruned["status"], "pruned");
    assert_eq!(pruned["pruned_count"], 1);
    assert_eq!(pruned["bytes_purged"], 96);

    let q_list_after = ws.run_cli_json(&[
        "quarantine",
        "list",
        "--quarantine-dir",
        quarantine_dir,
        "--output",
        "json",
    ]);
    assert!(q_list_after["entries"].as_array().unwrap().is_empty());
    assert_eq!(q_list_after["total_quarantined_bytes"], 0);
}

#[test]
fn mcp_stdio_end_to_end_protocol_safety_and_quarantine_lifecycle() {
    let ws = IsolatedWorkspace::new("mcp");
    let rules_dir = ws.rules_dir.to_str().unwrap();
    let quarantine_dir = ws.quarantine_dir.to_str().unwrap();

    let mut child = ws
        .base_command()
        .args([
            "mcp",
            "serve",
            "--rules-dir",
            rules_dir,
            "--quarantine-dir",
            quarantine_dir,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // 1. initialize
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "0.1.0" }
            }
        }),
    );
    let init_resp = read_json_line(&mut reader);
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "sweeprs-mcp");

    // 2. notifications/initialized (must emit NO response line)
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    );

    // 3. tools/list
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let tools_resp = read_json_line(&mut reader);
    assert_eq!(tools_resp["id"], 2);
    let tool_names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in [
        "system_profile",
        "list_targets",
        "list_rules",
        "scan_cleanup",
        "apply_cleanup",
        "quarantine_list",
        "quarantine_restore",
        "quarantine_prune",
        "disk_analyze",
    ] {
        assert!(
            tool_names.contains(&expected),
            "missing MCP tool {expected}"
        );
    }

    // 4. tools/call system_profile
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "system_profile",
                "arguments": {}
            }
        }),
    );
    let profile_resp = read_json_line(&mut reader);
    assert_eq!(profile_resp["id"], 3);
    assert_eq!(
        PathBuf::from(
            profile_resp["result"]["structuredContent"]["home_dir"]
                .as_str()
                .unwrap()
        ),
        ws.home_dir
    );

    // 4b. tools/call disk_analyze
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "disk_analyze",
                "arguments": {
                    "root": ws.home_dir,
                    "max_depth": 4,
                    "top_n": 10,
                    "min_bytes": 0,
                    "include_hidden": true
                }
            }
        }),
    );
    let analyze_resp = read_json_line(&mut reader);
    assert_eq!(analyze_resp["id"], 31);
    assert!(analyze_resp["error"].is_null());
    let analyze_sc = &analyze_resp["result"]["structuredContent"];
    assert_eq!(analyze_sc["schema_version"], 1);
    assert_eq!(analyze_sc["total_bytes"], 320);
    assert_eq!(analyze_sc["total_files"], 4);
    assert!(!analyze_sc["top_entries"].as_array().unwrap().is_empty());

    // 5. tools/call scan_cleanup
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "scan_cleanup",
                "arguments": {
                    "max_risk_tier": "safe"
                }
            }
        }),
    );
    let scan_resp = read_json_line(&mut reader);
    assert_eq!(scan_resp["id"], 4);
    let plan = scan_resp["result"]["structuredContent"].clone();
    let digest = plan["plan_digest"].as_str().unwrap().to_string();
    assert!(digest.starts_with("sha256:"));
    assert_eq!(plan["total_estimated_bytes"], 224);

    // 6. tampered-digest apply_cleanup rejection
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "apply_cleanup",
                "arguments": {
                    "plan": plan,
                    "expected_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "mode": "quarantine"
                }
            }
        }),
    );
    let bad_apply_resp = read_json_line(&mut reader);
    assert_eq!(bad_apply_resp["id"], 5);
    assert_eq!(bad_apply_resp["error"]["code"], -32602);
    assert!(ws.old_cache_file.exists());
    assert!(ws.old_log_file.exists());

    // 7. valid-digest apply_cleanup in quarantine mode
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "apply_cleanup",
                "arguments": {
                    "plan": plan,
                    "expected_digest": digest,
                    "mode": "quarantine"
                }
            }
        }),
    );
    let apply_resp = read_json_line(&mut reader);
    assert_eq!(apply_resp["id"], 6);
    let report = &apply_resp["result"]["structuredContent"];
    assert_eq!(report["mode"], "quarantine");
    assert_eq!(report["total_reclaimed_bytes"], 224);
    assert_eq!(report["blocked_count"], 0);
    assert_eq!(report["failed_count"], 0);

    assert!(!ws.old_cache_file.exists());
    assert!(!ws.old_log_file.exists());
    assert_eq!(fs::read(&ws.lock_file).unwrap(), vec![b'L'; 32]);
    assert_eq!(fs::read(&ws.fresh_file).unwrap(), vec![b'F'; 64]);

    // 8. quarantine_list
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "quarantine_list",
                "arguments": {}
            }
        }),
    );
    let qlist_resp = read_json_line(&mut reader);
    assert_eq!(qlist_resp["id"], 7);
    let qlist = &qlist_resp["result"]["structuredContent"];
    assert_eq!(qlist["total_quarantined_bytes"], 224);
    let entries = qlist["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);

    let cache_entry_id = entries
        .iter()
        .find(|e| e["rule_id"] == "common.e2e.cache")
        .unwrap()["entry_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 9. quarantine_restore
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "quarantine_restore",
                "arguments": {
                    "entry_id": cache_entry_id
                }
            }
        }),
    );
    let restore_resp = read_json_line(&mut reader);
    assert_eq!(restore_resp["id"], 8);
    assert_eq!(
        restore_resp["result"]["structuredContent"]["status"],
        "restored"
    );
    assert_eq!(fs::read(&ws.old_cache_file).unwrap(), vec![b'A'; 128]);

    // 10. quarantine_prune (max_age_days = 0 purges remaining log entry)
    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "quarantine_prune",
                "arguments": {
                    "max_age_days": 0
                }
            }
        }),
    );
    let prune_resp = read_json_line(&mut reader);
    assert_eq!(prune_resp["id"], 9);
    let pruned = &prune_resp["result"]["structuredContent"];
    assert_eq!(pruned["pruned_count"], 1);
    assert_eq!(pruned["bytes_purged"], 96);

    // Close stdin and verify clean server shutdown.
    drop(stdin);
    drop(reader);
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp serve exited with {status:?}");
}

#[test]
fn cli_and_mcp_enforce_discovered_policy_budget_and_allow_host_bridge() {
    let ws = IsolatedWorkspace::new("policy-discovery");
    let rules_dir = ws.rules_dir.to_str().unwrap();
    let quarantine_dir = ws.quarantine_dir.to_str().unwrap();
    let plan_file = ws.plan_file.to_str().unwrap();

    // Place a system/user policy file in XDG_CONFIG_HOME/sweeprs/policy.toml (Unix)
    // and APPDATA/sweeprs/policy.toml (Windows) with a tight quarantine budget
    // (100 bytes < 128-byte old_cache.bin) and extra protected prefix.
    let protected_logs = ws.home_dir.join(".cache").join("e2e-logs");
    let escaped_logs = protected_logs.to_string_lossy().replace('\\', "\\\\");
    let policy_toml = format!(
        "schema_version = 1\n\
         quarantine_max_total_bytes = 100\n\
         extra_protected_prefixes = [\"{escaped_logs}\"]\n"
    );
    for cfg_dir in [
        ws.home_dir.join(".config").join("sweeprs"),
        ws.home_dir.join("AppData").join("Roaming").join("sweeprs"),
    ] {
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(cfg_dir.join("policy.toml"), &policy_toml).unwrap();
    }

    // Scan without --policy-file discovers XDG_CONFIG_HOME/sweeprs/policy.toml and excludes e2e-logs.
    let plan = ws.run_cli_json(&[
        "scan",
        "--rules-dir",
        rules_dir,
        "--quarantine-dir",
        quarantine_dir,
        "--out-plan",
        plan_file,
        "--output",
        "json",
    ]);
    let digest = plan["plan_digest"].as_str().unwrap();
    let candidates = plan["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["rule_id"], "common.e2e.cache");

    // Apply hits the 100-byte quarantine budget configured in discovered policy.toml.
    let report = ws.run_cli_json(&[
        "apply",
        "--plan-file",
        plan_file,
        "--digest",
        digest,
        "--mode",
        "quarantine",
        "--rules-dir",
        rules_dir,
        "--quarantine-dir",
        quarantine_dir,
        "--output",
        "json",
    ]);
    assert_eq!(report["failed_count"], 1);
    assert_eq!(report["total_reclaimed_bytes"], 0);
    assert!(ws.old_cache_file.exists());

    // Verify `mcp serve --policy-file ... --allow-host-bridge` reflects flags in effective policy.
    let explicit_policy = ws.root.join("explicit-policy.json");
    fs::write(
        &explicit_policy,
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "max_risk_tier": "moderate"
        }))
        .unwrap(),
    )
    .unwrap();

    let mut child = ws
        .base_command()
        .args([
            "mcp",
            "serve",
            "--rules-dir",
            rules_dir,
            "--quarantine-dir",
            quarantine_dir,
            "--policy-file",
            explicit_policy.to_str().unwrap(),
            "--allow-host-bridge",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    send_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": { "uri": "sweeprs://policy/effective" }
        }),
    );
    let policy_resp = read_json_line(&mut reader);
    let policy_text = policy_resp["result"]["contents"][0]["text"]
        .as_str()
        .unwrap();
    let effective_policy: Value = serde_json::from_str(policy_text).unwrap();
    assert_eq!(effective_policy["max_risk_tier"], "moderate");
    assert_eq!(effective_policy["allow_host_bridge"], true);

    drop(stdin);
    drop(reader);
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp serve exited with {status:?}");
}

#[test]
fn cli_targets_list_and_target_path_scan_work_end_to_end() {
    let ws = IsolatedWorkspace::new("targets-e2e");
    let rules_dir = ws.rules_dir.to_str().unwrap();
    let quarantine_dir = ws.quarantine_dir.to_str().unwrap();

    // 1. sweeprs targets list --output json
    let targets = ws.run_cli_json(&["targets", "list", "--output", "json"]);
    let target_arr = targets.as_array().unwrap();
    assert!(
        target_arr
            .iter()
            .any(|t| t["id"] == "host" && t["available"] == true),
        "expected 'host' target in {targets}"
    );

    // 2. Create a separate scoped directory target outside ws.home_dir and scan it via --target path:<dir>.
    let scoped_root = ws.root.join("scoped-target");
    let scoped_cache = scoped_root.join(".cache").join("e2e-app");
    fs::create_dir_all(&scoped_cache).unwrap();
    let two_days_ago = SystemTime::now()
        .checked_sub(Duration::from_secs(48 * 3600))
        .unwrap();
    let scoped_old_file = scoped_cache.join("scoped_old.bin");
    write_with_mtime(&scoped_old_file, &[b'S'; 512], Some(two_days_ago));

    let target_spec = format!("path:{}", scoped_root.display());

    // Profile for --target path:<scoped_root>
    let scoped_profile =
        ws.run_cli_json(&["--target", &target_spec, "profile", "--output", "json"]);
    assert_eq!(scoped_profile["boundary"], "scoped_sandbox");
    assert_eq!(
        PathBuf::from(scoped_profile["home_dir"].as_str().unwrap()),
        scoped_root
    );

    // Scan for --target path:<scoped_root> finds ONLY the scoped target's cache (512 bytes), not ws.home_dir!
    let plan = ws.run_cli_json(&[
        "--target",
        &target_spec,
        "scan",
        "--rules-dir",
        rules_dir,
        "--quarantine-dir",
        quarantine_dir,
        "--out-plan",
        ws.plan_file.to_str().unwrap(),
        "--output",
        "json",
    ]);
    assert_eq!(plan["total_estimated_bytes"], 512);
    let candidates = plan["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        PathBuf::from(candidates[0]["path"].as_str().unwrap()),
        scoped_cache
    );

    // Apply for --target path:<scoped_root> quarantines the scoped target's file cleanly.
    let digest = plan["plan_digest"].as_str().unwrap();
    let report = ws.run_cli_json(&[
        "--target",
        &target_spec,
        "apply",
        "--plan-file",
        ws.plan_file.to_str().unwrap(),
        "--digest",
        digest,
        "--mode",
        "quarantine",
        "--rules-dir",
        rules_dir,
        "--quarantine-dir",
        quarantine_dir,
        "--output",
        "json",
    ]);
    assert_eq!(report["total_reclaimed_bytes"], 512);
    assert!(!scoped_old_file.exists());
    // Original ws.home_dir cache file must remain untouched!
    assert!(ws.old_cache_file.exists());
}
