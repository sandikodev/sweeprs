//! Synchronous stdio JSON-RPC 2.0 MCP server implementation for `sweeprs`.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;
use serde_json::{json, Value};
use sweeprs_core::{
    compute_plan_digest, AnalyzeReport, AnalyzeRequest, ApplyRequest, BoundaryPosture,
    CleanerEngine, CleanupCandidate, CoreError, DefaultCleanerEngine, EngineEvent, EventSink,
    ExecutionPlan, PlatformAdapter, PolicyOverride, PrivilegeLevel, QuarantineEntry,
    QuarantineManager, RuleDefinition, RuleProvider, SafetyPolicy, ScanRequest, TargetProfile,
    CURRENT_SCHEMA_VERSION,
};
use sweeprs_platform::{
    default_system_policy_paths, discover_live_targets, HostPlatformAdapter, PlatformDetector,
    PlatformError, VirtualTarget,
};
use sweeprs_rules::{RulesError, TomlRuleProvider};
use thiserror::Error;

use crate::protocol::{
    prompt_descriptors, resource_descriptors, tool_descriptors, ApplyCleanupArgs, CallToolParams,
    CallToolResult, DiskAnalyzeArgs, GetPromptParams, GetPromptResult, InitializeResult,
    JsonRpcRequest, JsonRpcResponse, ListRulesArgs, ListTargetsArgs, PromptContent, PromptMessage,
    PromptsCapability, QuarantineListArgs, QuarantinePruneArgs, QuarantineRestoreArgs,
    ReadResourceParams, ReadResourceResult, ResourceContent, ResourcesCapability, ScanCleanupArgs,
    ServerCapabilities, ServerInfo, SystemProfileArgs, ToolContent, ToolsCapability,
    INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR,
    POLICY_VIOLATION, PROTOCOL_VERSION, QUARANTINE_CONFLICT,
};

/// Errors produced while configuring or running the MCP stdio loop.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML deserialization error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("core engine error: {0}")]
    Core(#[from] CoreError),

    #[error("rule provider error: {0}")]
    Rules(#[from] RulesError),

    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),

    #[error("invalid policy file '{path}': {reason}")]
    PolicyFile { path: PathBuf, reason: String },
}

/// Event sink writing structured [`EngineEvent`] diagnostics exclusively to `stderr`
/// so `stdout` remains strictly valid JSON-RPC 2.0.
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrEventSink;

impl EventSink for StderrEventSink {
    fn emit(&self, event: EngineEvent) {
        if let Ok(line) = serde_json::to_string(&event) {
            let mut err = io::stderr().lock();
            let _ = writeln!(err, "[sweeprs-mcp] {line}");
        }
    }
}

/// Resolves the default user-scoped quarantine directory for `profile`.
pub fn default_quarantine_dir(profile: &TargetProfile) -> PathBuf {
    if profile.target_id == "windows_native" {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            if !local_app_data.trim().is_empty() {
                return PathBuf::from(local_app_data)
                    .join("sweeprs")
                    .join("quarantine");
            }
        }
        return profile.cache_dir.join("sweeprs").join("quarantine");
    }

    if let Ok(xdg_data_home) = std::env::var("XDG_DATA_HOME") {
        if !xdg_data_home.trim().is_empty() {
            return PathBuf::from(xdg_data_home)
                .join("sweeprs")
                .join("quarantine");
        }
    }

    profile
        .home_dir
        .join(".local")
        .join("share")
        .join("sweeprs")
        .join("quarantine")
}

#[derive(Debug)]
struct RpcFailure {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcFailure {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(INTERNAL_ERROR, message)
    }
}

fn map_core_error(err: CoreError) -> RpcFailure {
    match err {
        CoreError::DigestMismatch { .. }
        | CoreError::InvalidArgument(_)
        | CoreError::Serialization(_)
        | CoreError::QuarantineEntryNotFound(_) => RpcFailure::invalid_params(err.to_string()),
        CoreError::PolicyViolation(_)
        | CoreError::UnsafePath { .. }
        | CoreError::ProfileMismatch(_) => RpcFailure::new(POLICY_VIOLATION, err.to_string()),
        CoreError::QuarantineConflict(_) => RpcFailure::new(QUARANTINE_CONFLICT, err.to_string()),
        other => RpcFailure::internal(other.to_string()),
    }
}

fn map_platform_error(err: PlatformError) -> RpcFailure {
    match err {
        PlatformError::InvalidPath(_) | PlatformError::Unsupported(_) => {
            RpcFailure::invalid_params(err.to_string())
        }
        PlatformError::BoundaryViolation(_) | PlatformError::SymlinkOrReparsePoint(_) => {
            RpcFailure::new(POLICY_VIOLATION, err.to_string())
        }
        PlatformError::Io(io_err) => RpcFailure::internal(io_err.to_string()),
    }
}

fn map_mcp_error(err: McpError) -> RpcFailure {
    match err {
        McpError::Platform(p) => map_platform_error(p),
        McpError::Core(c) => map_core_error(c),
        other => RpcFailure::internal(other.to_string()),
    }
}

/// Loads a [`PolicyOverride`] from a JSON or TOML file.
pub fn load_policy_override(path: &Path) -> Result<PolicyOverride, McpError> {
    let raw = fs::read_to_string(path).map_err(|err| McpError::PolicyFile {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    let parsed: PolicyOverride = match ext.as_deref() {
        Some("toml") => toml::from_str(&raw).map_err(|err| McpError::PolicyFile {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })?,
        Some("json") => serde_json::from_str(&raw).map_err(|err| McpError::PolicyFile {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })?,
        _ => {
            if raw.trim_start().starts_with('{') {
                serde_json::from_str(&raw).map_err(|err| McpError::PolicyFile {
                    path: path.to_path_buf(),
                    reason: err.to_string(),
                })?
            } else {
                toml::from_str(&raw).map_err(|err| McpError::PolicyFile {
                    path: path.to_path_buf(),
                    reason: err.to_string(),
                })?
            }
        }
    };

    if parsed.schema_version == 0 || parsed.schema_version > CURRENT_SCHEMA_VERSION {
        return Err(McpError::PolicyFile {
            path: path.to_path_buf(),
            reason: format!(
                "unsupported schema_version {} (supported: 1..={CURRENT_SCHEMA_VERSION})",
                parsed.schema_version
            ),
        });
    }

    Ok(parsed)
}

/// Loads `explicit_policy_file` if provided, otherwise checks
/// [`default_system_policy_paths`] for the first existing policy file.
pub fn discover_policy_override(
    profile: &TargetProfile,
    explicit_policy_file: Option<&Path>,
) -> Result<Option<PolicyOverride>, McpError> {
    if let Some(path) = explicit_policy_file {
        return load_policy_override(path).map(Some);
    }

    for candidate in default_system_policy_paths(profile) {
        if fs::metadata(&candidate).is_ok_and(|meta| meta.is_file()) {
            return load_policy_override(&candidate).map(Some);
        }
    }

    Ok(None)
}

/// Builds a [`DefaultCleanerEngine`] wired to [`HostPlatformAdapter`], [`TomlRuleProvider`],
/// [`QuarantineManager`], and optional policy/host-bridge overrides for the live `"host"` target.
pub fn build_host_engine(
    rules_dir: Option<&Path>,
    quarantine_dir: Option<&Path>,
    policy_file: Option<&Path>,
    allow_host_bridge: bool,
) -> Result<DefaultCleanerEngine<HostPlatformAdapter, TomlRuleProvider>, McpError> {
    build_host_engine_for_target(
        rules_dir,
        quarantine_dir,
        policy_file,
        allow_host_bridge,
        "host",
    )
}

/// Builds a [`DefaultCleanerEngine`] wired to [`HostPlatformAdapter::for_target_spec`],
/// [`TomlRuleProvider`], [`QuarantineManager`], and optional policy/host-bridge overrides.
pub fn build_host_engine_for_target(
    rules_dir: Option<&Path>,
    quarantine_dir: Option<&Path>,
    policy_file: Option<&Path>,
    allow_host_bridge: bool,
    target_spec: &str,
) -> Result<DefaultCleanerEngine<HostPlatformAdapter, TomlRuleProvider>, McpError> {
    let base_adapter = HostPlatformAdapter::for_target_spec(target_spec)?;

    // Discover operator policy overrides from the host profile (or explicit --policy-file),
    // never from an untrusted scoped directory target.
    let host_profile = PlatformDetector::new().detect_profile()?;
    let policy_override = discover_policy_override(&host_profile, policy_file)?;

    let effective_bridge = allow_host_bridge
        || policy_override
            .as_ref()
            .and_then(|ov| ov.allow_host_bridge)
            .unwrap_or(false);

    let platform = base_adapter.with_wsl_host_bridge(effective_bridge);
    let profile = platform.detect_profile()?;

    let mut policy = SafetyPolicy::default_for(&profile);
    if let Some(ov) = &policy_override {
        policy = policy.with_override(ov);
    }
    if effective_bridge {
        policy.allow_host_bridge = true;
    }

    let rules = match rules_dir {
        Some(dir) => TomlRuleProvider::from_dir(dir)?,
        None => TomlRuleProvider::with_embedded_defaults()?,
    };

    let qdir = quarantine_dir
        .map(PathBuf::from)
        .or_else(|| {
            policy_override
                .as_ref()
                .and_then(|ov| ov.quarantine_dir.clone())
        })
        .unwrap_or_else(|| default_quarantine_dir(&profile));
    let quarantine = match policy_override
        .as_ref()
        .and_then(|ov| ov.quarantine_max_total_bytes)
    {
        Some(max_bytes) => QuarantineManager::new_with_budget(qdir, max_bytes)?,
        None => QuarantineManager::new(qdir)?,
    };

    let engine = if policy_override.is_some() || effective_bridge {
        DefaultCleanerEngine::with_policy(platform, rules, quarantine, policy)
    } else {
        DefaultCleanerEngine::new(platform, rules, quarantine)
    };
    Ok(engine)
}

#[derive(Debug, Clone)]
struct HostServerConfig {
    rules_dir: Option<PathBuf>,
    quarantine_dir: Option<PathBuf>,
    policy_file: Option<PathBuf>,
    allow_host_bridge: bool,
}

struct StaticRuleProvider(Vec<RuleDefinition>);

impl RuleProvider for StaticRuleProvider {
    fn load_rules(&self) -> sweeprs_core::Result<Vec<RuleDefinition>> {
        Ok(self.0.clone())
    }
}

/// Synchronous JSON-RPC 2.0 MCP server driving [`DefaultCleanerEngine`].
pub struct McpServer<P, R> {
    engine: DefaultCleanerEngine<P, R>,
    sink: Arc<dyn EventSink>,
    initialized: bool,
    host_config: Option<HostServerConfig>,
}

impl McpServer<HostPlatformAdapter, TomlRuleProvider> {
    /// Constructs an [`McpServer`] wired to [`HostPlatformAdapter`], [`TomlRuleProvider`]
    /// (embedded defaults or a custom `--rules-dir`), [`QuarantineManager`], optional
    /// `--policy-file` (or discovered system policy), and `allow_host_bridge`.
    pub fn from_host_config(
        rules_dir: Option<&Path>,
        quarantine_dir: Option<&Path>,
        policy_file: Option<&Path>,
        allow_host_bridge: bool,
    ) -> Result<Self, McpError> {
        Self::from_host_config_for_target(
            rules_dir,
            quarantine_dir,
            policy_file,
            allow_host_bridge,
            "host",
        )
    }

    /// Constructs an [`McpServer`] scoped to a virtual `target_spec`
    /// (`host`, `path:<dir>`, `docker:<name>`, `podman:<name>`, `wsl:<distro>`).
    pub fn from_host_config_for_target(
        rules_dir: Option<&Path>,
        quarantine_dir: Option<&Path>,
        policy_file: Option<&Path>,
        allow_host_bridge: bool,
        target_spec: &str,
    ) -> Result<Self, McpError> {
        let engine = build_host_engine_for_target(
            rules_dir,
            quarantine_dir,
            policy_file,
            allow_host_bridge,
            target_spec,
        )?;
        let mut server = Self::new(engine);
        server.host_config = Some(HostServerConfig {
            rules_dir: rules_dir.map(Path::to_path_buf),
            quarantine_dir: quarantine_dir.map(Path::to_path_buf),
            policy_file: policy_file.map(Path::to_path_buf),
            allow_host_bridge,
        });
        Ok(server)
    }

    /// Constructs an [`McpServer`] wired to [`HostPlatformAdapter`], [`TomlRuleProvider`]
    /// (embedded defaults or a custom `--rules-dir`), and [`QuarantineManager`].
    pub fn from_host_defaults(
        rules_dir: Option<&Path>,
        quarantine_dir: Option<&Path>,
    ) -> Result<Self, McpError> {
        Self::from_host_config(rules_dir, quarantine_dir, None, false)
    }
}

impl<P: PlatformAdapter, R: RuleProvider> McpServer<P, R> {
    /// Creates an [`McpServer`] with [`StderrEventSink`].
    pub fn new(engine: DefaultCleanerEngine<P, R>) -> Self {
        Self::with_sink(engine, Arc::new(StderrEventSink))
    }

    /// Creates an [`McpServer`] using a caller-provided [`EventSink`].
    pub fn with_sink(engine: DefaultCleanerEngine<P, R>, sink: Arc<dyn EventSink>) -> Self {
        Self {
            engine,
            sink,
            initialized: false,
            host_config: None,
        }
    }

    /// Returns whether the client has sent `notifications/initialized`.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns a reference to the underlying [`DefaultCleanerEngine`].
    pub fn engine(&self) -> &DefaultCleanerEngine<P, R> {
        &self.engine
    }

    /// Runs the synchronous newline-delimited JSON-RPC 2.0 loop over `stdin` and `stdout`.
    pub fn serve_stdio(&mut self) -> Result<(), McpError> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        self.serve_reader_writer(stdin.lock(), stdout.lock())
    }

    /// Runs the newline-delimited JSON-RPC 2.0 loop against arbitrary buffered I/O streams.
    pub fn serve_reader_writer<Rd: BufRead, W: Write>(
        &mut self,
        reader: Rd,
        mut writer: W,
    ) -> Result<(), McpError> {
        for line_res in reader.lines() {
            let line = line_res?;
            if let Some(response) = self.handle_line(&line) {
                serde_json::to_writer(&mut writer, &response)?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    /// Parses and dispatches a single newline-delimited JSON-RPC 2.0 message.
    ///
    /// Returns `None` for empty lines and JSON-RPC notifications (such as `notifications/initialized`).
    pub fn handle_line(&mut self, line: &str) -> Option<JsonRpcResponse> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }

        let request: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(req) => req,
            Err(err) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    PARSE_ERROR,
                    format!("malformed JSON-RPC request: {err}"),
                    None,
                ));
            }
        };

        self.handle_request(request)
    }

    /// Dispatches a parsed [`JsonRpcRequest`].
    pub fn handle_request(&mut self, request: JsonRpcRequest) -> Option<JsonRpcResponse> {
        if request.jsonrpc != "2.0" {
            return request.id.map(|id| {
                JsonRpcResponse::err(id, INVALID_REQUEST, "jsonrpc version must be '2.0'", None)
            });
        }

        // Any JSON-RPC message omitting `id` is a notification and must not be replied to.
        let Some(id) = request.id else {
            if request.method == "notifications/initialized" {
                self.initialized = true;
            }
            return None;
        };

        let result = match request.method.as_str() {
            "initialize" => self.handle_initialize(),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_descriptors() })),
            "tools/call" => self.handle_tools_call(request.params),
            "resources/list" => Ok(json!({ "resources": resource_descriptors() })),
            "resources/read" => self.handle_resources_read(request.params),
            "prompts/list" => Ok(json!({ "prompts": prompt_descriptors() })),
            "prompts/get" => self.handle_prompts_get(request.params),
            other => Err(RpcFailure::new(
                METHOD_NOT_FOUND,
                format!("method not found: {other}"),
            )),
        };

        Some(match result {
            Ok(payload) => JsonRpcResponse::ok(id, payload),
            Err(failure) => JsonRpcResponse::err(id, failure.code, failure.message, failure.data),
        })
    }

    fn handle_initialize(&self) -> Result<Value, RpcFailure> {
        let init = InitializeResult {
            protocol_version: PROTOCOL_VERSION.to_string(),
            capabilities: ServerCapabilities {
                tools: ToolsCapability {
                    list_changed: false,
                },
                resources: ResourcesCapability {
                    subscribe: false,
                    list_changed: false,
                },
                prompts: PromptsCapability {
                    list_changed: false,
                },
            },
            server_info: ServerInfo {
                name: "sweeprs-mcp".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
        };
        serde_json::to_value(init).map_err(|e| RpcFailure::internal(e.to_string()))
    }

    fn handle_tools_call(&self, params: Option<Value>) -> Result<Value, RpcFailure> {
        let Some(raw_params) = params else {
            return Err(RpcFailure::invalid_params("missing tools/call params"));
        };
        let call: CallToolParams = serde_json::from_value(raw_params)
            .map_err(|e| RpcFailure::invalid_params(format!("invalid tools/call params: {e}")))?;
        let raw_args = call.arguments.unwrap_or_else(|| json!({}));

        let tool_result = match call.name.as_str() {
            "system_profile" => {
                let args: SystemProfileArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
                let profile = self.resolve_target_profile(args.target.as_deref())?;
                CallToolResult::json_ok(&profile)
                    .map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "list_targets" => {
                let _args: ListTargetsArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;

                #[derive(Serialize)]
                struct ListTargetsOutput {
                    targets: Vec<VirtualTarget>,
                }

                let targets = discover_live_targets();
                CallToolResult::json_ok(&ListTargetsOutput { targets })
                    .map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "list_rules" => {
                let args: ListRulesArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
                let profile = self.engine.profile().map_err(map_core_error)?;
                let all_rules = self.engine.list_rules().map_err(map_core_error)?;
                let filtered = filter_rules(&all_rules, &profile, &args);

                #[derive(Serialize)]
                struct ProfileSummary {
                    target_id: String,
                    family_tags: Vec<String>,
                    abi: String,
                    boundary: BoundaryPosture,
                    privilege: PrivilegeLevel,
                }

                #[derive(Serialize)]
                struct ListRulesOutput {
                    profile_summary: ProfileSummary,
                    rules: Vec<RuleDefinition>,
                }

                let output = ListRulesOutput {
                    profile_summary: ProfileSummary {
                        target_id: profile.target_id,
                        family_tags: profile.family_tags,
                        abi: profile.abi,
                        boundary: profile.boundary,
                        privilege: profile.privilege,
                    },
                    rules: filtered,
                };
                CallToolResult::json_ok(&output).map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "scan_cleanup" => {
                let args: ScanCleanupArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
                let req = ScanRequest {
                    rule_ids: args.rule_ids,
                    categories: args.categories,
                    max_risk_tier: args.max_risk_tier,
                    include_hidden: args.include_hidden,
                };
                let plan = self.run_target_scan(args.target.as_deref(), &req)?;
                let mut result = CallToolResult::json_ok(&plan)
                    .map_err(|e| RpcFailure::internal(e.to_string()))?;
                let advisory: Vec<&CleanupCandidate> =
                    plan.candidates.iter().filter(|c| c.advisory_only).collect();
                if !advisory.is_empty() {
                    let lines: Vec<String> = advisory
                        .iter()
                        .map(|c| {
                            format!(
                                "- {} ({}, {}): {} [{} bytes] — {}",
                                c.id,
                                c.rule_id,
                                c.target_kind,
                                c.path.display(),
                                c.estimated_bytes,
                                c.reason
                            )
                        })
                        .collect();
                    result.content.push(ToolContent::text(format!(
                        "Advisory-only candidates ({} item(s) — manual action required; excluded from automatic mutation):\n{}",
                        advisory.len(),
                        lines.join("\n")
                    )));
                }
                result
            }
            "apply_cleanup" => {
                let args: ApplyCleanupArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;

                // Phase 2 safety invariant: enforce cryptographic plan_digest binding
                // before invoking the engine.
                if args.expected_digest != args.plan.plan_digest {
                    return Err(RpcFailure::invalid_params(format!(
                        "expected_digest '{}' does not match plan.plan_digest '{}'",
                        args.expected_digest, args.plan.plan_digest
                    )));
                }
                let recomputed_digest = compute_plan_digest(
                    &args.plan.profile,
                    args.plan.max_risk_tier,
                    &args.plan.candidates,
                )
                .map_err(map_core_error)?;
                if recomputed_digest != args.expected_digest {
                    return Err(RpcFailure::invalid_params(format!(
                        "plan integrity check failed: expected_digest '{}' != recomputed '{}'",
                        args.expected_digest, recomputed_digest
                    )));
                }

                let request = ApplyRequest {
                    plan: args.plan,
                    expected_digest: args.expected_digest,
                    mode: args.mode,
                };
                let report = self
                    .engine
                    .apply(&request, self.sink.as_ref())
                    .map_err(map_core_error)?;
                CallToolResult::json_ok(&report).map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "quarantine_list" => {
                let args: QuarantineListArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
                let entries = self
                    .engine
                    .quarantine_manager()
                    .list(args.rule_id.as_deref())
                    .map_err(map_core_error)?;
                let total_quarantined_bytes = entries
                    .iter()
                    .map(|e| e.bytes)
                    .fold(0u64, u64::saturating_add);

                #[derive(Serialize)]
                struct QuarantineListOutput {
                    entries: Vec<QuarantineEntry>,
                    total_quarantined_bytes: u64,
                }

                CallToolResult::json_ok(&QuarantineListOutput {
                    entries,
                    total_quarantined_bytes,
                })
                .map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "quarantine_restore" => {
                let args: QuarantineRestoreArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
                let entry = self
                    .engine
                    .quarantine_manager()
                    .restore(&args.entry_id, args.overwrite_existing)
                    .map_err(map_core_error)?;

                self.sink.emit(EngineEvent::QuarantineRestored {
                    entry_id: entry.entry_id.clone(),
                    restored_path: entry.original_path.clone(),
                });

                #[derive(Serialize)]
                struct QuarantineRestoreOutput {
                    entry_id: String,
                    restored_path: PathBuf,
                    bytes_restored: u64,
                    status: &'static str,
                }

                CallToolResult::json_ok(&QuarantineRestoreOutput {
                    entry_id: entry.entry_id,
                    restored_path: entry.original_path,
                    bytes_restored: entry.bytes,
                    status: "restored",
                })
                .map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "quarantine_prune" => {
                let args: QuarantinePruneArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
                let max_age_secs = args.max_age_days.saturating_mul(86_400);
                let pruned = self
                    .engine
                    .quarantine_manager()
                    .prune_expired(max_age_secs)
                    .map_err(map_core_error)?;
                let bytes_purged = pruned
                    .iter()
                    .map(|e| e.bytes)
                    .fold(0u64, u64::saturating_add);

                for entry in &pruned {
                    self.sink.emit(EngineEvent::QuarantinePurged {
                        entry_id: entry.entry_id.clone(),
                        bytes_purged: entry.bytes,
                    });
                }

                #[derive(Serialize)]
                struct QuarantinePruneOutput {
                    pruned_entries: Vec<QuarantineEntry>,
                    pruned_count: usize,
                    bytes_purged: u64,
                    max_age_days: u64,
                }

                CallToolResult::json_ok(&QuarantinePruneOutput {
                    pruned_count: pruned.len(),
                    pruned_entries: pruned,
                    bytes_purged,
                    max_age_days: args.max_age_days,
                })
                .map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "disk_analyze" => {
                let args: DiskAnalyzeArgs = serde_json::from_value(raw_args)
                    .map_err(|e| RpcFailure::invalid_params(format!("invalid arguments: {e}")))?;
                let report = self.run_target_analyze(args.target.as_deref(), &args)?;
                CallToolResult::json_ok(&report).map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            unknown => {
                return Err(RpcFailure::invalid_params(format!(
                    "unknown tool: {unknown}"
                )));
            }
        };

        serde_json::to_value(tool_result).map_err(|e| RpcFailure::internal(e.to_string()))
    }

    fn resolve_target_profile(&self, target: Option<&str>) -> Result<TargetProfile, RpcFailure> {
        let Some(spec) = target else {
            return self.engine.profile().map_err(map_core_error);
        };
        if let Some(cfg) = &self.host_config {
            let temp_engine = build_host_engine_for_target(
                cfg.rules_dir.as_deref(),
                cfg.quarantine_dir.as_deref(),
                cfg.policy_file.as_deref(),
                cfg.allow_host_bridge,
                spec,
            )
            .map_err(map_mcp_error)?;
            return temp_engine.profile().map_err(map_core_error);
        }
        let adapter = HostPlatformAdapter::for_target_spec(spec).map_err(map_platform_error)?;
        adapter.detect_profile().map_err(map_platform_error)
    }

    fn run_target_scan(
        &self,
        target: Option<&str>,
        req: &ScanRequest,
    ) -> Result<ExecutionPlan, RpcFailure> {
        let Some(spec) = target else {
            return self
                .engine
                .scan(req, self.sink.as_ref())
                .map_err(map_core_error);
        };
        if let Some(cfg) = &self.host_config {
            let temp_engine = build_host_engine_for_target(
                cfg.rules_dir.as_deref(),
                cfg.quarantine_dir.as_deref(),
                cfg.policy_file.as_deref(),
                cfg.allow_host_bridge,
                spec,
            )
            .map_err(map_mcp_error)?;
            return temp_engine
                .scan(req, self.sink.as_ref())
                .map_err(map_core_error);
        }

        let adapter = HostPlatformAdapter::for_target_spec(spec).map_err(map_platform_error)?;
        let rules = StaticRuleProvider(self.engine.list_rules().map_err(map_core_error)?);
        let qm = clone_quarantine_manager(self.engine.quarantine_manager())?;
        let temp_engine = DefaultCleanerEngine::new(adapter, rules, qm);
        temp_engine
            .scan(req, self.sink.as_ref())
            .map_err(map_core_error)
    }

    fn run_target_analyze(
        &self,
        target: Option<&str>,
        args: &DiskAnalyzeArgs,
    ) -> Result<AnalyzeReport, RpcFailure> {
        let Some(spec) = target else {
            let profile = self.engine.profile().map_err(map_core_error)?;
            let req = AnalyzeRequest {
                root: resolve_default_analyze_root(&profile, args.root.clone()),
                max_depth: args.max_depth,
                top_n: args.top_n,
                min_bytes: args.min_bytes,
                include_hidden: args.include_hidden,
            };
            return self
                .engine
                .analyze(&req, self.sink.as_ref())
                .map_err(map_core_error);
        };

        if let Some(cfg) = &self.host_config {
            let temp_engine = build_host_engine_for_target(
                cfg.rules_dir.as_deref(),
                cfg.quarantine_dir.as_deref(),
                cfg.policy_file.as_deref(),
                cfg.allow_host_bridge,
                spec,
            )
            .map_err(map_mcp_error)?;
            let profile = temp_engine.profile().map_err(map_core_error)?;
            let req = AnalyzeRequest {
                root: resolve_default_analyze_root(&profile, args.root.clone()),
                max_depth: args.max_depth,
                top_n: args.top_n,
                min_bytes: args.min_bytes,
                include_hidden: args.include_hidden,
            };
            return temp_engine
                .analyze(&req, self.sink.as_ref())
                .map_err(map_core_error);
        }

        let adapter = HostPlatformAdapter::for_target_spec(spec).map_err(map_platform_error)?;
        let rules = StaticRuleProvider(self.engine.list_rules().map_err(map_core_error)?);
        let qm = clone_quarantine_manager(self.engine.quarantine_manager())?;
        let temp_engine = DefaultCleanerEngine::new(adapter, rules, qm);
        let profile = temp_engine.profile().map_err(map_core_error)?;
        let req = AnalyzeRequest {
            root: resolve_default_analyze_root(&profile, args.root.clone()),
            max_depth: args.max_depth,
            top_n: args.top_n,
            min_bytes: args.min_bytes,
            include_hidden: args.include_hidden,
        };
        temp_engine
            .analyze(&req, self.sink.as_ref())
            .map_err(map_core_error)
    }

    fn handle_resources_read(&self, params: Option<Value>) -> Result<Value, RpcFailure> {
        let Some(raw_params) = params else {
            return Err(RpcFailure::invalid_params("missing resources/read params"));
        };
        let req: ReadResourceParams = serde_json::from_value(raw_params).map_err(|e| {
            RpcFailure::invalid_params(format!("invalid resources/read params: {e}"))
        })?;

        let text = match req.uri.as_str() {
            "sweeprs://profile" => {
                let profile = self.engine.profile().map_err(map_core_error)?;
                serde_json::to_string_pretty(&profile)
                    .map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "sweeprs://rules/catalog" => {
                let rules = self.engine.list_rules().map_err(map_core_error)?;
                serde_json::to_string_pretty(&rules)
                    .map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            "sweeprs://policy/effective" => {
                let profile = self.engine.profile().map_err(map_core_error)?;
                let policy = self.engine.effective_policy(&profile);
                serde_json::to_string_pretty(&policy)
                    .map_err(|e| RpcFailure::internal(e.to_string()))?
            }
            other => {
                return Err(RpcFailure::invalid_params(format!(
                    "unknown resource URI: {other}"
                )));
            }
        };

        let result = ReadResourceResult {
            contents: vec![ResourceContent {
                uri: req.uri,
                mime_type: "application/json".to_string(),
                text,
            }],
        };
        serde_json::to_value(result).map_err(|e| RpcFailure::internal(e.to_string()))
    }

    fn handle_prompts_get(&self, params: Option<Value>) -> Result<Value, RpcFailure> {
        let Some(raw_params) = params else {
            return Err(RpcFailure::invalid_params("missing prompts/get params"));
        };
        let req: GetPromptParams = serde_json::from_value(raw_params)
            .map_err(|e| RpcFailure::invalid_params(format!("invalid prompts/get params: {e}")))?;

        let args = req.arguments.unwrap_or_default();
        let get_str_arg = |key: &str, default: &str| -> String {
            match args.get(key) {
                Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::Bool(b)) => b.to_string(),
                _ => default.to_string(),
            }
        };

        let result = match req.name.as_str() {
            "safe-disk-triage" => {
                let max_risk = get_str_arg("max_risk_tier", "safe");
                let threshold_mb = get_str_arg("threshold_mb", "1024");
                GetPromptResult {
                    description: "Safe two-phase disk triage workflow".to_string(),
                    messages: vec![PromptMessage {
                        role: "user".to_string(),
                        content: PromptContent {
                            kind: "text".to_string(),
                            text: format!(
                                "Perform a safe disk triage using sweeprs-mcp:\n\
                                 1. Read `sweeprs://profile` (or call `system_profile`) and `sweeprs://policy/effective` to inspect boundary and privilege constraints.\n\
                                 2. Call `scan_cleanup` (analyze-only) with `max_risk_tier: \"{max_risk}\"`.\n\
                                 3. Summarize discovered candidates grouped by `target_kind` and `risk_tier`, plus any `skipped_rules`.\n\
                                 4. Require explicit user approval before calling `apply_cleanup` if any candidate exceeds `safe` or total estimated bytes exceed {threshold_mb} MiB.\n\
                                 5. When approved, invoke `apply_cleanup` with the exact `plan`, `expected_digest: plan.plan_digest`, and `mode: \"quarantine\"`, then report all `quarantine_entry_id` values and `quarantine_restore` instructions."
                            ),
                        },
                    }],
                }
            }
            "dev-cache-cleanup" => {
                let ecosystems = get_str_arg("ecosystems", "cargo,npm,pip,docker");
                GetPromptResult {
                    description: "Developer cache & build artifact cleanup workflow".to_string(),
                    messages: vec![PromptMessage {
                        role: "user".to_string(),
                        content: PromptContent {
                            kind: "text".to_string(),
                            text: format!(
                                "Clean developer caches safely for ecosystems ({ecosystems}):\n\
                                 1. Call `system_profile` to establish host platform and boundary.\n\
                                 2. Call `list_rules` with `categories: [\"build_artifact\", \"package_cache\", \"cache\"]` and `compatible_with_current_profile: true`.\n\
                                 3. Run `scan_cleanup` scoped to those categories/rules, confirming active lockfiles and toolchains are excluded.\n\
                                 4. Present the `ExecutionPlan` summary and `plan_digest`, and upon approval call `apply_cleanup` in `quarantine` mode."
                            ),
                        },
                    }],
                }
            }
            "wsl-boundary-audit" => {
                let inspect_host_vhd = get_str_arg("inspect_host_vhd", "false");
                GetPromptResult {
                    description: "WSL2 guest isolation and VHDX boundary audit workflow".to_string(),
                    messages: vec![PromptMessage {
                        role: "user".to_string(),
                        content: PromptContent {
                            kind: "text".to_string(),
                            text: format!(
                                "Perform a WSL boundary audit (inspect_host_vhd={inspect_host_vhd}):\n\
                                 1. Call `system_profile` and inspect `target_id`, `boundary` (`isolated_guest` vs `windows_native`), and `attributes.wsl_distro_name`.\n\
                                 2. Read `sweeprs://policy/effective` to confirm `allow_host_bridge` and `/mnt/*` isolation.\n\
                                 3. Call `list_rules` with `include_advisory: true` and audit `maintenance_advisory` rules.\n\
                                 4. Keep all `scan_cleanup` and `apply_cleanup` mutations strictly inside the authorized WSL guest boundary, and surface `advisory_only` guidance (e.g., Windows-host `Optimize-VHD` / `diskpart` compaction for `ext4.vhdx`) without mutating host files."
                            ),
                        },
                    }],
                }
            }
            unknown => {
                return Err(RpcFailure::invalid_params(format!(
                    "unknown prompt: {unknown}"
                )));
            }
        };

        serde_json::to_value(result).map_err(|e| RpcFailure::internal(e.to_string()))
    }
}

fn resolve_default_analyze_root(
    profile: &TargetProfile,
    explicit_root: Option<PathBuf>,
) -> PathBuf {
    if let Some(root) = explicit_root {
        return root;
    }
    if profile
        .attributes
        .get("virtual_target_kind")
        .map(String::as_str)
        == Some("scoped_directory")
        && !profile.confined_roots.is_empty()
    {
        return profile.confined_roots[0].clone();
    }
    PathBuf::from(".")
}

fn clone_quarantine_manager(manager: &QuarantineManager) -> Result<QuarantineManager, RpcFailure> {
    match manager.max_total_bytes() {
        Some(limit) => QuarantineManager::new_with_budget(manager.root_dir().to_path_buf(), limit)
            .map_err(map_core_error),
        None => QuarantineManager::new(manager.root_dir().to_path_buf()).map_err(map_core_error),
    }
}

fn filter_rules(
    rules: &[RuleDefinition],
    profile: &TargetProfile,
    args: &ListRulesArgs,
) -> Vec<RuleDefinition> {
    rules
        .iter()
        .filter(|rule| {
            if !args.target_ids.is_empty()
                && !rule.target_ids.is_empty()
                && !rule.target_ids.iter().any(|id| {
                    args.target_ids
                        .iter()
                        .any(|want| want.eq_ignore_ascii_case(id))
                })
            {
                return false;
            }
            if !args.categories.is_empty() && !args.categories.contains(&rule.target_kind) {
                return false;
            }
            if let Some(max_risk) = args.max_risk_tier {
                if rule.risk_tier > max_risk {
                    return false;
                }
            }
            if !args.include_advisory && rule.advisory_only {
                return false;
            }
            if args.compatible_with_current_profile && !is_rule_compatible(rule, profile) {
                return false;
            }
            true
        })
        .cloned()
        .collect()
}

fn is_rule_compatible(rule: &RuleDefinition, profile: &TargetProfile) -> bool {
    if !rule.target_ids.is_empty()
        && !rule
            .target_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&profile.target_id))
    {
        return false;
    }
    if !rule.family_tags.is_empty()
        && !rule.family_tags.iter().any(|allowed| {
            profile
                .family_tags
                .iter()
                .any(|tag| tag.eq_ignore_ascii_case(allowed))
        })
    {
        return false;
    }
    if !rule.abi_allowlist.is_empty()
        && !rule
            .abi_allowlist
            .iter()
            .any(|abi| abi.eq_ignore_ascii_case(&profile.abi))
    {
        return false;
    }
    if !profile.privilege.satisfies(rule.requires_privilege) {
        return false;
    }
    if (profile.boundary.is_isolated() || profile.privilege == PrivilegeLevel::ScopedSandbox)
        && !rule.sandbox_compatible
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::fs;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};
    use sweeprs_core::{
        ExecutionMode, ExecutionPlan, ExecutionReport, NoopSink, OutcomeStatus, RiskTier,
        TargetKind, VecSink,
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
        dir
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
        let qdir = default_quarantine_dir(&linux_profile);
        assert!(qdir.ends_with(Path::new("sweeprs").join("quarantine")));

        let win_profile = sample_profile(&root, "windows_native", BoundaryPosture::DirectHost);
        let win_qdir = default_quarantine_dir(&win_profile);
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
            serde_json::from_value(apply_resp.result.unwrap()["structuredContent"].clone())
                .unwrap();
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
            serde_json::from_value(apply_resp.result.unwrap()["structuredContent"].clone())
                .unwrap();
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
        let engine = build_host_engine(None, Some(&quarantine_dir), None, false).unwrap();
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
    fn from_host_config_loads_policy_file_budget_and_host_bridge() {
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

        let mut server = McpServer::from_host_config(None, None, Some(&policy_toml), true).unwrap();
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
        let mut server =
            McpServer::from_host_config(Some(&rules_dir), Some(&qdir), None, false).unwrap();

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
        let targets: Vec<VirtualTarget> = serde_json::from_value(
            list_resp.result.unwrap()["structuredContent"]["targets"].clone(),
        )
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
        assert_eq!(path_prof.home_dir, fs::canonicalize(&sandbox).unwrap());
        assert_eq!(
            path_prof.confined_roots,
            vec![fs::canonicalize(&sandbox).unwrap()]
        );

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
            serde_json::from_value(wsl_prof_resp.result.unwrap()["structuredContent"].clone())
                .unwrap();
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
        assert_eq!(
            plan.candidates[0].path,
            fs::canonicalize(&cache_dir).unwrap()
        );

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
}
