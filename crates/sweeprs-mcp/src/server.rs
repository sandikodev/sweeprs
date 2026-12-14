//! Synchronous stdio JSON-RPC 2.0 MCP server implementation for `sweeprs`.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;
use serde_json::{json, Value};
#[cfg(test)]
use sweeprs_core::SafetyPolicy;
use sweeprs_core::{
    compute_plan_digest, AnalyzeReport, AnalyzeRequest, ApplyRequest, BoundaryPosture,
    CleanerEngine, CleanupCandidate, CoreError, DefaultCleanerEngine, EngineEvent, EventSink,
    ExecutionPlan, NoopSink, PlatformAdapter, PrivilegeLevel, QuarantineEntry, QuarantineManager,
    RuleDefinition, RuleProvider, ScanRequest, TargetProfile,
};
use sweeprs_platform::runtime::{
    build_host_runtime_for_target_with_options, platform_error_for_engine_error, HostOptions,
};
use sweeprs_platform::{discover_live_targets, HostPlatformAdapter, PlatformError, VirtualTarget};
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

/// Maps an engine-build failure to [`McpError`] via the single platform mapping.
fn map_engine_build_error(err: CoreError) -> McpError {
    match platform_error_for_engine_error(&err) {
        Some(platform_err) => McpError::Platform(platform_err),
        None => McpError::Core(err),
    }
}

/// Loads the TOML rule provider (custom dir or embedded defaults).
fn build_rules(rules_dir: Option<&Path>) -> Result<TomlRuleProvider, McpError> {
    match rules_dir {
        Some(dir) => Ok(TomlRuleProvider::from_dir(dir)?),
        None => Ok(TomlRuleProvider::with_embedded_defaults()?),
    }
}

#[derive(Debug, Clone)]
struct HostServerConfig {
    rules_dir: Option<PathBuf>,
    options: HostOptions,
}

impl HostServerConfig {
    /// Builds a fresh host engine for `target_spec` from the stored options
    /// (used for per-request target switching via `tools/call`).
    fn build_engine(
        &self,
        target_spec: &str,
    ) -> Result<DefaultCleanerEngine<HostPlatformAdapter, TomlRuleProvider>, McpError> {
        let rules = build_rules(self.rules_dir.as_deref())?;
        let mut options = self.options.clone();
        options.target_spec = Some(target_spec.to_string());
        build_host_runtime_for_target_with_options(rules, &options)
            .map(|runtime| runtime.engine)
            .map_err(map_engine_build_error)
    }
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
    /// (embedded defaults or a custom `rules_dir`), and [`QuarantineManager`], using the
    /// shared [`HostOptions`] composition input from `sweeprs-platform::runtime`.
    pub fn from_host_options(
        rules_dir: Option<&Path>,
        options: &HostOptions,
    ) -> Result<Self, McpError> {
        let rules = build_rules(rules_dir)?;
        let runtime = build_host_runtime_for_target_with_options(rules, options)
            .map_err(map_engine_build_error)?;
        let sink: Arc<dyn EventSink> = if runtime.config.mcp.log_events_to_stderr {
            Arc::new(StderrEventSink)
        } else {
            Arc::new(NoopSink)
        };
        let mut server = Self::with_sink(runtime.engine, sink);
        server.host_config = Some(HostServerConfig {
            rules_dir: rules_dir.map(Path::to_path_buf),
            options: options.clone(),
        });
        Ok(server)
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
            let temp_engine = cfg.build_engine(spec).map_err(map_mcp_error)?;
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
            let temp_engine = cfg.build_engine(spec).map_err(map_mcp_error)?;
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
            let temp_engine = cfg.build_engine(spec).map_err(map_mcp_error)?;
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
mod tests;
