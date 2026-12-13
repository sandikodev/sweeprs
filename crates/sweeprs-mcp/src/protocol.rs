//! JSON-RPC 2.0 and Model Context Protocol (MCP) wire types and descriptors.

use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sweeprs_core::{ExecutionMode, ExecutionPlan, RiskTier, TargetKind};

/// MCP protocol version advertised during `initialize`.
pub const PROTOCOL_VERSION: &str = "2024-11-05";

/// JSON-RPC 2.0 parse error.
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 invalid request error.
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 method not found error.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 invalid params error (also used for plan digest mismatches).
pub const INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 internal error.
pub const INTERNAL_ERROR: i64 = -32603;
/// Domain error: policy, boundary, or profile violation.
pub const POLICY_VIOLATION: i64 = -32001;
/// Domain error: quarantine restore conflict or missing entry.
pub const QUARANTINE_CONFLICT: i64 = -32002;

/// Incoming JSON-RPC 2.0 request or notification envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Builds a successful JSON-RPC 2.0 response.
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds an error JSON-RPC 2.0 response.
    pub fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// MCP `initialize` result payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    pub protocol_version: String,
    pub capabilities: ServerCapabilities,
    pub server_info: ServerInfo,
}

/// Server capability flags advertised in `initialize`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerCapabilities {
    pub tools: ToolsCapability,
    pub resources: ResourcesCapability,
    pub prompts: PromptsCapability,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolsCapability {
    pub list_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourcesCapability {
    pub subscribe: bool,
    pub list_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptsCapability {
    pub list_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
}

/// Descriptor returned by `tools/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Request parameters for `tools/call`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallToolParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Option<Value>,
}

/// Content item in a `tools/call` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolContent {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

impl ToolContent {
    /// Creates a plain-text (or serialized JSON) MCP content block.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            kind: "text".to_string(),
            text: text.into(),
        }
    }
}

/// Result payload returned by `tools/call`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToolResult {
    pub content: Vec<ToolContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl CallToolResult {
    /// Builds a successful `tools/call` result containing both pretty JSON text and `structuredContent`.
    pub fn json_ok<T: Serialize>(payload: &T) -> std::result::Result<Self, serde_json::Error> {
        let structured = serde_json::to_value(payload)?;
        let text = serde_json::to_string_pretty(payload)?;
        Ok(Self {
            content: vec![ToolContent::text(text)],
            structured_content: Some(structured),
            is_error: None,
        })
    }
}

/// Descriptor returned by `resources/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDescriptor {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

/// Request parameters for `resources/read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadResourceParams {
    pub uri: String,
}

/// Content item returned by `resources/read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceContent {
    pub uri: String,
    pub mime_type: String,
    pub text: String,
}

/// Result payload returned by `resources/read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadResourceResult {
    pub contents: Vec<ResourceContent>,
}

/// Descriptor returned by `prompts/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptDescriptor {
    pub name: String,
    pub description: String,
    pub arguments: Vec<PromptArgument>,
}

/// Argument specification for an MCP prompt template.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptArgument {
    pub name: String,
    pub description: String,
    pub required: bool,
}

/// Request parameters for `prompts/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetPromptParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Option<HashMap<String, Value>>,
}

/// Prompt message returned by `prompts/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptMessage {
    pub role: String,
    pub content: PromptContent,
}

/// Text content inside a prompt message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptContent {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

/// Result payload returned by `prompts/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetPromptResult {
    pub description: String,
    pub messages: Vec<PromptMessage>,
}

/// Strict arguments for `system_profile`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemProfileArgs {
    #[serde(default)]
    pub target: Option<String>,
}

/// Strict arguments for `list_targets`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListTargetsArgs {}

fn default_true() -> bool {
    true
}

fn default_quarantine_mode() -> ExecutionMode {
    ExecutionMode::Quarantine
}

const fn default_analyze_max_depth() -> usize {
    4
}

const fn default_analyze_top_n() -> usize {
    20
}

/// Strict arguments for `list_rules`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRulesArgs {
    #[serde(default, alias = "platforms")]
    pub target_ids: Vec<String>,
    #[serde(default)]
    pub categories: Vec<TargetKind>,
    #[serde(default)]
    pub max_risk_tier: Option<RiskTier>,
    #[serde(default = "default_true")]
    pub compatible_with_current_profile: bool,
    #[serde(default = "default_true")]
    pub include_advisory: bool,
}

impl Default for ListRulesArgs {
    fn default() -> Self {
        Self {
            target_ids: Vec::new(),
            categories: Vec::new(),
            max_risk_tier: None,
            compatible_with_current_profile: true,
            include_advisory: true,
        }
    }
}

/// Strict arguments for `scan_cleanup`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanCleanupArgs {
    #[serde(default)]
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub categories: Vec<TargetKind>,
    #[serde(default)]
    pub max_risk_tier: RiskTier,
    #[serde(default)]
    pub include_hidden: bool,
    #[serde(default)]
    pub target: Option<String>,
}

/// Strict arguments for `apply_cleanup`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyCleanupArgs {
    pub plan: ExecutionPlan,
    pub expected_digest: String,
    #[serde(default = "default_quarantine_mode")]
    pub mode: ExecutionMode,
}

/// Strict arguments for `quarantine_list`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineListArgs {
    #[serde(default)]
    pub rule_id: Option<String>,
}

/// Strict arguments for `quarantine_restore`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRestoreArgs {
    pub entry_id: String,
    #[serde(default)]
    pub overwrite_existing: bool,
}

/// Strict arguments for `quarantine_prune`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinePruneArgs {
    pub max_age_days: u64,
}

/// Strict arguments for `disk_analyze`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskAnalyzeArgs {
    #[serde(default)]
    pub root: Option<PathBuf>,
    #[serde(default = "default_analyze_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_analyze_top_n")]
    pub top_n: usize,
    #[serde(default)]
    pub min_bytes: u64,
    #[serde(default)]
    pub include_hidden: bool,
    #[serde(default)]
    pub target: Option<String>,
}

impl Default for DiskAnalyzeArgs {
    fn default() -> Self {
        Self {
            root: None,
            max_depth: default_analyze_max_depth(),
            top_n: default_analyze_top_n(),
            min_bytes: 0,
            include_hidden: false,
            target: None,
        }
    }
}

/// Returns the static MCP tool catalog matching `docs/AGENTIC_MCP_AND_SKILLS.md`.
pub fn tool_descriptors() -> Vec<ToolDescriptor> {
    let category_enum = json!([
        "cache",
        "temp",
        "log",
        "build_artifact",
        "package_cache",
        "browser_cache",
        "container_artifact",
        "maintenance_advisory",
        "orphan_data"
    ]);
    let risk_enum = json!(["safe", "moderate", "caution", "destructive"]);

    let target_prop = json!({
        "type": "string",
        "description": "Optional virtual target specification ('host', 'path:<dir>', 'docker:<name>', 'podman:<name>', 'wsl:<distro>'). Defaults to the server's configured target."
    });

    vec![
        ToolDescriptor {
            name: "system_profile".to_string(),
            description: "Detects and returns the host's (or specified virtual target's) TargetProfile via PlatformAdapter, identifying target_id, family_tags, abi, privilege level, boundary posture, confined roots, and standard directories.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": target_prop
                },
                "additionalProperties": false
            }),
        },
        ToolDescriptor {
            name: "list_targets".to_string(),
            description: "Discovers available virtual targets (host, WSL distributions, and running Docker/Podman containers) eligible for target switching.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolDescriptor {
            name: "list_rules".to_string(),
            description: "Queries the RuleProvider catalog and returns RuleDefinition entries filtered by target_id, target category, risk ceiling, or sandbox compatibility.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Filter rules supporting any of the specified target IDs (e.g., linux, mac_os, android, windows_native, windows_wsl). Defaults to all rules."
                    },
                    "categories": {
                        "type": "array",
                        "items": { "type": "string", "enum": category_enum },
                        "description": "Filter by TargetKind categories."
                    },
                    "max_risk_tier": {
                        "type": "string",
                        "enum": risk_enum,
                        "description": "Maximum RiskTier to include."
                    },
                    "compatible_with_current_profile": {
                        "type": "boolean",
                        "default": true,
                        "description": "When true, filter rules compatible with the detected TargetProfile (target_ids, family_tags, abi_allowlist, sandbox_compatible)."
                    },
                    "include_advisory": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether to include advisory_only rules in the listing."
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDescriptor {
            name: "scan_cleanup".to_string(),
            description: "Phase 1 of the safety handshake. Evaluates matching rules in analyze_only mode against TargetProfile and SafetyPolicy and returns a digest-bound ExecutionPlan without modifying disk. Surfaces advisory_only candidates without mutating them.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "rule_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Specific rule IDs to scan. Empty/omitted scans all applicable rules."
                    },
                    "categories": {
                        "type": "array",
                        "items": { "type": "string", "enum": category_enum },
                        "description": "TargetKind filter. Empty/omitted includes all categories."
                    },
                    "max_risk_tier": {
                        "type": "string",
                        "enum": risk_enum,
                        "default": "safe",
                        "description": "Upper RiskTier bound for candidate inclusion."
                    },
                    "include_hidden": {
                        "type": "boolean",
                        "default": false,
                        "description": "Whether dotfiles/hidden directories within rule paths are enumerated."
                    },
                    "target": target_prop
                },
                "additionalProperties": false
            }),
        },
        ToolDescriptor {
            name: "apply_cleanup".to_string(),
            description: "Phase 2 of the safety handshake. Executes a scanned ExecutionPlan after verifying expected_digest == plan.plan_digest and re-validating every candidate against SafetyPolicy.".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["plan", "expected_digest", "mode"],
                "properties": {
                    "plan": {
                        "type": "object",
                        "description": "Exact ExecutionPlan object returned by scan_cleanup."
                    },
                    "expected_digest": {
                        "type": "string",
                        "description": "Must match plan.plan_digest; rejects unverified or tampered plans."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["analyze_only", "quarantine", "permanent_delete"],
                        "default": "quarantine",
                        "description": "ExecutionMode. Use 'quarantine' for reversible staging; 'permanent_delete' requires explicit user approval and policy allowance."
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDescriptor {
            name: "quarantine_list".to_string(),
            description: "Lists staged QuarantineEntry records managed by QuarantineManager so agents or users can inspect recoverable items and reclaimable quarantine storage.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "description": "Optional filter to list entries created by a specific rule ID."
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDescriptor {
            name: "quarantine_restore".to_string(),
            description: "Restores a previously quarantined QuarantineEntry back to its original_path via QuarantineManager.".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["entry_id"],
                "properties": {
                    "entry_id": {
                        "type": "string",
                        "description": "QuarantineEntry.entry_id returned by apply_cleanup or quarantine_list."
                    },
                    "overwrite_existing": {
                        "type": "boolean",
                        "default": false,
                        "description": "If false (default), fails safely when original_path already exists."
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDescriptor {
            name: "quarantine_prune".to_string(),
            description: "Permanently purges staged QuarantineEntry records older than max_age_days via QuarantineManager::prune_expired.".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["max_age_days"],
                "properties": {
                    "max_age_days": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Minimum age in days before staged quarantine entries are permanently purged."
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDescriptor {
            name: "disk_analyze".to_string(),
            description: "Performs a read-only, boundary-safe disk usage analysis under root without following symlinks/reparse points or crossing filesystems, returning total bytes, file count, and largest entries.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "root": {
                        "type": "string",
                        "description": "Directory or file path to analyze. Defaults to '.' (current working directory)."
                    },
                    "max_depth": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 4,
                        "description": "Maximum directory depth relative to root included in top_entries."
                    },
                    "top_n": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 20,
                        "description": "Maximum number of top entries to return, sorted descending by bytes."
                    },
                    "min_bytes": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Minimum byte threshold for entries included in top_entries."
                    },
                    "include_hidden": {
                        "type": "boolean",
                        "default": false,
                        "description": "Whether hidden (dotfile) entries are included during analysis."
                    },
                    "target": target_prop
                },
                "additionalProperties": false
            }),
        },
    ]
}

/// Returns the static MCP resource catalog matching `docs/AGENTIC_MCP_AND_SKILLS.md`.
pub fn resource_descriptors() -> Vec<ResourceDescriptor> {
    vec![
        ResourceDescriptor {
            uri: "sweeprs://profile".to_string(),
            name: "Runtime Target Profile".to_string(),
            description: "Immutable snapshot of target_id, family_tags, abi, privilege, boundary posture, and standard directories.".to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDescriptor {
            uri: "sweeprs://rules/catalog".to_string(),
            name: "Validated Rules Catalog".to_string(),
            description: "Complete rule catalog loaded by the server, including metadata, advisory_only flags, and verification_notes.".to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDescriptor {
            uri: "sweeprs://policy/effective".to_string(),
            name: "Effective Safety Policy".to_string(),
            description: "Effective guardrails for the host: allowed RiskTier ceiling, quarantine enforcement, protected paths, boundary restrictions, and sandbox constraints.".to_string(),
            mime_type: "application/json".to_string(),
        },
    ]
}

/// Returns the static MCP prompt catalog matching `docs/AGENTIC_MCP_AND_SKILLS.md`.
pub fn prompt_descriptors() -> Vec<PromptDescriptor> {
    vec![
        PromptDescriptor {
            name: "safe-disk-triage".to_string(),
            description: "Inspect host profile and effective policy, run an analyze-only scan, summarize candidates by TargetKind and RiskTier (highlighting advisory_only items), require user approval before quarantine, and report restore IDs.".to_string(),
            arguments: vec![
                PromptArgument {
                    name: "max_risk_tier".to_string(),
                    description: "Maximum RiskTier to scan (optional, default 'safe').".to_string(),
                    required: false,
                },
                PromptArgument {
                    name: "threshold_mb".to_string(),
                    description: "Byte threshold in MiB above which user confirmation is required (optional, default 1024).".to_string(),
                    required: false,
                },
            ],
        },
        PromptDescriptor {
            name: "dev-cache-cleanup".to_string(),
            description: "Scope list_rules and scan_cleanup to build_artifact, package_cache, and cache categories while protecting active lockfiles and toolchains, staging safely via quarantine.".to_string(),
            arguments: vec![PromptArgument {
                name: "ecosystems".to_string(),
                description: "Comma-separated developer ecosystems to focus on (optional, e.g. 'cargo,npm,pip,docker').".to_string(),
                required: false,
            }],
        },
        PromptDescriptor {
            name: "wsl-boundary-audit".to_string(),
            description: "Inspect TargetProfile.boundary (isolated_guest vs windows_native), audit cross-boundary /mnt/* and maintenance_advisory risks, and emit advisory_only guidance for ext4.vhdx compaction.".to_string(),
            arguments: vec![PromptArgument {
                name: "inspect_host_vhd".to_string(),
                description: "Whether to include advisory notes for host-side VHDX inspection (optional boolean, default false).".to_string(),
                required: false,
            }],
        },
    ]
}
