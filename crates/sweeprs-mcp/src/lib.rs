//! `sweeprs-mcp` — Synchronous stdio JSON-RPC 2.0 Model Context Protocol (MCP) server
//! exposing `sweeprs-core` discovery, digest-verified cleanup, and quarantine tools.

pub mod protocol;
pub mod server;

pub use protocol::{
    ApplyCleanupArgs, CallToolParams, CallToolResult, DiskAnalyzeArgs, GetPromptParams,
    GetPromptResult, InitializeResult, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    ListRulesArgs, ListTargetsArgs, PromptDescriptor, QuarantineListArgs, QuarantinePruneArgs,
    QuarantineRestoreArgs, ReadResourceParams, ReadResourceResult, ResourceDescriptor,
    ScanCleanupArgs, SystemProfileArgs, ToolDescriptor, PROTOCOL_VERSION,
};
pub use server::{
    build_host_engine, build_host_engine_for_target, default_quarantine_dir,
    discover_policy_override, load_policy_override, McpError, McpServer, StderrEventSink,
};
