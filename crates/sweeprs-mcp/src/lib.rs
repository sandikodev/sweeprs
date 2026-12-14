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
pub use server::{McpError, McpServer, StderrEventSink};
