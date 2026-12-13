#![forbid(unsafe_code)]
//! `sweeprs-core` — Headless, sync-first domain engine, safety policies,
//! quarantine staging, and trait ports for `sweeprs`.
//!
//! This crate forms the center of the workspace hexagonal architecture and has
//! zero dependencies on rule parsers, target-specific adapters, MCP, CLI, or TUI crates.

pub mod config;
pub mod engine;
pub mod error;
pub mod events;
pub mod model;
pub mod policy;
pub mod quarantine;

pub use config::{
    CliConfig, CliOutputFormat, ColorPreference, GeneralConfig, GuiConfig, McpConfig,
    SweeprsConfig, TuiConfig, TuiRendererMode,
};
pub use engine::{
    calculate_path_stats, compute_plan_digest, delete_path_no_follow, CleanerEngine,
    DefaultCleanerEngine, LockGuard, PlatformAdapter, RuleProvider,
};
pub use error::{CoreError, Result};
pub use events::{EngineEvent, EventSink, NoopSink, VecSink};
pub use model::{
    format_bytes, format_bytes_with_precision, AnalyzeReport, AnalyzeRequest, ApplyRequest,
    BoundaryPosture, CleanupCandidate, CleanupFilter, DiskUsageNode, ExecutionMode,
    ExecutionOutcome, ExecutionPlan, ExecutionReport, OutcomeStatus, PrivilegeLevel,
    QuarantineEntry, RiskTier, RuleDefinition, ScanRequest, SkippedRule, TargetKind, TargetProfile,
    CURRENT_SCHEMA_VERSION,
};
pub use policy::{check_symlink_safety, is_protected_path, PolicyOverride, SafetyPolicy};
pub use quarantine::QuarantineManager;
