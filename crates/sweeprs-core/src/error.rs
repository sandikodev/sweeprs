//! Error types and `Result` alias for `sweeprs-core`.

use thiserror::Error;

/// Domain error type returned across `sweeprs-core` and adapter boundaries.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Filesystem or runtime I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Plan digest verification failed before applying an execution plan.
    #[error("plan digest mismatch: expected '{expected}', actual '{actual}'")]
    DigestMismatch { expected: String, actual: String },

    /// Execution plan profile does not match the active target environment.
    #[error("profile mismatch: {0}")]
    ProfileMismatch(String),

    /// Candidate or operation was rejected by `SafetyPolicy`.
    #[error("policy violation: {0}")]
    PolicyViolation(String),

    /// Path failed symlink or canonical boundary validation.
    #[error("unsafe path '{path}': {reason}")]
    UnsafePath { path: String, reason: String },

    /// Quarantine staging, manifest, or lifecycle failure.
    #[error("quarantine error: {0}")]
    Quarantine(String),

    /// Requested quarantine entry manifest was not found.
    #[error("quarantine entry not found: {0}")]
    QuarantineEntryNotFound(String),

    /// Restoring a quarantine entry would collide with an existing path.
    #[error("quarantine restore conflict at '{0}': destination already exists")]
    QuarantineConflict(String),

    /// Target detection or path resolution error from `PlatformAdapter`.
    #[error("platform error: {0}")]
    Platform(String),

    /// Rule loading or catalog error from `RuleProvider`.
    #[error("rule provider error: {0}")]
    RuleProvider(String),

    /// Invalid caller-supplied argument or identifier.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Convenience result alias using [`CoreError`].
pub type Result<T> = std::result::Result<T, CoreError>;
