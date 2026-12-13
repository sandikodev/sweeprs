//! Structured engine event streaming types and sinks.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::model::{
    CleanupCandidate, ExecutionMode, ExecutionOutcome, ExecutionReport, ScanRequest, TargetProfile,
};

/// Structured lifecycle events emitted during `CleanerEngine` and `QuarantineManager` work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EngineEvent {
    /// Emitted when a scan begins against a `TargetProfile`.
    ScanStarted {
        request: ScanRequest,
        profile: TargetProfile,
    },
    /// Emitted after a rule has finished path resolution and measurement.
    RuleEvaluated {
        rule_id: String,
        matched_candidates: usize,
    },
    /// Emitted when a rule or candidate is skipped due to compatibility or safety policy.
    RuleSkipped { rule_id: String, reason: String },
    /// Emitted when a validated cleanup candidate is added to the execution plan.
    CandidateDiscovered { candidate: CleanupCandidate },
    /// Emitted once the `ExecutionPlan` and its SHA-256 digest have been finalized.
    PlanCreated {
        plan_id: String,
        plan_digest: String,
        candidate_count: usize,
        total_estimated_bytes: u64,
    },
    /// Emitted immediately before applying an `ExecutionPlan` (after digest verification).
    ApplyStarted {
        plan_id: String,
        plan_digest: String,
        mode: ExecutionMode,
        candidate_count: usize,
    },
    /// Emitted after an individual candidate is staged, deleted, skipped, or blocked.
    CandidateProcessed { outcome: ExecutionOutcome },
    /// Emitted when `apply` completes and an `ExecutionReport` has been assembled.
    ApplyCompleted { report: ExecutionReport },
    /// Emitted when a quarantined artifact is restored to its original path.
    QuarantineRestored {
        entry_id: String,
        restored_path: PathBuf,
    },
    /// Emitted when a quarantined artifact is permanently purged.
    QuarantinePurged { entry_id: String, bytes_purged: u64 },
    /// Emitted when a read-only disk usage analysis finishes.
    DiskAnalysisCompleted {
        root: PathBuf,
        total_bytes: u64,
        total_files: u64,
        entry_count: usize,
    },
}

/// Observer interface for consuming [`EngineEvent`] notifications synchronously.
pub trait EventSink: Send + Sync {
    /// Receive a single structured engine event.
    fn emit(&self, event: EngineEvent);
}

impl<T: EventSink + ?Sized> EventSink for Arc<T> {
    fn emit(&self, event: EngineEvent) {
        (**self).emit(event);
    }
}

/// Zero-overhead event sink that discards all events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSink;

impl EventSink for NoopSink {
    fn emit(&self, _event: EngineEvent) {}
}

/// Thread-safe in-memory event sink useful for tests, audit logs, and external bundling.
#[derive(Debug, Default)]
pub struct VecSink {
    events: Mutex<Vec<EngineEvent>>,
}

impl VecSink {
    /// Creates an empty [`VecSink`].
    pub fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    /// Returns a cloned snapshot of all events recorded so far.
    pub fn events(&self) -> Vec<EngineEvent> {
        self.events.lock().expect("VecSink mutex poisoned").clone()
    }

    /// Clears all recorded events.
    pub fn clear(&self) {
        self.events.lock().expect("VecSink mutex poisoned").clear();
    }

    /// Returns the number of recorded events.
    pub fn len(&self) -> usize {
        self.events.lock().expect("VecSink mutex poisoned").len()
    }

    /// Returns `true` if no events have been recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl EventSink for VecSink {
    fn emit(&self, event: EngineEvent) {
        self.events
            .lock()
            .expect("VecSink mutex poisoned")
            .push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vec_sink_records_and_clears_events() {
        let sink = VecSink::new();
        assert!(sink.is_empty());

        sink.emit(EngineEvent::RuleSkipped {
            rule_id: "test.rule".to_string(),
            reason: "target mismatch".to_string(),
        });
        assert_eq!(sink.len(), 1);
        assert_eq!(sink.events().len(), 1);

        sink.clear();
        assert!(sink.is_empty());
    }
}
