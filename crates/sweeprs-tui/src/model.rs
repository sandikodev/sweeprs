//! Presentation state (`TuiViewModel`) driven by engine plans and events.

use sweeprs_core::{
    format_bytes, CleanupCandidate, EngineEvent, ExecutionMode, ExecutionOutcome, ExecutionPlan,
    ExecutionReport, QuarantineEntry, RiskTier, SkippedRule, TargetProfile,
};

use crate::render::{PlainTextRenderer, TerminalRenderer};

/// High-level lifecycle phase tracked by [`TuiViewModel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TuiPhase {
    Idle,
    Scanning,
    PlanReady,
    Applying,
    Completed,
    Error(String),
}

/// Active viewport tab displayed by a [`TerminalRenderer`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TuiPanel {
    Candidates,
    SkippedRules,
    Outcomes,
    EventLog,
    Quarantine,
}

impl TuiPanel {
    /// All panels in display tab order.
    pub const ALL: [Self; 5] = [
        Self::Candidates,
        Self::SkippedRules,
        Self::Outcomes,
        Self::EventLog,
        Self::Quarantine,
    ];

    /// Cycles to the next UI panel.
    pub fn next(self) -> Self {
        match self {
            Self::Candidates => Self::SkippedRules,
            Self::SkippedRules => Self::Outcomes,
            Self::Outcomes => Self::EventLog,
            Self::EventLog => Self::Quarantine,
            Self::Quarantine => Self::Candidates,
        }
    }

    /// Parses a panel name from `config.toml` (`[tui].default_panel`).
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "skipped_rules" | "skipped" => Self::SkippedRules,
            "outcomes" => Self::Outcomes,
            "event_log" | "events" => Self::EventLog,
            "quarantine" => Self::Quarantine,
            _ => Self::Candidates,
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Candidates => "Candidates",
            Self::SkippedRules => "Skipped Rules",
            Self::Outcomes => "Outcomes",
            Self::EventLog => "Events",
            Self::Quarantine => "Quarantine",
        }
    }

    pub(crate) const fn tab_label(self) -> &'static str {
        match self {
            Self::Candidates => "[1] Candidates",
            Self::SkippedRules => "[2] Skipped",
            Self::Outcomes => "[3] Outcomes",
            Self::EventLog => "[4] Events",
            Self::Quarantine => "[5] Quarantine",
        }
    }
}

/// Pure presentation state driven solely by [`ExecutionPlan`] and [`EngineEvent`] updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiViewModel {
    pub phase: TuiPhase,
    pub active_panel: TuiPanel,
    pub profile: Option<TargetProfile>,
    pub plan_id: Option<String>,
    pub plan_digest: Option<String>,
    pub max_risk_tier: Option<RiskTier>,
    pub plan: Option<ExecutionPlan>,
    pub candidates: Vec<CleanupCandidate>,
    pub skipped_rules: Vec<SkippedRule>,
    pub evaluated_rule_count: usize,
    pub total_estimated_bytes: u64,
    pub selected_index: usize,
    pub apply_mode: Option<ExecutionMode>,
    pub apply_total: usize,
    pub apply_completed: usize,
    pub outcomes: Vec<ExecutionOutcome>,
    pub quarantine_entries: Vec<QuarantineEntry>,
    pub report: Option<ExecutionReport>,
    pub event_log: Vec<String>,
    pub status_message: String,
    pub show_mascot: bool,
}

impl Default for TuiViewModel {
    fn default() -> Self {
        Self::new()
    }
}

impl TuiViewModel {
    /// Creates an empty [`TuiViewModel`] in [`TuiPhase::Idle`].
    pub fn new() -> Self {
        Self {
            phase: TuiPhase::Idle,
            active_panel: TuiPanel::Candidates,
            profile: None,
            plan_id: None,
            plan_digest: None,
            max_risk_tier: None,
            plan: None,
            candidates: Vec::new(),
            skipped_rules: Vec::new(),
            evaluated_rule_count: 0,
            total_estimated_bytes: 0,
            selected_index: 0,
            apply_mode: None,
            apply_total: 0,
            apply_completed: 0,
            outcomes: Vec::new(),
            quarantine_entries: Vec::new(),
            report: None,
            event_log: Vec::new(),
            status_message: "Ready".to_string(),
            show_mascot: true,
        }
    }

    /// Applies a streamed [`EngineEvent`] to update view state incrementally.
    pub fn apply_event(&mut self, event: &EngineEvent) {
        match event {
            EngineEvent::ScanStarted { request, profile } => {
                self.phase = TuiPhase::Scanning;
                self.profile = Some(profile.clone());
                self.max_risk_tier = Some(request.max_risk_tier);
                self.plan_id = None;
                self.plan_digest = None;
                self.plan = None;
                self.candidates.clear();
                self.skipped_rules.clear();
                self.evaluated_rule_count = 0;
                self.total_estimated_bytes = 0;
                self.selected_index = 0;
                self.apply_mode = None;
                self.apply_total = 0;
                self.apply_completed = 0;
                self.outcomes.clear();
                self.report = None;
                self.status_message = format!(
                    "Scanning {} ({}) up to risk={}",
                    profile.target_id, profile.boundary, request.max_risk_tier
                );
                self.push_log(self.status_message.clone());
            }
            EngineEvent::RuleEvaluated {
                rule_id,
                matched_candidates,
            } => {
                self.evaluated_rule_count += 1;
                if *matched_candidates > 0 {
                    self.push_log(format!(
                        "Evaluated {rule_id}: {matched_candidates} candidate(s)"
                    ));
                }
            }
            EngineEvent::RuleSkipped { rule_id, reason } => {
                self.skipped_rules.push(SkippedRule {
                    rule_id: rule_id.clone(),
                    reason: reason.clone(),
                });
                self.push_log(format!("Skipped {rule_id}: {reason}"));
            }
            EngineEvent::CandidateDiscovered { candidate } => {
                self.total_estimated_bytes = self
                    .total_estimated_bytes
                    .saturating_add(candidate.estimated_bytes);
                self.candidates.push(candidate.clone());
                let adv = if candidate.advisory_only {
                    " [advisory_only]"
                } else {
                    ""
                };
                self.push_log(format!(
                    "Candidate {} [{}]{}: {} ({})",
                    candidate.id,
                    candidate.risk_tier,
                    adv,
                    candidate.path.display(),
                    format_bytes(candidate.estimated_bytes)
                ));
            }
            EngineEvent::PlanCreated {
                plan_id,
                plan_digest,
                candidate_count,
                total_estimated_bytes,
            } => {
                self.phase = TuiPhase::PlanReady;
                self.plan_id = Some(plan_id.clone());
                self.plan_digest = Some(plan_digest.clone());
                self.total_estimated_bytes = *total_estimated_bytes;
                self.status_message = format!(
                    "Plan {plan_id} ready: {candidate_count} candidate(s), {}",
                    format_bytes(*total_estimated_bytes)
                );
                self.push_log(self.status_message.clone());
            }
            EngineEvent::ApplyStarted {
                plan_id,
                plan_digest,
                mode,
                candidate_count,
            } => {
                self.phase = TuiPhase::Applying;
                self.active_panel = TuiPanel::Outcomes;
                self.plan_id = Some(plan_id.clone());
                self.plan_digest = Some(plan_digest.clone());
                self.apply_mode = Some(*mode);
                self.apply_total = *candidate_count;
                self.apply_completed = 0;
                self.selected_index = 0;
                self.outcomes.clear();
                self.report = None;
                self.status_message =
                    format!("Applying {plan_id} in {mode} mode ({candidate_count} candidate(s))");
                self.push_log(self.status_message.clone());
            }
            EngineEvent::CandidateProcessed { outcome } => {
                self.apply_completed += 1;
                self.outcomes.push(outcome.clone());
                self.push_log(format!(
                    "Outcome {} [{}]: {} ({})",
                    outcome.candidate_id,
                    outcome.status,
                    outcome.path.display(),
                    format_bytes(outcome.bytes_reclaimed)
                ));
            }
            EngineEvent::ApplyCompleted { report } => {
                self.phase = TuiPhase::Completed;
                self.report = Some(report.clone());
                self.outcomes = report.outcomes.clone();
                self.apply_completed = report.outcomes.len();
                self.apply_total = report.outcomes.len();
                self.status_message = format!(
                    "Completed {}: reclaimed {}, blocked={}, failed={}",
                    report.plan_id,
                    format_bytes(report.total_reclaimed_bytes),
                    report.blocked_count,
                    report.failed_count
                );
                self.push_log(self.status_message.clone());
            }
            EngineEvent::QuarantineRestored {
                entry_id,
                restored_path,
            } => {
                self.status_message = format!("Restored {entry_id} -> {}", restored_path.display());
                self.push_log(self.status_message.clone());
            }
            EngineEvent::QuarantinePurged {
                entry_id,
                bytes_purged,
            } => {
                self.status_message =
                    format!("Purged {entry_id} ({})", format_bytes(*bytes_purged));
                self.push_log(self.status_message.clone());
            }
            EngineEvent::DiskAnalysisCompleted {
                root,
                total_bytes,
                total_files,
                entry_count,
            } => {
                self.status_message = format!(
                    "Analyzed {}: {} across {total_files} file(s), {entry_count} entry(s)",
                    root.display(),
                    format_bytes(*total_bytes)
                );
                self.push_log(self.status_message.clone());
            }
        }
    }

    /// Binds a finalized [`ExecutionPlan`] produced by `CleanerEngine::scan`.
    pub fn set_plan(&mut self, plan: ExecutionPlan) {
        self.profile = Some(plan.profile.clone());
        self.plan_id = Some(plan.plan_id.clone());
        self.plan_digest = Some(plan.plan_digest.clone());
        self.max_risk_tier = Some(plan.max_risk_tier);
        self.candidates = plan.candidates.clone();
        self.skipped_rules = plan.skipped_rules.clone();
        self.total_estimated_bytes = plan.total_estimated_bytes;
        self.plan = Some(plan);
        self.phase = TuiPhase::PlanReady;
        self.clamp_selection();
    }

    /// Transitions the view model into [`TuiPhase::Error`].
    pub fn set_error(&mut self, message: impl Into<String>) {
        let msg = message.into();
        self.status_message = msg.clone();
        self.phase = TuiPhase::Error(msg.clone());
        self.push_log(format!("Error: {msg}"));
    }

    /// Moves selection cursor down within the active list panel.
    pub fn select_next(&mut self) {
        let len = self.active_list_len();
        if len > 0 && self.selected_index + 1 < len {
            self.selected_index += 1;
        }
    }

    /// Moves selection cursor up within the active list panel.
    pub fn select_prev(&mut self) {
        if self.selected_index > 0 {
            self.selected_index -= 1;
        }
    }

    /// Switches to a specific [`TuiPanel`] and clamps the selection cursor.
    pub fn switch_panel(&mut self, panel: TuiPanel) {
        self.active_panel = panel;
        self.selected_index = 0;
        self.clamp_selection();
    }

    /// Cycles to the next [`TuiPanel`].
    pub fn next_panel(&mut self) {
        let next = self.active_panel.next();
        self.switch_panel(next);
    }

    /// Returns the currently highlighted [`CleanupCandidate`] when viewing [`TuiPanel::Candidates`].
    pub fn selected_candidate(&self) -> Option<&CleanupCandidate> {
        if self.active_panel != TuiPanel::Candidates {
            return None;
        }
        self.candidates.get(self.selected_index)
    }

    /// Returns the currently highlighted [`QuarantineEntry`] when viewing [`TuiPanel::Quarantine`].
    pub fn selected_quarantine_entry(&self) -> Option<&QuarantineEntry> {
        if self.active_panel != TuiPanel::Quarantine {
            return None;
        }
        self.quarantine_entries.get(self.selected_index)
    }

    /// Returns apply completion ratio in `0.0..=1.0`.
    pub fn apply_progress_ratio(&self) -> f64 {
        if self.apply_total == 0 {
            return 0.0;
        }
        (self.apply_completed as f64 / self.apply_total as f64).clamp(0.0, 1.0)
    }

    /// Renders a clean plain-text terminal frame from current state.
    pub fn render_frame(&self) -> String {
        PlainTextRenderer.render(self)
    }

    /// Renders the current state using any [`TerminalRenderer`].
    pub fn render_with(&self, renderer: &dyn TerminalRenderer) -> String {
        renderer.render(self)
    }

    fn active_list_len(&self) -> usize {
        match self.active_panel {
            TuiPanel::Candidates => self.candidates.len(),
            TuiPanel::SkippedRules => self.skipped_rules.len(),
            TuiPanel::Outcomes => self.outcomes.len(),
            TuiPanel::EventLog => self.event_log.len(),
            TuiPanel::Quarantine => self.quarantine_entries.len(),
        }
    }

    pub(crate) fn clamp_selection(&mut self) {
        let len = self.active_list_len();
        if len == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= len {
            self.selected_index = len - 1;
        }
    }

    pub(crate) fn push_log(&mut self, line: String) {
        const MAX_LOG_ENTRIES: usize = 200;
        if self.event_log.len() >= MAX_LOG_ENTRIES {
            self.event_log.remove(0);
        }
        self.event_log.push(line);
    }

    pub(crate) fn panel_count(&self, panel: TuiPanel) -> usize {
        match panel {
            TuiPanel::Candidates => self.candidates.len(),
            TuiPanel::SkippedRules => self.skipped_rules.len(),
            TuiPanel::Outcomes => self.outcomes.len(),
            TuiPanel::EventLog => self.event_log.len(),
            TuiPanel::Quarantine => self.quarantine_entries.len(),
        }
    }
}
