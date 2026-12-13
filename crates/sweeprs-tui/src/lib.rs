//! `sweeprs-tui` — Decoupled terminal UI view-model and [`EventSink`] consumer.
//!
//! All OS probing, rule evaluation, policy validation, and filesystem mutations
//! remain strictly in `sweeprs-core`, `sweeprs-platform`, and `sweeprs-rules`.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

mod mascot;

use sweeprs_core::{
    format_bytes, AnalyzeRequest, ApplyRequest, CleanerEngine, CleanupCandidate, CoreError,
    DefaultCleanerEngine, EngineEvent, EventSink, ExecutionMode, ExecutionOutcome, ExecutionPlan,
    ExecutionReport, PlatformAdapter, QuarantineEntry, Result, RiskTier, RuleProvider, ScanRequest,
    SkippedRule, TargetProfile,
};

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

    const fn tab_label(self) -> &'static str {
        match self {
            Self::Candidates => "[1] Candidates",
            Self::SkippedRules => "[2] Skipped",
            Self::Outcomes => "[3] Outcomes",
            Self::EventLog => "[4] Events",
            Self::Quarantine => "[5] Quarantine",
        }
    }
}

/// Renders a [`TuiViewModel`] snapshot into a terminal frame string.
pub trait TerminalRenderer {
    /// Formats `view` into a complete terminal frame.
    fn render(&self, view: &TuiViewModel) -> String;
}

/// Plain-text [`TerminalRenderer`] emitting ASCII output without ANSI escape sequences.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PlainTextRenderer;

impl PlainTextRenderer {
    /// Creates a new [`PlainTextRenderer`].
    pub const fn new() -> Self {
        Self
    }
}

impl TerminalRenderer for PlainTextRenderer {
    fn render(&self, view: &TuiViewModel) -> String {
        render_view(view, RenderMode::Plain)
    }
}

/// Pure-Rust ANSI/VT100 [`TerminalRenderer`] emitting clear-screen (`\x1b[2J\x1b[H`),
/// bold header, color-coded [`RiskTier`] badges, `[ADVISORY]` tags, selected-row
/// highlight, panel tab bar, and bottom status/keybinding bar.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AnsiRenderer;

impl AnsiRenderer {
    /// Creates a new [`AnsiRenderer`].
    pub const fn new() -> Self {
        Self
    }
}

impl TerminalRenderer for AnsiRenderer {
    fn render(&self, view: &TuiViewModel) -> String {
        render_view(view, RenderMode::Ansi)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RenderMode {
    Plain,
    Ansi,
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

    fn clamp_selection(&mut self) {
        let len = self.active_list_len();
        if len == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= len {
            self.selected_index = len - 1;
        }
    }

    fn push_log(&mut self, line: String) {
        const MAX_LOG_ENTRIES: usize = 200;
        if self.event_log.len() >= MAX_LOG_ENTRIES {
            self.event_log.remove(0);
        }
        self.event_log.push(line);
    }

    fn panel_count(&self, panel: TuiPanel) -> usize {
        match panel {
            TuiPanel::Candidates => self.candidates.len(),
            TuiPanel::SkippedRules => self.skipped_rules.len(),
            TuiPanel::Outcomes => self.outcomes.len(),
            TuiPanel::EventLog => self.event_log.len(),
            TuiPanel::Quarantine => self.quarantine_entries.len(),
        }
    }
}

fn render_view(view: &TuiViewModel, mode: RenderMode) -> String {
    let mut buf = String::new();
    if mode == RenderMode::Ansi && view.show_mascot {
        buf.push_str("\x1b[2J\x1b[H");
    }

    render_header(view, mode, &mut buf);
    render_tab_bar(view, mode, &mut buf);
    render_divider(mode, &mut buf);
    render_active_panel(view, mode, &mut buf);
    render_divider(mode, &mut buf);
    render_footer(view, mode, &mut buf);
    buf
}

fn render_header(view: &TuiViewModel, mode: RenderMode, buf: &mut String) {
    let mut info_lines = Vec::new();
    match mode {
        RenderMode::Plain => {
            info_lines.push("=== sweeprs TUI ===".to_string());
        }
        RenderMode::Ansi => {
            info_lines.push("\x1b[1;36m=== sweeprs TUI ===\x1b[0m".to_string());
        }
    }

    if let Some(profile) = &view.profile {
        let tags = if profile.family_tags.is_empty() {
            "-".to_string()
        } else {
            profile.family_tags.join(",")
        };
        info_lines.push(format!(
            "Host: {} [{}] (abi={}) | Boundary: {} | Privilege: {} | Immutable: {}",
            profile.target_id,
            tags,
            profile.abi,
            profile.boundary,
            profile.privilege,
            profile.is_immutable
        ));
    } else {
        info_lines.push("Host: <not probed>".to_string());
    }

    let phase_label = format_phase(&view.phase, mode);
    info_lines.push(format!(
        "Phase: {phase_label} | Panel: {} | Status: {}",
        view.active_panel.title(),
        view.status_message
    ));

    if let (Some(plan_id), Some(digest)) = (&view.plan_id, &view.plan_digest) {
        info_lines.push(format!(
            "Plan: {plan_id} | Digest: {digest} | Est. Reclaimable: {}",
            format_bytes(view.total_estimated_bytes)
        ));
    }

    if mode == RenderMode::Ansi && view.show_mascot {
        let rows = mascot::SWEEPY_ANSI_MASCOT.len().max(info_lines.len());
        for idx in 0..rows {
            let art = mascot::SWEEPY_ANSI_MASCOT
                .get(idx)
                .copied()
                .unwrap_or("                ");
            let info = info_lines.get(idx).map(String::as_str).unwrap_or("");
            if info.is_empty() {
                let _ = writeln!(buf, "{art}");
            } else {
                let _ = writeln!(buf, "{art}  {info}");
            }
        }
    } else {
        for line in info_lines {
            let _ = writeln!(buf, "{line}");
        }
    }

    if matches!(view.phase, TuiPhase::Applying | TuiPhase::Completed) && view.apply_total > 0 {
        let pct = (view.apply_progress_ratio() * 100.0).round() as u64;
        let _ = writeln!(
            buf,
            "Progress: {}/{} ({pct}%)",
            view.apply_completed, view.apply_total
        );
    }
}

fn render_tab_bar(view: &TuiViewModel, mode: RenderMode, buf: &mut String) {
    let tabs: Vec<String> = TuiPanel::ALL
        .iter()
        .map(|&panel| {
            let count = view.panel_count(panel);
            let label = format!("{} ({count})", panel.tab_label());
            match mode {
                RenderMode::Plain => label,
                RenderMode::Ansi => {
                    if panel == view.active_panel {
                        format!("\x1b[1;7m {label} \x1b[0m")
                    } else {
                        format!("\x1b[2m {label} \x1b[0m")
                    }
                }
            }
        })
        .collect();

    match mode {
        RenderMode::Plain => {
            let _ = writeln!(buf, "Tabs: {}", tabs.join("  "));
        }
        RenderMode::Ansi => {
            let _ = writeln!(buf, "\x1b[1mTabs:\x1b[0m {}", tabs.join(" "));
        }
    }
}

fn render_divider(mode: RenderMode, buf: &mut String) {
    const RULE: &str = "------------------------------------------------------------";
    match mode {
        RenderMode::Plain => {
            let _ = writeln!(buf, "{RULE}");
        }
        RenderMode::Ansi => {
            let _ = writeln!(buf, "\x1b[2m{RULE}\x1b[0m");
        }
    }
}

fn render_active_panel(view: &TuiViewModel, mode: RenderMode, buf: &mut String) {
    match view.active_panel {
        TuiPanel::Candidates => {
            if view.candidates.is_empty() {
                let _ = writeln!(buf, "  (no cleanup candidates)");
                return;
            }
            for (idx, c) in view.candidates.iter().enumerate() {
                let selected = idx == view.selected_index;
                let marker = if selected { ">" } else { " " };
                let risk = format_risk_badge(c.risk_tier, mode);
                let adv = format_advisory_tag(c.advisory_only, mode);
                let row = format!(
                    "{marker} {} | {risk} | {} | {}{} | {}",
                    c.id,
                    c.target_kind,
                    format_bytes(c.estimated_bytes),
                    adv,
                    c.path.display()
                );
                write_panel_row(buf, &row, selected, mode);
            }
        }
        TuiPanel::SkippedRules => {
            if view.skipped_rules.is_empty() {
                let _ = writeln!(buf, "  (no skipped rules)");
                return;
            }
            for (idx, s) in view.skipped_rules.iter().enumerate() {
                let selected = idx == view.selected_index;
                let marker = if selected { ">" } else { " " };
                let row = format!("{marker} {}: {}", s.rule_id, s.reason);
                write_panel_row(buf, &row, selected, mode);
            }
        }
        TuiPanel::Outcomes => {
            if view.outcomes.is_empty() {
                let _ = writeln!(buf, "  (no apply outcomes yet)");
                return;
            }
            for (idx, o) in view.outcomes.iter().enumerate() {
                let selected = idx == view.selected_index;
                let marker = if selected { ">" } else { " " };
                let qid = o
                    .quarantine_entry_id
                    .as_deref()
                    .map(|id| format!(" [{id}]"))
                    .unwrap_or_default();
                let row = format!(
                    "{marker} {} | {} | {}{} | {}",
                    o.candidate_id,
                    o.status,
                    format_bytes(o.bytes_reclaimed),
                    qid,
                    o.detail
                );
                write_panel_row(buf, &row, selected, mode);
            }
        }
        TuiPanel::EventLog => {
            if view.event_log.is_empty() {
                let _ = writeln!(buf, "  (no events recorded)");
                return;
            }
            for (idx, entry) in view.event_log.iter().enumerate() {
                let selected = idx == view.selected_index;
                let marker = if selected { ">" } else { " " };
                let row = format!("{marker} {entry}");
                write_panel_row(buf, &row, selected, mode);
            }
        }
        TuiPanel::Quarantine => {
            if view.quarantine_entries.is_empty() {
                let _ = writeln!(buf, "  (no quarantined entries)");
                return;
            }
            for (idx, entry) in view.quarantine_entries.iter().enumerate() {
                let selected = idx == view.selected_index;
                let marker = if selected { ">" } else { " " };
                let row = format!(
                    "{marker} {} | {} | {} -> {}",
                    entry.entry_id,
                    format_bytes(entry.bytes),
                    entry.rule_id,
                    entry.original_path.display()
                );
                write_panel_row(buf, &row, selected, mode);
            }
        }
    }
}

fn write_panel_row(buf: &mut String, row: &str, selected: bool, mode: RenderMode) {
    if selected && mode == RenderMode::Ansi {
        // Re-enable reverse video after any inner SGR reset so the full row stays highlighted.
        let highlighted = row.replace("\x1b[0m", "\x1b[0;7m");
        let _ = writeln!(buf, "\x1b[7m{highlighted}\x1b[0m");
    } else {
        let _ = writeln!(buf, "{row}");
    }
}

fn render_footer(view: &TuiViewModel, mode: RenderMode, buf: &mut String) {
    match mode {
        RenderMode::Plain => {
            let _ = writeln!(
                buf,
                "Commands (+Enter): n|j=next p|k=prev 1-5=panel tab=next r=rescan a=apply restore purge profile analyze help q=quit"
            );
        }
        RenderMode::Ansi => {
            let phase = match &view.phase {
                TuiPhase::Idle => "Idle".to_string(),
                TuiPhase::Scanning => "Scanning".to_string(),
                TuiPhase::PlanReady => "PlanReady".to_string(),
                TuiPhase::Applying => "Applying".to_string(),
                TuiPhase::Completed => "Completed".to_string(),
                TuiPhase::Error(err) => format!("Error({err})"),
            };
            let _ = writeln!(
                buf,
                "\x1b[1;37;44m STATUS: {phase} | {} | {} \x1b[0m",
                view.active_panel.title(),
                view.status_message
            );
            let _ = writeln!(
                buf,
                "Commands (+Enter): \x1b[1mn\x1b[0m|\x1b[1mj\x1b[0m=next \x1b[1mp\x1b[0m|\x1b[1mk\x1b[0m=prev \x1b[1m1-5\x1b[0m=panel \x1b[1mtab\x1b[0m=next \x1b[1mr\x1b[0m=rescan \x1b[1ma\x1b[0m=apply \x1b[1mrestore\x1b[0m \x1b[1mpurge\x1b[0m \x1b[1mprofile\x1b[0m \x1b[1manalyze\x1b[0m \x1b[1mhelp\x1b[0m \x1b[1mq\x1b[0m=quit"
            );
        }
    }
}

fn format_phase(phase: &TuiPhase, mode: RenderMode) -> String {
    let raw = match phase {
        TuiPhase::Idle => "Idle".to_string(),
        TuiPhase::Scanning => "Scanning".to_string(),
        TuiPhase::PlanReady => "PlanReady".to_string(),
        TuiPhase::Applying => "Applying".to_string(),
        TuiPhase::Completed => "Completed".to_string(),
        TuiPhase::Error(err) => format!("Error({err})"),
    };
    if mode == RenderMode::Plain {
        return raw;
    }
    let color = match phase {
        TuiPhase::Idle => "2",
        TuiPhase::Scanning => "1;36",
        TuiPhase::PlanReady => "1;34",
        TuiPhase::Applying => "1;33",
        TuiPhase::Completed => "1;32",
        TuiPhase::Error(_) => "1;31",
    };
    format!("\x1b[{color}m{raw}\x1b[0m")
}

fn format_risk_badge(tier: RiskTier, mode: RenderMode) -> String {
    if mode == RenderMode::Plain {
        return tier.to_string();
    }
    match tier {
        RiskTier::Safe => "\x1b[1;32m[SAFE]\x1b[0m".to_string(),
        RiskTier::Moderate => "\x1b[1;33m[MODERATE]\x1b[0m".to_string(),
        RiskTier::Caution => "\x1b[1;35m[CAUTION]\x1b[0m".to_string(),
        RiskTier::Destructive => "\x1b[1;31m[DESTRUCTIVE]\x1b[0m".to_string(),
    }
}

fn format_advisory_tag(advisory_only: bool, mode: RenderMode) -> &'static str {
    if !advisory_only {
        return "";
    }
    match mode {
        RenderMode::Plain => " [advisory_only]",
        RenderMode::Ansi => " \x1b[1;36m[ADVISORY]\x1b[0m",
    }
}

/// Thread-safe [`EventSink`] adapter feeding [`EngineEvent`] updates into [`TuiViewModel`].
#[derive(Clone, Debug)]
pub struct TuiEventConsumer {
    model: Arc<Mutex<TuiViewModel>>,
}

impl TuiEventConsumer {
    /// Creates a [`TuiEventConsumer`] backed by an existing shared [`TuiViewModel`].
    pub fn new(model: Arc<Mutex<TuiViewModel>>) -> Self {
        Self { model }
    }

    /// Allocates a paired `(TuiEventConsumer, Arc<Mutex<TuiViewModel>>)`.
    pub fn shared() -> (Self, Arc<Mutex<TuiViewModel>>) {
        let model = Arc::new(Mutex::new(TuiViewModel::new()));
        (Self::new(Arc::clone(&model)), model)
    }

    /// Returns a reference to the shared [`TuiViewModel`] handle.
    pub fn view_model(&self) -> &Arc<Mutex<TuiViewModel>> {
        &self.model
    }
}

impl EventSink for TuiEventConsumer {
    fn emit(&self, event: EngineEvent) {
        if let Ok(mut guard) = self.model.lock() {
            guard.apply_event(&event);
        }
    }
}

/// Decoupled TUI host orchestrating [`DefaultCleanerEngine`] via [`TuiEventConsumer`].
pub struct TuiHost<P, R> {
    engine: DefaultCleanerEngine<P, R>,
    consumer: TuiEventConsumer,
    model: Arc<Mutex<TuiViewModel>>,
}

impl<P: PlatformAdapter, R: RuleProvider> TuiHost<P, R> {
    /// Creates a [`TuiHost`] wrapping `engine` with a fresh [`TuiViewModel`] and [`TuiEventConsumer`].
    pub fn new(engine: DefaultCleanerEngine<P, R>) -> Self {
        let (consumer, model) = TuiEventConsumer::shared();
        Self {
            engine,
            consumer,
            model,
        }
    }

    /// Returns a cloned snapshot of the current [`TuiViewModel`].
    pub fn snapshot(&self) -> TuiViewModel {
        self.model
            .lock()
            .expect("TuiViewModel mutex poisoned")
            .clone()
    }

    /// Provides mutable access to the view model for UI navigation actions.
    pub fn update_view<F, T>(&self, f: F) -> T
    where
        F: FnOnce(&mut TuiViewModel) -> T,
    {
        let mut guard = self.model.lock().expect("TuiViewModel mutex poisoned");
        f(&mut guard)
    }

    /// Runs an analyze-only scan through `CleanerEngine::scan`, streaming events into [`TuiViewModel`].
    pub fn scan(&self, request: &ScanRequest) -> Result<ExecutionPlan> {
        match self.engine.scan(request, &self.consumer) {
            Ok(plan) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_plan(plan.clone());
                }
                Ok(plan)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Probes the active [`TargetProfile`] and updates [`TuiViewModel::profile`].
    pub fn probe_profile(&self) -> Result<TargetProfile> {
        match self.engine.profile() {
            Ok(profile) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.status_message =
                        format!("Profiled {} ({})", profile.target_id, profile.boundary);
                    guard.profile = Some(profile.clone());
                }
                Ok(profile)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Runs disk analysis on the target home directory (or `.`) and streams events into [`TuiViewModel`].
    pub fn analyze_default(&self) -> Result<()> {
        let root = self
            .engine
            .profile()
            .map(|p| p.home_dir)
            .unwrap_or_else(|_| std::path::PathBuf::from("."));
        let req = AnalyzeRequest {
            root,
            ..AnalyzeRequest::default()
        };
        match self.engine.analyze(&req, &self.consumer) {
            Ok(_) => Ok(()),
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Executes the currently loaded [`ExecutionPlan`] using its verified `plan_digest`.
    pub fn apply_current_plan(&self, mode: ExecutionMode) -> Result<ExecutionReport> {
        let plan = {
            let guard = self.model.lock().expect("TuiViewModel mutex poisoned");
            guard.plan.clone().ok_or_else(|| {
                CoreError::InvalidArgument("no ExecutionPlan loaded in TuiViewModel".to_string())
            })?
        };
        let expected_digest = plan.plan_digest.clone();
        let req = ApplyRequest {
            plan,
            expected_digest,
            mode,
        };
        match self.engine.apply(&req, &self.consumer) {
            Ok(report) => Ok(report),
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Refreshes the list of quarantined entries from the engine's [`QuarantineManager`].
    pub fn refresh_quarantine(&self) -> Result<Vec<QuarantineEntry>> {
        match self.engine.quarantine_manager().list(None) {
            Ok(entries) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.quarantine_entries = entries.clone();
                    guard.clamp_selection();
                }
                Ok(entries)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Restores a quarantined entry by `entry_id`, or the currently selected entry on
    /// [`TuiPanel::Quarantine`] when `entry_id` is `None`.
    pub fn restore_quarantine(&self, entry_id: Option<&str>) -> Result<QuarantineEntry> {
        let id = self.resolve_quarantine_entry_id(entry_id, "restore")?;
        match self.engine.quarantine_manager().restore(&id, false) {
            Ok(entry) => {
                if let Ok(mut guard) = self.model.lock() {
                    let msg = format!("Restored {id} -> {}", entry.original_path.display());
                    guard.status_message = msg.clone();
                    guard.push_log(msg);
                }
                let _ = self.refresh_quarantine();
                Ok(entry)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    /// Permanently purges a quarantined entry by `entry_id`, or the currently selected entry on
    /// [`TuiPanel::Quarantine`] when `entry_id` is `None`.
    pub fn purge_quarantine(&self, entry_id: Option<&str>) -> Result<QuarantineEntry> {
        let id = self.resolve_quarantine_entry_id(entry_id, "purge")?;
        match self.engine.quarantine_manager().purge(&id) {
            Ok(entry) => {
                if let Ok(mut guard) = self.model.lock() {
                    let msg = format!("Purged {id} ({})", format_bytes(entry.bytes));
                    guard.status_message = msg.clone();
                    guard.push_log(msg);
                }
                let _ = self.refresh_quarantine();
                Ok(entry)
            }
            Err(err) => {
                if let Ok(mut guard) = self.model.lock() {
                    guard.set_error(err.to_string());
                }
                Err(err)
            }
        }
    }

    fn resolve_quarantine_entry_id(&self, explicit: Option<&str>, verb: &str) -> Result<String> {
        if let Some(id) = explicit.map(str::trim).filter(|id| !id.is_empty()) {
            return Ok(id.to_string());
        }
        let mut guard = self.model.lock().expect("TuiViewModel mutex poisoned");
        if let Some(entry) = guard.selected_quarantine_entry() {
            return Ok(entry.entry_id.clone());
        }
        let msg = format!("Switch to [5] Quarantine and select an entry, or pass '{verb} <id>'");
        guard.status_message = msg.clone();
        Err(CoreError::InvalidArgument(msg))
    }

    /// Parses and executes a single interactive command line against the host.
    pub fn handle_command(&self, raw_input: &str) -> CommandAction {
        match TuiCommand::parse(raw_input) {
            Ok(TuiCommand::Noop) => CommandAction::Ignored,
            Ok(TuiCommand::Quit) => CommandAction::Exit,
            Ok(TuiCommand::NextItem) => {
                self.update_view(|vm| vm.select_next());
                CommandAction::Redraw
            }
            Ok(TuiCommand::PrevItem) => {
                self.update_view(|vm| vm.select_prev());
                CommandAction::Redraw
            }
            Ok(TuiCommand::SwitchPanel(panel)) => {
                self.update_view(|vm| vm.switch_panel(panel));
                if panel == TuiPanel::Quarantine {
                    let _ = self.refresh_quarantine();
                }
                CommandAction::Redraw
            }
            Ok(TuiCommand::NextPanel) => {
                let next_panel = self.update_view(|vm| {
                    vm.next_panel();
                    vm.active_panel
                });
                if next_panel == TuiPanel::Quarantine {
                    let _ = self.refresh_quarantine();
                }
                CommandAction::Redraw
            }
            Ok(TuiCommand::Rescan) => {
                let _ = self.scan(&ScanRequest::default());
                let _ = self.refresh_quarantine();
                CommandAction::Redraw
            }
            Ok(TuiCommand::Profile) => {
                let _ = self.probe_profile();
                CommandAction::Redraw
            }
            Ok(TuiCommand::Analyze) => {
                let _ = self.analyze_default();
                CommandAction::Redraw
            }
            Ok(TuiCommand::ApplyQuarantine) => {
                let _ = self.apply_current_plan(ExecutionMode::Quarantine);
                let _ = self.refresh_quarantine();
                CommandAction::Redraw
            }
            Ok(TuiCommand::Restore(id)) => {
                let _ = self.restore_quarantine(id.as_deref());
                CommandAction::Redraw
            }
            Ok(TuiCommand::Purge(id)) => {
                let _ = self.purge_quarantine(id.as_deref());
                CommandAction::Redraw
            }
            Ok(TuiCommand::Help) => {
                self.update_view(|vm| {
                    let help = "Help: n/j=next p/k=prev 1-5=panel tab=next-panel r=rescan a=apply restore [id] purge [id] target <spec> profile analyze q=quit";
                    vm.status_message = help.to_string();
                    vm.push_log(help.to_string());
                });
                CommandAction::Redraw
            }
            Err(unknown) => {
                self.update_view(|vm| {
                    vm.status_message =
                        format!("Unknown command '{unknown}' (type 'help' + Enter)");
                });
                CommandAction::Redraw
            }
        }
    }
}

/// Interactive command parsed from user terminal input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TuiCommand {
    Noop,
    NextItem,
    PrevItem,
    SwitchPanel(TuiPanel),
    NextPanel,
    Profile,
    Analyze,
    Rescan,
    ApplyQuarantine,
    Restore(Option<String>),
    Purge(Option<String>),
    Help,
    Quit,
}

impl TuiCommand {
    /// Parses a trimmed interactive line into a [`TuiCommand`].
    pub fn parse(raw_input: &str) -> std::result::Result<Self, String> {
        let cmd = raw_input.trim();
        if let Some(arg) = cmd.strip_prefix("restore") {
            if arg.is_empty() {
                return Ok(Self::Restore(None));
            }
            if let Some(rest) = arg.strip_prefix(char::is_whitespace) {
                let id = rest.trim();
                return Ok(Self::Restore((!id.is_empty()).then(|| id.to_string())));
            }
        }
        if let Some(arg) = cmd.strip_prefix("purge") {
            if arg.is_empty() {
                return Ok(Self::Purge(None));
            }
            if let Some(rest) = arg.strip_prefix(char::is_whitespace) {
                let id = rest.trim();
                return Ok(Self::Purge((!id.is_empty()).then(|| id.to_string())));
            }
        }
        match cmd {
            "" => Ok(Self::Noop),
            "q" | "quit" | "exit" => Ok(Self::Quit),
            "n" | "next" | "j" | "down" => Ok(Self::NextItem),
            "p" | "prev" | "k" | "up" => Ok(Self::PrevItem),
            "1" => Ok(Self::SwitchPanel(TuiPanel::Candidates)),
            "2" => Ok(Self::SwitchPanel(TuiPanel::SkippedRules)),
            "3" => Ok(Self::SwitchPanel(TuiPanel::Outcomes)),
            "4" => Ok(Self::SwitchPanel(TuiPanel::EventLog)),
            "5" | "quarantine" | "qlist" => Ok(Self::SwitchPanel(TuiPanel::Quarantine)),
            "tab" => Ok(Self::NextPanel),
            "profile" => Ok(Self::Profile),
            "analyze" => Ok(Self::Analyze),
            "r" | "rescan" => Ok(Self::Rescan),
            "a" | "apply" => Ok(Self::ApplyQuarantine),
            "help" | "?" => Ok(Self::Help),
            other => Err(other.to_string()),
        }
    }
}

/// Loop control action returned by [`TuiHost::handle_command`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CommandAction {
    Ignored,
    Redraw,
    Exit,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use sweeprs_core::{
        BoundaryPosture, CleanupFilter, OutcomeStatus, PrivilegeLevel, QuarantineManager,
        RuleDefinition, TargetKind,
    };

    static TUI_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct MockPlatform {
        profile: TargetProfile,
        resolved: HashMap<String, Vec<PathBuf>>,
    }

    impl PlatformAdapter for MockPlatform {
        fn detect_profile(&self) -> Result<TargetProfile> {
            Ok(self.profile.clone())
        }

        fn resolve_paths(
            &self,
            _profile: &TargetProfile,
            rule: &RuleDefinition,
            _include_hidden: bool,
        ) -> Result<Vec<PathBuf>> {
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
        fn load_rules(&self) -> Result<Vec<RuleDefinition>> {
            Ok(self.rules.clone())
        }
    }

    fn temp_workspace(label: &str) -> PathBuf {
        let id = TUI_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeprs-tui-test-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_profile(root: &Path) -> TargetProfile {
        TargetProfile {
            target_id: "linux".to_string(),
            family_tags: vec!["ubuntu".to_string(), "debian".to_string()],
            abi: "gnu".to_string(),
            init_system: Some("systemd".to_string()),
            is_immutable: false,
            privilege: PrivilegeLevel::User,
            boundary: BoundaryPosture::DirectHost,
            arch: "x86_64".to_string(),
            home_dir: root.to_path_buf(),
            temp_dir: root.join("tmp"),
            cache_dir: root.join(".cache"),
            confined_roots: Vec::new(),
            denied_prefixes: Vec::new(),
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn view_model_transitions_through_scan_and_apply_events() {
        let root = temp_workspace("events");
        let profile = sample_profile(&root);
        let mut vm = TuiViewModel::new();
        assert_eq!(vm.phase, TuiPhase::Idle);

        vm.apply_event(&EngineEvent::ScanStarted {
            request: ScanRequest::default(),
            profile: profile.clone(),
        });
        assert_eq!(vm.phase, TuiPhase::Scanning);
        assert_eq!(vm.profile, Some(profile));

        vm.apply_event(&EngineEvent::RuleSkipped {
            rule_id: "windows.wsl.vhd-compact".to_string(),
            reason: "target mismatch".to_string(),
        });
        assert_eq!(vm.skipped_rules.len(), 1);

        let cand = CleanupCandidate {
            id: "cand-0001".to_string(),
            rule_id: "common.test.cache".to_string(),
            path: root.join(".cache/demo"),
            estimated_bytes: 2048,
            file_count: 3,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::Cache,
            reason: "Matched test rule".to_string(),
            reversible: true,
            advisory_only: false,
            filter: CleanupFilter::default(),
        };
        let advisory_cand = CleanupCandidate {
            id: "cand-0002".to_string(),
            rule_id: "common.test.advisory".to_string(),
            path: root.join(".cache/ext4.vhdx"),
            estimated_bytes: 4096,
            file_count: 1,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::MaintenanceAdvisory,
            reason: "Advisory only".to_string(),
            reversible: true,
            advisory_only: true,
            filter: CleanupFilter::default(),
        };
        vm.apply_event(&EngineEvent::CandidateDiscovered {
            candidate: cand.clone(),
        });
        vm.apply_event(&EngineEvent::CandidateDiscovered {
            candidate: advisory_cand,
        });
        vm.apply_event(&EngineEvent::RuleEvaluated {
            rule_id: "common.test.cache".to_string(),
            matched_candidates: 2,
        });
        assert_eq!(vm.evaluated_rule_count, 1);
        assert_eq!(vm.candidates.len(), 2);
        assert_eq!(vm.total_estimated_bytes, 6144);

        vm.apply_event(&EngineEvent::PlanCreated {
            plan_id: "plan-1".to_string(),
            plan_digest: "sha256:abc".to_string(),
            candidate_count: 2,
            total_estimated_bytes: 6144,
        });
        assert_eq!(vm.phase, TuiPhase::PlanReady);
        assert_eq!(vm.selected_candidate(), Some(&cand));

        let pre_apply_frame = vm.render_frame();
        assert!(pre_apply_frame.contains("Host: linux [ubuntu,debian] (abi=gnu)"));
        assert!(pre_apply_frame.contains("cand-0002"));
        assert!(pre_apply_frame.contains("[advisory_only]"));

        vm.apply_event(&EngineEvent::ApplyStarted {
            plan_id: "plan-1".to_string(),
            plan_digest: "sha256:abc".to_string(),
            mode: ExecutionMode::Quarantine,
            candidate_count: 1,
        });
        assert_eq!(vm.phase, TuiPhase::Applying);
        assert_eq!(vm.active_panel, TuiPanel::Outcomes);

        let outcome = ExecutionOutcome {
            candidate_id: "cand-0001".to_string(),
            path: cand.path.clone(),
            rule_id: cand.rule_id.clone(),
            status: OutcomeStatus::Quarantined,
            bytes_reclaimed: 2048,
            quarantine_entry_id: Some("q-1".to_string()),
            detail: "Staged".to_string(),
        };
        vm.apply_event(&EngineEvent::CandidateProcessed {
            outcome: outcome.clone(),
        });
        assert_eq!(vm.apply_progress_ratio(), 1.0);

        let report = ExecutionReport {
            schema_version: sweeprs_core::CURRENT_SCHEMA_VERSION,
            plan_id: "plan-1".to_string(),
            plan_digest: "sha256:abc".to_string(),
            mode: ExecutionMode::Quarantine,
            outcomes: vec![outcome],
            total_reclaimed_bytes: 2048,
            blocked_count: 0,
            failed_count: 0,
        };
        vm.apply_event(&EngineEvent::ApplyCompleted {
            report: report.clone(),
        });
        assert_eq!(vm.phase, TuiPhase::Completed);
        assert_eq!(vm.report, Some(report));

        let rendered = vm.render_frame();
        assert!(rendered.contains("plan-1"));
        assert!(rendered.contains("Completed"));
        assert!(rendered.contains("cand-0001"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tui_event_consumer_and_host_drive_real_engine_without_duplicating_logic() {
        let root = temp_workspace("host");
        let cache_dir = root.join(".cache").join("tool");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("data.bin"), b"abcdef").unwrap();

        let profile = sample_profile(&root);
        let rule = RuleDefinition {
            id: "common.test.tui".to_string(),
            title: "TUI Test Cache".to_string(),
            description: "Synthetic cache target for TuiHost integration unit test.".to_string(),
            target_ids: vec!["linux".to_string()],
            family_tags: Vec::new(),
            abi_allowlist: Vec::new(),
            requires_privilege: PrivilegeLevel::User,
            sandbox_compatible: true,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::Cache,
            paths: vec![cache_dir.to_string_lossy().into_owned()],
            exclude_globs: vec!["*.lock".to_string()],
            min_age_hours: None,
            reversible: true,
            advisory_only: false,
            maintainers: vec!["sweeprs-test".to_string()],
            verification_notes: "Synthetic directory created in TUI unit test.".to_string(),
        };

        let mut resolved = HashMap::new();
        resolved.insert(rule.id.clone(), vec![cache_dir.clone()]);

        let quarantine = QuarantineManager::new(root.join(".quarantine")).unwrap();
        let engine = DefaultCleanerEngine::new(
            MockPlatform { profile, resolved },
            MockRules { rules: vec![rule] },
            quarantine,
        );
        let host = TuiHost::new(engine);

        let plan = host.scan(&ScanRequest::default()).unwrap();
        assert_eq!(plan.candidates.len(), 1);
        let snap1 = host.snapshot();
        assert_eq!(snap1.phase, TuiPhase::PlanReady);
        assert_eq!(snap1.candidates.len(), 1);

        let report = host.apply_current_plan(ExecutionMode::Quarantine).unwrap();
        assert_eq!(report.total_reclaimed_bytes, 6);
        assert!(!cache_dir.exists());

        let snap2 = host.snapshot();
        assert_eq!(snap2.phase, TuiPhase::Completed);
        assert_eq!(snap2.outcomes[0].status, OutcomeStatus::Quarantined);

        host.update_view(|vm| {
            vm.switch_panel(TuiPanel::EventLog);
            vm.select_next();
        });
        let snap3 = host.snapshot();
        assert_eq!(snap3.active_panel, TuiPanel::EventLog);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ansi_renderer_emits_vt100_sequences_badges_tabs_and_highlight() {
        let root = temp_workspace("ansi");
        let mut vm = TuiViewModel::new();
        vm.apply_event(&EngineEvent::ScanStarted {
            request: ScanRequest::default(),
            profile: sample_profile(&root),
        });
        let tiers = [
            (
                RiskTier::Safe,
                "cand-0001",
                false,
                "\x1b[1;32m[SAFE]\x1b[0m",
            ),
            (
                RiskTier::Moderate,
                "cand-0002",
                false,
                "\x1b[1;33m[MODERATE]\x1b[0m",
            ),
            (
                RiskTier::Caution,
                "cand-0003",
                true,
                "\x1b[1;35m[CAUTION]\x1b[0m",
            ),
            (
                RiskTier::Destructive,
                "cand-0004",
                false,
                "\x1b[1;31m[DESTRUCTIVE]\x1b[0m",
            ),
        ];
        for (tier, id, advisory, _) in tiers {
            vm.apply_event(&EngineEvent::CandidateDiscovered {
                candidate: CleanupCandidate {
                    id: id.to_string(),
                    rule_id: format!("common.test.{id}"),
                    path: root.join(".cache").join(id),
                    estimated_bytes: 1024,
                    file_count: 1,
                    risk_tier: tier,
                    target_kind: if advisory {
                        TargetKind::MaintenanceAdvisory
                    } else {
                        TargetKind::Cache
                    },
                    reason: "Synthetic test candidate".to_string(),
                    reversible: !matches!(tier, RiskTier::Destructive),
                    advisory_only: advisory,
                    filter: CleanupFilter::default(),
                },
            });
        }
        vm.apply_event(&EngineEvent::PlanCreated {
            plan_id: "plan-ansi".to_string(),
            plan_digest: "sha256:ansi".to_string(),
            candidate_count: 4,
            total_estimated_bytes: 4096,
        });
        vm.select_next(); // Highlight cand-0002 (Moderate)

        let ansi = AnsiRenderer::new();
        let frame = vm.render_with(&ansi);

        // Clear screen + bold header
        assert!(frame.starts_with("\x1b[2J\x1b[H"));
        assert!(frame.contains("\x1b[1;36m=== sweeprs TUI ===\x1b[0m"));

        // Color-coded RiskTier badges and [ADVISORY] tag
        assert!(frame.contains("[SAFE]"));
        assert!(frame.contains("\x1b[1;32m[SAFE]"));
        assert!(frame.contains("[MODERATE]"));
        assert!(frame.contains("[CAUTION]"));
        assert!(frame.contains("\x1b[1;35m[CAUTION]\x1b[0m"));
        assert!(frame.contains("[DESTRUCTIVE]"));
        assert!(frame.contains("\x1b[1;31m[DESTRUCTIVE]\x1b[0m"));
        assert!(frame.contains("\x1b[1;36m[ADVISORY]\x1b[0m"));

        // Selected row highlight (reverse video around cand-0002)
        assert!(frame.contains("\x1b[7m> cand-0002"));

        // Panel tab bar and bottom status/keybinding bar
        assert!(frame.contains("\x1b[1;7m [1] Candidates (4) \x1b[0m"));
        assert!(frame.contains("\x1b[2m [2] Skipped (0) \x1b[0m"));
        assert!(frame.contains("\x1b[2m [5] Quarantine (0) \x1b[0m"));
        assert!(frame.contains("\x1b[1;37;44m STATUS: PlanReady | Candidates |"));
        assert!(frame.contains("Commands (+Enter): \x1b[1mn\x1b[0m|\x1b[1mj\x1b[0m=next"));
        assert!(frame.contains("\x1b[1mq\x1b[0m=quit"));

        // PlainTextRenderer remains free of ANSI escape sequences
        let plain = PlainTextRenderer::new().render(&vm);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("[advisory_only]"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn interactive_command_handling_drives_navigation_panels_and_engine() {
        let root = temp_workspace("commands");
        let dir_a = root.join(".cache").join("alpha");
        let dir_b = root.join(".cache").join("beta");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join("a.bin"), b"1234").unwrap();
        fs::write(dir_b.join("b.bin"), b"5678").unwrap();

        let profile = sample_profile(&root);
        let rule = RuleDefinition {
            id: "common.test.cmd".to_string(),
            title: "Command Test Cache".to_string(),
            description: "Synthetic cache rule for interactive command tests.".to_string(),
            target_ids: vec!["linux".to_string()],
            family_tags: Vec::new(),
            abi_allowlist: Vec::new(),
            requires_privilege: PrivilegeLevel::User,
            sandbox_compatible: true,
            risk_tier: RiskTier::Safe,
            target_kind: TargetKind::Cache,
            paths: vec![
                dir_a.to_string_lossy().into_owned(),
                dir_b.to_string_lossy().into_owned(),
            ],
            exclude_globs: vec!["*.lock".to_string()],
            min_age_hours: None,
            reversible: true,
            advisory_only: false,
            maintainers: vec!["sweeprs-test".to_string()],
            verification_notes: "Synthetic directory created in TUI command unit test.".to_string(),
        };
        let mut resolved = HashMap::new();
        resolved.insert(rule.id.clone(), vec![dir_a.clone(), dir_b.clone()]);

        let quarantine = QuarantineManager::new(root.join(".quarantine")).unwrap();
        let engine = DefaultCleanerEngine::new(
            MockPlatform { profile, resolved },
            MockRules { rules: vec![rule] },
            quarantine,
        );
        let host = TuiHost::new(engine);

        assert_eq!(host.handle_command("   "), CommandAction::Ignored);
        assert_eq!(host.handle_command("profile"), CommandAction::Redraw);
        assert!(host.snapshot().profile.is_some());
        assert_eq!(host.handle_command("r"), CommandAction::Redraw);
        assert_eq!(host.snapshot().candidates.len(), 2);
        assert_eq!(host.snapshot().selected_index, 0);

        assert_eq!(host.handle_command("n"), CommandAction::Redraw);
        assert_eq!(host.snapshot().selected_index, 1);
        assert_eq!(host.handle_command("p"), CommandAction::Redraw);
        assert_eq!(host.snapshot().selected_index, 0);

        assert_eq!(host.handle_command("tab"), CommandAction::Redraw);
        assert_eq!(host.snapshot().active_panel, TuiPanel::SkippedRules);
        assert_eq!(host.handle_command("4"), CommandAction::Redraw);
        assert_eq!(host.snapshot().active_panel, TuiPanel::EventLog);
        assert_eq!(host.handle_command("1"), CommandAction::Redraw);
        assert_eq!(host.snapshot().active_panel, TuiPanel::Candidates);

        assert_eq!(host.handle_command("bogus"), CommandAction::Redraw);
        assert_eq!(
            host.snapshot().status_message,
            "Unknown command 'bogus' (type 'help' + Enter)"
        );

        assert_eq!(host.handle_command("help"), CommandAction::Redraw);
        assert!(host.snapshot().status_message.starts_with("Help:"));

        assert_eq!(host.handle_command("a"), CommandAction::Redraw);
        let after_apply = host.snapshot();
        assert_eq!(after_apply.phase, TuiPhase::Completed);
        assert_eq!(after_apply.active_panel, TuiPanel::Outcomes);
        assert_eq!(after_apply.outcomes.len(), 2);
        assert_eq!(after_apply.quarantine_entries.len(), 2);
        assert!(!dir_a.exists());
        assert!(!dir_b.exists());

        // Switch to Quarantine panel and restore the first entry interactively
        assert_eq!(host.handle_command("5"), CommandAction::Redraw);
        let q_snap = host.snapshot();
        assert_eq!(q_snap.active_panel, TuiPanel::Quarantine);
        assert_eq!(q_snap.quarantine_entries.len(), 2);
        let first_restored_path = q_snap.quarantine_entries[0].original_path.clone();

        assert_eq!(host.handle_command("restore"), CommandAction::Redraw);
        let after_restore = host.snapshot();
        assert_eq!(after_restore.quarantine_entries.len(), 1);
        assert!(first_restored_path.exists());

        // Purge the remaining quarantined entry interactively
        assert_eq!(host.handle_command("purge"), CommandAction::Redraw);
        assert!(host.snapshot().quarantine_entries.is_empty());

        assert_eq!(host.handle_command("q"), CommandAction::Exit);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tui_event_consumer_handles_disk_analysis_completed() {
        let (consumer, model) = TuiEventConsumer::shared();
        let root = PathBuf::from("/tmp/sweeprs-analyze-demo");
        consumer.emit(EngineEvent::DiskAnalysisCompleted {
            root: root.clone(),
            total_bytes: 2048,
            total_files: 7,
            entry_count: 3,
        });

        let snapshot = model.lock().expect("TuiViewModel mutex poisoned").clone();
        assert_eq!(snapshot.phase, TuiPhase::Idle);
        assert!(snapshot
            .status_message
            .contains("/tmp/sweeprs-analyze-demo"));
        assert!(snapshot.status_message.contains("2.00 KiB"));
        assert!(snapshot.status_message.contains("7 file(s)"));
        assert!(snapshot.status_message.contains("3 entry(s)"));
        assert_eq!(snapshot.event_log.len(), 1);
        assert_eq!(snapshot.event_log[0], snapshot.status_message);
        let frame = snapshot.render_frame();
        assert!(frame.contains("2.00 KiB"));
    }
}
