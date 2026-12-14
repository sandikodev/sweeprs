//! Terminal renderers: plain-text and pure-Rust ANSI/VT100 frames.

use std::fmt::Write as _;

use sweeprs_core::{format_bytes, RiskTier};

use crate::mascot;
use crate::model::{TuiPanel, TuiPhase, TuiViewModel};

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
                "Commands (+Enter): n|j=next p|k=prev 1-5=panel tab=next r=rescan a=apply restore [id] purge [id] profile analyze help target q=quit"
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
                "Commands (+Enter): \x1b[1mn\x1b[0m|\x1b[1mj\x1b[0m=next \x1b[1mp\x1b[0m|\x1b[1mk\x1b[0m=prev \x1b[1m1-5\x1b[0m=panel \x1b[1mtab\x1b[0m=next \x1b[1mr\x1b[0m=rescan \x1b[1ma\x1b[0m=apply \x1b[1mrestore [id]\x1b[0m \x1b[1mpurge [id]\x1b[0m \x1b[1mprofile\x1b[0m \x1b[1manalyze\x1b[0m \x1b[1mhelp\x1b[0m \x1b[1mtarget\x1b[0m \x1b[1mq\x1b[0m=quit"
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
