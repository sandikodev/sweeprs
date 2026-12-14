//! Interactive command parsing for the line-buffered TUI prompt.

use crate::model::TuiPanel;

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
