//! `sweeprs-tui` — Decoupled terminal UI view-model and [`EventSink`] consumer.
//!
//! All OS probing, rule evaluation, policy validation, and filesystem mutations
//! remain strictly in `sweeprs-core`, `sweeprs-platform`, and `sweeprs-rules`.
//!
//! Module map: `model` (view state), `render` (plain/ANSI renderers),
//! `host` (engine orchestration + event folding), `command` (prompt parsing).

pub mod command;
pub mod host;
pub(crate) mod mascot;
pub mod model;
pub mod render;

pub use command::TuiCommand;
pub use host::{CommandAction, TuiEventConsumer, TuiHost};
pub use model::{TuiPanel, TuiPhase, TuiViewModel};
pub use render::{AnsiRenderer, PlainTextRenderer, TerminalRenderer};

#[cfg(test)]
mod tests;
