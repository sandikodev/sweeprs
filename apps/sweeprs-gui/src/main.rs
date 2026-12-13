//! `sweeprs-gui` — Native CPU-rendered desktop GUI & multi-DE system tray (powered by `cpui`).
//!
//! All policy checks, rule loading, quarantine staging, and virtual target boundaries
//! stay inside `sweeprs-gui-core`, `sweeprs-platform`, `sweeprs-rules`, and `sweeprs-core`.

#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod state;
mod tray_bridge;
mod views;
mod worker;

use state::{SweeprsApp, main_window_options};

fn main() -> Result<(), cpui::Error> {
    let target_spec = parse_target_arg(std::env::args().skip(1));
    let app = SweeprsApp::new(target_spec);
    let options = main_window_options(app.cpui_appearance());
    cpui::run(options, app)
}

fn parse_target_arg(mut args: impl Iterator<Item = String>) -> Option<String> {
    while let Some(arg) = args.next() {
        if arg == "--target" {
            return args.next();
        }
        if let Some(val) = arg.strip_prefix("--target=") {
            return Some(val.to_string());
        }
    }
    None
}
