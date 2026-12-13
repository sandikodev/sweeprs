//! Interactive terminal host binary for `sweeprs-tui`.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use sweeprs_core::{
    DefaultCleanerEngine, QuarantineManager, ScanRequest, TargetProfile, TuiRendererMode,
};
use sweeprs_platform::{config::load_effective_config, HostPlatformAdapter, PlatformDetector};
use sweeprs_rules::TomlRuleProvider;
use sweeprs_tui::{AnsiRenderer, CommandAction, PlainTextRenderer, TerminalRenderer, TuiHost};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("sweeprs-tui error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn select_renderer(args: &[String], is_tty: bool, no_color: bool) -> Box<dyn TerminalRenderer> {
    if args.iter().any(|arg| arg == "--plain") {
        return Box::new(PlainTextRenderer::new());
    }
    if args.iter().any(|arg| arg == "--ansi") || (is_tty && !no_color) {
        return Box::new(AnsiRenderer::new());
    }
    Box::new(PlainTextRenderer::new())
}

fn default_quarantine_dir(profile: &TargetProfile) -> PathBuf {
    if profile.target_id == "windows_native" {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            if !local_app_data.trim().is_empty() {
                return PathBuf::from(local_app_data)
                    .join("sweeprs")
                    .join("quarantine");
            }
        }
        return profile.cache_dir.join("sweeprs").join("quarantine");
    }

    if let Ok(xdg_data_home) = std::env::var("XDG_DATA_HOME") {
        if !xdg_data_home.trim().is_empty() {
            return PathBuf::from(xdg_data_home)
                .join("sweeprs")
                .join("quarantine");
        }
    }

    profile
        .home_dir
        .join(".local")
        .join("share")
        .join("sweeprs")
        .join("quarantine")
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let probe = PlatformDetector::new().detect_profile()?;
    let (_, cfg) = load_effective_config(&probe, None)?;
    let is_tty = io::stdout().is_terminal();
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let renderer: Box<dyn TerminalRenderer> = if args.iter().any(|a| a == "--plain") {
        Box::new(PlainTextRenderer::new())
    } else if args.iter().any(|a| a == "--ansi") {
        Box::new(AnsiRenderer::new())
    } else {
        match cfg.tui.renderer {
            TuiRendererMode::Plain => Box::new(PlainTextRenderer::new()),
            TuiRendererMode::Ansi => Box::new(AnsiRenderer::new()),
            TuiRendererMode::Auto => select_renderer(&args, is_tty, no_color),
        }
    };

    let platform = HostPlatformAdapter::new();
    let profile = platform.detect_profile()?;
    let rules = TomlRuleProvider::with_embedded_defaults()?;
    let quarantine = QuarantineManager::new(default_quarantine_dir(&profile))?;
    let engine = DefaultCleanerEngine::new(platform, rules, quarantine);
    let host = TuiHost::new(engine);

    host.scan(&ScanRequest::default())?;
    print_frame(&renderer.render(&host.snapshot()))?;

    let stdin = io::stdin();
    let mut line = String::new();
    let mut lock = stdin.lock();
    loop {
        line.clear();
        let bytes = lock.read_line(&mut line)?;
        if bytes == 0 {
            break;
        }
        match host.handle_command(&line) {
            CommandAction::Ignored => continue,
            CommandAction::Exit => break,
            CommandAction::Redraw => {
                print_frame(&renderer.render(&host.snapshot()))?;
            }
        }
    }

    Ok(())
}

fn print_frame(frame: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(frame.as_bytes())?;
    stdout.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sweeprs_tui::TuiViewModel;

    #[test]
    fn renderer_selection_respects_tty_no_color_and_flags() {
        let vm = TuiViewModel::new();
        assert!(select_renderer(&[], true, false)
            .render(&vm)
            .starts_with("\x1b[2J\x1b[H"));
        assert!(!select_renderer(&[], true, true)
            .render(&vm)
            .contains('\x1b'));
        assert!(!select_renderer(&[], false, false)
            .render(&vm)
            .contains('\x1b'));
        assert!(!select_renderer(&["--plain".to_string()], true, false)
            .render(&vm)
            .contains('\x1b'));
        assert!(select_renderer(&["--ansi".to_string()], false, true)
            .render(&vm)
            .starts_with("\x1b[2J\x1b[H"));
    }
}
