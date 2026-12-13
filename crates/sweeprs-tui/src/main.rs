//! Interactive terminal host binary for `sweeprs-tui`.

use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;

use sweeprs_core::{ScanRequest, TuiRendererMode};
use sweeprs_platform::runtime::build_host_runtime_for_target;
use sweeprs_rules::TomlRuleProvider;
use sweeprs_tui::{
    AnsiRenderer, CommandAction, PlainTextRenderer, TerminalRenderer, TuiHost, TuiPanel,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("sweeprs-tui error: {err}");
            ExitCode::FAILURE
        }
    }
}

struct CliArgs {
    plain: bool,
    ansi: bool,
    help: bool,
    target: Option<String>,
}

fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let mut parsed = CliArgs {
        plain: false,
        ansi: false,
        help: false,
        target: None,
    };
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--plain" => parsed.plain = true,
            "--ansi" => parsed.ansi = true,
            "-h" | "--help" => parsed.help = true,
            "--target" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("--target requires a target spec (e.g. host, wsl:Ubuntu)".into());
                };
                parsed.target = Some(val.clone());
                idx += 1;
            }
            arg if arg.starts_with("--target=") => {
                let val = &arg["--target=".len()..];
                if val.is_empty() {
                    return Err("--target= requires a non-empty target spec".into());
                }
                parsed.target = Some(val.to_string());
            }
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
        idx += 1;
    }
    Ok(parsed)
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

fn build_host_for_target(
    target_spec: &str,
    default_panel: Option<TuiPanel>,
) -> Result<
    (
        TuiHost<sweeprs_platform::HostPlatformAdapter, TomlRuleProvider>,
        sweeprs_core::SweeprsConfig,
    ),
    Box<dyn std::error::Error>,
> {
    let rules = TomlRuleProvider::with_embedded_defaults()?;
    let runtime = build_host_runtime_for_target(rules, None, None, false, target_spec, None)?;
    let cfg = runtime.config;
    let host = TuiHost::new(runtime.engine);
    host.update_view(|view| {
        view.show_mascot = cfg.tui.show_mascot;
        view.active_panel =
            default_panel.unwrap_or_else(|| TuiPanel::from_name(&cfg.tui.default_panel));
    });
    let scan_req = ScanRequest {
        include_hidden: cfg.general.include_hidden,
        ..ScanRequest::default()
    };
    host.scan(&scan_req)?;
    let _ = host.refresh_quarantine();
    Ok((host, cfg))
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = parse_args(&args)?;
    if cli.help {
        println!(
            "Usage: sweeprs-tui [--plain | --ansi] [--target <spec>]\n\
             \n\
             Interactive line-buffered commands (+Enter):\n\
               n/j, p/k     Move selection down / up\n\
               1-5, tab     Switch panel (1:Candidates 2:Skipped 3:Outcomes 4:Events 5:Quarantine)\n\
               r, a         Rescan / Apply plan (Quarantine)\n\
               restore [id] Restore quarantined entry (selected or by ID)\n\
               purge [id]   Permanently purge quarantined entry\n\
               target <id>  Switch target profile (e.g. host, wsl:Ubuntu)\n\
               profile      Probe target profile\n\
               analyze      Analyze disk usage\n\
               help, q      Show help / Quit"
        );
        return Ok(());
    }

    let initial_target = cli.target.as_deref().unwrap_or("host");
    let (mut host, mut cfg) = build_host_for_target(initial_target, None)?;
    if cli.target.is_none() {
        let configured_target = cfg.general.default_target.trim();
        if !configured_target.is_empty() && configured_target != "host" {
            let (rebuilt_host, rebuilt_cfg) = build_host_for_target(configured_target, None)?;
            host = rebuilt_host;
            cfg = rebuilt_cfg;
        }
    }

    let is_tty = io::stdout().is_terminal();
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let use_ansi = if cli.plain {
        false
    } else if cli.ansi {
        true
    } else {
        match cfg.tui.renderer {
            TuiRendererMode::Plain => false,
            TuiRendererMode::Ansi => true,
            TuiRendererMode::Auto => is_tty && !no_color,
        }
    };
    let renderer: Box<dyn TerminalRenderer> = if use_ansi {
        Box::new(AnsiRenderer::new())
    } else {
        select_renderer(&args, is_tty, no_color)
    };

    print_frame(&renderer.render(&host.snapshot()))?;

    let stdin = io::stdin();
    let mut line = String::new();
    let mut lock = stdin.lock();
    loop {
        print_prompt(use_ansi)?;
        line.clear();
        let bytes = lock.read_line(&mut line)?;
        if bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("target") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                let target_spec = rest.trim();
                if target_spec.is_empty() {
                    host.update_view(|vm| {
                        vm.status_message = "Usage: target <spec> (e.g. host, wsl:Ubuntu)".into();
                    });
                } else {
                    let prev_panel = host.snapshot().active_panel;
                    match build_host_for_target(target_spec, Some(prev_panel)) {
                        Ok((new_host, _)) => {
                            host = new_host;
                        }
                        Err(err) => {
                            host.update_view(|vm| {
                                vm.set_error(format!(
                                    "Target switch failed ({target_spec}): {err}"
                                ));
                            });
                        }
                    }
                }
                print_frame(&renderer.render(&host.snapshot()))?;
                continue;
            }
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

fn print_prompt(use_ansi: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if use_ansi {
        stdout.write_all(b"\x1b[1;36msweeprs-tui>\x1b[0m ")?;
    } else {
        stdout.write_all(b"sweeprs-tui> ")?;
    }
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

    #[test]
    fn parse_args_supports_target_and_mode_flags() {
        let parsed = parse_args(&[
            "--plain".to_string(),
            "--target".to_string(),
            "wsl:Ubuntu".to_string(),
        ])
        .unwrap();
        assert!(parsed.plain);
        assert!(!parsed.ansi);
        assert!(!parsed.help);
        assert_eq!(parsed.target.as_deref(), Some("wsl:Ubuntu"));

        let eq_parsed = parse_args(&["--target=host".to_string()]).unwrap();
        assert_eq!(eq_parsed.target.as_deref(), Some("host"));

        assert!(parse_args(&["--target".to_string()]).is_err());
        assert!(parse_args(&["--unknown".to_string()]).is_err());
    }
}
