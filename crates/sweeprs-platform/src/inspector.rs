//! Read-only system startup, installed package, and running browser inspection
//! for the desktop GUI (`Startup Manager`, `Installed Apps`, and pre-clean lock guard).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Known browser process group detected before scanning/cleaning browser caches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProgram {
    pub id: String,
    pub display_name: String,
    pub process_name: String,
    pub process_count: usize,
}

/// Startup category matching CCleaner's Startup Manager taxonomy.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupCategory {
    StartupApps,
    ScheduledTasks,
    Services,
}

/// Discovered startup / autostart entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub command: String,
    pub category: StartupCategory,
    pub enabled: bool,
    pub toggleable: bool,
    pub source_path: Option<PathBuf>,
}

/// Discovered installed application / package entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAppEntry {
    pub name: String,
    pub version: String,
    pub source: String,
}

/// Snapshot surfaced by the Startup Manager & Apps panel.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemInspectionSnapshot {
    pub startup_entries: Vec<StartupEntry>,
    pub installed_apps: Vec<InstalledAppEntry>,
    pub notes: Vec<String>,
}

/// Detects active browser processes on the host so the GUI can prompt the user
/// cleanly before scanning or quarantining locked browser caches.
#[must_use]
pub fn detect_running_browsers() -> Vec<RunningProgram> {
    let names = sample_running_process_names();
    detect_running_browsers_from_names(&names)
}

/// Deterministic browser matching over raw process names (`chrome`, `msedge.exe`, `firefox`, etc.).
#[must_use]
pub fn detect_running_browsers_from_names(process_names: &[String]) -> Vec<RunningProgram> {
    const SPECS: &[(&str, &str, &[&str])] = &[
        (
            "chrome",
            "Google Chrome",
            &["chrome", "chrome.exe", "google-chrome"],
        ),
        ("edge", "Microsoft Edge", &["msedge", "msedge.exe"]),
        ("firefox", "Mozilla Firefox", &["firefox", "firefox.exe"]),
        ("brave", "Brave Browser", &["brave", "brave.exe"]),
    ];

    let mut counts: BTreeMap<&str, (usize, String)> = BTreeMap::new();
    for raw in process_names {
        let lower = raw.trim().to_ascii_lowercase();
        for (id, _label, patterns) in SPECS {
            if patterns.iter().any(|p| *p == lower) {
                let entry = counts
                    .entry(*id)
                    .or_insert_with(|| (0, patterns[0].to_string()));
                entry.0 += 1;
            }
        }
    }

    SPECS
        .iter()
        .filter_map(|(id, label, _)| {
            counts.get(id).map(|(count, proc_name)| RunningProgram {
                id: (*id).to_string(),
                display_name: (*label).to_string(),
                process_name: proc_name.clone(),
                process_count: *count,
            })
        })
        .collect()
}

/// Collects startup/autostart items and installed package listings safely (read-only).
#[must_use]
pub fn inspect_startup_and_apps() -> SystemInspectionSnapshot {
    let mut snapshot = SystemInspectionSnapshot::default();
    collect_startup_entries(&mut snapshot);
    collect_installed_apps(&mut snapshot);
    snapshot
}

/// Safely toggles a user-owned XDG `.desktop` autostart entry (`Hidden=true`/`Hidden=false`).
///
/// Only mutates regular `.desktop` files inside the caller's XDG autostart directory.
pub fn toggle_xdg_autostart_entry(path: &Path, enable: bool) -> std::io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing non-regular or symlink autostart file",
        ));
    }
    let content = fs::read_to_string(path)?;
    let hidden_value = if enable { "false" } else { "true" };
    let mut out = String::new();
    let mut replaced = false;
    for line in content.lines() {
        if line.trim_start().starts_with("Hidden=") {
            out.push_str(&format!("Hidden={hidden_value}\n"));
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        if !out.ends_with('\n') && !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&format!("Hidden={hidden_value}\n"));
    }
    fs::write(path, out)?;
    Ok(enable)
}

fn sample_running_process_names() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let mut names = Vec::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if s.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
                        let trimmed = comm.trim();
                        if !trimmed.is_empty() {
                            names.push(trimmed.to_string());
                        }
                    }
                }
            }
        }
        names
    }
    #[cfg(windows)]
    {
        let mut names = Vec::new();
        if let Ok(output) = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if let Some(first) = line.split(',').next() {
                    let clean = first.trim().trim_matches('"');
                    if !clean.is_empty() {
                        names.push(clean.to_string());
                    }
                }
            }
        }
        names
    }
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    {
        let mut names = Vec::new();
        if let Ok(output) = Command::new("ps").args(["-eo", "comm="]).output() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let clean = Path::new(line.trim())
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .trim();
                if !clean.is_empty() {
                    names.push(clean.to_string());
                }
            }
        }
        names
    }
}

fn collect_startup_entries(snapshot: &mut SystemInspectionSnapshot) {
    #[cfg(target_os = "linux")]
    {
        let autostart_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|cfg| cfg.join("autostart"));
        if let Some(dir) = autostart_dir {
            collect_xdg_autostart_dir(&dir, snapshot);
        }
        if snapshot.startup_entries.is_empty() {
            snapshot.notes.push(
                "No user ~/.config/autostart/*.desktop entries found; system systemd units stay read-only."
                    .to_string(),
            );
        }
    }

    #[cfg(windows)]
    {
        if let Ok(output) = Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            ])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                parse_windows_reg_run_output(&text, snapshot);
            }
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let startup_dir =
                PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if let Ok(entries) = fs::read_dir(&startup_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        let name = path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Startup Item")
                            .to_string();
                        snapshot.startup_entries.push(StartupEntry {
                            id: format!("win-startup:{name}"),
                            name,
                            publisher: "User Startup Folder".to_string(),
                            command: path.display().to_string(),
                            category: StartupCategory::StartupApps,
                            enabled: true,
                            toggleable: false,
                            source_path: Some(path),
                        });
                    }
                }
            }
        }
        if snapshot.startup_entries.is_empty() {
            snapshot
                .notes
                .push("No user-level Run keys or Startup folder entries detected.".to_string());
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let agents_dir = PathBuf::from(home).join("Library/LaunchAgents");
            if let Ok(entries) = fs::read_dir(agents_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("plist") {
                        let name = path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("LaunchAgent")
                            .to_string();
                        snapshot.startup_entries.push(StartupEntry {
                            id: format!("macos-agent:{name}"),
                            name,
                            publisher: "LaunchAgents".to_string(),
                            command: path.display().to_string(),
                            category: StartupCategory::StartupApps,
                            enabled: true,
                            toggleable: false,
                            source_path: Some(path),
                        });
                    }
                }
            }
        }
    }
}

/// Parses XDG `.desktop` autostart files inside `dir` (reused by unit tests).
pub fn collect_xdg_autostart_dir(dir: &Path, snapshot: &mut SystemInspectionSnapshot) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let mut name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("autostart")
            .to_string();
        let mut exec = String::new();
        let mut hidden = false;
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("Name=") {
                if !v.trim().is_empty() {
                    name = v.trim().to_string();
                }
            } else if let Some(v) = trimmed.strip_prefix("Exec=") {
                exec = v.trim().to_string();
            } else if let Some(v) = trimmed.strip_prefix("Hidden=") {
                hidden = v.trim().eq_ignore_ascii_case("true");
            }
        }
        snapshot.startup_entries.push(StartupEntry {
            id: format!("xdg:{}", path.display()),
            name,
            publisher: "XDG Autostart".to_string(),
            command: exec,
            category: StartupCategory::StartupApps,
            enabled: !hidden,
            toggleable: true,
            source_path: Some(path),
        });
    }
}

#[cfg(any(windows, test))]
fn parse_windows_reg_run_output(text: &str, snapshot: &mut SystemInspectionSnapshot) {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("HKEY_") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split("    ").filter(|s| !s.is_empty()).collect();
        if parts.len() >= 3 {
            let name = parts[0].trim().to_string();
            let command = parts[2..].join("    ").trim().to_string();
            snapshot.startup_entries.push(StartupEntry {
                id: format!("hkcu-run:{name}"),
                name,
                publisher: "HKCU Run (Read-Only Inspect)".to_string(),
                command,
                category: StartupCategory::StartupApps,
                enabled: true,
                toggleable: false,
                source_path: None,
            });
        }
    }
}

fn collect_installed_apps(snapshot: &mut SystemInspectionSnapshot) {
    let mut seen = HashSet::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("dpkg-query")
            .args(["-W", "-f=${Package}\t${Version}\n"])
            .output()
        {
            if output.status.success() {
                for line in String::from_utf8_lossy(&output.stdout).lines().take(200) {
                    if let Some((name, ver)) = line.split_once('\t') {
                        if seen.insert(name.to_string()) {
                            snapshot.installed_apps.push(InstalledAppEntry {
                                name: name.to_string(),
                                version: ver.to_string(),
                                source: "dpkg".to_string(),
                            });
                        }
                    }
                }
            }
        } else if let Ok(output) = Command::new("pacman").arg("-Q").output() {
            if output.status.success() {
                for line in String::from_utf8_lossy(&output.stdout).lines().take(200) {
                    if let Some((name, ver)) = line.split_once(' ') {
                        if seen.insert(name.to_string()) {
                            snapshot.installed_apps.push(InstalledAppEntry {
                                name: name.to_string(),
                                version: ver.to_string(),
                                source: "pacman".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    {
        if let Ok(output) = Command::new("scoop").arg("export").output() {
            if output.status.success() {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&output.stdout) {
                    if let Some(apps) = val.get("apps").and_then(|v| v.as_array()) {
                        for app in apps {
                            let name = app
                                .get("Name")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_string();
                            let ver = app
                                .get("Version")
                                .and_then(|v| v.as_str())
                                .unwrap_or("-")
                                .to_string();
                            if !name.is_empty() && seen.insert(name.clone()) {
                                snapshot.installed_apps.push(InstalledAppEntry {
                                    name,
                                    version: ver,
                                    source: "scoop".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Ok(output) = Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
                "/s",
                "/v",
                "DisplayName",
            ])
            .output()
        {
            if output.status.success() {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("DisplayName") {
                        if let Some(val) = rest.split("REG_SZ").nth(1) {
                            let name = val.trim().to_string();
                            if !name.is_empty() && seen.insert(name.clone()) {
                                snapshot.installed_apps.push(InstalledAppEntry {
                                    name,
                                    version: "-".to_string(),
                                    source: "HKCU Uninstall".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("brew").args(["list", "--versions"]).output() {
            if output.status.success() {
                for line in String::from_utf8_lossy(&output.stdout).lines().take(200) {
                    let mut parts = line.split_whitespace();
                    if let Some(name) = parts.next() {
                        let version = parts.next().unwrap_or("-").to_string();
                        if seen.insert(name.to_string()) {
                            snapshot.installed_apps.push(InstalledAppEntry {
                                name: name.to_string(),
                                version,
                                source: "homebrew".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    snapshot.installed_apps.sort_by(|a, b| a.name.cmp(&b.name));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_running_browsers_deterministically() {
        let procs = vec![
            "systemd".to_string(),
            "chrome".to_string(),
            "chrome".to_string(),
            "msedge.exe".to_string(),
        ];
        let found = detect_running_browsers_from_names(&procs);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].id, "chrome");
        assert_eq!(found[0].process_count, 2);
        assert_eq!(found[1].id, "edge");
        assert_eq!(found[1].process_count, 1);
    }

    #[test]
    fn xdg_autostart_parse_and_toggle_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sweeprs-xdg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let desktop = dir.join("demo.desktop");
        fs::write(
            &desktop,
            "[Desktop Entry]\nName=Demo Helper\nExec=/usr/bin/demo\nHidden=false\n",
        )
        .unwrap();

        let mut snap = SystemInspectionSnapshot::default();
        collect_xdg_autostart_dir(&dir, &mut snap);
        assert_eq!(snap.startup_entries.len(), 1);
        assert!(snap.startup_entries[0].enabled);

        toggle_xdg_autostart_entry(&desktop, false).unwrap();
        let mut snap2 = SystemInspectionSnapshot::default();
        collect_xdg_autostart_dir(&dir, &mut snap2);
        assert!(!snap2.startup_entries[0].enabled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_windows_reg_run_entries_cleanly() {
        let sample = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    OneDrive    REG_SZ    \"C:\\Users\\dev\\OneDrive.exe\" /background\r\n";
        let mut snap = SystemInspectionSnapshot::default();
        parse_windows_reg_run_output(sample, &mut snap);
        assert_eq!(snap.startup_entries.len(), 1);
        assert_eq!(snap.startup_entries[0].name, "OneDrive");
    }
}
