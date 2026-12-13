//! Cross-desktop-environment native system tray integration.
//!
//! - On **Windows & macOS**, uses `tray-icon` (`Shell_NotifyIcon` / `NSStatusItem`)
//!   bound directly to the `cpui` main thread message loop.
//! - On **Linux** (`KDE`, `GNOME` w/ AppIndicator, `XFCE`, `Hyprland`, `Sway`, `i3`),
//!   uses pure-Rust D-Bus `ksni` (`blocking` feature) with zero GTK/C headers,
//!   gracefully degrading to no-op in headless/SSH sessions.

use std::sync::Arc;
use std::sync::mpsc::Sender;

use cpui::Waker;
use sweeprs_gui_core::{TrayMenuAction, TrayMenuItem, TrayMenuModel};

/// Embedded Sweepy tray PNG (64x64 RGBA).
const TRAY_ICON_PNG: &[u8] = include_bytes!("../assets/sweepy-tray.png");

/// Decoded RGBA image buffer for tray icons.
pub struct DecodedTrayIcon {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Decodes the embedded Sweepy tray icon PNG into RGBA bytes.
#[must_use]
pub fn decode_tray_icon_rgba() -> Option<DecodedTrayIcon> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(TRAY_ICON_PNG));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    buf.truncate(info.buffer_size());

    let rgba = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[1], c[2], 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => buf
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[0], c[0], c[1]])
            .collect(),
        png::ColorType::Grayscale => buf.into_iter().flat_map(|g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };

    Some(DecodedTrayIcon {
        width: info.width,
        height: info.height,
        rgba,
    })
}

/// Live OS system tray handle managed by [`crate::state::SweeprsApp`].
pub struct TrayBridge {
    #[cfg(any(windows, target_os = "macos"))]
    inner: Option<WinMacTray>,
    #[cfg(target_os = "linux")]
    inner: Option<LinuxKsniTray>,
}

impl TrayBridge {
    /// Initializes the OS tray icon on the active thread when supported and enabled.
    pub fn init(
        model: &TrayMenuModel,
        tx: Sender<TrayMenuAction>,
        waker: Waker,
        enabled: bool,
    ) -> Self {
        if !enabled || !model.capability.supported {
            return Self { inner: None };
        }

        #[cfg(any(windows, target_os = "macos"))]
        {
            Self {
                inner: WinMacTray::create(model, tx, waker).ok(),
            }
        }

        #[cfg(target_os = "linux")]
        {
            Self {
                inner: LinuxKsniTray::spawn(model, tx, waker),
            }
        }

        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            let _ = (model, tx, waker);
            Self { inner: None }
        }
    }

    /// Updates the dynamic tray menu and tooltip when plans, targets, or quarantine change.
    pub fn update_model(&mut self, model: &TrayMenuModel) {
        #[cfg(any(windows, target_os = "macos"))]
        if let Some(inner) = &mut self.inner {
            inner.update(model);
        }

        #[cfg(target_os = "linux")]
        if let Some(inner) = &self.inner {
            inner.update(model);
        }

        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        let _ = model;
    }
}

#[cfg(any(windows, target_os = "macos"))]
struct WinMacTray {
    tray: tray_icon::TrayIcon,
    action_map: Arc<std::sync::Mutex<std::collections::HashMap<String, TrayMenuAction>>>,
}

#[cfg(any(windows, target_os = "macos"))]
impl WinMacTray {
    fn create(
        model: &TrayMenuModel,
        tx: Sender<TrayMenuAction>,
        waker: Waker,
    ) -> Result<Self, String> {
        use tray_icon::menu::MenuEvent;
        use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};

        let decoded = decode_tray_icon_rgba().ok_or("failed to decode embedded tray icon PNG")?;
        let icon = Icon::from_rgba(decoded.rgba, decoded.width, decoded.height)
            .map_err(|e| e.to_string())?;

        let (menu, map) = build_muda_menu(model);
        let action_map = Arc::new(std::sync::Mutex::new(map));

        let click_tx = tx.clone();
        let click_waker = waker.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: tray_icon::MouseButton::Left,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: tray_icon::MouseButton::Left,
                    ..
                }
            ) {
                let _ = click_tx.send(TrayMenuAction::OpenWindow);
                click_waker.wake();
            }
        }));

        let menu_map = Arc::clone(&action_map);
        let menu_tx = tx;
        MenuEvent::set_event_handler(Some(Arc::new(move |event: tray_icon::menu::MenuEvent| {
            let action = menu_map
                .lock()
                .ok()
                .and_then(|guard| guard.get(event.id().as_ref()).cloned());
            if let Some(act) = action {
                let _ = menu_tx.send(act);
                waker.wake();
            }
        })));

        let tray = TrayIconBuilder::new()
            .with_tooltip(&model.tooltip)
            .with_menu(Box::new(menu))
            .with_icon(icon)
            .build()
            .map_err(|e| e.to_string())?;

        Ok(Self { tray, action_map })
    }

    fn update(&mut self, model: &TrayMenuModel) {
        let (menu, map) = build_muda_menu(model);
        if let Ok(mut guard) = self.action_map.lock() {
            *guard = map;
        }
        self.tray.set_menu(Some(Box::new(menu)));
        let _ = self.tray.set_tooltip(Some(&model.tooltip));
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn build_muda_menu(
    model: &TrayMenuModel,
) -> (
    tray_icon::menu::Menu,
    std::collections::HashMap<String, TrayMenuAction>,
) {
    use std::collections::HashMap;
    use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem};

    let menu = Menu::new();
    let mut actions = HashMap::new();

    for item in &model.items {
        match item {
            TrayMenuItem::Separator => {
                let _ = menu.append(&PredefinedMenuItem::separator());
            }
            TrayMenuItem::Status { id, label } => {
                let row = MenuItem::with_id(MenuId::new(id), label, false, None);
                let _ = menu.append(&row);
            }
            TrayMenuItem::Action {
                id,
                label,
                enabled,
                checked,
                action,
            } => {
                actions.insert(id.clone(), action.clone());
                if matches!(action, TrayMenuAction::SwitchTarget(_)) {
                    let row =
                        CheckMenuItem::with_id(MenuId::new(id), label, *enabled, *checked, None);
                    let _ = menu.append(&row);
                } else {
                    let row = MenuItem::with_id(MenuId::new(id), label, *enabled, None);
                    let _ = menu.append(&row);
                }
            }
        }
    }

    (menu, actions)
}

#[cfg(target_os = "linux")]
struct LinuxKsniTray {
    handle: ksni::blocking::Handle<SweeprsKsniTray>,
    shared: Arc<std::sync::Mutex<TrayMenuModel>>,
}

#[cfg(target_os = "linux")]
impl LinuxKsniTray {
    fn spawn(model: &TrayMenuModel, tx: Sender<TrayMenuAction>, waker: Waker) -> Option<Self> {
        use ksni::blocking::TrayMethods;

        let shared = Arc::new(std::sync::Mutex::new(model.clone()));
        let tray_impl = SweeprsKsniTray {
            shared: Arc::clone(&shared),
            tx,
            waker,
            icon: decode_tray_icon_ksni(),
        };

        // Failure to connect to Session D-Bus StatusNotifierWatcher degrades cleanly.
        let handle = tray_impl.spawn().ok()?;
        Some(Self { handle, shared })
    }

    fn update(&self, model: &TrayMenuModel) {
        if let Ok(mut guard) = self.shared.lock() {
            *guard = model.clone();
        }
        self.handle.update(|_| {});
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct SweeprsKsniTray {
    shared: Arc<std::sync::Mutex<TrayMenuModel>>,
    tx: Sender<TrayMenuAction>,
    waker: Waker,
    icon: Vec<ksni::Icon>,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for SweeprsKsniTray {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SweeprsKsniTray").finish()
    }
}

#[cfg(target_os = "linux")]
impl ksni::Tray for SweeprsKsniTray {
    fn id(&self) -> String {
        "sweeprs".to_string()
    }

    fn title(&self) -> String {
        self.shared
            .lock()
            .map(|m| m.tooltip.clone())
            .unwrap_or_else(|_| "sweeprs".to_string())
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icon.clone()
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayMenuAction::OpenWindow);
        self.waker.wake();
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};

        let model = match self.shared.lock() {
            Ok(g) => g.clone(),
            Err(_) => return Vec::new(),
        };

        let mut items = Vec::new();
        for item in model.items {
            match item {
                TrayMenuItem::Separator => items.push(MenuItem::Separator),
                TrayMenuItem::Status { label, .. } => {
                    items.push(
                        StandardItem {
                            label,
                            enabled: false,
                            ..Default::default()
                        }
                        .into(),
                    );
                }
                TrayMenuItem::Action {
                    label,
                    enabled,
                    checked,
                    action,
                    ..
                } => {
                    if matches!(action, TrayMenuAction::SwitchTarget(_)) {
                        items.push(
                            CheckmarkItem {
                                label,
                                enabled,
                                checked,
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.tx.send(action.clone());
                                    this.waker.wake();
                                }),
                                ..Default::default()
                            }
                            .into(),
                        );
                    } else {
                        items.push(
                            StandardItem {
                                label,
                                enabled,
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.tx.send(action.clone());
                                    this.waker.wake();
                                }),
                                ..Default::default()
                            }
                            .into(),
                        );
                    }
                }
            }
        }
        items
    }
}

#[cfg(target_os = "linux")]
fn decode_tray_icon_ksni() -> Vec<ksni::Icon> {
    let Some(decoded) = decode_tray_icon_rgba() else {
        return Vec::new();
    };
    let mut argb = Vec::with_capacity(decoded.rgba.len());
    for px in decoded.rgba.as_chunks::<4>().0 {
        // KSNI StatusNotifierItem Pixmap uses network-byte-order (ARGB32).
        argb.push(px[3]);
        argb.push(px[0]);
        argb.push(px[1]);
        argb.push(px[2]);
    }
    vec![ksni::Icon {
        width: decoded.width as i32,
        height: decoded.height as i32,
        data: argb,
    }]
}
