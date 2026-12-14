//! `cpui::App` frame loop for [`super::SweeprsApp`].

use super::*;

impl App for SweeprsApp {
    fn close_requested(&mut self, window: Window) -> bool {
        let _ = window;
        true
    }

    fn ui(&mut self, ui: &mut Ui<'_>) {
        if self.waker.is_none() {
            let waker = ui.waker();
            self.waker = Some(waker.clone());
            let mut config = GuiLaunchConfig::default();
            if self.custom_target_input != "host" {
                config.target_spec = self.custom_target_input.clone();
            }
            self.worker = Some(WorkerHandle::spawn(config, waker));
        }

        if self.theme_dirty {
            ui.set_appearance(self.cpui_appearance());
            self.theme_dirty = false;
        }
        self.process_worker_events();
        self.process_tray_actions_ui(ui);
        views::render_main_window(self, ui);
    }
}

