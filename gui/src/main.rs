#![forbid(unsafe_code)]

use d3rmis_gui::{App, theme, worker};
use eframe::egui;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// SIGINT/SIGTERM/SIGHUP must work even when the window gets no frames
/// (hidden or minimised on Wayland). Running jobs see the same flag, abort
/// and remove partial output; once none is left, exit.
fn spawn_signal_watcher() {
    std::thread::Builder::new()
        .name("d3rmis-signals".into())
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_millis(100));
                if d3rmis::sys::interrupted() && worker::ACTIVE.load(Ordering::SeqCst) == 0 {
                    d3rmis::sys::exit_now(130);
                }
            }
        })
        .expect("spawn signal watcher");
}

fn main() -> eframe::Result {
    d3rmis::sys::harden_process();
    d3rmis::sys::install_signal_handlers();
    spawn_signal_watcher();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("d3rmis")
            .with_app_id("d3rmis")
            .with_inner_size([920.0, 650.0])
            .with_min_inner_size([840.0, 650.0])
            .with_icon(theme::icon()),
        ..Default::default()
    };
    eframe::run_native(
        "d3rmis",
        options,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            let mut app = App::default();
            // A file passed by the launcher, "Open with", or the shell.
            if let Some(path) = std::env::args_os().nth(1).map(PathBuf::from).filter(|p| p.is_file()) {
                app.set_input(path);
            }
            Ok(Box::new(app))
        }),
    )
}
