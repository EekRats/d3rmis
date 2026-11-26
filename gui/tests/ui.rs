//! GUI tests, rendered headlessly with egui_kittest + wgpu.
//!
//! Set D3RMIS_SHOTS=<dir> to also write a PNG of every scene.

use d3rmis_gui::app::{Mode, Status};
use d3rmis_gui::{App, theme};
use eframe::egui::{self, Event, Id, Vec2};
use egui_kittest::Harness;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const SIZE: Vec2 = Vec2::new(920.0, 650.0);
const PW: &str = "correct horse battery staple";

fn harness(app: App) -> Harness<'static, App> {
    Harness::builder()
        .with_size(SIZE)
        .with_pixels_per_point(1.0)
        .with_max_steps(10_000)
        .with_context_setup(theme::install)
        .wgpu()
        .build_eframe(move |_cc| app)
}

fn shot(h: &mut Harness<'_, App>, name: &str) {
    h.run_steps(3);
    if let Ok(dir) = std::env::var("D3RMIS_SHOTS") {
        let img = h.render().expect("render");
        img.save(Path::new(&dir).join(format!("{name}.png"))).expect("save png");
    }
}

/// Type into a passphrase field through the real event path.
fn type_into(h: &mut Harness<'_, App>, field: &str, text: &str) {
    h.ctx.memory_mut(|m| m.request_focus(Id::unique(field)));
    h.run_steps(2);
    h.event(Event::Text(text.to_owned()));
    h.run_steps(2);
}

fn wait_idle(h: &mut Harness<'_, App>) {
    let t0 = Instant::now();
    while h.state().busy() {
        assert!(t0.elapsed() < Duration::from_secs(60), "job did not finish");
        h.step();
        std::thread::sleep(Duration::from_millis(20));
    }
    h.run_steps(2);
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn write(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    p
}

#[test]
fn scene_empty() {
    let mut h = harness(App::default());
    shot(&mut h, "01-empty");
    assert_eq!(h.state().mode, Mode::Encrypt);
}

#[test]
fn widget_takes_typed_text_and_backspace() {
    let mut h = harness(App::default());
    type_into(&mut h, "pass", "abc");
    assert_eq!(h.state().pass.bytes(), b"abc");
    h.key_press(egui::Key::Backspace);
    h.run_steps(2);
    assert_eq!(h.state().pass.bytes(), b"ab");
    // Multibyte: backspace removes a whole character.
    h.event(Event::Text("é".into()));
    h.run_steps(1);
    h.key_press(egui::Key::Backspace);
    h.run_steps(2);
    assert_eq!(h.state().pass.bytes(), b"ab");
    // A pasted trailing newline is not part of the passphrase.
    h.event(Event::Paste("cd\n".into()));
    h.run_steps(2);
    assert_eq!(h.state().pass.bytes(), b"abcd");
}

#[test]
fn round_trip_through_the_gui() {
    let d = tmp();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let src = write(d.path(), "report.pdf", &data);

    // Encrypt.
    let mut h = harness(App::default());
    h.state_mut().set_input(src.clone());
    type_into(&mut h, "pass", PW);
    type_into(&mut h, "repeat", PW);
    shot(&mut h, "02-encrypt-ready");
    let ctx = h.ctx.clone();
    h.state_mut().start(&ctx);
    assert!(h.state().busy());
    assert!(h.state().pass.is_empty() && h.state().repeat.is_empty(), "fields wiped on start");
    shot(&mut h, "03-deriving");
    wait_idle(&mut h);
    shot(&mut h, "04-encrypt-done");
    let ct = src.with_file_name("report.pdf.d3r");
    assert!(matches!(&h.state().status, Status::Done(p) if *p == ct), "{:?}", h.state().status);

    // Decrypt: mode follows the extension; the original still exists, so the
    // default output must not collide with it.
    let mut h = harness(App::default());
    h.state_mut().set_input(ct.clone());
    assert_eq!(h.state().mode, Mode::Decrypt);
    let out = h.state().output().unwrap().to_path_buf();
    assert_eq!(out, d.path().join("report 2.pdf"));
    type_into(&mut h, "pass", PW);
    shot(&mut h, "05-decrypt-ready");
    let ctx = h.ctx.clone();
    h.state_mut().start(&ctx);
    wait_idle(&mut h);
    assert!(matches!(h.state().status, Status::Done(_)), "{:?}", h.state().status);
    assert_eq!(std::fs::read(&out).unwrap(), data);

    // Wrong passphrase: generic failure, nothing written.
    let mut h = harness(App::default());
    h.state_mut().set_input(ct);
    type_into(&mut h, "pass", "not the passphrase");
    let ctx = h.ctx.clone();
    h.state_mut().start(&ctx);
    wait_idle(&mut h);
    assert!(matches!(h.state().status, Status::Failed(_)));
    shot(&mut h, "06-decrypt-failed");
    assert!(!d.path().join("report 3.pdf").exists());
}

#[test]
fn validation() {
    let d = tmp();
    let src = write(d.path(), "notes.txt", b"hello");
    let mut h = harness(App::default());
    let ctx = h.ctx.clone();

    h.state_mut().start(&ctx);
    assert!(matches!(&h.state().status, Status::Failed(m) if m.contains("choose a file")));

    h.state_mut().set_input(src);
    type_into(&mut h, "pass", "short");
    type_into(&mut h, "repeat", "short");
    h.state_mut().start(&ctx);
    assert!(matches!(&h.state().status, Status::Failed(m) if m.contains("12 characters")));
    assert!(!h.state().busy());

    h.state_mut().pass.clear();
    h.state_mut().repeat.clear();
    type_into(&mut h, "pass", PW);
    type_into(&mut h, "repeat", "something else entirely");
    h.state_mut().start(&ctx);
    assert!(matches!(&h.state().status, Status::Failed(m) if m.contains("do not match")));
    assert!(h.state().repeat.is_empty(), "mismatched repeat is wiped");
    shot(&mut h, "07-mismatch");
}

#[test]
fn keyfile_scene_and_cancel() {
    let d = tmp();
    let big = d.path().join("archive.tar");
    std::fs::File::create(&big).unwrap().set_len(3 << 30).unwrap(); // sparse 3 GiB
    let kf = write(d.path(), "vault.key", &[7u8; 64]);

    let mut h = harness(App::default());
    h.state_mut().set_input(big.clone());
    h.state_mut().set_keyfile(Some(kf));
    type_into(&mut h, "pass", PW);
    type_into(&mut h, "repeat", PW);
    shot(&mut h, "08-keyfile");
    let ctx = h.ctx.clone();
    h.state_mut().start(&ctx);

    // Wait until bytes are flowing, capture progress, then cancel.
    let t0 = Instant::now();
    loop {
        h.step();
        let partial = std::fs::read_dir(d.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().ends_with(".d3tmp") && e.metadata().unwrap().len() > (200 << 20));
        if partial {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(10));
    }
    shot(&mut h, "09-progress");
    h.state_mut().cancel();
    wait_idle(&mut h);
    assert!(matches!(h.state().status, Status::Cancelled));
    shot(&mut h, "10-cancelled");
    let leftovers: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".d3tmp") || n.ends_with(".d3r"))
        .collect();
    assert!(leftovers.is_empty(), "partial output must be removed: {leftovers:?}");
}
