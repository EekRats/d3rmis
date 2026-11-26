use crate::secret_field::SecretField;
use crate::theme::{self, BG, BLUE, DIM, PAPER, Primitive, RED, RULE, SURFACE, YELLOW};
use crate::worker::{Job, Outcome, Phase, Request};
use d3rmis::KdfParams;
use eframe::egui::{
    self, Align2, Color32, CursorIcon, Id, Key, Painter, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2,
    ViewportCommand, pos2, vec2,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MIN_PASSPHRASE_CHARS: usize = 12;

const HEADER_H: f32 = 76.0;
const COLUMN_W: f32 = 232.0;
const PAD_X: f32 = 44.0;
const LABEL_H: f32 = 18.0;
const LABEL_GAP: f32 = 10.0;
const SECTION_GAP: f32 = 22.0;
const ROW_H: f32 = 46.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Encrypt,
    Decrypt,
}

impl Mode {
    fn color(self) -> Color32 {
        match self {
            Mode::Encrypt => RED,
            Mode::Decrypt => BLUE,
        }
    }
    fn verb(self) -> &'static str {
        match self {
            Mode::Encrypt => "ENCRYPT",
            Mode::Decrypt => "DECRYPT",
        }
    }
    fn progressive(self) -> &'static str {
        match self {
            Mode::Encrypt => "ENCRYPTING",
            Mode::Decrypt => "DECRYPTING",
        }
    }
    fn primitive(self) -> Primitive {
        match self {
            Mode::Encrypt => Primitive::Circle,
            Mode::Decrypt => Primitive::Triangle,
        }
    }
}

#[derive(Debug)]
pub enum Status {
    Idle,
    Done(PathBuf),
    Cancelled,
    Failed(String),
}

pub struct App {
    pub mode: Mode,
    input: Option<PathBuf>,
    input_size: u64,
    output: Option<PathBuf>,
    output_custom: bool,
    keyfile: Option<PathBuf>,
    pub pass: SecretField,
    pub repeat: SecretField,
    job: Option<Job>,
    pub status: Status,
    /// KDF cost. Not exposed in the UI: always the CLI defaults.
    pub params: KdfParams,
    close_after_job: bool,
}

impl Default for App {
    fn default() -> Self {
        App {
            mode: Mode::Encrypt,
            input: None,
            input_size: 0,
            output: None,
            output_custom: false,
            keyfile: None,
            pass: SecretField::default(),
            repeat: SecretField::default(),
            job: None,
            status: Status::Idle,
            params: KdfParams::default(),
            close_after_job: false,
        }
    }
}

// --- paths ----------------------------------------------------------------------
fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// First of `p`, `name 2.ext`, `name 3.ext`, ... that does not exist.
fn unique(p: PathBuf) -> PathBuf {
    if std::fs::symlink_metadata(&p).is_err() {
        return p;
    }
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    (2..)
        .map(|n| p.with_file_name(format!("{stem} {n}{ext}")))
        .find(|c| std::fs::symlink_metadata(c).is_err())
        .expect("unbounded search")
}

pub fn default_output(input: &Path, mode: Mode) -> PathBuf {
    let candidate = match mode {
        Mode::Encrypt => with_suffix(input, ".d3r"),
        Mode::Decrypt => match input.extension() {
            Some(e) if e == "d3r" && input.file_stem().is_some() => input.with_extension(""),
            _ => with_suffix(input, ".decrypted"),
        },
    };
    unique(candidate)
}

fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[u]) }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// --- state transitions --------------------------------------------------------------
impl App {
    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn input(&self) -> Option<&Path> {
        self.input.as_deref()
    }

    pub fn output(&self) -> Option<&Path> {
        self.output.as_deref()
    }

    pub fn set_input(&mut self, path: PathBuf) {
        self.mode = if path.extension().is_some_and(|e| e == "d3r") { Mode::Decrypt } else { Mode::Encrypt };
        self.input_size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        self.input = Some(path);
        self.output_custom = false;
        self.status = Status::Idle;
        self.refresh_output();
    }

    pub fn set_mode(&mut self, mode: Mode) {
        if self.mode != mode {
            self.mode = mode;
            self.repeat.clear();
            self.status = Status::Idle;
            self.refresh_output();
        }
    }

    pub fn set_keyfile(&mut self, path: Option<PathBuf>) {
        self.keyfile = path;
    }

    fn refresh_output(&mut self) {
        if !self.output_custom {
            self.output = self.input.as_deref().map(|i| default_output(i, self.mode));
        }
    }

    pub fn start(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let fail = |s: &mut Self, m: &str| s.status = Status::Failed(m.into());
        let (Some(input), Some(output)) = (self.input.clone(), self.output.clone()) else {
            return fail(self, "choose a file");
        };
        if std::fs::symlink_metadata(&output).is_ok() {
            return fail(self, "output already exists, choose another location");
        }
        if self.pass.is_empty() {
            return fail(self, "enter the passphrase");
        }
        let passphrase = match d3rmis::tty::normalise(self.pass.bytes()) {
            Ok(p) => p,
            Err(e) => return fail(self, &e.to_string()),
        };
        if self.mode == Mode::Encrypt {
            if d3rmis::tty::char_count(&passphrase) < MIN_PASSPHRASE_CHARS {
                return fail(self, "passphrase must be at least 12 characters");
            }
            let matches = d3rmis::tty::normalise(self.repeat.bytes())
                .map(|r| ct_eq(r.as_ref(), passphrase.as_ref()))
                .unwrap_or(false);
            if !matches {
                self.repeat.clear();
                return fail(self, "passphrases do not match");
            }
        }
        self.pass.clear();
        self.repeat.clear();
        self.status = Status::Idle;
        let req = Request {
            encrypting: self.mode == Mode::Encrypt,
            input,
            output,
            keyfile: self.keyfile.clone(),
            passphrase,
            params: self.params,
        };
        self.job = Some(Job::start(req, ctx.clone()));
    }

    pub fn cancel(&mut self) {
        if let Some(job) = &self.job {
            job.cancel();
        }
    }

    /// Collect a finished job. Returns true when one finished this frame.
    pub fn poll_job(&mut self) -> bool {
        let Some(outcome) = self.job.as_mut().and_then(Job::poll) else { return false };
        self.job = None;
        self.status = match outcome {
            Outcome::Done(p) => Status::Done(p),
            Outcome::Cancelled => Status::Cancelled,
            Outcome::Failed(m) if m == d3rmis::format::GENERIC_FAILURE => {
                Status::Failed("wrong passphrase or keyfile, or the file was altered".into())
            }
            Outcome::Failed(m) => Status::Failed(m),
        };
        self.output_custom = false;
        self.refresh_output();
        true
    }

    fn pick_input(&mut self) {
        if let Some(p) = rfd::FileDialog::new().set_title("Choose file").pick_file() {
            self.set_input(p);
        }
    }

    fn pick_output(&mut self) {
        let mut d = rfd::FileDialog::new().set_title("Save as");
        if let Some(o) = &self.output {
            if let Some(dir) = o.parent() {
                d = d.set_directory(dir);
            }
            if let Some(name) = o.file_name() {
                d = d.set_file_name(name.to_string_lossy());
            }
        }
        if let Some(p) = d.save_file() {
            self.output = Some(p);
            self.output_custom = true;
            self.status = Status::Idle;
        }
    }

    fn pick_keyfile(&mut self) {
        if let Some(p) = rfd::FileDialog::new().set_title("Choose keyfile").pick_file() {
            self.keyfile = Some(p);
        }
    }

    fn new_keyfile(&mut self) {
        let Some(path) = rfd::FileDialog::new().set_title("Save new keyfile").set_file_name("d3rmis.key").save_file()
        else {
            return;
        };
        let result = (|| {
            let mut key = d3rmis::SecretBuf::zeroed(64);
            d3rmis::random_bytes(key.as_mut())?;
            let mut out = d3rmis::output::SafeOutput::create(&path)?;
            out.write(key.as_ref())?;
            out.commit()
        })();
        match result {
            Ok(()) => self.keyfile = Some(path),
            Err(e) => self.status = Status::Failed(e.to_string()),
        }
    }
}

// --- drawing ----------------------------------------------------------------------------
fn section_label(p: &Painter, at: Pos2, num: &str, title: &str, accent: Color32) {
    theme::text(p, at, Align2::LEFT_TOP, num, theme::bold(12.0), accent, 1.0);
    theme::text(p, at + vec2(28.0, 0.0), Align2::LEFT_TOP, title, theme::bold(12.0), DIM, 2.4);
}

/// Small uppercase text button, right-aligned at `right_center`. Returns
/// (clicked, occupied rect).
fn text_button(ui: &Ui, right_center: Pos2, label: &str, id: Id, enabled: bool) -> (bool, Rect) {
    let p = ui.painter();
    let font = theme::bold(11.0);
    let w = theme::text_width(p, label, font.clone()) + label.chars().count() as f32 * 1.8;
    let rect = Rect::from_min_max(pos2(right_center.x - w, right_center.y - 9.0), pos2(right_center.x, right_center.y + 9.0));
    let resp = ui.interact(rect.expand(6.0), id, if enabled { Sense::click() } else { Sense::hover() });
    let hovered = enabled && resp.hovered();
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let color = if !enabled { RULE } else if hovered { PAPER } else { DIM };
    theme::text(p, rect.left_center(), Align2::LEFT_CENTER, label, font, color, 1.8);
    if hovered {
        p.line_segment([rect.left_bottom() + vec2(0.0, 4.0), rect.right_bottom() + vec2(0.0, 4.0)], Stroke::new(2.0, YELLOW));
    }
    (enabled && resp.clicked(), rect)
}

impl App {
    /// Everything except window-level concerns; also driven by tests.
    pub fn draw(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        self.poll_job();
        self.handle_drops(&ctx);
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.cancel();
        }

        let full = ui.max_rect();
        ui.painter().rect_filled(full, 0.0, BG);
        let header = Rect::from_min_size(full.min, vec2(full.width(), HEADER_H));
        let column = Rect::from_min_max(pos2(full.left(), header.bottom()), pos2(full.left() + COLUMN_W, full.bottom()));
        let content = Rect::from_min_max(
            pos2(column.right() + PAD_X, header.bottom() + 30.0),
            pos2(full.right() - PAD_X, full.bottom() - 26.0),
        );
        self.draw_header(ui, header);
        self.draw_column(ui, column);
        self.draw_content(ui, content);

        if self.busy() {
            ctx.request_repaint();
        }
    }

    fn handle_drops(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let dropped = ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()));
        if let Some(p) = dropped {
            self.set_input(p);
        }
    }

    fn draw_header(&mut self, ui: &mut Ui, r: Rect) {
        let p = ui.painter().clone();
        // Logo: the three primitives, then the name.
        let cy = r.center().y;
        let mut x = r.left() + 30.0;
        for (kind, color) in [(Primitive::Circle, RED), (Primitive::Square, YELLOW), (Primitive::Triangle, BLUE)] {
            theme::primitive(&p, kind, Rect::from_center_size(pos2(x + 8.0, cy), Vec2::splat(16.0)), Some(color), Stroke::NONE);
            x += 24.0;
        }
        theme::text(&p, pos2(x + 10.0, cy), Align2::LEFT_CENTER, "d3rmis", theme::black(26.0), PAPER, 0.5);

        // Mode switch: two adjoining blocks.
        let (bw, bh) = (128.0, 38.0);
        let right = r.right() - PAD_X;
        for (i, mode) in [Mode::Encrypt, Mode::Decrypt].into_iter().enumerate() {
            let left = right - bw * (2 - i) as f32;
            let block = Rect::from_min_size(pos2(left, cy - bh / 2.0), vec2(bw, bh));
            let enabled = !self.busy();
            let resp = ui.interact(block, Id::unique(("mode", i)), if enabled { Sense::click() } else { Sense::hover() });
            let selected = self.mode == mode;
            if enabled && resp.hovered() && !selected {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if selected {
                p.rect_filled(block, 0.0, mode.color());
            } else {
                p.rect_stroke(block, 0.0, Stroke::new(2.0, RULE), StrokeKind::Inside);
            }
            let color = if selected || (enabled && resp.hovered()) { PAPER } else { DIM };
            theme::text(&p, block.center(), Align2::CENTER_CENTER, mode.verb(), theme::bold(12.0), color, 2.4);
            if resp.clicked() {
                self.set_mode(mode);
            }
        }

        // Rule, with a mode-coloured bar over the left column.
        p.rect_filled(Rect::from_min_max(pos2(r.left(), r.bottom() - 2.0), r.right_bottom()), 0.0, RULE);
        p.rect_filled(
            Rect::from_min_max(pos2(r.left(), r.bottom() - 6.0), pos2(r.left() + COLUMN_W, r.bottom())),
            0.0,
            self.mode.color(),
        );
    }

    fn draw_column(&self, ui: &Ui, r: Rect) {
        let p = ui.painter();
        p.rect_filled(Rect::from_min_max(pos2(r.right() - 2.0, r.top()), r.right_bottom()), 0.0, RULE);

        let done = matches!(self.status, Status::Done(_));
        let failed = matches!(self.status, Status::Failed(_));
        let size = 92.0;
        let gap = 40.0;
        let total = 3.0 * size + 2.0 * gap;
        let cx = r.left() + (r.width() - 14.0) / 2.0;
        let mut y = r.center().y - total / 2.0;
        for (kind, color) in [(Primitive::Circle, RED), (Primitive::Square, YELLOW), (Primitive::Triangle, BLUE)] {
            let cell = Rect::from_min_size(pos2(cx - size / 2.0, y), Vec2::splat(size));
            let active = kind == self.mode.primitive();
            if done || (active && !failed) {
                theme::primitive(p, kind, cell, Some(color), Stroke::NONE);
            } else {
                let stroke = if active && failed { Stroke::new(3.0, RED) } else { Stroke::new(3.0, RULE) };
                theme::primitive(p, kind, cell, None, stroke);
            }
            y += size + gap;
        }

        // Activity strip along the column edge: yellow, rising with progress.
        if let Some(job) = &self.job {
            let strip = Rect::from_min_max(pos2(r.right() - 10.0, r.top()), pos2(r.right() - 2.0, r.bottom()));
            match job.phase() {
                Phase::Processing => {
                    let h = strip.height() * job.fraction();
                    p.rect_filled(Rect::from_min_max(pos2(strip.left(), strip.bottom() - h), strip.max), 0.0, YELLOW);
                }
                _ => {
                    let t = ui.input(|i| i.time) as f32;
                    let seg = strip.height() * 0.25;
                    let top = strip.bottom() - ((t * 0.6).fract() * (strip.height() + seg));
                    let a = top.max(strip.top());
                    let b = (top + seg).min(strip.bottom());
                    if b > a {
                        p.rect_filled(Rect::from_min_max(pos2(strip.left(), a), pos2(strip.right(), b)), 0.0, YELLOW);
                    }
                }
            }
        }
    }

    fn draw_content(&mut self, ui: &mut Ui, r: Rect) {
        let accent = self.mode.color();
        let enabled = !self.busy();
        let p = ui.painter().clone();
        let mut y = r.top();

        // 01 FILE
        section_label(&p, pos2(r.left(), y), "01", "FILE", accent);
        y += LABEL_H + LABEL_GAP;
        let zone = Rect::from_min_size(pos2(r.left(), y), vec2(r.width(), 62.0));
        self.draw_file_zone(ui, zone, enabled);
        y = zone.bottom() + SECTION_GAP;

        // 02 PASSPHRASE
        let encrypting = self.mode == Mode::Encrypt;
        section_label(&p, pos2(r.left(), y), "02", "PASSPHRASE", accent);
        if encrypting {
            let half = (r.width() - 16.0) / 2.0;
            section_label(&p, pos2(r.left() + half + 16.0, y), "", "REPEAT", accent);
            theme::text(&p, pos2(r.right(), y), Align2::RIGHT_TOP, "min 12 characters", theme::medium(12.0), DIM, 0.0);
        }
        y += LABEL_H + LABEL_GAP;
        let mut submitted = false;
        if encrypting {
            let half = (r.width() - 16.0) / 2.0;
            let a = Rect::from_min_size(pos2(r.left(), y), vec2(half, ROW_H));
            let b = Rect::from_min_size(pos2(a.right() + 16.0, y), vec2(half, ROW_H));
            submitted |= self.pass.show(ui, a, Id::unique("pass"), "type", accent, enabled).submitted;
            submitted |= self.repeat.show(ui, b, Id::unique("repeat"), "type again", accent, enabled).submitted;
        } else {
            let a = Rect::from_min_size(pos2(r.left(), y), vec2(r.width(), ROW_H));
            submitted |= self.pass.show(ui, a, Id::unique("pass"), "type", accent, enabled).submitted;
        }
        y += ROW_H + SECTION_GAP;

        // 03 KEYFILE
        section_label(&p, pos2(r.left(), y), "03", "KEYFILE", accent);
        theme::text(&p, pos2(r.right(), y), Align2::RIGHT_TOP, "optional", theme::medium(12.0), DIM, 0.0);
        y += LABEL_H + LABEL_GAP;
        let row = Rect::from_min_size(pos2(r.left(), y), vec2(r.width(), ROW_H));
        p.rect_filled(row, 0.0, SURFACE);
        let mid = pos2(row.right() - 16.0, row.center().y);
        let buttons_left = if self.keyfile.is_some() {
            let (clicked, b) = text_button(ui, mid, "REMOVE", Id::unique("kf-remove"), enabled);
            if clicked {
                self.keyfile = None;
            }
            b.left()
        } else {
            let (new_clicked, b_new) = text_button(ui, mid, "NEW", Id::unique("kf-new"), enabled);
            let (choose_clicked, b_choose) =
                text_button(ui, pos2(b_new.left() - 22.0, mid.y), "CHOOSE", Id::unique("kf-choose"), enabled);
            if new_clicked {
                self.new_keyfile();
            }
            if choose_clicked {
                self.pick_keyfile();
            }
            b_choose.left()
        };
        let room = buttons_left - row.left() - 40.0;
        match &self.keyfile {
            Some(k) => {
                let s = theme::elide_start(&p, &k.display().to_string(), &theme::medium(14.0), room);
                theme::text(&p, pos2(row.left() + 16.0, row.center().y), Align2::LEFT_CENTER, &s, theme::medium(14.0), PAPER, 0.0);
            }
            None => {
                theme::text(&p, pos2(row.left() + 16.0, row.center().y), Align2::LEFT_CENTER, "none", theme::medium(14.0), DIM, 0.0);
            }
        }
        y += ROW_H + SECTION_GAP;

        // 04 OUTPUT
        section_label(&p, pos2(r.left(), y), "04", "OUTPUT", accent);
        y += LABEL_H + LABEL_GAP;
        let row = Rect::from_min_size(pos2(r.left(), y), vec2(r.width(), ROW_H));
        p.rect_filled(row, 0.0, SURFACE);
        let has_output = self.output.is_some();
        let (change, b) = text_button(ui, pos2(row.right() - 16.0, row.center().y), "CHANGE", Id::unique("out-change"), enabled && has_output);
        if change {
            self.pick_output();
        }
        let (s, color) = match &self.output {
            Some(o) => (theme::elide_start(&p, &o.display().to_string(), &theme::medium(14.0), b.left() - row.left() - 40.0), PAPER),
            None => ("—".to_owned(), DIM),
        };
        theme::text(&p, pos2(row.left() + 16.0, row.center().y), Align2::LEFT_CENTER, &s, theme::medium(14.0), color, 0.0);

        // Action + status, anchored to the bottom.
        let status_h = 20.0;
        let action = Rect::from_min_max(pos2(r.left(), r.bottom() - status_h - 14.0 - 56.0), pos2(r.right(), r.bottom() - status_h - 14.0));
        if self.draw_action(ui, action) || (submitted && enabled) {
            self.start(ui.ctx());
        }
        self.draw_status(&p, Rect::from_min_max(pos2(r.left(), r.bottom() - status_h), r.right_bottom()));
    }

    fn draw_file_zone(&mut self, ui: &mut Ui, zone: Rect, enabled: bool) {
        let p = ui.painter().clone();
        let resp = ui.interact(zone, Id::unique("file"), if enabled { Sense::click() } else { Sense::hover() });
        let dragging = enabled && ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
        if enabled && resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        p.rect_filled(zone, 0.0, SURFACE);
        let border = if dragging {
            Stroke::new(3.0, YELLOW)
        } else if enabled && resp.hovered() {
            Stroke::new(2.0, DIM)
        } else {
            Stroke::new(2.0, RULE)
        };
        p.rect_stroke(zone, 0.0, border, StrokeKind::Inside);

        match &self.input {
            None => {
                let msg = if dragging { "release to select" } else { "drop a file here, or click to choose" };
                theme::text(&p, pos2(zone.left() + 18.0, zone.center().y), Align2::LEFT_CENTER, msg, theme::medium(14.0), DIM, 0.0);
            }
            Some(path) => {
                let size = human_size(self.input_size);
                let size_rect = theme::text(&p, pos2(zone.right() - 18.0, zone.center().y), Align2::RIGHT_CENTER, &size, theme::medium(13.0), DIM, 0.0);
                let room = size_rect.left() - zone.left() - 48.0;
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let dir = path.parent().map(|d| d.display().to_string()).unwrap_or_default();
                let name = theme::elide_start(&p, &name, &theme::bold(16.0), room);
                let dir = theme::elide_start(&p, &dir, &theme::medium(12.0), room);
                theme::text(&p, pos2(zone.left() + 18.0, zone.center().y - 1.0), Align2::LEFT_BOTTOM, &name, theme::bold(16.0), PAPER, 0.2);
                theme::text(&p, pos2(zone.left() + 18.0, zone.center().y + 4.0), Align2::LEFT_TOP, &dir, theme::medium(12.0), DIM, 0.0);
            }
        }
        if resp.clicked() {
            self.pick_input();
        }
    }

    /// The big block. Returns true when it asks to start.
    fn draw_action(&mut self, ui: &mut Ui, r: Rect) -> bool {
        let p = ui.painter().clone();
        let resp = ui.interact(r, Id::unique("action"), Sense::click());
        if resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if let Some(job) = &self.job {
            p.rect_filled(r, 0.0, SURFACE);
            let bar = Rect::from_min_max(r.left_top(), pos2(r.right(), r.top() + 6.0));
            let (label, percent) = match job.phase() {
                Phase::Processing => {
                    let f = job.fraction();
                    p.rect_filled(Rect::from_min_max(bar.min, pos2(bar.left() + bar.width() * f, bar.bottom())), 0.0, YELLOW);
                    (self.mode.progressive(), Some(format!("{:.0}%", f * 100.0)))
                }
                _ => {
                    let t = ui.input(|i| i.time) as f32;
                    let seg = bar.width() * 0.2;
                    let x = bar.left() - seg + (t * 0.6).fract() * (bar.width() + seg);
                    let (a, b) = (x.max(bar.left()), (x + seg).min(bar.right()));
                    if b > a {
                        p.rect_filled(Rect::from_min_max(pos2(a, bar.top()), pos2(b, bar.bottom())), 0.0, YELLOW);
                    }
                    ("DERIVING KEY", None)
                }
            };
            let cy = r.center().y + 3.0;
            let lr = theme::text(&p, pos2(r.left() + 22.0, cy), Align2::LEFT_CENTER, label, theme::bold(14.0), PAPER, 2.6);
            if let Some(pc) = percent {
                theme::text(&p, pos2(lr.right() + 14.0, cy), Align2::LEFT_CENTER, &pc, theme::bold(14.0), YELLOW, 1.0);
            }
            let cancel_label = if job.cancelling() { "CANCELLING" } else { "CANCEL" };
            let color = if resp.hovered() { PAPER } else { DIM };
            theme::text(&p, pos2(r.right() - 22.0, cy), Align2::RIGHT_CENTER, cancel_label, theme::bold(12.0), color, 2.0);
            if resp.clicked() {
                job.cancel();
            }
            return false;
        }

        let ready = self.input.is_some() && !self.pass.is_empty() && (self.mode == Mode::Decrypt || !self.repeat.is_empty());
        let (fill, color) = if ready {
            let base = self.mode.color();
            (if resp.hovered() { base.lerp_to_gamma(PAPER, 0.12) } else { base }, PAPER)
        } else {
            (SURFACE, if resp.hovered() { PAPER } else { DIM })
        };
        p.rect_filled(r, 0.0, fill);
        theme::text(&p, r.center(), Align2::CENTER_CENTER, self.mode.verb(), theme::bold(15.0), color, 3.2);
        resp.clicked()
    }

    fn draw_status(&self, p: &Painter, r: Rect) {
        let cy = r.center().y;
        let dot = |c: Color32| p.rect_filled(Rect::from_center_size(pos2(r.left() + 5.0, cy), Vec2::splat(10.0)), 0.0, c);
        let at = pos2(r.left() + 22.0, cy);
        let font = theme::medium(13.0);
        match &self.status {
            Status::Done(path) => {
                dot(YELLOW);
                let lead = theme::text(p, at, Align2::LEFT_CENTER, "written", theme::bold(13.0), PAPER, 0.4);
                let s = theme::elide_start(p, &path.display().to_string(), &font, r.right() - lead.right() - 12.0);
                theme::text(p, pos2(lead.right() + 12.0, cy), Align2::LEFT_CENTER, &s, font, DIM, 0.0);
            }
            Status::Failed(m) => {
                dot(RED);
                let s = theme::elide_end(p, m, &font, r.width() - 22.0);
                theme::text(p, at, Align2::LEFT_CENTER, &s, font, PAPER, 0.0);
            }
            Status::Cancelled => {
                dot(RULE);
                theme::text(p, at, Align2::LEFT_CENTER, "cancelled, nothing was written", font, DIM, 0.0);
            }
            Status::Idle if self.mode == Mode::Encrypt && !self.busy() => {
                theme::text(
                    p,
                    r.left_center(),
                    Align2::LEFT_CENTER,
                    "nothing is stored: without the passphrase and keyfile the file cannot be recovered",
                    font,
                    DIM,
                    0.0,
                );
            }
            Status::Idle => {}
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Closing while a job runs: cancel, let it clean up, then close.
        if ctx.input(|i| i.viewport().close_requested()) && self.busy() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.cancel();
            self.close_after_job = true;
        }
        if d3rmis::sys::interrupted() {
            self.close_after_job = true;
        }
        let finished = {
            let had_job = self.busy();
            self.draw(ui);
            had_job && !self.busy()
        };
        if self.close_after_job && (!self.busy() || finished) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        // Poll for SIGINT/SIGTERM while idle.
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}
