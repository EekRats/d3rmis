//! Passphrase input that never hands the secret to egui.
//!
//! egui's TextEdit copies its contents every frame and keeps an undo
//! history, even in password mode. This widget instead consumes key events
//! directly into a locked, zeroizing `SecretBuf`. Append and backspace only:
//! no cursor, no selection, no undo, no copy. It never reveals the length,
//! only a three-step indicator that moves on each keystroke.

use crate::theme::{self, PAPER, RULE, SURFACE};
use d3rmis::SecretBuf;
use eframe::egui::{self, Align2, Color32, Event, EventFilter, Id, Key, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use zeroize::Zeroize;

pub const MAX_BYTES: usize = 1024;

pub struct SecretField {
    buf: SecretBuf,
}

impl Default for SecretField {
    fn default() -> Self {
        SecretField { buf: SecretBuf::with_capacity(MAX_BYTES) }
    }
}

pub struct FieldOutput {
    pub submitted: bool,
}

impl SecretField {
    pub fn bytes(&self) -> &[u8] {
        self.buf.as_ref()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Append text, silently stopping at capacity. Control characters are
    /// dropped (a pasted trailing newline must not become part of the key).
    pub fn push_str(&mut self, s: &str) {
        let mut tmp = [0u8; 4];
        for c in s.chars().filter(|c| !c.is_control()) {
            if self.buf.push(c.encode_utf8(&mut tmp).as_bytes()).is_err() {
                break;
            }
        }
        tmp.zeroize();
    }

    pub fn pop_char(&mut self) {
        let b = self.buf.as_ref();
        let mut i = b.len();
        while i > 0 {
            i -= 1;
            if b[i] & 0xC0 != 0x80 {
                break;
            }
        }
        self.buf.truncate(i);
    }

    fn keystrokes(&self) -> usize {
        std::str::from_utf8(self.buf.as_ref()).map(|s| s.chars().count()).unwrap_or(0)
    }

    pub fn show(&mut self, ui: &mut Ui, rect: Rect, id: Id, placeholder: &str, accent: Color32, enabled: bool) -> FieldOutput {
        let sense = if enabled { Sense::click() | Sense::focusable_noninteractive() } else { Sense::hover() };
        let resp = ui.interact(rect, id, sense);
        if resp.clicked() {
            resp.request_focus();
        }
        let focused = enabled && resp.has_focus();
        let mut submitted = false;

        if focused {
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    id,
                    EventFilter { tab: false, horizontal_arrows: true, vertical_arrows: true, escape: false },
                )
            });
            let events = ui.input_mut(|i| std::mem::take(&mut i.events));
            let mut keep = Vec::with_capacity(events.len());
            for ev in events {
                match ev {
                    Event::Text(mut s) | Event::Paste(mut s) => {
                        self.push_str(&s);
                        s.zeroize();
                    }
                    Event::Ime(egui::ImeEvent::Commit(mut s)) => {
                        self.push_str(&s);
                        s.zeroize();
                    }
                    Event::Ime(_) => {}
                    Event::Key { key: Key::Backspace, pressed: true, modifiers, .. } => {
                        if modifiers.command || modifiers.ctrl {
                            self.clear();
                        } else {
                            self.pop_char();
                        }
                    }
                    Event::Key { key: Key::Enter, pressed: true, .. } => submitted = true,
                    Event::Copy | Event::Cut => {} // nothing to copy, by design
                    other => keep.push(other),
                }
            }
            ui.input_mut(|i| i.events = keep);
        }

        let p = ui.painter();
        p.rect_filled(rect, 0.0, SURFACE);
        let underline = if focused { Stroke::new(3.0, accent) } else { Stroke::new(2.0, RULE) };
        let y = rect.bottom() - underline.width / 2.0;
        p.line_segment([Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)], underline);

        let left = Pos2::new(rect.left() + 16.0, rect.center().y);
        if self.is_empty() {
            let color = if enabled { theme::DIM } else { RULE };
            theme::text(p, left, Align2::LEFT_CENTER, placeholder, theme::medium(14.0), color, 0.0);
        } else {
            let lit = self.keystrokes() % 3;
            let kinds = [theme::Primitive::Circle, theme::Primitive::Square, theme::Primitive::Triangle];
            for (i, kind) in kinds.into_iter().enumerate() {
                let r = Rect::from_center_size(left + Vec2::new(5.0 + i as f32 * 18.0, 0.0), Vec2::splat(10.0));
                let color = if i == lit { PAPER } else { RULE };
                theme::primitive(p, kind, r, Some(color), Stroke::NONE);
            }
        }
        FieldOutput { submitted }
    }
}

impl Drop for SecretField {
    fn drop(&mut self) {
        self.buf.clear();
    }
}
