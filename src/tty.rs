//! Passphrase entry straight from /dev/tty into locked memory.

use crate::format::{Error, Result};
use crate::secret::SecretBuf;
use crate::sys::Tty;
use std::io::{self, Write};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroize;

pub const MAX_PASSPHRASE_BYTES: usize = 1024;
pub const MIN_PASSPHRASE_CHARS: usize = 12;

fn read_line(prompt: &str) -> Result<SecretBuf> {
    let mut tty = Tty::open_noecho().map_err(|_| Error::msg("passphrase must be entered on a terminal"))?;
    let _ = tty.file().write_all(prompt.as_bytes());
    let mut raw = SecretBuf::with_capacity(MAX_PASSPHRASE_BYTES);
    loop {
        match tty.read_byte() {
            Ok(None | Some(b'\n')) => break,
            Ok(Some(mut b)) => {
                let r = raw.push(&[b]);
                b.zeroize();
                r.map_err(|_| Error::msg(format!("passphrase longer than {MAX_PASSPHRASE_BYTES} bytes")))?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(Error::Interrupted),
            Err(e) => return Err(Error::msg(format!("terminal read failed: {e}"))),
        }
    }
    Ok(raw)
}

/// UTF-8 validate and NFC-normalise, so the same passphrase typed on any
/// OS or keyboard layout derives the same key.
pub fn normalise(raw: &[u8]) -> Result<SecretBuf> {
    let s = std::str::from_utf8(raw).map_err(|_| Error::msg("passphrase is not valid UTF-8"))?;
    // NFC expands by at most 3x (Unicode stream-safe bound).
    let mut out = SecretBuf::with_capacity(raw.len() * 3 + 4);
    let mut tmp = [0u8; 4];
    for c in s.nfc() {
        out.push(c.encode_utf8(&mut tmp).as_bytes()).map_err(|_| Error::msg("passphrase too long"))?;
    }
    tmp.zeroize();
    Ok(out)
}

pub fn char_count(buf: &SecretBuf) -> usize {
    std::str::from_utf8(buf.as_ref()).map(|s| s.chars().count()).unwrap_or(0)
}

pub fn prompt_passphrase(confirm: bool) -> Result<SecretBuf> {
    let p1 = normalise(read_line("Passphrase: ")?.as_ref())?;
    if confirm {
        if char_count(&p1) < MIN_PASSPHRASE_CHARS {
            return Err(Error::msg(format!(
                "passphrase must be at least {MIN_PASSPHRASE_CHARS} characters \
                 (use `d3rmis genpass` for a strong one)"
            )));
        }
        let p2 = normalise(read_line("Repeat passphrase: ")?.as_ref())?;
        if !bool::from(p1.as_ref().ct_eq(p2.as_ref())) {
            return Err(Error::msg("passphrases do not match"));
        }
    }
    Ok(p1)
}
