//! Output that never exposes partial or unauthenticated data: a private temp
//! file in the destination directory, atomically moved into place only on
//! success, never replacing an existing file, overwritten and removed on any
//! failure (including panics and Ctrl-C, via Drop).

use crate::format::{Error, Result, random_bytes};
use crate::sys;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub struct SafeOutput {
    dest: PathBuf,
    dir: PathBuf,
    tmp: PathBuf,
    file: Option<File>,
    committed: bool,
}

fn refuse(dest: &Path) -> Error {
    Error::msg(format!("refusing to overwrite existing file: {}", dest.display()))
}

impl SafeOutput {
    pub fn create(dest: &Path) -> Result<Self> {
        if fs::symlink_metadata(dest).is_ok() {
            return Err(refuse(dest));
        }
        let dir = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let mut rnd = [0u8; 16];
        random_bytes(&mut rnd)?;
        let name: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = dir.join(format!(".{name}.d3tmp"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| Error::msg(format!("cannot create output in {}: {e}", dir.display())))?;
        Ok(SafeOutput { dest: dest.to_path_buf(), dir, tmp, file: Some(file), committed: false })
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        let f = self.file.as_mut().expect("write after commit");
        f.write_all(data).map_err(|e| Error::msg(format!("write failed: {e}")))
    }

    pub fn commit(mut self) -> Result<()> {
        let f = self.file.take().expect("double commit");
        f.sync_all().map_err(|e| Error::msg(format!("fsync failed: {e}")))?;
        drop(f);
        match sys::rename_noreplace(&self.tmp, &self.dest) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(refuse(&self.dest)),
            // Filesystems without RENAME_NOREPLACE: link() also refuses to replace.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                fs::hard_link(&self.tmp, &self.dest).map_err(|e| match e.kind() {
                    io::ErrorKind::AlreadyExists => refuse(&self.dest),
                    _ => Error::msg(format!("cannot move output into place: {e}")),
                })?;
                let _ = fs::remove_file(&self.tmp);
            }
            Err(e) => return Err(Error::msg(format!("cannot move output into place: {e}"))),
        }
        self.committed = true;
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| Error::msg(format!("directory fsync failed: {e}")))
    }
}

impl Drop for SafeOutput {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        drop(self.file.take());
        // Overwrite before unlinking. Not a guarantee on SSDs or CoW
        // filesystems, but it costs nothing.
        if let Ok(len) = fs::metadata(&self.tmp).map(|m| m.len())
            && let Ok(mut f) = OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW).open(&self.tmp)
        {
            let zeros = vec![0u8; 64 * 1024];
            let mut left = len;
            while left > 0 {
                let n = left.min(zeros.len() as u64) as usize;
                if f.write_all(&zeros[..n]).is_err() {
                    break;
                }
                left -= n as u64;
            }
            let _ = f.sync_all();
        }
        let _ = fs::remove_file(&self.tmp);
    }
}
