//! Fixed-capacity buffer for secrets: allocated once (never reallocated, so
//! no stray copies), mlock'ed against swap, zeroized on drop.

use crate::sys;
use zeroize::Zeroize;

pub struct SecretBuf {
    buf: Box<[u8]>,
    len: usize,
    locked: bool,
}

#[derive(Debug)]
pub struct CapacityError;

impl SecretBuf {
    pub fn with_capacity(cap: usize) -> Self {
        let buf = vec![0u8; cap].into_boxed_slice();
        let locked = sys::mlock(&buf);
        SecretBuf { buf, len: 0, locked }
    }

    pub fn zeroed(len: usize) -> Self {
        let mut s = Self::with_capacity(len);
        s.len = len;
        s
    }

    pub fn from_slice(data: &[u8]) -> Self {
        let mut s = Self::with_capacity(data.len());
        s.push(data).expect("exact capacity");
        s
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn clear(&mut self) {
        self.buf[..self.len].zeroize();
        self.len = 0;
    }

    pub fn push(&mut self, data: &[u8]) -> Result<(), CapacityError> {
        let end = self.len.checked_add(data.len()).ok_or(CapacityError)?;
        if end > self.buf.len() {
            return Err(CapacityError);
        }
        self.buf[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    pub fn push_zeros(&mut self, n: usize) -> Result<(), CapacityError> {
        let end = self.len.checked_add(n).ok_or(CapacityError)?;
        if end > self.buf.len() {
            return Err(CapacityError);
        }
        self.buf[self.len..end].fill(0);
        self.len = end;
        Ok(())
    }

    /// Writable region after the current contents; commit with `advance`.
    pub fn spare_mut(&mut self, n: usize) -> Result<&mut [u8], CapacityError> {
        let end = self.len.checked_add(n).ok_or(CapacityError)?;
        self.buf.get_mut(self.len..end).ok_or(CapacityError)
    }

    /// Shrink to `len` bytes, wiping the removed tail.
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.buf[len..self.len].zeroize();
            self.len = len;
        }
    }

    pub fn advance(&mut self, n: usize) {
        assert!(self.len + n <= self.buf.len());
        self.len += n;
    }
}

impl AsRef<[u8]> for SecretBuf {
    fn as_ref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl AsMut<[u8]> for SecretBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }
}

impl aes_gcm::aead::Buffer for SecretBuf {
    fn extend_from_slice(&mut self, other: &[u8]) -> aes_gcm::aead::Result<()> {
        self.push(other).map_err(|_| aes_gcm::aead::Error)
    }

    fn truncate(&mut self, len: usize) {
        SecretBuf::truncate(self, len);
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.buf.zeroize();
        if self.locked {
            sys::munlock(&self.buf);
        }
    }
}

impl std::fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBuf(<{} bytes redacted>)", self.len)
    }
}
