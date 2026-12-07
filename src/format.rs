//! The d3rmis file format (v2; v1 is still decrypted).
//!
//! ```text
//! file   = salt[32] || commit[64] || chunk*
//! chunk  = ChaCha20-Poly1305(k3, n, AES-256-GCM(k2, n, SM4-GCM(k1, n, pt, aad), aad), aad)   (v2)
//!          ChaCha20-Poly1305(k3, n, AES-256-GCM(k2, n, pt, aad), aad)                        (v1)
//! n      = counter as 11-byte big-endian || final-flag byte
//! aad    = salt || commit
//! stream = u64be(plaintext length) || plaintext || zeros, PADME-padded, 64 KiB chunks
//! ```
//!
//! There is no magic, no version and no parameters: the file looks like
//! uniformly random bytes. The version is recognised by the key commitment:
//! each version derives its keys and commitment under its own HKDF/HMAC
//! labels, so only the right (passphrase, keyfile, version) verifies.

use crate::output::SafeOutput;
use crate::secret::SecretBuf;
use crate::sys;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, AesGcm};
use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};
use sm4::Sm4;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;

// --- format constants: changing any of these breaks compatibility ---------
pub const SALT_LEN: usize = 32;
pub const COMMIT_LEN: usize = 64;
pub const HEADER_LEN: usize = SALT_LEN + COMMIT_LEN;
pub const CHUNK: usize = 64 * 1024;
pub const TAG_LEN: usize = 16;
/// Per-chunk overhead of the current format (v2): three AEAD tags.
pub const LAYER_OVERHEAD: usize = 3 * TAG_LEN;
pub const CT_CHUNK: usize = CHUNK + LAYER_OVERHEAD;
/// The v1 format had two layers.
pub const V1_LAYER_OVERHEAD: usize = 2 * TAG_LEN;
pub const V1_CT_CHUNK: usize = CHUNK + V1_LAYER_OVERHEAD;
pub const LEN_PREFIX: usize = 8;
pub const MIN_PADDED: u64 = 4096;

// The Argon2 and keyfile labels are shared by v1 and v2, so one Argon2 run
// serves both when decrypting. Key expansion and commitment are versioned.
const AD_ARGON2: &[u8] = b"d3rmis/v1/argon2id";
const DOMAIN_KEYFILE: &[u8] = b"d3rmis/v1/keyfile";

/// On-disk format versions. Encryption always writes [`Version::CURRENT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// AES-256-GCM inside ChaCha20-Poly1305.
    V1,
    /// SM4-GCM inside AES-256-GCM inside ChaCha20-Poly1305.
    V2,
}

impl Version {
    pub const CURRENT: Version = Version::V2;
    /// Tried in this order when decrypting.
    const ALL: [Version; 2] = [Version::V2, Version::V1];

    fn info_keys(self) -> &'static [u8] {
        match self {
            Version::V1 => b"d3rmis/v1/layer-keys",
            Version::V2 => b"d3rmis/v2/layer-keys",
        }
    }
    fn domain_commit(self) -> &'static [u8] {
        match self {
            Version::V1 => b"d3rmis/v1/commit",
            Version::V2 => b"d3rmis/v2/commit",
        }
    }
    fn key_len(self) -> usize {
        match self {
            Version::V1 => 128,
            Version::V2 => 128 + SM4_KEY_LEN,
        }
    }
    pub fn layer_overhead(self) -> usize {
        match self {
            Version::V1 => V1_LAYER_OVERHEAD,
            Version::V2 => LAYER_OVERHEAD,
        }
    }
    pub fn ct_chunk(self) -> usize {
        CHUNK + self.layer_overhead()
    }
}

const SM4_KEY_LEN: usize = 16;

// --- KDF policy ------------------------------------------------------------
pub const DEFAULT_MEMORY_MIB: u32 = 1024;
pub const DEFAULT_PASSES: u32 = 8;
pub const DEFAULT_LANES: u32 = 4;
pub const FLOOR_MEMORY_MIB: u32 = 256;
pub const FLOOR_PASSES: u32 = 3;
pub const MAX_MEMORY_MIB: u32 = 4 * 1024 * 1024 - 1; // u32 KiB limit

pub const GENERIC_FAILURE: &str = "decryption failed: wrong passphrase/keyfile/KDF settings, \
                                   or the file is corrupted or was tampered with";

// --- errors ----------------------------------------------------------------
#[derive(Debug)]
pub enum Error {
    Msg(String),
    Interrupted,
}

impl Error {
    pub fn msg(s: impl Into<String>) -> Self {
        Error::Msg(s.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Msg(m) => f.write_str(m),
            Error::Interrupted => f.write_str("interrupted"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn generic() -> Error {
    Error::msg(GENERIC_FAILURE)
}

/// Progress reported to front ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    DerivingKey,
    Processing { done: u64, total: u64 },
}

/// Optional hooks for front ends: a cancel flag and a progress callback.
#[derive(Default, Clone, Copy)]
pub struct Control<'a> {
    pub cancel: Option<&'a AtomicBool>,
    pub progress: Option<&'a (dyn Fn(Progress) + Sync)>,
}

impl Control<'_> {
    fn check(&self) -> Result<()> {
        let cancelled = self.cancel.is_some_and(|c| c.load(Ordering::SeqCst));
        if cancelled || sys::interrupted() { Err(Error::Interrupted) } else { Ok(()) }
    }

    fn report(&self, p: Progress) {
        if let Some(f) = self.progress {
            f(p);
        }
    }
}

fn cap_err<T>(_: T) -> Error {
    Error::msg("internal buffer overflow")
}

pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::msg(format!("OS random number generator failed: {e}")))
}

// --- KDF -------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_mib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams { memory_mib: DEFAULT_MEMORY_MIB, passes: DEFAULT_PASSES, lanes: DEFAULT_LANES }
    }
}

impl KdfParams {
    pub fn check(&self, allow_weak: bool) -> Result<()> {
        if !(1..=64).contains(&self.lanes) {
            return Err(Error::msg("lanes must be between 1 and 64"));
        }
        if self.memory_mib > MAX_MEMORY_MIB {
            return Err(Error::msg(format!("KDF memory must be at most {MAX_MEMORY_MIB} MiB")));
        }
        if allow_weak {
            return Ok(());
        }
        if self.memory_mib < FLOOR_MEMORY_MIB {
            return Err(Error::msg(format!("KDF memory must be at least {FLOOR_MEMORY_MIB} MiB")));
        }
        if self.passes < FLOOR_PASSES {
            return Err(Error::msg(format!("KDF passes must be at least {FLOOR_PASSES}")));
        }
        Ok(())
    }
}

/// Key material in locked memory: AES key, ChaCha key, commit key and
/// (v2 only) SM4 key.
pub struct Keys(SecretBuf, Version);

impl Keys {
    fn aes(&self) -> &[u8] {
        &self.0.as_ref()[0..32]
    }
    fn chacha(&self) -> &[u8] {
        &self.0.as_ref()[32..64]
    }
    fn commit(&self) -> &[u8] {
        &self.0.as_ref()[64..128]
    }
    fn sm4(&self) -> Option<&[u8]> {
        (self.1 == Version::V2).then(|| &self.0.as_ref()[128..128 + SM4_KEY_LEN])
    }
}

/// SHA-512 of a keyfile (>= 32 bytes), domain-separated. Returns 64 bytes.
pub fn keyfile_digest(path: &Path) -> Result<SecretBuf> {
    let (mut f, _) = open_regular(path).map_err(|e| Error::msg(format!("keyfile: {e}")))?;
    let mut h = Sha512::new_with_prefix(DOMAIN_KEYFILE);
    let mut buf = SecretBuf::zeroed(CHUNK);
    let mut size = 0usize;
    loop {
        let n = f.read(buf.as_mut()).map_err(|e| Error::msg(format!("cannot read keyfile: {e}")))?;
        if n == 0 {
            break;
        }
        h.update(&buf.as_ref()[..n]);
        size += n;
    }
    if size < 32 {
        return Err(Error::msg("keyfile must contain at least 32 bytes"));
    }
    let mut d = h.finalize();
    let out = SecretBuf::from_slice(&d);
    d.as_mut_slice().zeroize();
    Ok(out)
}

/// The version-independent part of key derivation: Argon2id over the
/// passphrase, joined with the keyfile digest. The result is the HKDF input.
pub fn stretch(pass: &[u8], salt: &[u8], p: &KdfParams, keyfile: Option<&SecretBuf>) -> Result<SecretBuf> {
    let kdf_err = |e: argon2::Error| Error::msg(format!("KDF error: {e}"));
    let params = ParamsBuilder::new()
        .m_cost(p.memory_mib * 1024)
        .t_cost(p.passes)
        .p_cost(p.lanes)
        .output_len(64)
        .data(AssociatedData::new(AD_ARGON2).map_err(kdf_err)?)
        .build()
        .map_err(kdf_err)?;
    let argon = Argon2::new(Algorithm::Argon2id, argon2::Version::V0x13, params.clone());

    // Allocate the Argon2 memory ourselves so we can fail gracefully and
    // wipe it afterwards (it holds data derived from the passphrase).
    let mut blocks: Vec<Block> = Vec::new();
    blocks.try_reserve_exact(params.block_count()).map_err(|_| {
        Error::msg("not enough memory for the KDF; lower --kdf-memory (and use the same value to decrypt)")
    })?;
    blocks.resize(params.block_count(), Block::new());

    let mut stretched = SecretBuf::zeroed(64);
    let res = argon.hash_password_into_with_memory(pass, salt, stretched.as_mut(), &mut blocks[..]);
    blocks.iter_mut().for_each(Zeroize::zeroize);
    drop(blocks);
    res.map_err(kdf_err)?;

    // Keyfile presence is domain-separated so "no keyfile" never collides
    // with any keyfile.
    let mut ikm = SecretBuf::with_capacity(64 + 1 + 64);
    ikm.push(stretched.as_ref()).map_err(cap_err)?;
    match keyfile {
        Some(kf) => {
            ikm.push(&[1]).map_err(cap_err)?;
            ikm.push(kf.as_ref()).map_err(cap_err)?;
        }
        None => ikm.push(&[0]).map_err(cap_err)?,
    }
    Ok(ikm)
}

/// Expands the stretched secret into the independent layer keys of `v`.
pub fn expand_keys(ikm: &SecretBuf, salt: &[u8], v: Version) -> Result<Keys> {
    let mut okm = SecretBuf::zeroed(v.key_len());
    Hkdf::<Sha512>::new(Some(salt), ikm.as_ref())
        .expand(v.info_keys(), okm.as_mut())
        .map_err(|_| Error::msg("HKDF error"))?;
    Ok(Keys(okm, v))
}

pub fn derive_keys(pass: &[u8], salt: &[u8], p: &KdfParams, keyfile: Option<&SecretBuf>) -> Result<Keys> {
    expand_keys(&stretch(pass, salt, p, keyfile)?, salt, Version::CURRENT)
}

type HmacSha512 = Hmac<Sha512>;

fn commit_mac(keys: &Keys, salt: &[u8]) -> HmacSha512 {
    let mut m = <HmacSha512 as KeyInit>::new_from_slice(keys.commit()).expect("HMAC takes any key length");
    m.update(keys.1.domain_commit());
    m.update(salt);
    m
}

// --- padding ----------------------------------------------------------------
/// PADME (Nikitin et al., PETS 2019): <=12% overhead, leaks O(log log n) bits.
pub fn padme(l: u64) -> Option<u64> {
    if l < 2 {
        return Some(l);
    }
    let e = l.ilog2();
    let s = 32 - e.leading_zeros(); // bit length of e
    let mask = (1u64 << (e - s)) - 1;
    Some(l.checked_add(mask)? & !mask)
}

pub fn padded_size(plain_len: u64) -> Option<u64> {
    padme(plain_len.checked_add(LEN_PREFIX as u64)?.max(MIN_PADDED))
}

// --- cascade ------------------------------------------------------------------
fn nonce(counter: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = last as u8;
    n
}

/// SM4-GCM as specified in RFC 8998 (12-byte nonce, 16-byte tag), built
/// from RustCrypto's generic GCM and SM4 block cipher.
pub type Sm4Gcm = AesGcm<Sm4, U12>;

/// Innermost to outermost: SM4-GCM (v2 only), AES-256-GCM, ChaCha20-Poly1305.
///
/// SM4 is innermost because its software implementation uses table
/// lookups: on decryption it only ever sees data that both outer layers
/// have already authenticated.
struct Cascade {
    sm4: Option<Sm4Gcm>,
    aes: Aes256Gcm,
    chacha: ChaCha20Poly1305,
    aad: [u8; HEADER_LEN],
}

impl Cascade {
    fn new(keys: &Keys, aad: [u8; HEADER_LEN]) -> Self {
        Cascade {
            sm4: keys.sm4().map(|k| Sm4Gcm::new_from_slice(k).expect("16-byte key")),
            aes: Aes256Gcm::new_from_slice(keys.aes()).expect("32-byte key"),
            chacha: ChaCha20Poly1305::new_from_slice(keys.chacha()).expect("32-byte key"),
            aad,
        }
    }

    fn seal(&self, counter: u64, last: bool, buf: &mut SecretBuf) -> Result<()> {
        let n = nonce(counter, last).into();
        let sm4 = |buf: &mut SecretBuf| match &self.sm4 {
            Some(c) => c.encrypt_in_place(&n, &self.aad, buf),
            None => Ok(()),
        };
        sm4(buf)
            .and_then(|()| self.aes.encrypt_in_place(&n, &self.aad, buf))
            .and_then(|()| self.chacha.encrypt_in_place(&n, &self.aad, buf))
            .map_err(|_| Error::msg("encryption failed"))
    }

    fn open(&self, counter: u64, last: bool, buf: &mut SecretBuf) -> Result<()> {
        let n = nonce(counter, last).into();
        self.chacha
            .decrypt_in_place(&n, &self.aad, buf)
            .and_then(|()| self.aes.decrypt_in_place(&n, &self.aad, buf))
            .and_then(|()| match &self.sm4 {
                Some(c) => c.decrypt_in_place(&n, &self.aad, buf),
                None => Ok(()),
            })
            .map_err(|_| generic())
    }
}

// --- files ----------------------------------------------------------------------
pub fn open_regular(path: &Path) -> Result<(File, u64)> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| Error::msg(format!("cannot open {}: {e}", path.display())))?;
    let md = f.metadata().map_err(|e| Error::msg(format!("cannot stat {}: {e}", path.display())))?;
    if !md.is_file() {
        return Err(Error::msg(format!("not a regular file: {}", path.display())));
    }
    Ok((f, md.len()))
}

fn read_into(f: &mut File, buf: &mut SecretBuf, n: usize) -> io::Result<()> {
    f.read_exact(buf.spare_mut(n).map_err(|_| io::Error::other("capacity"))?)?;
    buf.advance(n);
    Ok(())
}

fn at_eof(f: &mut File) -> Result<bool> {
    let mut probe = [0u8; 1];
    let n = f.read(&mut probe).map_err(|e| Error::msg(format!("read failed: {e}")))?;
    probe.zeroize();
    Ok(n == 0)
}

pub fn encrypt_file(
    src: &Path,
    dst: &Path,
    pass: &[u8],
    params: &KdfParams,
    keyfile: Option<&SecretBuf>,
    allow_weak_kdf: bool,
) -> Result<()> {
    encrypt_file_ctl(src, dst, pass, params, keyfile, allow_weak_kdf, Control::default())
}

pub fn decrypt_file(
    src: &Path,
    dst: &Path,
    pass: &[u8],
    params: &KdfParams,
    keyfile: Option<&SecretBuf>,
    allow_weak_kdf: bool,
) -> Result<()> {
    decrypt_file_ctl(src, dst, pass, params, keyfile, allow_weak_kdf, Control::default())
}

pub fn encrypt_file_ctl(
    src: &Path,
    dst: &Path,
    pass: &[u8],
    params: &KdfParams,
    keyfile: Option<&SecretBuf>,
    allow_weak_kdf: bool,
    ctl: Control<'_>,
) -> Result<()> {
    params.check(allow_weak_kdf)?;
    let (mut f, size) = open_regular(src)?;
    let total = padded_size(size).ok_or_else(|| Error::msg("file too large"))?;

    let mut header = [0u8; HEADER_LEN];
    random_bytes(&mut header[..SALT_LEN])?;
    ctl.report(Progress::DerivingKey);
    let keys = derive_keys(pass, &header[..SALT_LEN], params, keyfile)?;
    ctl.check()?;
    let tag = commit_mac(&keys, &header[..SALT_LEN]).finalize().into_bytes();
    header[SALT_LEN..].copy_from_slice(&tag);
    let cascade = Cascade::new(&keys, header);

    let mut out = SafeOutput::create(dst)?;
    out.write(&header)?;
    let mut buf = SecretBuf::with_capacity(CT_CHUNK);
    let (mut emitted, mut data_read, mut counter) = (0u64, 0u64, 0u64);
    while emitted < total {
        ctl.check()?;
        ctl.report(Progress::Processing { done: emitted, total });
        buf.clear();
        let want = (total - emitted).min(CHUNK as u64) as usize;
        if counter == 0 {
            buf.push(&size.to_be_bytes()).map_err(cap_err)?;
        }
        let take = ((want - buf.len()) as u64).min(size - data_read) as usize;
        if take > 0 {
            read_into(&mut f, &mut buf, take).map_err(|e| match e.kind() {
                io::ErrorKind::UnexpectedEof => Error::msg("input file shrank while reading"),
                _ => Error::msg(format!("read failed: {e}")),
            })?;
            data_read += take as u64;
        }
        buf.push_zeros(want - buf.len()).map_err(cap_err)?;
        emitted += want as u64;
        let last = emitted == total;
        if last && !at_eof(&mut f)? {
            return Err(Error::msg("input file grew while reading"));
        }
        cascade.seal(counter, last, &mut buf)?;
        out.write(buf.as_ref())?;
        counter += 1;
    }
    ctl.report(Progress::Processing { done: total, total });
    out.commit()
}

pub fn decrypt_file_ctl(
    src: &Path,
    dst: &Path,
    pass: &[u8],
    params: &KdfParams,
    keyfile: Option<&SecretBuf>,
    allow_weak_kdf: bool,
    ctl: Control<'_>,
) -> Result<()> {
    params.check(allow_weak_kdf)?;
    let (mut f, size) = open_regular(src)?;
    let min_size = |v: Version| HEADER_LEN as u64 + MIN_PADDED + v.layer_overhead() as u64;
    if size < min_size(Version::V1) {
        return Err(generic());
    }
    let mut header = [0u8; HEADER_LEN];
    f.read_exact(&mut header).map_err(|_| generic())?;
    let (salt, tag) = header.split_at(SALT_LEN);
    ctl.report(Progress::DerivingKey);
    let ikm = stretch(pass, salt, params, keyfile)?;
    ctl.check()?;
    // Key commitment, checked in constant time before anything is decrypted.
    // It also identifies the format version.
    let mut found = None;
    for v in Version::ALL {
        let keys = expand_keys(&ikm, salt, v)?;
        if commit_mac(&keys, salt).verify_slice(tag).is_ok() {
            found = Some(keys);
            break;
        }
    }
    drop(ikm);
    let keys = found.ok_or_else(generic)?;
    let version = keys.1;
    if size < min_size(version) {
        return Err(generic());
    }
    let cascade = Cascade::new(&keys, header);
    let (ct_chunk, overhead) = (version.ct_chunk(), version.layer_overhead());

    let body = size - HEADER_LEN as u64;
    let chunks = body.div_ceil(ct_chunk as u64);
    let last_len = (body - (chunks - 1) * ct_chunk as u64) as usize;
    if last_len <= overhead {
        return Err(generic());
    }

    let mut out = SafeOutput::create(dst)?;
    let mut buf = SecretBuf::with_capacity(CT_CHUNK);
    let (mut plain_len, mut remaining, mut padded_total) = (0u64, 0u64, 0u64);
    for counter in 0..chunks {
        ctl.check()?;
        ctl.report(Progress::Processing { done: counter, total: chunks });
        let last = counter == chunks - 1;
        buf.clear();
        read_into(&mut f, &mut buf, if last { last_len } else { ct_chunk }).map_err(|_| generic())?;
        cascade.open(counter, last, &mut buf)?;
        padded_total += buf.len() as u64;
        let mut pt = buf.as_ref();
        if counter == 0 {
            if pt.len() < LEN_PREFIX {
                return Err(generic());
            }
            plain_len = u64::from_be_bytes(pt[..LEN_PREFIX].try_into().unwrap());
            remaining = plain_len;
            pt = &pt[LEN_PREFIX..];
        }
        let take = remaining.min(pt.len() as u64) as usize;
        out.write(&pt[..take])?;
        remaining -= take as u64;
        if pt[take..].iter().any(|&b| b != 0) {
            return Err(generic());
        }
    }
    // Canonical encoding only: exactly the padding encrypt would produce,
    // and nothing appended while we were reading.
    if remaining != 0 || padded_size(plain_len) != Some(padded_total) || !at_eof(&mut f)? {
        return Err(generic());
    }
    ctl.report(Progress::Processing { done: chunks, total: chunks });
    out.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 8998, Appendix A.1: the SM4-GCM layer must match the standard.
    #[test]
    fn sm4_gcm_rfc8998_vector() {
        let key = hex("0123456789ABCDEFFEDCBA9876543210");
        let iv = hex("00001234567800000000ABCD");
        let aad = hex("FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2");
        let pt = hex(
            "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB CCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD
             EEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFF EEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA",
        );
        let expected = hex(
            "17F399F08C67D5EE19D0DC9969C4BB7D 5FD46FD3756489069157B282BB200735
             D82710CA5C22F0CCFA7CBF93D496AC15 A56834CBCF98C397B4024A2691233B8D
             83DE3541E4C2B58177E065A9BF7B62EC",
        );
        let c = Sm4Gcm::new_from_slice(&key).unwrap();
        let nonce: [u8; 12] = iv.try_into().unwrap();
        let mut buf = SecretBuf::with_capacity(pt.len() + TAG_LEN);
        buf.push(&pt).unwrap();
        c.encrypt_in_place(&nonce.into(), &aad, &mut buf).unwrap();
        assert_eq!(buf.as_ref(), &expected[..]);
        c.decrypt_in_place(&nonce.into(), &aad, &mut buf).unwrap();
        assert_eq!(buf.as_ref(), &pt[..]);
    }

    #[test]
    fn versions_derive_unrelated_keys() {
        let ikm = SecretBuf::from_slice(&[7u8; 65]);
        let salt = [1u8; SALT_LEN];
        let (k1, k2) = (expand_keys(&ikm, &salt, Version::V1).unwrap(), expand_keys(&ikm, &salt, Version::V2).unwrap());
        assert_ne!(k1.aes(), k2.aes());
        assert_ne!(k1.commit(), k2.commit());
        assert!(k1.sm4().is_none() && k2.sm4().is_some());
        let (t1, t2) = (commit_mac(&k1, &salt).finalize().into_bytes(), commit_mac(&k2, &salt).finalize().into_bytes());
        assert_ne!(t1, t2);
    }
}
