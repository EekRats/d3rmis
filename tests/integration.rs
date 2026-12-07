//! Integration tests. A deliberately weak KDF keeps the suite fast.

use d3rmis::format::{CHUNK, CT_CHUNK, HEADER_LEN, LAYER_OVERHEAD, SALT_LEN};
use d3rmis::tty::normalise;
use d3rmis::{KdfParams, SecretBuf, decrypt_file, encrypt_file, keyfile_digest, padded_size, padme};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const WEAK: KdfParams = KdfParams { memory_mib: 8, passes: 1, lanes: 1 };
const PW: &str = "correct horse battery staple";

fn pw(s: &str) -> SecretBuf {
    normalise(s.as_bytes()).unwrap()
}

fn rand(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    d3rmis::random_bytes(&mut v).unwrap();
    v
}

struct Env {
    dir: TempDir,
}

impl Env {
    fn new() -> Self {
        Env { dir: tempfile::tempdir().unwrap() }
    }
    fn p(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.p(name);
        fs::write(&p, data).unwrap();
        p
    }
    fn enc_as(&self, data: &[u8], name: &str, kf: Option<&SecretBuf>) -> PathBuf {
        let src = self.write("pt", data);
        let ct = self.p(name);
        encrypt_file(&src, &ct, pw(PW).as_ref(), &WEAK, kf, true).unwrap();
        fs::remove_file(src).unwrap();
        ct
    }
    fn enc(&self, data: &[u8]) -> PathBuf {
        self.enc_as(data, "ct", None)
    }
    fn dec_with(&self, ct: &Path, pass: &str, kf: Option<&SecretBuf>, params: &KdfParams) -> d3rmis::Result<Vec<u8>> {
        let out = self.p("out");
        decrypt_file(ct, &out, pw(pass).as_ref(), params, kf, true)?;
        let data = fs::read(&out).unwrap();
        fs::remove_file(&out).unwrap();
        Ok(data)
    }
    fn dec(&self, ct: &Path) -> d3rmis::Result<Vec<u8>> {
        self.dec_with(ct, PW, None, &WEAK)
    }
    fn assert_fails(&self, r: d3rmis::Result<Vec<u8>>) {
        assert!(r.is_err(), "decryption must fail");
        assert!(!self.p("out").exists(), "no output on failure");
        let leftovers: Vec<_> = fs::read_dir(self.dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".d3tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be removed");
    }
}

fn ct_size(plain: u64) -> u64 {
    let p = padded_size(plain).unwrap();
    HEADER_LEN as u64 + p + LAYER_OVERHEAD as u64 * p.div_ceil(CHUNK as u64)
}

// --- round trips --------------------------------------------------------------
#[test]
fn round_trip_sizes() {
    let e = Env::new();
    for n in [0, 1, 100, 4087, 4088, 4089, CHUNK - 8, CHUNK - 7, CHUNK, CHUNK + 1, 3 * CHUNK + 5, 1_000_003] {
        let data = rand(n);
        let ct = e.enc(&data);
        assert_eq!(fs::metadata(&ct).unwrap().len(), ct_size(n as u64), "size n={n}");
        assert_eq!(e.dec(&ct).unwrap(), data, "n={n}");
        fs::remove_file(ct).unwrap();
    }
}

#[test]
fn padded_exact_multiple_of_chunk() {
    let n = (CHUNK - 64..4 * CHUNK).find(|&x| padded_size(x as u64).unwrap().is_multiple_of(CHUNK as u64)).unwrap();
    let e = Env::new();
    let data = rand(n);
    assert_eq!(e.dec(&e.enc(&data)).unwrap(), data);
}

#[test]
fn keyfile_round_trip() {
    let e = Env::new();
    let kf = keyfile_digest(&e.write("kf", &rand(64))).unwrap();
    let ct = e.enc_as(b"secret", "ct", Some(&kf));
    assert_eq!(e.dec_with(&ct, PW, Some(&kf), &WEAK).unwrap(), b"secret");
}

#[test]
fn unicode_normalisation() {
    let e = Env::new();
    let src = e.write("pt", b"x");
    encrypt_file(&src, &e.p("ct"), pw("caf\u{e9}-passphrase").as_ref(), &WEAK, None, true).unwrap();
    assert_eq!(e.dec_with(&e.p("ct"), "cafe\u{301}-passphrase", None, &WEAK).unwrap(), b"x");
}

// --- compatibility with the reference (Python) implementation --------------------
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

#[test]
fn decrypts_python_fixtures() {
    let e = Env::new();
    let plain = fs::read(fixture("plain.bin")).unwrap();
    assert_eq!(e.dec_with(&fixture("py_nokey.d3r"), "fixture passphrase", None, &WEAK).unwrap(), plain);
    let kf = keyfile_digest(&fixture("key.bin")).unwrap();
    assert_eq!(e.dec_with(&fixture("py_keyfile.d3r"), "fixture passphrase", Some(&kf), &WEAK).unwrap(), plain);
    // NFD input must match a file encrypted from NFC input.
    assert_eq!(e.dec_with(&fixture("py_empty_unicode.d3r"), "cafe\u{301} passphrase", None, &WEAK).unwrap(), b"");
    // And the fixtures still reject wrong inputs.
    e.assert_fails(e.dec_with(&fixture("py_keyfile.d3r"), "fixture passphrase", None, &WEAK));
    e.assert_fails(e.dec_with(&fixture("py_nokey.d3r"), "fixture passphrase!", None, &WEAK));
}

/// A v2 file written by an earlier build. Guards the format against
/// accidental changes (labels, layer order, key layout).
#[test]
fn decrypts_v2_fixture() {
    let e = Env::new();
    let plain = fs::read(fixture("plain.bin")).unwrap();
    let kf = keyfile_digest(&fixture("key.bin")).unwrap();
    let ct = fixture("rs_v2_keyfile.d3r");
    assert_eq!(fs::metadata(&ct).unwrap().len(), ct_size(plain.len() as u64));
    assert_eq!(e.dec_with(&ct, "fixture passphrase", Some(&kf), &WEAK).unwrap(), plain);
    e.assert_fails(e.dec_with(&ct, "fixture passphrase", None, &WEAK));
}

#[test]
#[ignore = "regenerates tests/fixtures/rs_v2_keyfile.d3r; run only after a deliberate format change"]
fn regenerate_v2_fixture() {
    let kf = keyfile_digest(&fixture("key.bin")).unwrap();
    let dst = fixture("rs_v2_keyfile.d3r");
    let _ = fs::remove_file(&dst);
    encrypt_file(&fixture("plain.bin"), &dst, pw("fixture passphrase").as_ref(), &WEAK, Some(&kf), true).unwrap();
}

// --- confidentiality ------------------------------------------------------------
#[test]
fn no_plaintext_or_structure_leaks() {
    let e = Env::new();
    let data = vec![b'A'; 200_000];
    let a = fs::read(e.enc_as(&data, "a", None)).unwrap();
    let b = fs::read(e.enc_as(&data, "b", None)).unwrap();
    assert!(!a.windows(4).any(|w| w == b"AAAA"));
    assert_ne!(a[..64], b[..64]);
    assert_ne!(a[HEADER_LEN..HEADER_LEN + 64], b[HEADER_LEN..HEADER_LEN + 64]);
}

#[test]
fn small_files_same_size() {
    let e = Env::new();
    let a = fs::metadata(e.enc_as(b"", "a", None)).unwrap().len();
    let b = fs::metadata(e.enc_as(&[b'x'; 4000], "b", None)).unwrap().len();
    assert_eq!(a, b);
}

#[test]
fn padme_bounds() {
    assert_eq!(padme(4096), Some(4096));
    for n in (2..2_000_000u64).step_by(997) {
        let p = padme(n).unwrap();
        assert!(p >= n && (p as f64) <= n as f64 * 1.12 + 1.0, "n={n} p={p}");
    }
    assert_eq!(padme(u64::MAX), None);
    assert_eq!(padded_size(u64::MAX), None);
}

// --- integrity ------------------------------------------------------------------
struct Tamper {
    e: Env,
    ct: PathBuf,
    blob: Vec<u8>,
}

fn tamper() -> Tamper {
    let e = Env::new();
    let ct = e.enc(&rand(3 * CHUNK + 1234));
    let blob = fs::read(&ct).unwrap();
    Tamper { e, ct, blob }
}

impl Tamper {
    fn check(&self, bytes: &[u8]) {
        fs::write(&self.ct, bytes).unwrap();
        self.e.assert_fails(self.e.dec(&self.ct));
    }
}

#[test]
fn wrong_passphrase_and_params() {
    let t = tamper();
    t.e.assert_fails(t.e.dec_with(&t.ct, &format!("{PW}!"), None, &WEAK));
    t.e.assert_fails(t.e.dec_with(&t.ct, PW, None, &KdfParams { passes: 2, ..WEAK }));
    t.e.assert_fails(t.e.dec_with(&t.ct, PW, None, &KdfParams { memory_mib: 9, ..WEAK }));
}

#[test]
fn missing_wrong_or_extra_keyfile() {
    let e = Env::new();
    let kf = keyfile_digest(&e.write("kf", &rand(64))).unwrap();
    let other = keyfile_digest(&e.write("kf2", &rand(64))).unwrap();
    let with = e.enc_as(b"hello", "with", Some(&kf));
    let without = e.enc_as(b"hello", "without", None);
    e.assert_fails(e.dec_with(&with, PW, None, &WEAK));
    e.assert_fails(e.dec_with(&with, PW, Some(&other), &WEAK));
    e.assert_fails(e.dec_with(&without, PW, Some(&kf), &WEAK));
}

#[test]
fn bit_flips_everywhere() {
    let t = tamper();
    let len = t.blob.len();
    for pos in [0, SALT_LEN, HEADER_LEN - 1, HEADER_LEN, HEADER_LEN + CT_CHUNK, len / 2, len - 1] {
        let mut b = t.blob.clone();
        b[pos] ^= 1;
        t.check(&b);
    }
}

#[test]
fn truncation_at_chunk_boundaries() {
    let t = tamper();
    let chunks = (t.blob.len() - HEADER_LEN).div_ceil(CT_CHUNK);
    for keep in 1..chunks {
        t.check(&t.blob[..HEADER_LEN + keep * CT_CHUNK]);
    }
}

#[test]
fn truncation_arbitrary() {
    let t = tamper();
    for cut in [1, 15, 16, 33, 1000] {
        t.check(&t.blob[..t.blob.len() - cut]);
    }
    t.check(&t.blob[..HEADER_LEN]);
    t.check(b"");
}

#[test]
fn appended_data() {
    let t = tamper();
    t.check(&[&t.blob[..], b"\0"].concat());
    t.check(&[&t.blob[..], &rand(CT_CHUNK)].concat());
}

#[test]
fn chunk_swap() {
    let t = tamper();
    let (h, c) = (HEADER_LEN, CT_CHUNK);
    let b = [&t.blob[..h], &t.blob[h + c..h + 2 * c], &t.blob[h..h + c], &t.blob[h + 2 * c..]].concat();
    t.check(&b);
}

#[test]
fn header_splice_between_files() {
    let t = tamper();
    let other = fs::read(t.e.enc_as(&rand(3 * CHUNK + 1234), "other", None)).unwrap();
    t.check(&[&t.blob[..HEADER_LEN], &other[HEADER_LEN..]].concat());
}

// --- output safety ----------------------------------------------------------------
#[test]
fn never_overwrites() {
    let e = Env::new();
    let src = e.write("pt", b"data");
    let existing = e.write("exists", b"precious");
    assert!(encrypt_file(&src, &existing, pw(PW).as_ref(), &WEAK, None, true).is_err());
    assert_eq!(fs::read(&existing).unwrap(), b"precious");
    let ct = e.enc(b"data");
    assert!(decrypt_file(&ct, &existing, pw(PW).as_ref(), &WEAK, None, true).is_err());
    assert_eq!(fs::read(&existing).unwrap(), b"precious");
}

#[test]
fn refuses_symlinks_and_non_regular_input() {
    let e = Env::new();
    let src = e.write("pt", b"data");
    std::os::unix::fs::symlink(&src, e.p("link")).unwrap();
    assert!(encrypt_file(&e.p("link"), &e.p("ct"), pw(PW).as_ref(), &WEAK, None, true).is_err());
    assert!(encrypt_file(e.dir.path(), &e.p("ct2"), pw(PW).as_ref(), &WEAK, None, true).is_err());
    // A dangling symlink at the destination also blocks output.
    std::os::unix::fs::symlink("/nonexistent", e.p("dangling")).unwrap();
    assert!(encrypt_file(&src, &e.p("dangling"), pw(PW).as_ref(), &WEAK, None, true).is_err());
}

#[test]
fn output_is_private() {
    let e = Env::new();
    let ct = e.enc(b"data");
    assert_eq!(fs::metadata(&ct).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn kdf_floors_enforced() {
    assert!(KdfParams { memory_mib: 64, ..KdfParams::default() }.check(false).is_err());
    assert!(KdfParams { passes: 1, ..KdfParams::default() }.check(false).is_err());
    assert!(KdfParams { lanes: 0, ..KdfParams::default() }.check(true).is_err());
    assert!(KdfParams { memory_mib: u32::MAX, ..KdfParams::default() }.check(true).is_err());
    KdfParams::default().check(false).unwrap();
    // Encryption itself refuses weak params unless explicitly allowed.
    let e = Env::new();
    let src = e.write("pt", b"x");
    assert!(encrypt_file(&src, &e.p("ct"), pw(PW).as_ref(), &WEAK, None, false).is_err());
}

#[test]
fn short_keyfile_rejected() {
    let e = Env::new();
    assert!(keyfile_digest(&e.write("kf", b"short")).is_err());
}

#[test]
fn invalid_utf8_passphrase_rejected() {
    assert!(normalise(&[0xff, 0xfe]).is_err());
}
