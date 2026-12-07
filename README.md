# d3rmis

Paranoid cascade file encryption, written in Rust. It is built on the audited
RustCrypto crates and implements no cipher itself.

## Install

```sh
./install.sh                 # current user: ~/.local
./install.sh --system        # all users: /usr/local (sudo only for copying)
./install.sh --uninstall     # remove (add --system for a system install)
```

This builds both binaries with `--locked` and installs:

- `d3rmis` (CLI) and `d3rmis-gui`
- an app-menu entry with the icon (`packaging/d3rmis.svg`, plus PNGs from
  16 to 512 px)
- the `.d3r` file type, so double-clicking an encrypted file opens it in
  d3rmis
- for the current user with Nautilus: right-click any file, then
  **Scripts ▸ d3rmis**

Requires Rust (`rustup`). Building never runs as root.

## Usage

```sh
d3rmis genpass                           # 160-bit random passphrase
d3rmis genkey ~/vault.key                # optional 512-bit keyfile (second factor)
d3rmis encrypt taxes.pdf -k ~/vault.key            # -> taxes.pdf.d3r
d3rmis decrypt taxes.pdf.d3r -k ~/vault.key        # -> taxes.pdf
d3rmis encrypt x -o x.bin --kdf-memory 4096 --kdf-passes 12   # harder KDF
```

## GUI

`d3rmis-gui [FILE]`, or launch it from the app menu.

One window, four steps: file, passphrase, optional keyfile, output. Drop a
file or click to choose one. The mode follows the extension (`.d3r` means
decrypt) and can be switched in the header. The output never overwrites
anything: if the default name is taken, a free one is chosen.

The GUI uses the same library, file format and default KDF settings as the
CLI. Files encrypted with non-default `--kdf-*` values must be decrypted with
the CLI.

- **Passphrase entry** does not use egui's text field, which copies its
  contents every frame and keeps an undo history. A custom field takes key
  events directly into the same locked, zeroizing buffer the CLI uses. It
  supports append and backspace only, never copies, and does not show the
  length.
- **Fields are wiped** as soon as a job starts. The passphrase lives only
  in the worker thread until the job ends.
- **No screen-reader bridge (AccessKit) and no persistence:** the widget
  tree is not published over D-Bus, and nothing is saved between runs
  (no recent files, no window state).
- **Closing or signalling** (SIGINT/SIGTERM/SIGHUP) cancels a running job,
  waits for its partial output to be removed, then exits.

Fonts: Montserrat (SIL Open Font License, `gui/assets/Montserrat-OFL.txt`),
embedded in the binary.

## Design

| Layer | Choice | Why |
|---|---|---|
| Passphrase stretching | Argon2id, 1 GiB, 8 passes, 4 lanes (floor: 256 MiB / 3) | Memory-hard; makes GPU/ASIC guessing expensive |
| Second factor | Optional keyfile (SHA-512, domain-separated) | Without the file, the passphrase alone is not enough |
| Key separation | HKDF-SHA512 into 4 independent keys | No key is shared between layers |
| Cascade | SM4-GCM inside AES-256-GCM inside ChaCha20-Poly1305 | Three ciphers from three design traditions (Chinese OSCCA, Belgian/NIST, Bernstein). All three must be broken |
| Key commitment | HMAC-SHA512 over the salt, constant-time check | Wrong keys are rejected before any decryption happens |
| Streaming | 64 KiB chunks, STREAM construction | Detects reordering, truncation and appending |
| Length hiding | PADMÉ padding, 4 KiB minimum | The exact file size is hidden (≤12% overhead) |
| Metadata | None: no magic bytes, version, filename or parameters | The output is indistinguishable from random data |
| Release | Temp file `0600` → `fsync` → `renameat2(RENAME_NOREPLACE)` | Nothing is written unless fully authenticated. Never overwrites |
| Ctrl-C / errors / panics | Drop guards | Partial output is overwritten and removed. The terminal is restored |

### Memory hygiene

- Passphrases, keys, keyfile digests and every plaintext chunk live in
  fixed-capacity buffers that are `mlock`ed (never swapped), never
  reallocated (no stray copies), and zeroized on drop.
- The passphrase is read byte by byte from `/dev/tty` with echo off,
  directly into locked memory. It never passes through `String`, stdin or
  `argv`.
- The 1 GiB Argon2 work area is allocated by d3rmis and wiped after use.
- Core dumps are disabled and `PR_SET_DUMPABLE=0` blocks ptrace by other
  processes running as your user.

### Code hygiene

- All `unsafe` code (≈10 libc calls) is in `src/sys.rs`. The rest of the
  library is `#![deny(unsafe_code)]` and the binary is `#![forbid(unsafe_code)]`.
- The CLI has 11 direct dependencies, all RustCrypto plus `libc`,
  `getrandom` and `unicode-normalization`. The GUI is a separate workspace
  crate, so its windowing stack (eframe, rfd) never enters the CLI build.
  Argument parsing is hand-written, so there is no clap. `Cargo.lock` pins exact versions: build with `--locked` and run
  `cargo audit` periodically.
- Release builds keep overflow checks on.

The KDF parameters are **not stored** (like VeraCrypt's PIM). If you encrypt
with non-default `--kdf-*` values, you must give the same values to decrypt.
There is only one error message for every decryption failure, so a failure
reveals nothing.

## File format (v2)

```text
file   = salt[32] || commit[64] || chunk*
chunk  = ChaCha20-Poly1305(k_chacha, n,
           AES-256-GCM(k_aes, n,
             SM4-GCM(k_sm4, n, pt, aad), aad), aad)
n      = u88be(counter) || final_flag
aad    = salt || commit
stream = u64be(len) || plaintext || zeros     (PADMÉ-padded, 64 KiB chunks)
ikm    = Argon2id(pass, salt, ad="d3rmis/v1/argon2id") || 0x00 | 0x01 || keyfile_digest
keys   = HKDF-SHA512(salt, ikm, info="d3rmis/v2/layer-keys")
         -> k_aes[32] || k_chacha[32] || k_commit[64] || k_sm4[16]
commit = HMAC-SHA512(k_commit, "d3rmis/v2/commit" || salt)
```

SM4-GCM is exactly the AEAD of RFC 8998 (12-byte nonce, 16-byte tag), built
from RustCrypto's `sm4` and its generic GCM. A unit test checks it against
the RFC's test vector.

**v1 files still decrypt.** v1 is the same without the SM4 layer, with
`info="d3rmis/v1/layer-keys"` and commit label `"d3rmis/v1/commit"`. Since
there is no version field, decryption runs Argon2 once and then checks the
v2 commitment, then the v1 one. A file verifies under at most one version.
Encryption always writes v2.

`tests/fixtures/py_*.d3r` were produced by the independent Python
implementation (v1). The test suite decrypts them, which checks that both
implementations agree byte for byte. `rs_v2_keyfile.d3r` pins the v2 format.
The Python implementation recognises v2 files but cannot decrypt them:
`cryptography` has no SM4-GCM, and Fedora's OpenSSL leaves out SM4
entirely.

### About the SM4 layer

SM4 (GB/T 32907-2016, ISO/IEC 18033-3) is China's national block cipher,
the one Tongsuo, GmSSL and RFC 8998 TLS use. It was chosen over ZUC-256
because it has had far more public analysis: the best attacks reach 23 of
32 rounds. ZUC-256 also has a published distinguisher, and its only Rust
implementation is a single-maintainer crate. Caveats:

- **128-bit key.** Taken alone, Grover's algorithm would reduce it to about
  64 bits against a quantum attacker. In the cascade this does not matter:
  the AES-256 and ChaCha20 layers each still provide about 128 bits
  post-quantum, and a weaker layer cannot weaken the others because the
  keys are independent.
- **Not constant-time.** RustCrypto's `sm4` uses S-box table lookups, so a
  process on the same machine could in principle recover the SM4 key from
  cache timing. That reveals only the SM4 layer key. SM4 is innermost, so on
  decryption it only sees data both outer layers have already authenticated.
- **Undisclosed design rationale.** SM4's S-box design criteria were never
  fully published, which mirrors the concern some have about US-origin
  designs. The point of the cascade is that no single design origin has to
  be trusted.
- **Slower.** There is no hardware SM4 on x86, so the layer runs in
  software. Throughput falls from about 650 MiB/s to about 75 MiB/s (1 GiB
  in about 14 s), on top of the fixed Argon2 cost.
- **Not separately audited.** The `aes-gcm` and `chacha20poly1305` crates
  had an NCC Group audit (of earlier versions, in 2020). The `sm4` crate
  has not had one.

## What this cannot protect against (read this)

There is no such thing as absolute security. These limits are real:

- **Weak passphrases.** Argon2id slows guessing down but cannot stop it.
  Use `genpass` (160 bits) or a long diceware phrase.
- **A compromised machine.** A keylogger, malware or root access sees your
  passphrase and plaintext. No file-encryption tool can fix that.
- **Copies outside our control.** The kernel's tty buffer and CPU registers
  may briefly hold secrets. `mlock` can fail if `RLIMIT_MEMLOCK` is
  exhausted (d3rmis warns). The Argon2 work area is wiped but not locked
  (1 GiB exceeds normal limits).
- **Swap/hibernation.** Fedora's default swap is zram (in RAM), which is fine.
  A disk swap or hibernation image must itself be encrypted.
- **The original plaintext.** d3rmis does not delete it. "Shredding" does not
  work on SSDs or on copy-on-write filesystems such as Fedora's default btrfs,
  so it is deliberately not offered. Create and keep sensitive files only on a
  LUKS-encrypted disk.
- **Size and timing.** Padding hides the exact size but not the rough size.
  File timestamps are visible.
- **Ctrl-C during key derivation** is honored only once Argon2 finishes
  (about 1–2 s at default settings).
- **Quantum computers.** All primitives are symmetric, so Shor's algorithm
  does not apply. Grover's algorithm at best halves key strength, which
  leaves the 256-bit layers at about 128 bits. There is no public-key
  component to replace with a post-quantum one.
- **No external audit.** The design follows well-studied constructions
  (age/STREAM, PADMÉ) and the primitives are audited crates, but this code
  has not been professionally reviewed.

## Tests

```sh
cargo test --workspace
python3 -m unittest -v test_d3rmis      # the Python implementation
```

The core tests cover round trips at chunk boundaries, decryption of the reference
fixtures, tampering at every position, truncation, appending, chunk
reordering, header splicing, wrong passphrase/keyfile/KDF settings,
no-overwrite (including dangling symlinks), symlink refusal and permissions.
5 GUI tests render the real window headlessly and cover a full
encrypt/decrypt round trip through the interface, validation, passphrase
widget input, and cancelling a 3 GiB job with cleanup.
