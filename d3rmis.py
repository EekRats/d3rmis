#!/usr/bin/env python3
"""d3rmis - paranoid cascade file encryption.

Design summary (see README.md for the full rationale and threat model):

  * Key derivation: Argon2id (default 1 GiB, 8 passes, 4 lanes) over the
    NFC-normalised passphrase, optionally combined with a keyfile, then
    HKDF-SHA512 into independent per-layer keys.
  * Cascade: every chunk is sealed with AES-256-GCM, then the result is
    sealed again with ChaCha20-Poly1305 under an unrelated key. Breaking the
    file requires breaking BOTH cipher families.
  * Key commitment: an HMAC-SHA512 tag over the salt proves the key is right
    before any plaintext is produced (AES-GCM / ChaCha20-Poly1305 alone are
    not key-committing).
  * Streaming (STREAM construction, as in age): 64 KiB chunks, counter
    nonces with a final-chunk flag, so reordering, truncation and appending
    are all detected.
  * Length hiding: plaintext is padded (PADME, min 4 KiB) before encryption.
  * No metadata: no magic bytes, no version, no filename, no parameters.
    The whole output is indistinguishable from random bytes.
  * Unauthenticated plaintext is never released: output goes to a private
    temp file and is only linked into place after the final tag verifies.

Only primitives from the `cryptography` package (OpenSSL) are used. No
cryptographic algorithm is implemented here.

This module implements format v1 only. The Rust d3rmis writes v2, which
adds an inner SM4-GCM layer; `cryptography` does not offer SM4-GCM (and
some OpenSSL builds, e.g. Fedora's, omit SM4 entirely). v2 files are
recognised by their key commitment and reported, not decrypted.
"""

from __future__ import annotations

import argparse
import ctypes
import getpass
import hashlib
import hmac
import math
import os
import resource
import secrets
import stat
import sys
import unicodedata
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Format constants (changing any of these is a format break)
# ---------------------------------------------------------------------------
SALT_LEN = 32
COMMIT_LEN = 64                      # HMAC-SHA512 tag
HEADER_LEN = SALT_LEN + COMMIT_LEN
CHUNK = 64 * 1024                    # plaintext bytes per chunk
TAG_LEN = 16
LAYER_OVERHEAD = 2 * TAG_LEN         # AES-GCM tag + ChaCha20-Poly1305 tag
CT_CHUNK = CHUNK + LAYER_OVERHEAD
LEN_PREFIX = 8                       # u64 true plaintext length
MIN_PADDED = 4096
MAX_COUNTER = (1 << 88) - 1          # 11-byte counter

DOMAIN = b"d3rmis/v1/"

# Default Argon2id cost. Raising it is always safe; it must be repeated
# exactly on decryption because parameters are deliberately not stored.
DEFAULT_MEMORY_MIB = 1024
DEFAULT_PASSES = 8
DEFAULT_LANES = 4
FLOOR_MEMORY_MIB = 256
FLOOR_PASSES = 3

MIN_PASSPHRASE_CHARS = 12


class D3rmisError(Exception):
    """User-facing failure. Messages are deliberately generic."""


# ---------------------------------------------------------------------------
# Process hardening
# ---------------------------------------------------------------------------
def harden_process() -> None:
    """Best-effort: keep secrets out of core dumps and away from ptrace."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            PR_SET_DUMPABLE = 4
            libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
        except OSError:
            pass
    os.umask(0o077)


def wipe(buf: bytearray | None) -> None:
    """Overwrite a mutable buffer. Python may hold other copies; best effort."""
    if buf is not None:
        for i in range(len(buf)):
            buf[i] = 0


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class KdfParams:
    memory_mib: int = DEFAULT_MEMORY_MIB
    passes: int = DEFAULT_PASSES
    lanes: int = DEFAULT_LANES

    def check(self, allow_weak: bool = False) -> None:
        if self.lanes < 1 or self.lanes > 64:
            raise D3rmisError("lanes must be between 1 and 64")
        if allow_weak:
            return
        if self.memory_mib < FLOOR_MEMORY_MIB:
            raise D3rmisError(f"KDF memory must be at least {FLOOR_MEMORY_MIB} MiB")
        if self.passes < FLOOR_PASSES:
            raise D3rmisError(f"KDF passes must be at least {FLOOR_PASSES}")


@dataclass
class Keys:
    aes: bytes
    chacha: bytes
    commit: bytes


def keyfile_digest(path: str) -> bytes:
    h = hashlib.sha512(DOMAIN + b"keyfile")
    try:
        with open(path, "rb") as f:
            size = 0
            while block := f.read(1 << 20):
                h.update(block)
                size += len(block)
    except OSError as e:
        raise D3rmisError(f"cannot read keyfile: {e.strerror}") from None
    if size < 32:
        raise D3rmisError("keyfile must contain at least 32 bytes")
    return h.digest()


def derive_keys(passphrase: bytearray, salt: bytes, params: KdfParams,
                keyfile: bytes | None) -> Keys:
    stretched = bytearray(Argon2id(
        salt=salt, length=64, iterations=params.passes, lanes=params.lanes,
        memory_cost=params.memory_mib * 1024, ad=DOMAIN + b"argon2id",
    ).derive(bytes(passphrase)))
    # Keyfile presence is mixed in with domain separation so "no keyfile"
    # can never collide with any keyfile.
    ikm = bytearray(stretched)
    ikm += b"\x01" + keyfile if keyfile is not None else b"\x00"
    try:
        okm = HKDF(algorithm=hashes.SHA512(), length=32 + 32 + 64, salt=salt,
                   info=DOMAIN + b"layer-keys").derive(bytes(ikm))
        return Keys(aes=okm[0:32], chacha=okm[32:64], commit=okm[64:128])
    finally:
        wipe(stretched)
        wipe(ikm)


def commitment(keys: Keys, salt: bytes) -> bytes:
    return hmac.new(keys.commit, DOMAIN + b"commit" + salt, hashlib.sha512).digest()


def is_v2(passphrase: bytearray, salt: bytes, tag: bytes, params: KdfParams,
          keyfile: bytes | None) -> bool:
    """True if the header is a valid v2 (SM4 cascade) commitment.

    Costs a second Argon2 run; only called after the v1 check failed.
    Only HKDF and HMAC are needed, no SM4.
    """
    stretched = bytearray(Argon2id(
        salt=salt, length=64, iterations=params.passes, lanes=params.lanes,
        memory_cost=params.memory_mib * 1024, ad=DOMAIN + b"argon2id",
    ).derive(bytes(passphrase)))
    ikm = bytearray(stretched)
    ikm += b"\x01" + keyfile if keyfile is not None else b"\x00"
    try:
        okm = HKDF(algorithm=hashes.SHA512(), length=128 + 16, salt=salt,
                   info=b"d3rmis/v2/layer-keys").derive(bytes(ikm))
        mac = hmac.new(okm[64:128], b"d3rmis/v2/commit" + salt, hashlib.sha512).digest()
        return hmac.compare_digest(mac, tag)
    finally:
        wipe(stretched)
        wipe(ikm)


# ---------------------------------------------------------------------------
# Padding
# ---------------------------------------------------------------------------
def padme(length: int) -> int:
    """PADME (Nikitin et al., PETS 2019): <=12% overhead, leaks O(log log n) bits."""
    if length < 2:
        return length
    e = length.bit_length() - 1
    s = e.bit_length()
    mask = (1 << (e - s)) - 1
    return (length + mask) & ~mask


def padded_size(plain_len: int) -> int:
    return padme(max(plain_len + LEN_PREFIX, MIN_PADDED))


# ---------------------------------------------------------------------------
# Chunk sealing (two independent AEAD layers)
# ---------------------------------------------------------------------------
def nonce(counter: int, final: bool) -> bytes:
    if counter > MAX_COUNTER:
        raise D3rmisError("file too large")
    return counter.to_bytes(11, "big") + (b"\x01" if final else b"\x00")


class Cascade:
    def __init__(self, keys: Keys, header: bytes):
        self.inner = AESGCM(keys.aes)
        self.outer = ChaCha20Poly1305(keys.chacha)
        self.aad = header

    def seal(self, counter: int, final: bool, data: bytes) -> bytes:
        n = nonce(counter, final)
        return self.outer.encrypt(n, self.inner.encrypt(n, data, self.aad), self.aad)

    def open(self, counter: int, final: bool, data: bytes) -> bytes:
        n = nonce(counter, final)
        return self.inner.decrypt(n, self.outer.decrypt(n, data, self.aad), self.aad)


# ---------------------------------------------------------------------------
# Safe output handling
# ---------------------------------------------------------------------------
class SafeOutput:
    """Private temp file in the destination dir; linked into place only on
    success, never overwriting an existing file; removed on any failure."""

    def __init__(self, dest: str):
        self.dest = os.path.abspath(dest)
        if os.path.lexists(self.dest):
            raise D3rmisError(f"refusing to overwrite existing file: {dest}")
        self.dir = os.path.dirname(self.dest)
        self.tmp = os.path.join(self.dir, "." + secrets.token_hex(16) + ".d3tmp")
        fd = os.open(self.tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                     | getattr(os, "O_CLOEXEC", 0), 0o600)
        self.f = os.fdopen(fd, "wb", buffering=0)
        self.done = False

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            n = self.f.write(view)
            view = view[n:]

    def commit(self) -> None:
        self.f.flush()
        os.fsync(self.f.fileno())
        self.f.close()
        try:
            os.link(self.tmp, self.dest)          # fails if dest appeared meanwhile
        except FileExistsError:
            raise D3rmisError(f"refusing to overwrite existing file: {self.dest}") from None
        os.unlink(self.tmp)
        dfd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        self.done = True

    def abort(self) -> None:
        if not self.f.closed:
            self.f.close()
        if not self.done:
            try:
                # Overwrite before unlinking. Not a guarantee on SSD/CoW
                # filesystems, but costs nothing.
                size = os.path.getsize(self.tmp)
                with open(self.tmp, "r+b", buffering=0) as f:
                    zeros = bytes(CHUNK)
                    for off in range(0, size, CHUNK):
                        f.write(zeros[: min(CHUNK, size - off)])
                    os.fsync(f.fileno())
            except OSError:
                pass
            try:
                os.unlink(self.tmp)
            except FileNotFoundError:
                pass


def open_regular(path: str):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise D3rmisError(f"cannot open {path}: {e.strerror}") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise D3rmisError(f"not a regular file: {path}")
    return os.fdopen(fd, "rb"), st.st_size


def read_exact(f, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        block = f.read(n - len(buf))
        if not block:
            break
        buf += block
    return bytes(buf)


# ---------------------------------------------------------------------------
# Encrypt / decrypt
# ---------------------------------------------------------------------------
def _plaintext_stream(src, plain_len: int):
    """Yield (chunk, is_final) over: u64 length || data || zero padding."""
    total = padded_size(plain_len)
    prefix = plain_len.to_bytes(LEN_PREFIX, "big")
    emitted = 0
    data_read = 0
    pending = bytearray(prefix)
    while emitted < total:
        want = min(CHUNK, total - emitted)
        while len(pending) < want and data_read < plain_len:
            block = src.read(min(CHUNK, plain_len - data_read))
            if not block:
                raise D3rmisError("input file shrank while reading")
            data_read += len(block)
            pending += block
        if data_read == plain_len and len(pending) < want:
            if src.read(1):
                raise D3rmisError("input file grew while reading")
            pending += bytes(want - len(pending))
        chunk = bytes(pending[:want])
        del pending[:want]
        emitted += want
        yield chunk, emitted == total
    wipe(pending)


def encrypt_file(src_path: str, dst_path: str, passphrase: bytearray,
                 params: KdfParams, keyfile: bytes | None = None,
                 allow_weak_kdf: bool = False) -> None:
    params.check(allow_weak_kdf)
    src, size = open_regular(src_path)
    with src:
        salt = secrets.token_bytes(SALT_LEN)
        keys = derive_keys(passphrase, salt, params, keyfile)
        header = salt + commitment(keys, salt)
        cascade = Cascade(keys, header)
        out = SafeOutput(dst_path)
        try:
            out.write(header)
            for counter, (chunk, final) in enumerate(_plaintext_stream(src, size)):
                out.write(cascade.seal(counter, final, chunk))
            out.commit()
        except BaseException:
            out.abort()
            raise


GENERIC_FAILURE = ("decryption failed: wrong passphrase/keyfile/KDF settings, "
                   "or the file is corrupted or was tampered with")


def decrypt_file(src_path: str, dst_path: str, passphrase: bytearray,
                 params: KdfParams, keyfile: bytes | None = None,
                 allow_weak_kdf: bool = False) -> None:
    params.check(allow_weak_kdf)
    src, size = open_regular(src_path)
    with src:
        header = read_exact(src, HEADER_LEN)
        body = size - HEADER_LEN
        if len(header) != HEADER_LEN or body < MIN_PADDED + LAYER_OVERHEAD:
            raise D3rmisError(GENERIC_FAILURE)
        salt, tag = header[:SALT_LEN], header[SALT_LEN:]
        keys = derive_keys(passphrase, salt, params, keyfile)
        if not hmac.compare_digest(commitment(keys, salt), tag):
            if is_v2(passphrase, salt, tag, params, keyfile):
                raise D3rmisError("this file uses format v2 (SM4-GCM layer), which this "
                                  "Python implementation cannot decrypt; use the Rust d3rmis")
            raise D3rmisError(GENERIC_FAILURE)
        cascade = Cascade(keys, header)

        out = SafeOutput(dst_path)
        try:
            remaining = None        # true plaintext bytes still to emit
            plain_len = -1
            padded_total = 0
            counter = 0
            nxt = read_exact(src, CT_CHUNK)
            while True:
                cur, nxt = nxt, read_exact(src, CT_CHUNK)
                final = not nxt
                if len(cur) <= LAYER_OVERHEAD or (not final and len(cur) != CT_CHUNK):
                    raise D3rmisError(GENERIC_FAILURE)
                try:
                    pt = cascade.open(counter, final, cur)
                except InvalidTag:
                    raise D3rmisError(GENERIC_FAILURE) from None
                padded_total += len(pt)
                if remaining is None:
                    if len(pt) < LEN_PREFIX:
                        raise D3rmisError(GENERIC_FAILURE)
                    plain_len = remaining = int.from_bytes(pt[:LEN_PREFIX], "big")
                    pt = pt[LEN_PREFIX:]
                take = min(remaining, len(pt))
                if take:
                    out.write(pt[:take])
                    remaining -= take
                if any(pt[take:]):
                    raise D3rmisError(GENERIC_FAILURE)
                counter += 1
                if final:
                    break
            # Canonical encoding: padding must be exactly what encrypt produces.
            if remaining != 0 or padded_total != padded_size(plain_len):
                raise D3rmisError(GENERIC_FAILURE)
            out.commit()
        except BaseException:
            out.abort()
            raise


# ---------------------------------------------------------------------------
# Passphrase / key generation
# ---------------------------------------------------------------------------
# Unambiguous alphabet (no 0/O/1/l/I): 57 symbols, ~5.83 bits per char.
_ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def generate_passphrase(bits: int = 160) -> str:
    n = math.ceil(bits / math.log2(len(_ALPHABET)))
    chars = "".join(secrets.choice(_ALPHABET) for _ in range(n))
    return "-".join(chars[i:i + 6] for i in range(0, n, 6))


def normalise(passphrase: str) -> bytearray:
    return bytearray(unicodedata.normalize("NFC", passphrase).encode("utf-8"))


def prompt_passphrase(confirm: bool) -> bytearray:
    if not sys.stdin.isatty():
        raise D3rmisError("passphrase must be entered on a terminal")
    p1 = getpass.getpass("Passphrase: ")
    if confirm:
        if len(p1) < MIN_PASSPHRASE_CHARS:
            raise D3rmisError(f"passphrase must be at least {MIN_PASSPHRASE_CHARS} "
                              "characters (use `d3rmis genpass` for a strong one)")
        p2 = getpass.getpass("Repeat passphrase: ")
        if not hmac.compare_digest(p1.encode(), p2.encode()):
            raise D3rmisError("passphrases do not match")
        del p2
    buf = normalise(p1)
    del p1
    return buf


def write_keyfile(path: str) -> None:
    out = SafeOutput(path)
    try:
        out.write(secrets.token_bytes(64))
        out.commit()
    except BaseException:
        out.abort()
        raise


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _add_crypto_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("input")
    p.add_argument("-o", "--output", help="output path (never overwritten)")
    p.add_argument("-k", "--keyfile", help="also require this keyfile")
    p.add_argument("--kdf-memory", type=int, default=DEFAULT_MEMORY_MIB, metavar="MiB",
                   help=f"Argon2id memory (default {DEFAULT_MEMORY_MIB}; must match on decrypt)")
    p.add_argument("--kdf-passes", type=int, default=DEFAULT_PASSES, metavar="N",
                   help=f"Argon2id passes (default {DEFAULT_PASSES}; must match on decrypt)")


def main(argv: list[str] | None = None) -> int:
    harden_process()
    ap = argparse.ArgumentParser(prog="d3rmis",
                                 description="Paranoid cascade file encryption "
                                             "(AES-256-GCM + ChaCha20-Poly1305, Argon2id).")
    ap.add_argument("--version", action="version", version=f"d3rmis {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    _add_crypto_args(sub.add_parser("encrypt", aliases=["enc"], help="encrypt a file"))
    _add_crypto_args(sub.add_parser("decrypt", aliases=["dec"], help="decrypt a file"))
    g = sub.add_parser("genpass", help="print a random passphrase")
    g.add_argument("--bits", type=int, default=160)
    k = sub.add_parser("genkey", help="create a random 512-bit keyfile")
    k.add_argument("output")
    args = ap.parse_args(argv)

    passphrase = None
    try:
        if args.cmd == "genpass":
            if args.bits < 128:
                raise D3rmisError("refusing to generate fewer than 128 bits")
            print(generate_passphrase(args.bits))
            return 0
        if args.cmd == "genkey":
            write_keyfile(args.output)
            print(f"wrote keyfile {args.output} (keep a backup: losing it means losing your data)",
                  file=sys.stderr)
            return 0

        encrypting = args.cmd in ("encrypt", "enc")
        out = args.output
        if out is None:
            if encrypting:
                out = args.input + ".d3r"
            elif args.input.endswith(".d3r"):
                out = args.input[:-4]
            else:
                raise D3rmisError("specify --output")
        params = KdfParams(args.kdf_memory, args.kdf_passes)
        params.check()
        kf = keyfile_digest(args.keyfile) if args.keyfile else None
        passphrase = prompt_passphrase(confirm=encrypting)
        print("deriving key (Argon2id, %d MiB x %d passes)..." % (params.memory_mib, params.passes),
              file=sys.stderr)
        if encrypting:
            encrypt_file(args.input, out, passphrase, params, kf)
        else:
            decrypt_file(args.input, out, passphrase, params, kf)
        print(f"wrote {out}", file=sys.stderr)
        return 0
    except D3rmisError as e:
        print(f"d3rmis: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nd3rmis: interrupted, partial output removed", file=sys.stderr)
        return 130
    except MemoryError:
        print("d3rmis: not enough memory for the KDF; lower --kdf-memory "
              "(and use the same value to decrypt)", file=sys.stderr)
        return 1
    finally:
        wipe(passphrase)


if __name__ == "__main__":
    sys.exit(main())
