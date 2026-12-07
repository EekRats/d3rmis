"""Tests for d3rmis. Uses a deliberately weak KDF so the suite runs fast."""

import os
import secrets
import tempfile
import unittest

import d3rmis as d

WEAK = d.KdfParams(memory_mib=8, passes=1, lanes=1)
PW = "correct horse battery staple"


def pw(s=PW):
    return d.normalise(s)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, data):
        with open(self.path(name), "wb") as f:
            f.write(data)
        return self.path(name)

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def enc(self, data, keyfile=None, params=WEAK, name="ct"):
        src = self.write("pt", data)
        d.encrypt_file(src, self.path(name), pw(), params, keyfile, allow_weak_kdf=True)
        os.unlink(src)
        return self.path(name)

    def dec(self, ct, passphrase=PW, keyfile=None, params=WEAK, out="out"):
        d.decrypt_file(ct, self.path(out), pw(passphrase), params, keyfile, allow_weak_kdf=True)
        return self.read(out)

    def assert_fails(self, ct, **kw):
        with self.assertRaises(d.D3rmisError):
            self.dec(ct, **kw)
        self.assertFalse(os.path.exists(self.path("out")), "output must not exist on failure")
        self.assertEqual([f for f in os.listdir(self.dir) if f.endswith(".d3tmp")], [],
                         "temp files must be removed")


class RoundTrip(Base):
    def test_sizes(self):
        C = d.CHUNK
        for n in [0, 1, 100, 4087, 4088, 4089, C - 8, C - 7, C, C + 1, 3 * C + 5, 1_000_003]:
            with self.subTest(n=n):
                data = secrets.token_bytes(n)
                ct = self.enc(data)
                self.assertEqual(self.dec(ct), data)
                self.assertEqual(os.path.getsize(ct) - d.HEADER_LEN,
                                 d.padded_size(n) + d.LAYER_OVERHEAD * -(-d.padded_size(n) // C))
                os.unlink(ct)
                os.unlink(self.path("out"))

    def test_padded_multiple_of_chunk(self):
        # Find a length whose padded size is an exact multiple of CHUNK.
        n = next(x for x in range(d.CHUNK - 64, 4 * d.CHUNK)
                 if d.padded_size(x) % d.CHUNK == 0)
        data = secrets.token_bytes(n)
        self.assertEqual(self.dec(self.enc(data)), data)

    def test_keyfile(self):
        kf = self.write("kf", secrets.token_bytes(64))
        dig = d.keyfile_digest(kf)
        ct = self.enc(b"secret", keyfile=dig)
        self.assertEqual(self.dec(ct, keyfile=dig), b"secret")

    def test_unicode_normalisation(self):
        src = self.write("pt", b"x")
        d.encrypt_file(src, self.path("ct"), d.normalise("café-passphrase"), WEAK,
                       allow_weak_kdf=True)
        d.decrypt_file(self.path("ct"), self.path("out"), d.normalise("café-passphrase"),
                       WEAK, allow_weak_kdf=True)
        self.assertEqual(self.read("out"), b"x")


class Confidentiality(Base):
    def test_no_plaintext_or_structure_leaks(self):
        data = b"A" * 200_000
        ct = self.read(os.path.basename(self.enc(data)))
        self.assertNotIn(b"AAAA", ct)
        # Same input encrypts differently every time (fresh salt -> fresh keys).
        ct2 = self.read(os.path.basename(self.enc(data, name="ct2")))
        self.assertNotEqual(ct[:64], ct2[:64])
        self.assertNotEqual(ct[d.HEADER_LEN:d.HEADER_LEN + 64], ct2[d.HEADER_LEN:d.HEADER_LEN + 64])

    def test_small_files_indistinguishable_by_size(self):
        a = os.path.getsize(self.enc(b"", name="a"))
        b = os.path.getsize(self.enc(b"x" * 4000, name="b"))
        self.assertEqual(a, b)

    def test_padme(self):
        self.assertEqual(d.padme(4096), 4096)
        for n in range(2, 200_000, 997):
            p = d.padme(n)
            self.assertGreaterEqual(p, n)
            self.assertLessEqual(p, n * 1.12 + 1)


class Integrity(Base):
    def setUp(self):
        super().setUp()
        self.data = secrets.token_bytes(3 * d.CHUNK + 1234)
        self.ct = self.enc(self.data)
        self.blob = bytearray(self.read("ct"))

    def mutate(self, blob):
        with open(self.ct, "wb") as f:
            f.write(blob)

    def test_wrong_passphrase(self):
        self.assert_fails(self.ct, passphrase=PW + "!")

    def test_wrong_kdf_params(self):
        self.assert_fails(self.ct, params=d.KdfParams(memory_mib=8, passes=2, lanes=1))

    def test_missing_or_wrong_keyfile(self):
        kf = d.keyfile_digest(self.write("kf", secrets.token_bytes(64)))
        ct = self.enc(b"hello", keyfile=kf, name="kct")
        self.assert_fails(ct)
        other = d.keyfile_digest(self.write("kf2", secrets.token_bytes(64)))
        self.assert_fails(ct, keyfile=other)
        # And adding a keyfile to a file that never had one also fails.
        self.assert_fails(self.ct, keyfile=kf)

    def test_bit_flips_everywhere(self):
        positions = [0, d.SALT_LEN, d.HEADER_LEN - 1, d.HEADER_LEN, d.HEADER_LEN + d.CT_CHUNK,
                     len(self.blob) // 2, len(self.blob) - 1]
        for pos in positions:
            with self.subTest(pos=pos):
                b = bytearray(self.blob)
                b[pos] ^= 0x01
                self.mutate(b)
                self.assert_fails(self.ct)

    def test_truncation_at_chunk_boundary(self):
        n_chunks = -(-(len(self.blob) - d.HEADER_LEN) // d.CT_CHUNK)
        for keep in range(1, n_chunks):
            with self.subTest(keep=keep):
                self.mutate(self.blob[:d.HEADER_LEN + keep * d.CT_CHUNK])
                self.assert_fails(self.ct)

    def test_truncation_arbitrary(self):
        for cut in [1, 15, 16, 33, 1000]:
            with self.subTest(cut=cut):
                self.mutate(self.blob[:-cut])
                self.assert_fails(self.ct)

    def test_header_only_and_empty(self):
        self.mutate(self.blob[:d.HEADER_LEN])
        self.assert_fails(self.ct)
        self.mutate(b"")
        self.assert_fails(self.ct)

    def test_append(self):
        for extra in [b"\x00", secrets.token_bytes(d.CT_CHUNK)]:
            self.mutate(self.blob + extra)
            self.assert_fails(self.ct)

    def test_chunk_swap(self):
        h, c = d.HEADER_LEN, d.CT_CHUNK
        b = self.blob[:h] + self.blob[h + c:h + 2 * c] + self.blob[h:h + c] + self.blob[h + 2 * c:]
        self.mutate(b)
        self.assert_fails(self.ct)

    def test_splice_between_files(self):
        other = self.read(os.path.basename(self.enc(self.data, name="other")))
        # Same passphrase, but different salt => different keys; body from one,
        # header from the other must fail.
        self.mutate(bytes(self.blob[:d.HEADER_LEN]) + other[d.HEADER_LEN:])
        self.assert_fails(self.ct)


class FormatV2(Base):
    """Files from the Rust implementation (v2, SM4 layer) are recognised."""

    FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests", "fixtures")

    def test_v2_fixture_reported_not_decrypted(self):
        kf = d.keyfile_digest(os.path.join(self.FIXTURES, "key.bin"))
        ct = os.path.join(self.FIXTURES, "rs_v2_keyfile.d3r")
        with self.assertRaisesRegex(d.D3rmisError, "format v2"):
            self.dec(ct, passphrase="fixture passphrase", keyfile=kf)
        # A wrong key still gets the generic message.
        with self.assertRaises(d.D3rmisError) as cm:
            self.dec(ct, passphrase="fixture passphrase")
        self.assertEqual(str(cm.exception), d.GENERIC_FAILURE)


class OutputSafety(Base):
    def test_never_overwrites(self):
        src = self.write("pt", b"data")
        existing = self.write("exists", b"precious")
        with self.assertRaises(d.D3rmisError):
            d.encrypt_file(src, existing, pw(), WEAK, allow_weak_kdf=True)
        self.assertEqual(self.read("exists"), b"precious")

    def test_refuses_symlink_and_non_regular_input(self):
        src = self.write("pt", b"data")
        os.symlink(src, self.path("link"))
        with self.assertRaises(d.D3rmisError):
            d.encrypt_file(self.path("link"), self.path("ct"), pw(), WEAK, allow_weak_kdf=True)
        with self.assertRaises(d.D3rmisError):
            d.encrypt_file(self.dir, self.path("ct"), pw(), WEAK, allow_weak_kdf=True)

    def test_output_permissions(self):
        os.umask(0o022)
        ct = self.enc(b"data")
        self.assertEqual(os.stat(ct).st_mode & 0o777, 0o600)

    def test_cli_rejects_weak_kdf(self):
        with self.assertRaises(d.D3rmisError):
            d.KdfParams(memory_mib=64, passes=8).check()
        with self.assertRaises(d.D3rmisError):
            d.KdfParams(memory_mib=1024, passes=1).check()
        d.KdfParams().check()

    def test_short_keyfile_rejected(self):
        with self.assertRaises(d.D3rmisError):
            d.keyfile_digest(self.write("kf", b"short"))

    def test_genpass_strength(self):
        p = d.generate_passphrase(160)
        chars = p.replace("-", "")
        import math
        self.assertGreaterEqual(len(chars) * math.log2(len(d._ALPHABET)), 160)


if __name__ == "__main__":
    unittest.main()
