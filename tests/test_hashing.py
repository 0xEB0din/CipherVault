"""Tests for hash functions."""

import os
import tempfile
from ciphervault.core.hashing import Hasher, HashAlgorithm


class TestHasher:
    def test_sha256_known_vector(self):
        """NIST test vector: SHA-256 of empty string."""
        h = Hasher(HashAlgorithm.SHA256)
        expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert h.hex_digest(b"") == expected

    def test_sha256_hello(self):
        h = Hasher(HashAlgorithm.SHA256)
        # Known SHA-256 of "hello"
        expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        assert h.hex_digest(b"hello") == expected

    def test_all_algorithms_produce_output(self):
        for algo in HashAlgorithm:
            h = Hasher(algo)
            digest = h.digest(b"test data")
            assert len(digest) > 0
            assert isinstance(digest, bytes)

    def test_deterministic(self):
        h = Hasher(HashAlgorithm.SHA256)
        d1 = h.digest(b"same input")
        d2 = h.digest(b"same input")
        assert d1 == d2

    def test_different_inputs_different_hashes(self):
        h = Hasher(HashAlgorithm.SHA256)
        assert h.digest(b"input1") != h.digest(b"input2")

    def test_verify_correct(self):
        h = Hasher(HashAlgorithm.SHA256)
        data = b"verify this"
        digest = h.digest(data)
        assert h.verify(data, digest) is True

    def test_verify_wrong(self):
        h = Hasher(HashAlgorithm.SHA256)
        digest = h.digest(b"correct data")
        assert h.verify(b"wrong data", digest) is False

    def test_digest_file(self):
        h = Hasher(HashAlgorithm.SHA256)
        data = b"file content for hashing"

        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
            path = f.name

        try:
            file_digest = h.digest_file(path)
            memory_digest = h.digest(data)
            assert file_digest == memory_digest
        finally:
            os.unlink(path)

    def test_digest_sizes(self):
        assert Hasher(HashAlgorithm.SHA256).digest_size == 32
        assert Hasher(HashAlgorithm.SHA384).digest_size == 48
        assert Hasher(HashAlgorithm.SHA512).digest_size == 64
        assert Hasher(HashAlgorithm.SHA3_256).digest_size == 32
        assert Hasher(HashAlgorithm.BLAKE2B).digest_size == 64

    def test_hex_digest(self):
        h = Hasher(HashAlgorithm.SHA256)
        digest = h.digest(b"test")
        hex_digest = h.hex_digest(b"test")
        assert hex_digest == digest.hex()
