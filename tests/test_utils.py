"""Tests for utility modules."""

import os
from ciphervault.utils.encoding import Encoding
from ciphervault.utils.random import secure_random_bytes, secure_random_hex, secure_random_urlsafe


class TestEncoding:
    def test_base64_roundtrip(self):
        data = os.urandom(64)
        encoded = Encoding.to_base64(data)
        assert Encoding.from_base64(encoded) == data

    def test_base64url_roundtrip(self):
        data = os.urandom(64)
        encoded = Encoding.to_base64url(data)
        assert Encoding.from_base64url(encoded) == data
        # URL-safe means no + / = characters
        assert "+" not in encoded
        assert "/" not in encoded
        assert "=" not in encoded

    def test_hex_roundtrip(self):
        data = os.urandom(32)
        encoded = Encoding.to_hex(data)
        assert Encoding.from_hex(encoded) == data
        assert len(encoded) == 64  # 32 bytes = 64 hex chars


class TestRandom:
    def test_secure_random_bytes_length(self):
        for n in [16, 32, 64]:
            assert len(secure_random_bytes(n)) == n

    def test_secure_random_bytes_unique(self):
        # Two calls should almost certainly produce different outputs
        a = secure_random_bytes(32)
        b = secure_random_bytes(32)
        assert a != b

    def test_secure_random_hex_length(self):
        result = secure_random_hex(16)
        assert len(result) == 32  # 16 bytes = 32 hex chars

    def test_secure_random_urlsafe(self):
        token = secure_random_urlsafe(32)
        assert isinstance(token, str)
        assert len(token) > 0
