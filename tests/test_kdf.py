"""Tests for key derivation functions."""

import pytest
from ciphervault.core.kdf import KeyDerivation, KDFAlgorithm, DerivedKey


class TestPBKDF2:
    def test_derives_correct_length(self):
        kdf = KeyDerivation(KDFAlgorithm.PBKDF2, key_length=32)
        result = kdf.derive("password123", pbkdf2_iterations=1000)
        assert len(result.key) == 32

    def test_same_password_same_salt_same_key(self):
        kdf = KeyDerivation(KDFAlgorithm.PBKDF2, key_length=32)
        salt = b"fixed-salt-value"
        r1 = kdf.derive("password", salt=salt, pbkdf2_iterations=1000)
        r2 = kdf.derive("password", salt=salt, pbkdf2_iterations=1000)
        assert r1.key == r2.key

    def test_different_passwords_different_keys(self):
        kdf = KeyDerivation(KDFAlgorithm.PBKDF2, key_length=32)
        salt = b"same-salt"
        r1 = kdf.derive("password1", salt=salt, pbkdf2_iterations=1000)
        r2 = kdf.derive("password2", salt=salt, pbkdf2_iterations=1000)
        assert r1.key != r2.key

    def test_different_salts_different_keys(self):
        kdf = KeyDerivation(KDFAlgorithm.PBKDF2, key_length=32)
        r1 = kdf.derive("password", salt=b"salt-a", pbkdf2_iterations=1000)
        r2 = kdf.derive("password", salt=b"salt-b", pbkdf2_iterations=1000)
        assert r1.key != r2.key

    def test_auto_generates_salt(self):
        kdf = KeyDerivation(KDFAlgorithm.PBKDF2, key_length=32)
        r1 = kdf.derive("password", pbkdf2_iterations=1000)
        r2 = kdf.derive("password", pbkdf2_iterations=1000)
        assert r1.salt != r2.salt  # random salts
        assert r1.key != r2.key

    def test_custom_key_length(self):
        for length in [16, 32, 64]:
            kdf = KeyDerivation(KDFAlgorithm.PBKDF2, key_length=length)
            result = kdf.derive("pw", pbkdf2_iterations=1000)
            assert len(result.key) == length

    def test_accepts_bytes_password(self):
        kdf = KeyDerivation(KDFAlgorithm.PBKDF2, key_length=32)
        result = kdf.derive(b"bytes-password", pbkdf2_iterations=1000)
        assert len(result.key) == 32


class TestScrypt:
    def test_derives_correct_length(self):
        kdf = KeyDerivation(KDFAlgorithm.SCRYPT, key_length=32)
        result = kdf.derive("password123")
        assert len(result.key) == 32

    def test_same_password_same_salt_same_key(self):
        kdf = KeyDerivation(KDFAlgorithm.SCRYPT, key_length=32)
        salt = b"fixed-salt"
        r1 = kdf.derive("password", salt=salt)
        r2 = kdf.derive("password", salt=salt)
        assert r1.key == r2.key

    def test_stores_algorithm_in_result(self):
        kdf = KeyDerivation(KDFAlgorithm.SCRYPT, key_length=32)
        result = kdf.derive("pw")
        assert result.algorithm is KDFAlgorithm.SCRYPT
