"""Tests for AES encryption — GCM and CBC modes."""

import os
import pytest
from ciphervault.core.aes import AESCipher, AESMode, CipherText


class TestAESGCM:
    def setup_method(self):
        self.key_128 = os.urandom(16)
        self.key_256 = os.urandom(32)

    def test_encrypt_decrypt_roundtrip_128(self):
        cipher = AESCipher(self.key_128, mode=AESMode.GCM)
        plaintext = b"The quick brown fox jumps over the lazy dog"
        ct = cipher.encrypt(plaintext)
        assert cipher.decrypt(ct) == plaintext

    def test_encrypt_decrypt_roundtrip_256(self):
        cipher = AESCipher(self.key_256, mode=AESMode.GCM)
        plaintext = b"AES-256 test payload"
        ct = cipher.encrypt(plaintext)
        assert cipher.decrypt(ct) == plaintext

    def test_ciphertext_differs_each_time(self):
        """Nonces must be unique — two encryptions of the same plaintext
        should produce different ciphertexts."""
        cipher = AESCipher(self.key_256, mode=AESMode.GCM)
        pt = b"same plaintext"
        ct1 = cipher.encrypt(pt)
        ct2 = cipher.encrypt(pt)
        assert ct1.ciphertext != ct2.ciphertext
        assert ct1.iv != ct2.iv

    def test_tampered_ciphertext_rejected(self):
        cipher = AESCipher(self.key_256, mode=AESMode.GCM)
        ct = cipher.encrypt(b"integrity test")
        tampered = CipherText(
            ciphertext=ct.ciphertext[:-1] + bytes([ct.ciphertext[-1] ^ 0xFF]),
            iv=ct.iv,
            tag=ct.tag,
        )
        with pytest.raises(Exception):
            cipher.decrypt(tampered)

    def test_empty_plaintext(self):
        cipher = AESCipher(self.key_256, mode=AESMode.GCM)
        ct = cipher.encrypt(b"")
        assert cipher.decrypt(ct) == b""

    def test_large_plaintext(self):
        cipher = AESCipher(self.key_256, mode=AESMode.GCM)
        plaintext = os.urandom(10 * 1024 * 1024)  # 10 MB
        ct = cipher.encrypt(plaintext)
        assert cipher.decrypt(ct) == plaintext

    def test_serialization_roundtrip(self):
        cipher = AESCipher(self.key_256, mode=AESMode.GCM)
        ct = cipher.encrypt(b"serialize me")
        blob = ct.to_bytes()
        ct2 = CipherText.from_bytes(blob, AESMode.GCM)
        assert cipher.decrypt(ct2) == b"serialize me"


class TestAESCBC:
    def setup_method(self):
        self.key = os.urandom(32)

    def test_encrypt_decrypt_roundtrip(self):
        cipher = AESCipher(self.key, mode=AESMode.CBC)
        plaintext = b"CBC mode test"
        ct = cipher.encrypt(plaintext)
        assert cipher.decrypt(ct) == plaintext

    def test_handles_padding_correctly(self):
        cipher = AESCipher(self.key, mode=AESMode.CBC)
        # Exact block size (16 bytes) — padding adds a full block
        pt = b"x" * 16
        ct = cipher.encrypt(pt)
        assert cipher.decrypt(ct) == pt

        # One byte short of a block
        pt = b"x" * 15
        ct = cipher.encrypt(pt)
        assert cipher.decrypt(ct) == pt

    def test_serialization_roundtrip(self):
        cipher = AESCipher(self.key, mode=AESMode.CBC)
        ct = cipher.encrypt(b"serialize cbc")
        blob = ct.to_bytes()
        ct2 = CipherText.from_bytes(blob, AESMode.CBC)
        assert cipher.decrypt(ct2) == b"serialize cbc"


class TestAESKeyValidation:
    def test_rejects_invalid_key_size(self):
        with pytest.raises(ValueError, match="16 or 32 bytes"):
            AESCipher(b"too_short")

    def test_rejects_24_byte_key(self):
        with pytest.raises(ValueError):
            AESCipher(os.urandom(24))

    def test_accepts_16_byte_key(self):
        AESCipher(os.urandom(16))  # should not raise

    def test_accepts_32_byte_key(self):
        AESCipher(os.urandom(32))  # should not raise
