"""Tests for RSA encryption and digital signatures."""

import pytest
from ciphervault.core.rsa import RSACipher, RSAKeyPair


class TestRSAEncryption:
    def setup_method(self):
        self.rsa = RSACipher(key_size=2048)
        self.kp = self.rsa.generate_keypair()

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = b"RSA encryption test"
        ct = RSACipher.encrypt(plaintext, self.kp.public_key)
        assert RSACipher.decrypt(ct, self.kp.private_key) == plaintext

    def test_ciphertext_is_different_each_time(self):
        pt = b"same message"
        ct1 = RSACipher.encrypt(pt, self.kp.public_key)
        ct2 = RSACipher.encrypt(pt, self.kp.public_key)
        assert ct1 != ct2  # OAEP is randomized

    def test_wrong_key_fails(self):
        other_kp = RSACipher(key_size=2048).generate_keypair()
        ct = RSACipher.encrypt(b"secret", self.kp.public_key)
        with pytest.raises(Exception):
            RSACipher.decrypt(ct, other_kp.private_key)

    def test_max_plaintext_size(self):
        # OAEP with SHA-256: max plaintext = key_bytes - 2*hash_bytes - 2
        # For 2048-bit key: 256 - 64 - 2 = 190 bytes
        pt_ok = b"x" * 190
        ct = RSACipher.encrypt(pt_ok, self.kp.public_key)
        assert RSACipher.decrypt(ct, self.kp.private_key) == pt_ok

        pt_too_big = b"x" * 191
        with pytest.raises(Exception):
            RSACipher.encrypt(pt_too_big, self.kp.public_key)


class TestRSASignatures:
    def setup_method(self):
        self.rsa = RSACipher(key_size=2048)
        self.kp = self.rsa.generate_keypair()

    def test_sign_verify(self):
        msg = b"Sign this message"
        sig = RSACipher.sign(msg, self.kp.private_key)
        assert RSACipher.verify(msg, sig, self.kp.public_key) is True

    def test_tampered_message_fails(self):
        msg = b"Original message"
        sig = RSACipher.sign(msg, self.kp.private_key)
        assert RSACipher.verify(b"Tampered message", sig, self.kp.public_key) is False

    def test_wrong_key_fails(self):
        other_kp = RSACipher(key_size=2048).generate_keypair()
        msg = b"test"
        sig = RSACipher.sign(msg, self.kp.private_key)
        assert RSACipher.verify(msg, sig, other_kp.public_key) is False


class TestRSAKeyExport:
    def test_pem_export_import_roundtrip(self):
        rsa = RSACipher(key_size=2048)
        kp = rsa.generate_keypair()

        pub_pem = kp.export_public_pem()
        priv_pem = kp.export_private_pem()

        pub_loaded = RSACipher.load_public_pem(pub_pem)
        priv_loaded = RSACipher.load_private_pem(priv_pem)

        # Verify the loaded keys work
        msg = b"roundtrip test"
        sig = RSACipher.sign(msg, priv_loaded)
        assert RSACipher.verify(msg, sig, pub_loaded) is True

    def test_encrypted_private_key_export(self):
        rsa = RSACipher(key_size=2048)
        kp = rsa.generate_keypair()
        password = b"test-password"

        encrypted_pem = kp.export_private_pem(password=password)
        loaded = RSACipher.load_private_pem(encrypted_pem, password=password)

        msg = b"encrypted key test"
        sig = RSACipher.sign(msg, loaded)
        assert RSACipher.verify(msg, sig, kp.public_key) is True

    def test_wrong_password_fails(self):
        rsa = RSACipher(key_size=2048)
        kp = rsa.generate_keypair()
        encrypted_pem = kp.export_private_pem(password=b"correct")

        with pytest.raises(Exception):
            RSACipher.load_private_pem(encrypted_pem, password=b"wrong")


class TestRSAKeyValidation:
    def test_rejects_small_key_size(self):
        with pytest.raises(ValueError, match="at least 2048"):
            RSACipher(key_size=1024)
