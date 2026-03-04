"""Tests for ECC — ECDSA signatures and ECDH key agreement."""

from ciphervault.core.ecc import ECCKey, Curve


class TestECDSA:
    def test_sign_verify_p256(self):
        ecc = ECCKey(Curve.P256)
        kp = ecc.generate_keypair()
        msg = b"ECDSA test message"
        sig = ECCKey.sign(msg, kp.private_key)
        assert ECCKey.verify(msg, sig, kp.public_key) is True

    def test_sign_verify_p384(self):
        ecc = ECCKey(Curve.P384)
        kp = ecc.generate_keypair()
        msg = b"P-384 test"
        sig = ECCKey.sign(msg, kp.private_key)
        assert ECCKey.verify(msg, sig, kp.public_key) is True

    def test_tampered_message_fails(self):
        ecc = ECCKey(Curve.P256)
        kp = ecc.generate_keypair()
        sig = ECCKey.sign(b"original", kp.private_key)
        assert ECCKey.verify(b"tampered", sig, kp.public_key) is False

    def test_wrong_key_fails(self):
        ecc = ECCKey(Curve.P256)
        kp1 = ecc.generate_keypair()
        kp2 = ecc.generate_keypair()
        sig = ECCKey.sign(b"test", kp1.private_key)
        assert ECCKey.verify(b"test", sig, kp2.public_key) is False


class TestECDH:
    def test_shared_secret_matches(self):
        ecc = ECCKey(Curve.P256)
        alice = ecc.generate_keypair()
        bob = ecc.generate_keypair()

        key_alice = ECCKey.ecdh_derive_key(alice.private_key, bob.public_key)
        key_bob = ECCKey.ecdh_derive_key(bob.private_key, alice.public_key)
        assert key_alice == key_bob

    def test_different_peers_different_keys(self):
        ecc = ECCKey(Curve.P256)
        alice = ecc.generate_keypair()
        bob = ecc.generate_keypair()
        charlie = ecc.generate_keypair()

        key_ab = ECCKey.ecdh_derive_key(alice.private_key, bob.public_key)
        key_ac = ECCKey.ecdh_derive_key(alice.private_key, charlie.public_key)
        assert key_ab != key_ac

    def test_custom_key_length(self):
        ecc = ECCKey(Curve.P256)
        alice = ecc.generate_keypair()
        bob = ecc.generate_keypair()

        key_16 = ECCKey.ecdh_derive_key(alice.private_key, bob.public_key, key_length=16)
        key_32 = ECCKey.ecdh_derive_key(alice.private_key, bob.public_key, key_length=32)
        assert len(key_16) == 16
        assert len(key_32) == 32


class TestECCKeyExport:
    def test_pem_roundtrip(self):
        ecc = ECCKey(Curve.P256)
        kp = ecc.generate_keypair()
        pub_pem = kp.export_public_pem()
        priv_pem = kp.export_private_pem()
        assert b"BEGIN PUBLIC KEY" in pub_pem
        assert b"BEGIN PRIVATE KEY" in priv_pem
