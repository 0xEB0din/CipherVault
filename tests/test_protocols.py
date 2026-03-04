"""Tests for protocol-level modules."""

import os
import pytest
from ciphervault.core.rsa import RSACipher
from ciphervault.core.ecc import ECCKey, Curve
from ciphervault.protocols.envelope import HybridEnvelope, SealedEnvelope
from ciphervault.protocols.key_exchange import KeyExchange
from ciphervault.protocols.secure_channel import SecureChannel


class TestHybridEnvelope:
    def setup_method(self):
        rsa = RSACipher(key_size=2048)
        self.kp = rsa.generate_keypair()

    def test_seal_open_roundtrip(self):
        msg = b"hybrid encryption test"
        envelope = HybridEnvelope.seal(msg, self.kp.public_key)
        decrypted = HybridEnvelope.open(envelope, self.kp.private_key)
        assert decrypted == msg

    def test_large_payload(self):
        msg = os.urandom(100_000)  # 100 KB
        envelope = HybridEnvelope.seal(msg, self.kp.public_key)
        assert HybridEnvelope.open(envelope, self.kp.private_key) == msg

    def test_wrong_key_fails(self):
        other_kp = RSACipher(key_size=2048).generate_keypair()
        envelope = HybridEnvelope.seal(b"secret", self.kp.public_key)
        with pytest.raises(Exception):
            HybridEnvelope.open(envelope, other_kp.private_key)

    def test_serialization_roundtrip(self):
        msg = b"serialize envelope"
        envelope = HybridEnvelope.seal(msg, self.kp.public_key)
        blob = envelope.to_bytes()
        restored = SealedEnvelope.from_bytes(blob)
        assert HybridEnvelope.open(restored, self.kp.private_key) == msg


class TestKeyExchange:
    def test_full_handshake(self):
        ecc = ECCKey(Curve.P256)
        alice_id = ecc.generate_keypair()
        bob_id = ecc.generate_keypair()

        alice_kex = KeyExchange(alice_id)
        bob_kex = KeyExchange(bob_id)

        alice_pub, alice_sig = alice_kex.initiate()
        bob_pub, bob_sig = bob_kex.initiate()

        alice_result = alice_kex.complete(bob_pub, bob_sig, bob_id.public_key)
        bob_result = bob_kex.complete(alice_pub, alice_sig, alice_id.public_key)

        assert alice_result.shared_key == bob_result.shared_key
        assert len(alice_result.shared_key) == 32

    def test_mitm_detected(self):
        """If an attacker substitutes the ephemeral key, signature
        verification should fail."""
        ecc = ECCKey(Curve.P256)
        alice_id = ecc.generate_keypair()
        bob_id = ecc.generate_keypair()
        attacker_id = ecc.generate_keypair()

        alice_kex = KeyExchange(alice_id)
        bob_kex = KeyExchange(bob_id)

        alice_pub, alice_sig = alice_kex.initiate()
        _bob_pub, _bob_sig = bob_kex.initiate()

        # Attacker generates their own ephemeral key
        attacker_kex = KeyExchange(attacker_id)
        attacker_pub, attacker_sig = attacker_kex.initiate()

        # Alice tries to complete with attacker's key but Bob's identity
        with pytest.raises(ValueError, match="MitM"):
            alice_kex.complete(attacker_pub, attacker_sig, bob_id.public_key)

    def test_complete_before_initiate_raises(self):
        ecc = ECCKey(Curve.P256)
        kp = ecc.generate_keypair()
        kex = KeyExchange(kp)
        with pytest.raises(RuntimeError):
            kex.complete(b"fake", b"fake", kp.public_key)


class TestSecureChannel:
    def test_send_receive(self):
        key = os.urandom(32)
        sender = SecureChannel(shared_key=key)
        receiver = SecureChannel(shared_key=key)

        msg = sender.send(b"hello")
        assert receiver.receive(msg) == b"hello"

    def test_multiple_messages_in_order(self):
        key = os.urandom(32)
        sender = SecureChannel(shared_key=key)
        receiver = SecureChannel(shared_key=key)

        for i in range(10):
            msg = sender.send(f"message {i}".encode())
            assert receiver.receive(msg) == f"message {i}".encode()

    def test_replay_detected(self):
        key = os.urandom(32)
        sender = SecureChannel(shared_key=key)
        receiver = SecureChannel(shared_key=key)

        msg = sender.send(b"first")
        receiver.receive(msg)

        # Replay the same message
        with pytest.raises(ValueError, match="Sequence mismatch"):
            receiver.receive(msg)

    def test_reordering_detected(self):
        key = os.urandom(32)
        sender = SecureChannel(shared_key=key)
        receiver = SecureChannel(shared_key=key)

        msg0 = sender.send(b"first")
        msg1 = sender.send(b"second")

        # Try to receive msg1 before msg0
        with pytest.raises(ValueError, match="Sequence mismatch"):
            receiver.receive(msg1)

    def test_wrong_key_fails(self):
        sender = SecureChannel(shared_key=os.urandom(32))
        receiver = SecureChannel(shared_key=os.urandom(32))

        msg = sender.send(b"secret")
        with pytest.raises(Exception):
            receiver.receive(msg)

    def test_rejects_wrong_key_length(self):
        with pytest.raises(ValueError):
            SecureChannel(shared_key=os.urandom(16))
