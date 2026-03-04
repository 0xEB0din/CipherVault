#!/usr/bin/env python3
"""
Example: End-to-end encrypted messaging between two parties.

Simulates a secure communication channel:
    1. Alice and Bob each have long-term ECC identity keys.
    2. They perform an authenticated key exchange (ECDH + ECDSA).
    3. They derive a shared symmetric key.
    4. They communicate over an encrypted channel with replay protection.

This models the cryptographic core of protocols like Signal, WhatsApp,
and Wire — minus the ratcheting (Double Ratchet / X3DH) and the
transport layer.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ciphervault.core.ecc import ECCKey, Curve
from ciphervault.protocols.key_exchange import KeyExchange
from ciphervault.protocols.secure_channel import SecureChannel


def main() -> None:
    print("=" * 55)
    print("  Secure Messaging Demo — ECDH Key Exchange + AES-GCM")
    print("=" * 55)

    # Step 1: Identity keys (in practice these would be loaded from storage)
    ecc = ECCKey(Curve.P256)
    alice_identity = ecc.generate_keypair()
    bob_identity = ecc.generate_keypair()
    print("\n[Setup] Generated identity key pairs for Alice and Bob")

    # Step 2: Key exchange
    alice_kex = KeyExchange(alice_identity)
    bob_kex = KeyExchange(bob_identity)

    # Alice initiates
    alice_eph_pub, alice_sig = alice_kex.initiate()
    print("[Alice] Generated ephemeral key and signed it")

    # Bob initiates
    bob_eph_pub, bob_sig = bob_kex.initiate()
    print("[Bob]   Generated ephemeral key and signed it")

    # Both sides complete the exchange
    alice_result = alice_kex.complete(bob_eph_pub, bob_sig, bob_identity.public_key)
    bob_result = bob_kex.complete(alice_eph_pub, alice_sig, alice_identity.public_key)

    # Verify both derived the same key
    assert alice_result.shared_key == bob_result.shared_key, "Key mismatch!"
    print(f"[Both]  Shared key derived: {alice_result.shared_key[:16].hex()}...")

    # Step 3: Secure channel
    alice_channel = SecureChannel(shared_key=alice_result.shared_key)
    bob_channel = SecureChannel(shared_key=bob_result.shared_key)

    print("\n--- Encrypted conversation ---\n")

    # Alice sends messages
    messages_from_alice = [
        b"Hey Bob, the deployment is ready.",
        b"API keys have been rotated. Check the vault.",
    ]

    for msg in messages_from_alice:
        encrypted = alice_channel.send(msg)
        decrypted = bob_channel.receive(encrypted)
        print(f"  Alice -> Bob: {decrypted.decode()}")

    # Bob replies
    messages_from_bob = [
        b"Got it. Deploying to staging first.",
        b"Staging looks good. Promoting to prod now.",
    ]

    for msg in messages_from_bob:
        encrypted = bob_channel.send(msg)
        decrypted = alice_channel.receive(encrypted)
        print(f"  Bob -> Alice: {decrypted.decode()}")

    print("\n--- All messages delivered and verified ---")
    print(f"\nTotal messages exchanged: {len(messages_from_alice) + len(messages_from_bob)}")
    print("Encryption: AES-256-GCM")
    print("Key exchange: ECDH (P-256) + ECDSA authentication")
    print("Replay protection: monotonic sequence counter")


if __name__ == "__main__":
    main()
