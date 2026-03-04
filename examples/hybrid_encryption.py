#!/usr/bin/env python3
"""
Example: Hybrid encryption using RSA + AES-256-GCM.

This is the "seal/open" pattern used in PGP, CMS/PKCS#7, and as the
foundation of TLS key transport. It solves the problem of encrypting
arbitrary-length data for a specific recipient using their public key.

Workflow:
    1. Sender seals the message with the recipient's public key.
    2. The sealed envelope is transmitted (or stored).
    3. Recipient opens the envelope with their private key.

Under the hood:
    - A random AES-256 session key is generated.
    - The plaintext is encrypted with AES-GCM.
    - The session key is encrypted with RSA-OAEP.
    - Everything is bundled into a SealedEnvelope.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ciphervault.core.rsa import RSACipher
from ciphervault.protocols.envelope import HybridEnvelope, SealedEnvelope


def main() -> None:
    print("=" * 55)
    print("  Hybrid Encryption (RSA + AES-256-GCM)")
    print("=" * 55)

    # Recipient generates a key pair
    rsa = RSACipher(key_size=2048)
    recipient_kp = rsa.generate_keypair()
    print("\n[Recipient] Generated RSA-2048 key pair")

    # Sender encrypts a message
    message = b"Confidential: Q4 revenue projections attached. Handle with care."
    print(f"[Sender]    Plaintext ({len(message)} bytes): {message.decode()}")

    envelope = HybridEnvelope.seal(message, recipient_kp.public_key)
    wire_data = envelope.to_bytes()

    print(f"[Sender]    Sealed envelope ({len(wire_data)} bytes on the wire)")
    print(f"            - Encrypted AES key: {len(envelope.encrypted_key)} bytes")
    print(f"            - Nonce: {len(envelope.nonce)} bytes")
    print(f"            - GCM tag: {len(envelope.tag)} bytes")
    print(f"            - Ciphertext: {len(envelope.ciphertext)} bytes")

    # Simulate transmission: serialize and deserialize
    received = SealedEnvelope.from_bytes(wire_data)

    # Recipient decrypts
    plaintext = HybridEnvelope.open(received, recipient_kp.private_key)
    print(f"\n[Recipient] Decrypted: {plaintext.decode()}")

    # Verify round-trip
    assert plaintext == message
    print("\nRound-trip verification: PASSED")

    # Show the overhead
    overhead = len(wire_data) - len(message)
    print(f"\nEncryption overhead: {overhead} bytes")
    print(f"  (RSA-encrypted key: {len(envelope.encrypted_key)} B + "
          f"nonce: {len(envelope.nonce)} B + tag: {len(envelope.tag)} B + "
          f"length prefix: 2 B)")


if __name__ == "__main__":
    main()
