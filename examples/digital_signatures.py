#!/usr/bin/env python3
"""
Example: Digital signatures with RSA-PSS and ECDSA.

Shows how to:
    - Generate key pairs
    - Sign a message
    - Verify the signature
    - Demonstrate that tampering invalidates the signature

This is the same flow used in code signing, document signing, and
certificate issuance.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ciphervault.core.rsa import RSACipher
from ciphervault.core.ecc import ECCKey, Curve


def demo_rsa_signatures() -> None:
    print("=" * 50)
    print("RSA-PSS Digital Signatures (2048-bit)")
    print("=" * 50)

    rsa = RSACipher(key_size=2048)
    kp = rsa.generate_keypair()

    message = b"Transfer $1000 to account 12345"
    print(f"\nOriginal message: {message.decode()}")

    # Sign
    signature = RSACipher.sign(message, kp.private_key)
    print(f"Signature ({len(signature)} bytes): {signature[:32].hex()}...")

    # Verify
    valid = RSACipher.verify(message, signature, kp.public_key)
    print(f"Verification: {'VALID' if valid else 'INVALID'}")

    # Tamper with the message
    tampered = b"Transfer $9999 to account 66666"
    valid_tampered = RSACipher.verify(tampered, signature, kp.public_key)
    print(f"\nTampered message: {tampered.decode()}")
    print(f"Verification of tampered message: {'VALID' if valid_tampered else 'INVALID'}")


def demo_ecdsa_signatures() -> None:
    print("\n" + "=" * 50)
    print("ECDSA Digital Signatures (P-256)")
    print("=" * 50)

    ecc = ECCKey(Curve.P256)
    kp = ecc.generate_keypair()

    message = b"Deploy version 2.1.0 to production"
    print(f"\nOriginal message: {message.decode()}")

    # Sign
    signature = ECCKey.sign(message, kp.private_key)
    print(f"Signature ({len(signature)} bytes): {signature[:32].hex()}...")

    # Verify
    valid = ECCKey.verify(message, signature, kp.public_key)
    print(f"Verification: {'VALID' if valid else 'INVALID'}")

    # Compare key sizes
    rsa_cipher = RSACipher(key_size=2048)
    rsa_kp = rsa_cipher.generate_keypair()
    rsa_pub_pem = rsa_kp.export_public_pem()
    ecc_pub_pem = kp.export_public_pem()

    print(f"\nKey size comparison (equivalent security):")
    print(f"  RSA-2048 public key PEM: {len(rsa_pub_pem)} bytes")
    print(f"  ECC P-256 public key PEM: {len(ecc_pub_pem)} bytes")
    print(f"  Ratio: {len(rsa_pub_pem)/len(ecc_pub_pem):.1f}x smaller with ECC")


if __name__ == "__main__":
    demo_rsa_signatures()
    demo_ecdsa_signatures()
