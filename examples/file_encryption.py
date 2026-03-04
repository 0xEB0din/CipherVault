#!/usr/bin/env python3
"""
Example: Encrypt and decrypt a file using AES-256-GCM with a password.

Demonstrates the recommended approach for password-based file encryption:
    1. Derive a key from the user's password using scrypt.
    2. Encrypt the file contents with AES-256-GCM.
    3. Store salt + nonce + tag + ciphertext in the output file.
    4. To decrypt, read the salt, re-derive the key, and decrypt.
"""

import os
import struct
import sys
import tempfile

# Allow running from the repo root without installing the package
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ciphervault.core.aes import AESCipher, AESMode, CipherText
from ciphervault.core.kdf import KeyDerivation, KDFAlgorithm


SALT_LEN = 16


def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    # Derive key from password
    kdf = KeyDerivation(KDFAlgorithm.SCRYPT, key_length=32)
    derived = kdf.derive(password)

    # Encrypt contents
    with open(input_path, "rb") as f:
        plaintext = f.read()

    cipher = AESCipher(derived.key, mode=AESMode.GCM)
    ct = cipher.encrypt(plaintext)

    # Write: salt ‖ nonce ‖ tag ‖ ciphertext
    with open(output_path, "wb") as f:
        f.write(derived.salt)
        f.write(ct.iv)
        f.write(ct.tag)  # type: ignore[arg-type]
        f.write(ct.ciphertext)

    print(f"Encrypted: {input_path} -> {output_path}")
    print(f"  Key derivation: scrypt (n=16384, r=8, p=1)")
    print(f"  Cipher: AES-256-GCM")
    print(f"  Original size: {len(plaintext)} bytes")
    print(f"  Encrypted size: {os.path.getsize(output_path)} bytes")


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    with open(input_path, "rb") as f:
        data = f.read()

    # Parse: salt (16) ‖ nonce (12) ‖ tag (16) ‖ ciphertext
    salt = data[:16]
    nonce = data[16:28]
    tag = data[28:44]
    ciphertext = data[44:]

    # Re-derive the same key
    kdf = KeyDerivation(KDFAlgorithm.SCRYPT, key_length=32)
    derived = kdf.derive(password, salt=salt)

    cipher = AESCipher(derived.key, mode=AESMode.GCM)
    ct = CipherText(ciphertext=ciphertext, iv=nonce, tag=tag)
    plaintext = cipher.decrypt(ct)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted: {input_path} -> {output_path}")


if __name__ == "__main__":
    # Demo: create a temp file, encrypt it, decrypt it, verify round-trip
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as tmp:
        tmp.write(b"This is a secret document.\nIt contains sensitive information.\n")
        tmp_path = tmp.name

    enc_path = tmp_path + ".enc"
    dec_path = tmp_path + ".dec"

    try:
        password = "hunter2"  # please use a real password in practice

        encrypt_file(tmp_path, enc_path, password)
        print()
        decrypt_file(enc_path, dec_path, password)

        # Verify
        with open(tmp_path, "rb") as f:
            original = f.read()
        with open(dec_path, "rb") as f:
            decrypted = f.read()

        assert original == decrypted, "Round-trip failed!"
        print("\nRound-trip verification: PASSED")
    finally:
        for p in [tmp_path, enc_path, dec_path]:
            if os.path.exists(p):
                os.unlink(p)
