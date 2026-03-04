"""
Hybrid encryption envelope — the pattern used by TLS, PGP, and most real-world
encryption systems.

How it works:
    1. Generate a random AES-256 session key (ephemeral).
    2. Encrypt the plaintext with AES-GCM using the session key.
    3. Encrypt the session key with the recipient's RSA public key (OAEP).
    4. Bundle everything together: encrypted_key ‖ nonce ‖ tag ‖ ciphertext.

This gives you the speed of symmetric encryption for bulk data and the key
management convenience of asymmetric encryption — best of both worlds.

Why not just use RSA for everything?
    RSA-OAEP with a 2048-bit key can encrypt at most 190 bytes. Even with
    larger keys the throughput is orders of magnitude slower than AES.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import rsa

from ciphervault.core.aes import AESCipher, AESMode, CipherText, _GCM_NONCE_BYTES, _GCM_TAG_BYTES
from ciphervault.core.rsa import RSACipher


@dataclass(frozen=True)
class SealedEnvelope:
    """A self-contained encrypted message."""

    encrypted_key: bytes  # RSA-encrypted AES session key
    nonce: bytes
    tag: bytes
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        """
        Wire format:
            [2 bytes: key_len] [encrypted_key] [nonce] [tag] [ciphertext]
        """
        key_len = len(self.encrypted_key)
        return (
            struct.pack("!H", key_len)
            + self.encrypted_key
            + self.nonce
            + self.tag
            + self.ciphertext
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> SealedEnvelope:
        (key_len,) = struct.unpack("!H", data[:2])
        offset = 2
        encrypted_key = data[offset : offset + key_len]
        offset += key_len
        nonce = data[offset : offset + _GCM_NONCE_BYTES]
        offset += _GCM_NONCE_BYTES
        tag = data[offset : offset + _GCM_TAG_BYTES]
        offset += _GCM_TAG_BYTES
        ciphertext = data[offset:]
        return cls(
            encrypted_key=encrypted_key,
            nonce=nonce,
            tag=tag,
            ciphertext=ciphertext,
        )


class HybridEnvelope:
    """
    Seal / open messages using RSA + AES-256-GCM hybrid encryption.

    This is the pattern you'd use for encrypting files, emails, or any
    payload where the sender and recipient have asymmetric key pairs.
    """

    @staticmethod
    def seal(plaintext: bytes, recipient_public_key: rsa.RSAPublicKey) -> SealedEnvelope:
        # Fresh 256-bit session key
        session_key = os.urandom(32)

        # Encrypt plaintext with AES-GCM
        aes = AESCipher(session_key, mode=AESMode.GCM)
        ct = aes.encrypt(plaintext)

        # Wrap session key with recipient's RSA public key
        encrypted_key = RSACipher.encrypt(session_key, recipient_public_key)

        return SealedEnvelope(
            encrypted_key=encrypted_key,
            nonce=ct.iv,
            tag=ct.tag,  # type: ignore[arg-type]
            ciphertext=ct.ciphertext,
        )

    @staticmethod
    def open(envelope: SealedEnvelope, recipient_private_key: rsa.RSAPrivateKey) -> bytes:
        # Unwrap session key
        session_key = RSACipher.decrypt(envelope.encrypted_key, recipient_private_key)

        # Decrypt payload
        aes = AESCipher(session_key, mode=AESMode.GCM)
        ct = CipherText(
            ciphertext=envelope.ciphertext,
            iv=envelope.nonce,
            tag=envelope.tag,
        )
        return aes.decrypt(ct)
