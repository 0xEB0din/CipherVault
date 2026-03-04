"""
AES encryption module — supports AES-128 and AES-256 in CBC and GCM modes.

GCM is the recommended mode for new applications because it provides both
confidentiality and authenticity in a single pass. CBC is included for
interoperability with legacy systems but requires a separate HMAC step
to achieve authenticated encryption (not handled here — see protocols.envelope
for a complete authenticated encryption wrapper).

Security notes:
    - IVs/nonces are generated from os.urandom (CSPRNG) on every encrypt call.
      Never reuse a nonce with the same key, especially in GCM.
    - GCM nonces are 12 bytes (96 bits) per NIST SP 800-38D recommendation.
    - CBC IVs are 16 bytes (one full block).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding


class AESMode(Enum):
    CBC = "cbc"
    GCM = "gcm"


# GCM tag length in bytes — 16 is the maximum and recommended value.
_GCM_TAG_BYTES = 16
_GCM_NONCE_BYTES = 12
_CBC_IV_BYTES = 16


@dataclass(frozen=True)
class CipherText:
    """Container for ciphertext plus the metadata needed to decrypt it."""

    ciphertext: bytes
    iv: bytes  # IV (CBC) or nonce (GCM)
    tag: bytes | None = None  # authentication tag, GCM only

    def to_bytes(self) -> bytes:
        """Serialize into a single blob: iv ‖ [tag ‖] ciphertext."""
        parts = [self.iv]
        if self.tag is not None:
            parts.append(self.tag)
        parts.append(self.ciphertext)
        return b"".join(parts)

    @classmethod
    def from_bytes(cls, data: bytes, mode: AESMode) -> CipherText:
        """Deserialize a blob produced by to_bytes()."""
        if mode is AESMode.GCM:
            iv = data[:_GCM_NONCE_BYTES]
            tag = data[_GCM_NONCE_BYTES : _GCM_NONCE_BYTES + _GCM_TAG_BYTES]
            ct = data[_GCM_NONCE_BYTES + _GCM_TAG_BYTES :]
            return cls(ciphertext=ct, iv=iv, tag=tag)
        else:
            iv = data[:_CBC_IV_BYTES]
            ct = data[_CBC_IV_BYTES:]
            return cls(ciphertext=ct, iv=iv)


class AESCipher:
    """
    Symmetric cipher built on AES.

    Parameters
    ----------
    key : bytes
        Raw key material — must be 16 bytes (AES-128) or 32 bytes (AES-256).
    mode : AESMode
        Block cipher mode. Defaults to GCM.
    """

    VALID_KEY_SIZES = {16, 32}

    def __init__(self, key: bytes, mode: AESMode = AESMode.GCM) -> None:
        if len(key) not in self.VALID_KEY_SIZES:
            raise ValueError(
                f"AES key must be 16 or 32 bytes, got {len(key)}. "
                "Use KeyDerivation.derive_key() to produce a key from a password."
            )
        self._key = key
        self._mode = mode

    @property
    def mode(self) -> AESMode:
        return self._mode

    @property
    def key_bits(self) -> int:
        return len(self._key) * 8

    # ── Encryption ──────────────────────────────────────────────────────

    def encrypt(self, plaintext: bytes) -> CipherText:
        if self._mode is AESMode.GCM:
            return self._encrypt_gcm(plaintext)
        return self._encrypt_cbc(plaintext)

    def decrypt(self, ct: CipherText) -> bytes:
        if self._mode is AESMode.GCM:
            return self._decrypt_gcm(ct)
        return self._decrypt_cbc(ct)

    # ── GCM ─────────────────────────────────────────────────────────────

    def _encrypt_gcm(self, plaintext: bytes) -> CipherText:
        nonce = os.urandom(_GCM_NONCE_BYTES)
        cipher = Cipher(algorithms.AES(self._key), modes.GCM(nonce))
        enc = cipher.encryptor()
        ciphertext = enc.update(plaintext) + enc.finalize()
        return CipherText(ciphertext=ciphertext, iv=nonce, tag=enc.tag)

    def _decrypt_gcm(self, ct: CipherText) -> bytes:
        if ct.tag is None:
            raise ValueError("GCM ciphertext must include an authentication tag")
        cipher = Cipher(algorithms.AES(self._key), modes.GCM(ct.iv, ct.tag))
        dec = cipher.decryptor()
        return dec.update(ct.ciphertext) + dec.finalize()

    # ── CBC ─────────────────────────────────────────────────────────────

    def _encrypt_cbc(self, plaintext: bytes) -> CipherText:
        iv = os.urandom(_CBC_IV_BYTES)
        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        cipher = Cipher(algorithms.AES(self._key), modes.CBC(iv))
        enc = cipher.encryptor()
        ciphertext = enc.update(padded) + enc.finalize()
        return CipherText(ciphertext=ciphertext, iv=iv)

    def _decrypt_cbc(self, ct: CipherText) -> bytes:
        cipher = Cipher(algorithms.AES(self._key), modes.CBC(ct.iv))
        dec = cipher.decryptor()
        padded = dec.update(ct.ciphertext) + dec.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
