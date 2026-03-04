"""
Key Derivation Functions — turning passwords (or other low-entropy inputs)
into cryptographic keys.

Supported KDFs:
    - PBKDF2-HMAC-SHA256: widely supported, NIST-approved. Use iteration counts
      >= 600_000 (OWASP 2023 recommendation).
    - scrypt: memory-hard, making GPU/ASIC attacks more expensive. Good default
      for new applications that don't need FIPS compliance.

Why not Argon2?
    Argon2id is the current best practice for password hashing, but it requires
    a C extension (argon2-cffi). We keep it out of the core dependency tree to
    stay lightweight. If you need Argon2, install `argon2-cffi` and use it
    directly — the API is straightforward.

Salt handling:
    Every derivation generates a fresh 16-byte salt from os.urandom unless the
    caller provides one. The caller MUST store the salt alongside the derived
    key (or ciphertext) — you cannot reproduce the key without it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import hashes


_SALT_BYTES = 16


class KDFAlgorithm(Enum):
    PBKDF2 = "pbkdf2"
    SCRYPT = "scrypt"


@dataclass(frozen=True)
class DerivedKey:
    """Holds the derived key material plus the salt needed to re-derive it."""

    key: bytes
    salt: bytes
    algorithm: KDFAlgorithm


class KeyDerivation:
    """
    Derive fixed-length cryptographic keys from passwords or passphrases.

    Parameters
    ----------
    algorithm : KDFAlgorithm
        Which KDF to use.
    key_length : int
        Desired output key length in bytes (default 32 for AES-256).
    """

    def __init__(
        self,
        algorithm: KDFAlgorithm = KDFAlgorithm.SCRYPT,
        key_length: int = 32,
    ) -> None:
        self._algorithm = algorithm
        self._key_length = key_length

    def derive(
        self,
        password: str | bytes,
        salt: bytes | None = None,
        *,
        pbkdf2_iterations: int = 600_000,
        scrypt_n: int = 2**14,
        scrypt_r: int = 8,
        scrypt_p: int = 1,
    ) -> DerivedKey:
        """
        Derive a key from a password.

        The default scrypt parameters (n=16384, r=8, p=1) use ~16 MB of memory.
        Increase n for higher security but be aware of the memory cost:
        memory ≈ 128 * n * r bytes.
        """
        if isinstance(password, str):
            password = password.encode("utf-8")
        if salt is None:
            salt = os.urandom(_SALT_BYTES)

        if self._algorithm is KDFAlgorithm.PBKDF2:
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=self._key_length,
                salt=salt,
                iterations=pbkdf2_iterations,
            )
        else:
            kdf = Scrypt(
                salt=salt,
                length=self._key_length,
                n=scrypt_n,
                r=scrypt_r,
                p=scrypt_p,
            )

        derived = kdf.derive(password)
        return DerivedKey(key=derived, salt=salt, algorithm=self._algorithm)
