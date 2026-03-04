"""
Cryptographic hash functions — SHA-256, SHA-384, SHA-512, SHA3-256, and BLAKE2b.

Use cases:
    - Data integrity verification (checksums, Merkle trees).
    - Commitment schemes.
    - Input to signature algorithms (handled internally by RSA/ECC modules).
    - NOT for password storage — use KeyDerivation (PBKDF2/scrypt) instead.

BLAKE2b is included because it's faster than SHA-256 on modern CPUs while
providing an equivalent security margin. It's standardized in RFC 7693 and
used in Argon2, WireGuard, and several blockchain protocols.
"""

from __future__ import annotations

import hashlib
from enum import Enum


class HashAlgorithm(Enum):
    SHA256 = "sha256"
    SHA384 = "sha384"
    SHA512 = "sha512"
    SHA3_256 = "sha3_256"
    BLAKE2B = "blake2b"


class Hasher:
    """
    Thin wrapper around hashlib for consistent API and streaming support.

    Examples
    --------
    >>> h = Hasher(HashAlgorithm.SHA256)
    >>> h.digest(b"hello world").hex()[:16]
    'b94d27b9934d3e08'
    """

    def __init__(self, algorithm: HashAlgorithm = HashAlgorithm.SHA256) -> None:
        self._algorithm = algorithm

    @property
    def algorithm(self) -> HashAlgorithm:
        return self._algorithm

    @property
    def digest_size(self) -> int:
        """Output size in bytes."""
        return self._make_hash().digest_size

    def digest(self, data: bytes) -> bytes:
        h = self._make_hash()
        h.update(data)
        return h.digest()

    def hex_digest(self, data: bytes) -> str:
        return self.digest(data).hex()

    def digest_file(self, path: str, chunk_size: int = 1 << 16) -> bytes:
        """Hash a file without loading it entirely into memory."""
        h = self._make_hash()
        with open(path, "rb") as f:
            while chunk := f.read(chunk_size):
                h.update(chunk)
        return h.digest()

    def verify(self, data: bytes, expected_digest: bytes) -> bool:
        """Constant-time comparison to prevent timing attacks."""
        import hmac as _hmac

        return _hmac.compare_digest(self.digest(data), expected_digest)

    def _make_hash(self) -> hashlib._Hash:
        name = self._algorithm.value
        if name == "blake2b":
            return hashlib.blake2b()
        return hashlib.new(name)
