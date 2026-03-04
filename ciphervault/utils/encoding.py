"""
Encoding utilities — base64, hex, and URL-safe base64.

Nothing exotic here, just a consistent API so callers don't have to
remember which stdlib module handles which encoding.
"""

from __future__ import annotations

import base64


class Encoding:
    @staticmethod
    def to_base64(data: bytes) -> str:
        return base64.b64encode(data).decode("ascii")

    @staticmethod
    def from_base64(encoded: str) -> bytes:
        return base64.b64decode(encoded)

    @staticmethod
    def to_base64url(data: bytes) -> str:
        """URL-safe base64 with no padding (used in JWTs, etc.)."""
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    @staticmethod
    def from_base64url(encoded: str) -> bytes:
        padded = encoded + "=" * (-len(encoded) % 4)
        return base64.urlsafe_b64decode(padded)

    @staticmethod
    def to_hex(data: bytes) -> str:
        return data.hex()

    @staticmethod
    def from_hex(encoded: str) -> bytes:
        return bytes.fromhex(encoded)
