"""
HMAC-based message authentication.

HMAC (RFC 2104) provides both integrity and authenticity. This module wraps
HMAC-SHA256 for the common use cases:

    - API request signing (similar to AWS Signature V4 or Stripe's webhook
      verification).
    - Message authentication codes for encrypted payloads.
    - Verify-then-decrypt patterns.

Timing attacks:
    All verification uses hmac.compare_digest() for constant-time comparison.
    Never compare MACs with == — an attacker can measure response time
    differences to recover the correct tag byte-by-byte.
"""

from __future__ import annotations

import hmac
import hashlib
import time


class HMACAuth:
    """
    HMAC-SHA256 message authentication.

    Parameters
    ----------
    key : bytes
        Shared secret. Should be at least 32 bytes of random data.
        Using a short or low-entropy key defeats the purpose.
    """

    def __init__(self, key: bytes) -> None:
        if len(key) < 16:
            raise ValueError("HMAC key should be at least 16 bytes")
        self._key = key

    def generate(self, message: bytes) -> bytes:
        """Compute HMAC-SHA256 tag for the given message."""
        return hmac.new(self._key, message, hashlib.sha256).digest()

    def verify(self, message: bytes, tag: bytes) -> bool:
        """Verify a tag against a message. Constant-time comparison."""
        expected = self.generate(message)
        return hmac.compare_digest(expected, tag)

    def sign_with_timestamp(self, message: bytes) -> tuple[bytes, int]:
        """
        Sign a message with the current Unix timestamp appended.

        Returns the tag and the timestamp used. The verifier should check
        that the timestamp is within an acceptable window to prevent
        replay attacks.
        """
        ts = int(time.time())
        ts_bytes = ts.to_bytes(8, "big")
        payload = message + ts_bytes
        tag = self.generate(payload)
        return tag, ts

    def verify_with_timestamp(
        self,
        message: bytes,
        tag: bytes,
        timestamp: int,
        max_age_seconds: int = 300,
    ) -> bool:
        """
        Verify a timestamped HMAC. Rejects messages older than max_age_seconds
        to mitigate replay attacks.
        """
        age = abs(int(time.time()) - timestamp)
        if age > max_age_seconds:
            return False
        ts_bytes = timestamp.to_bytes(8, "big")
        payload = message + ts_bytes
        return self.verify(payload, tag)
