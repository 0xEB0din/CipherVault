"""
Wrappers around os.urandom for generating cryptographically secure random data.

os.urandom is backed by the OS CSPRNG (/dev/urandom on Linux, CryptGenRandom
on Windows). It's the right choice for key material, IVs, nonces, and salts.

Never use `random.random()` or `random.randint()` for security purposes —
those are Mersenne Twister (MT19937), which is deterministic and trivially
predictable after observing 624 outputs.
"""

from __future__ import annotations

import os
import secrets


def secure_random_bytes(n: int) -> bytes:
    """Generate n cryptographically secure random bytes."""
    return os.urandom(n)


def secure_random_hex(n_bytes: int) -> str:
    """Generate a hex-encoded random string (2 chars per byte)."""
    return secrets.token_hex(n_bytes)


def secure_random_urlsafe(n_bytes: int) -> str:
    """Generate a URL-safe base64 random token."""
    return secrets.token_urlsafe(n_bytes)
