"""
Elliptic Curve Cryptography module — ECDSA signatures and ECDH key agreement.

Supports NIST P-256 (secp256r1) and P-384 (secp384r1). P-256 offers 128-bit
security equivalent and is the most widely deployed curve (TLS 1.3, JWT, etc.).
P-384 is required by some government standards (CNSA suite).

Why ECC over RSA?
    - Comparable security at much smaller key sizes (256-bit ECC ≈ 3072-bit RSA).
    - Faster key generation and signing.
    - Lower bandwidth for signatures and public keys.

This module intentionally does NOT implement curve arithmetic from scratch.
Rolling your own ECC is a well-known antipattern — constant-time scalar
multiplication is extremely hard to get right without side-channel leaks.
We delegate all low-level math to the `cryptography` library (OpenSSL).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Curve(Enum):
    P256 = "secp256r1"
    P384 = "secp384r1"

    def _to_ec_curve(self) -> ec.EllipticCurve:
        if self is Curve.P256:
            return ec.SECP256R1()
        return ec.SECP384R1()


@dataclass(frozen=True)
class ECCKeyPair:
    private_key: ec.EllipticCurvePrivateKey
    public_key: ec.EllipticCurvePublicKey
    curve: Curve

    def export_private_pem(self, password: bytes | None = None) -> bytes:
        enc = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=enc,
        )

    def export_public_pem(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )


class ECCKey:
    """
    Elliptic curve operations — key generation, ECDSA, and ECDH.

    Parameters
    ----------
    curve : Curve
        Which NIST curve to use. Defaults to P-256.
    """

    def __init__(self, curve: Curve = Curve.P256) -> None:
        self._curve = curve

    def generate_keypair(self) -> ECCKeyPair:
        private = ec.generate_private_key(self._curve._to_ec_curve())
        return ECCKeyPair(
            private_key=private,
            public_key=private.public_key(),
            curve=self._curve,
        )

    # ── ECDSA ───────────────────────────────────────────────────────────

    @staticmethod
    def sign(message: bytes, private_key: ec.EllipticCurvePrivateKey) -> bytes:
        return private_key.sign(message, ec.ECDSA(hashes.SHA256()))

    @staticmethod
    def verify(
        message: bytes,
        signature: bytes,
        public_key: ec.EllipticCurvePublicKey,
    ) -> bool:
        try:
            public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False

    # ── ECDH key agreement ──────────────────────────────────────────────

    @staticmethod
    def ecdh_derive_key(
        private_key: ec.EllipticCurvePrivateKey,
        peer_public_key: ec.EllipticCurvePublicKey,
        key_length: int = 32,
        salt: bytes | None = None,
        info: bytes = b"ciphervault-ecdh",
    ) -> bytes:
        """
        Perform ECDH and derive a symmetric key using HKDF.

        The raw ECDH shared secret should never be used directly as a key.
        HKDF extracts entropy and expands it to the desired length.
        """
        shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
        return HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=salt,
            info=info,
        ).derive(shared_secret)
