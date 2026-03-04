"""
RSA module — asymmetric encryption and digital signatures.

Uses OAEP padding for encryption (resistant to chosen-ciphertext attacks)
and PSS padding for signatures (probabilistic, provably secure in the
random-oracle model).

Key sizes:
    - 2048-bit is the minimum for general use (NIST recommendation through 2030).
    - 4096-bit provides a larger security margin but is ~4-8x slower for key
      generation and signing.
    - This module defaults to 2048 for interactive use; bump to 4096 for
      long-lived keys or high-value data.

Limitations:
    - RSA encryption is not suitable for large payloads. The maximum plaintext
      size for OAEP with SHA-256 and a 2048-bit key is 190 bytes. For bulk
      data, use hybrid encryption (see protocols.envelope).
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization


@dataclass(frozen=True)
class RSAKeyPair:
    private_key: rsa.RSAPrivateKey
    public_key: rsa.RSAPublicKey

    @property
    def key_size(self) -> int:
        return self.private_key.key_size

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


class RSACipher:
    """
    RSA encrypt/decrypt and sign/verify using OAEP and PSS respectively.

    Parameters
    ----------
    key_size : int
        RSA modulus size in bits. Must be >= 2048.
    """

    def __init__(self, key_size: int = 2048) -> None:
        if key_size < 2048:
            raise ValueError("RSA key size must be at least 2048 bits")
        self._key_size = key_size
        self._keypair: RSAKeyPair | None = None

    def generate_keypair(self) -> RSAKeyPair:
        private = rsa.generate_private_key(public_exponent=65537, key_size=self._key_size)
        self._keypair = RSAKeyPair(private_key=private, public_key=private.public_key())
        return self._keypair

    @staticmethod
    def load_public_pem(pem_data: bytes) -> rsa.RSAPublicKey:
        key = serialization.load_pem_public_key(pem_data)
        if not isinstance(key, rsa.RSAPublicKey):
            raise TypeError("PEM does not contain an RSA public key")
        return key

    @staticmethod
    def load_private_pem(pem_data: bytes, password: bytes | None = None) -> rsa.RSAPrivateKey:
        key = serialization.load_pem_private_key(pem_data, password=password)
        if not isinstance(key, rsa.RSAPrivateKey):
            raise TypeError("PEM does not contain an RSA private key")
        return key

    # ── Encryption (OAEP + SHA-256) ─────────────────────────────────────

    @staticmethod
    def encrypt(plaintext: bytes, public_key: rsa.RSAPublicKey) -> bytes:
        return public_key.encrypt(
            plaintext,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    @staticmethod
    def decrypt(ciphertext: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
        return private_key.decrypt(
            ciphertext,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    # ── Signatures (PSS + SHA-256) ──────────────────────────────────────

    @staticmethod
    def sign(message: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
        return private_key.sign(
            message,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

    @staticmethod
    def verify(message: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> bool:
        """Returns True if the signature is valid, False otherwise."""
        try:
            public_key.verify(
                signature,
                message,
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        except Exception:
            return False
