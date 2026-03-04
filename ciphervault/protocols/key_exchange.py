"""
Authenticated key exchange using ECDH + ECDSA.

Simulates the key agreement step of a TLS-like handshake:

    1. Both parties generate ephemeral EC key pairs.
    2. They exchange public keys (and sign them with their long-term identity
       keys to prevent MitM attacks).
    3. Both sides run ECDH to derive the same shared secret.
    4. The shared secret is fed through HKDF to produce usable symmetric keys.

This is a simplified model — real TLS also negotiates cipher suites, derives
multiple keys (client write / server write / IVs), and includes transcript
hashing. But this captures the core cryptographic flow.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec

from ciphervault.core.ecc import ECCKey, ECCKeyPair, Curve


@dataclass
class HandshakeResult:
    """Output of a successful key exchange."""

    shared_key: bytes
    local_ephemeral: ECCKeyPair
    peer_ephemeral_public: ec.EllipticCurvePublicKey


class KeyExchange:
    """
    Two-party authenticated key exchange.

    Parameters
    ----------
    identity : ECCKeyPair
        Long-term signing key used to authenticate ephemeral keys.
    curve : Curve
        Curve for ephemeral keys. Must match the identity key's curve.
    """

    def __init__(self, identity: ECCKeyPair, curve: Curve = Curve.P256) -> None:
        self._identity = identity
        self._ecc = ECCKey(curve)
        self._ephemeral: ECCKeyPair | None = None

    def initiate(self) -> tuple[bytes, bytes]:
        """
        Generate an ephemeral key pair and sign the public key.

        Returns
        -------
        (ephemeral_public_pem, signature)
        """
        self._ephemeral = self._ecc.generate_keypair()
        pub_pem = self._ephemeral.export_public_pem()
        sig = ECCKey.sign(pub_pem, self._identity.private_key)
        return pub_pem, sig

    def complete(
        self,
        peer_ephemeral_pem: bytes,
        peer_signature: bytes,
        peer_identity_public: ec.EllipticCurvePublicKey,
        key_length: int = 32,
    ) -> HandshakeResult:
        """
        Verify the peer's ephemeral key and derive the shared secret.

        Raises
        ------
        ValueError
            If the peer's signature doesn't verify.
        RuntimeError
            If initiate() hasn't been called yet.
        """
        if self._ephemeral is None:
            raise RuntimeError("Call initiate() before complete()")

        # Authenticate the peer's ephemeral public key
        if not ECCKey.verify(peer_ephemeral_pem, peer_signature, peer_identity_public):
            raise ValueError("Peer ephemeral key signature verification failed — possible MitM")

        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        peer_pub = load_pem_public_key(peer_ephemeral_pem)
        if not isinstance(peer_pub, ec.EllipticCurvePublicKey):
            raise TypeError("Peer key is not an EC public key")

        shared_key = ECCKey.ecdh_derive_key(
            self._ephemeral.private_key,
            peer_pub,
            key_length=key_length,
        )

        return HandshakeResult(
            shared_key=shared_key,
            local_ephemeral=self._ephemeral,
            peer_ephemeral_public=peer_pub,
        )
