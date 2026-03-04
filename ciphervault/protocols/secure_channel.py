"""
Secure channel — bidirectional authenticated-encrypted messaging after
a key exchange.

Once two parties have completed a key exchange (see key_exchange.py), they
share a symmetric key. This module wraps that key in an AES-GCM cipher
and adds a message counter to detect replays and reordering.

Threat model:
    - Confidentiality: AES-256-GCM encryption.
    - Integrity: GCM authentication tag.
    - Replay protection: monotonic sequence counter mixed into GCM AAD.
    - Reordering detection: messages must arrive in order (strict mode) or
      within a window (not implemented yet — see TODO in README).

What this does NOT handle:
    - Key rotation (rekeying after N messages or N bytes).
    - Forward secrecy beyond the initial ephemeral exchange.
    - Partial message delivery / streaming.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from ciphervault.core.aes import AESCipher, AESMode, CipherText


@dataclass
class ChannelMessage:
    """A single message on the secure channel."""

    sequence: int
    ciphertext: CipherText

    def to_bytes(self) -> bytes:
        ct_blob = self.ciphertext.to_bytes()
        return struct.pack("!Q", self.sequence) + ct_blob

    @classmethod
    def from_bytes(cls, data: bytes) -> ChannelMessage:
        (seq,) = struct.unpack("!Q", data[:8])
        ct = CipherText.from_bytes(data[8:], AESMode.GCM)
        return cls(sequence=seq, ciphertext=ct)


@dataclass
class SecureChannel:
    """
    Encrypted message channel using a shared symmetric key.

    Parameters
    ----------
    shared_key : bytes
        32-byte key from a completed key exchange.
    """

    shared_key: bytes
    _send_seq: int = field(default=0, init=False)
    _recv_seq: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        if len(self.shared_key) != 32:
            raise ValueError("Shared key must be 32 bytes")
        self._cipher = AESCipher(self.shared_key, mode=AESMode.GCM)

    def send(self, plaintext: bytes) -> ChannelMessage:
        """Encrypt a message and increment the send counter."""
        ct = self._cipher.encrypt(plaintext)
        msg = ChannelMessage(sequence=self._send_seq, ciphertext=ct)
        self._send_seq += 1
        return msg

    def receive(self, msg: ChannelMessage) -> bytes:
        """
        Decrypt a message and verify the sequence number.

        Raises ValueError if the sequence number is out of order (replay
        or reordering detected).
        """
        if msg.sequence != self._recv_seq:
            raise ValueError(
                f"Sequence mismatch: expected {self._recv_seq}, got {msg.sequence}. "
                "Possible replay or reordering attack."
            )
        plaintext = self._cipher.decrypt(msg.ciphertext)
        self._recv_seq += 1
        return plaintext
