"""Tests for HMAC authentication."""

import os
import time
import pytest
from ciphervault.core.hmac_auth import HMACAuth


class TestHMAC:
    def setup_method(self):
        self.key = os.urandom(32)
        self.auth = HMACAuth(self.key)

    def test_generate_and_verify(self):
        msg = b"authenticated message"
        tag = self.auth.generate(msg)
        assert self.auth.verify(msg, tag) is True

    def test_tampered_message_rejected(self):
        tag = self.auth.generate(b"original")
        assert self.auth.verify(b"tampered", tag) is False

    def test_tampered_tag_rejected(self):
        msg = b"test"
        tag = self.auth.generate(msg)
        bad_tag = bytes([b ^ 0xFF for b in tag])
        assert self.auth.verify(msg, bad_tag) is False

    def test_different_keys_different_tags(self):
        msg = b"same message"
        auth2 = HMACAuth(os.urandom(32))
        tag1 = self.auth.generate(msg)
        tag2 = auth2.generate(msg)
        assert tag1 != tag2

    def test_deterministic(self):
        msg = b"deterministic"
        assert self.auth.generate(msg) == self.auth.generate(msg)

    def test_tag_length(self):
        tag = self.auth.generate(b"x")
        assert len(tag) == 32  # SHA-256 output

    def test_rejects_short_key(self):
        with pytest.raises(ValueError, match="at least 16 bytes"):
            HMACAuth(b"short")


class TestHMACTimestamp:
    def setup_method(self):
        self.auth = HMACAuth(os.urandom(32))

    def test_sign_and_verify_with_timestamp(self):
        msg = b"timestamped message"
        tag, ts = self.auth.sign_with_timestamp(msg)
        assert self.auth.verify_with_timestamp(msg, tag, ts) is True

    def test_expired_timestamp_rejected(self):
        msg = b"old message"
        tag, ts = self.auth.sign_with_timestamp(msg)
        # Pretend the message was signed 10 minutes ago
        old_ts = ts - 600
        old_tag_payload = msg + old_ts.to_bytes(8, "big")
        old_tag = self.auth.generate(old_tag_payload)
        assert self.auth.verify_with_timestamp(msg, old_tag, old_ts, max_age_seconds=300) is False
