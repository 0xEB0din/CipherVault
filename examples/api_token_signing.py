#!/usr/bin/env python3
"""
Example: HMAC-based API request signing.

Demonstrates the pattern used by AWS Signature V4, Stripe webhooks, and
many other APIs to authenticate requests without sending the secret key
over the wire.

Flow:
    1. Client and server share a secret key (provisioned out-of-band).
    2. Client constructs a canonical representation of the request.
    3. Client computes HMAC-SHA256 over the canonical string + timestamp.
    4. Client sends the request with the HMAC tag and timestamp in headers.
    5. Server reconstructs the same canonical string, recomputes the HMAC,
       and checks that it matches (constant-time comparison).
    6. Server also checks the timestamp to reject replays.
"""

import os
import sys
import json
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ciphervault.core.hmac_auth import HMACAuth


def canonicalize_request(method: str, path: str, body: str) -> bytes:
    """
    Build a canonical string from the request components.

    In production you'd also include query parameters, headers,
    and a content hash — see AWS SigV4 for the full spec.
    """
    canonical = f"{method.upper()}\n{path}\n{body}"
    return canonical.encode("utf-8")


def simulate_api_flow() -> None:
    print("=" * 55)
    print("  HMAC-Based API Request Signing Demo")
    print("=" * 55)

    # Shared secret (in practice, stored securely on both sides)
    api_secret = os.urandom(32)
    print(f"\nShared secret: {api_secret[:16].hex()}... (32 bytes)")

    client_auth = HMACAuth(api_secret)
    server_auth = HMACAuth(api_secret)

    # Client prepares a request
    method = "POST"
    path = "/api/v1/transfers"
    body = json.dumps({"from": "acct_123", "to": "acct_456", "amount": 1000})

    canonical = canonicalize_request(method, path, body)
    tag, timestamp = client_auth.sign_with_timestamp(canonical)

    print(f"\n[Client] Request: {method} {path}")
    print(f"[Client] Body: {body}")
    print(f"[Client] Timestamp: {timestamp}")
    print(f"[Client] HMAC tag: {tag.hex()[:32]}...")

    # Server verifies
    server_canonical = canonicalize_request(method, path, body)
    valid = server_auth.verify_with_timestamp(
        server_canonical, tag, timestamp, max_age_seconds=300
    )
    print(f"\n[Server] Signature verification: {'VALID' if valid else 'INVALID'}")

    # Simulate tampering (amount changed)
    tampered_body = json.dumps({"from": "acct_123", "to": "acct_456", "amount": 999999})
    tampered_canonical = canonicalize_request(method, path, tampered_body)
    tampered_valid = server_auth.verify_with_timestamp(
        tampered_canonical, tag, timestamp, max_age_seconds=300
    )
    print(f"\n[Attack] Tampered body: amount changed to 999999")
    print(f"[Server] Tampered verification: {'VALID' if tampered_valid else 'INVALID'}")

    # Simulate replay (expired timestamp)
    old_timestamp = timestamp - 600  # 10 minutes ago
    old_canonical = canonicalize_request(method, path, body)
    old_tag = client_auth.generate(old_canonical + old_timestamp.to_bytes(8, "big"))
    replay_valid = server_auth.verify_with_timestamp(
        old_canonical, old_tag, old_timestamp, max_age_seconds=300
    )
    print(f"\n[Attack] Replay with 10-minute-old timestamp")
    print(f"[Server] Replay verification: {'VALID' if replay_valid else 'INVALID (expired)'}")


if __name__ == "__main__":
    simulate_api_flow()
