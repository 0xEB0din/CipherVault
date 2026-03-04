"""
Performance benchmarks for all implemented algorithms.

Measures throughput (MB/s) for symmetric ciphers and operations/sec for
asymmetric operations, hashing, and KDFs.

Results are meant to give a rough sense of relative performance on the
current machine — they're not rigorous benchmarks (no warm-up, no
statistical analysis). For production capacity planning, use a proper
benchmarking harness.
"""

from __future__ import annotations

import os
import time
import sys


def _bench(label: str, fn: callable, iterations: int = 100) -> float:
    """Run fn() `iterations` times and return average duration in seconds."""
    start = time.perf_counter()
    for _ in range(iterations):
        fn()
    elapsed = time.perf_counter() - start
    avg = elapsed / iterations
    return avg


def _format_throughput(avg_sec: float, data_size: int) -> str:
    mb_per_sec = (data_size / (1024 * 1024)) / avg_sec if avg_sec > 0 else float("inf")
    return f"{mb_per_sec:>10.2f} MB/s"


def _format_ops(avg_sec: float) -> str:
    ops = 1.0 / avg_sec if avg_sec > 0 else float("inf")
    return f"{ops:>10.1f} ops/s"


def _print_row(label: str, metric: str, avg_ms: float) -> None:
    print(f"  {label:<35} {metric}  ({avg_ms*1000:>8.3f} ms/op)")


def bench_aes() -> None:
    from ciphervault.core.aes import AESCipher, AESMode

    payload = os.urandom(1 * 1024 * 1024)  # 1 MB
    key_128 = os.urandom(16)
    key_256 = os.urandom(32)

    print("\n  AES Symmetric Encryption (1 MB payload)")
    print("  " + "-" * 60)

    for label, key, mode in [
        ("AES-128-GCM", key_128, AESMode.GCM),
        ("AES-256-GCM", key_256, AESMode.GCM),
        ("AES-128-CBC", key_128, AESMode.CBC),
        ("AES-256-CBC", key_256, AESMode.CBC),
    ]:
        cipher = AESCipher(key, mode=mode)
        avg = _bench(label, lambda: cipher.encrypt(payload), iterations=20)
        _print_row(label + " encrypt", _format_throughput(avg, len(payload)), avg)

        ct = cipher.encrypt(payload)
        avg = _bench(label, lambda: cipher.decrypt(ct), iterations=20)
        _print_row(label + " decrypt", _format_throughput(avg, len(payload)), avg)


def bench_rsa() -> None:
    from ciphervault.core.rsa import RSACipher

    small_payload = os.urandom(128)
    message = b"benchmark message for signing"

    print("\n  RSA Asymmetric Operations")
    print("  " + "-" * 60)

    for bits in [2048, 4096]:
        rsa = RSACipher(key_size=bits)
        kp = rsa.generate_keypair()

        avg = _bench(f"RSA-{bits} encrypt", lambda: RSACipher.encrypt(small_payload, kp.public_key), iterations=50)
        _print_row(f"RSA-{bits} encrypt (128 B)", _format_ops(avg), avg)

        ct = RSACipher.encrypt(small_payload, kp.public_key)
        avg = _bench(f"RSA-{bits} decrypt", lambda: RSACipher.decrypt(ct, kp.private_key), iterations=50)
        _print_row(f"RSA-{bits} decrypt (128 B)", _format_ops(avg), avg)

        avg = _bench(f"RSA-{bits} sign", lambda: RSACipher.sign(message, kp.private_key), iterations=50)
        _print_row(f"RSA-{bits} sign", _format_ops(avg), avg)

        sig = RSACipher.sign(message, kp.private_key)
        avg = _bench(f"RSA-{bits} verify", lambda: RSACipher.verify(message, sig, kp.public_key), iterations=50)
        _print_row(f"RSA-{bits} verify", _format_ops(avg), avg)


def bench_ecc() -> None:
    from ciphervault.core.ecc import ECCKey, Curve

    message = b"benchmark message for ecdsa"

    print("\n  ECC Operations (ECDSA + ECDH)")
    print("  " + "-" * 60)

    for curve in [Curve.P256, Curve.P384]:
        ecc = ECCKey(curve)
        kp = ecc.generate_keypair()

        avg = _bench(f"ECDSA-{curve.value} sign", lambda: ECCKey.sign(message, kp.private_key), iterations=100)
        _print_row(f"ECDSA {curve.value} sign", _format_ops(avg), avg)

        sig = ECCKey.sign(message, kp.private_key)
        avg = _bench(f"ECDSA-{curve.value} verify", lambda: ECCKey.verify(message, sig, kp.public_key), iterations=100)
        _print_row(f"ECDSA {curve.value} verify", _format_ops(avg), avg)

        kp2 = ecc.generate_keypair()
        avg = _bench(f"ECDH-{curve.value}", lambda: ECCKey.ecdh_derive_key(kp.private_key, kp2.public_key), iterations=100)
        _print_row(f"ECDH {curve.value} derive", _format_ops(avg), avg)


def bench_hashing() -> None:
    from ciphervault.core.hashing import Hasher, HashAlgorithm

    payload = os.urandom(1 * 1024 * 1024)  # 1 MB

    print("\n  Hash Functions (1 MB payload)")
    print("  " + "-" * 60)

    for algo in HashAlgorithm:
        h = Hasher(algo)
        avg = _bench(algo.value, lambda: h.digest(payload), iterations=50)
        _print_row(algo.value.upper(), _format_throughput(avg, len(payload)), avg)


def bench_kdf() -> None:
    from ciphervault.core.kdf import KeyDerivation, KDFAlgorithm

    password = b"correct horse battery staple"

    print("\n  Key Derivation Functions")
    print("  " + "-" * 60)

    kdf_pbkdf2 = KeyDerivation(KDFAlgorithm.PBKDF2)
    avg = _bench("PBKDF2 (600k iterations)", lambda: kdf_pbkdf2.derive(password), iterations=3)
    _print_row("PBKDF2-SHA256 (600k iter)", _format_ops(avg), avg)

    kdf_scrypt = KeyDerivation(KDFAlgorithm.SCRYPT)
    avg = _bench("scrypt (n=16384)", lambda: kdf_scrypt.derive(password), iterations=5)
    _print_row("scrypt (n=16384, r=8, p=1)", _format_ops(avg), avg)


def run_all_benchmarks() -> None:
    print("=" * 66)
    print("  CipherVault Performance Benchmarks")
    print("=" * 66)

    bench_aes()
    bench_rsa()
    bench_ecc()
    bench_hashing()
    bench_kdf()

    print("\n" + "=" * 66)
    print("  Note: results are indicative, not statistically rigorous.")
    print("  Run on dedicated hardware for production capacity planning.")
    print("=" * 66)


if __name__ == "__main__":
    run_all_benchmarks()
