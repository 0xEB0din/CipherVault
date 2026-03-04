"""
CipherVault CLI — command-line interface for common cryptographic operations.

Usage:
    ciphervault encrypt --algorithm aes-gcm --key-file key.bin < plaintext > ciphertext
    ciphervault decrypt --algorithm aes-gcm --key-file key.bin < ciphertext > plaintext
    ciphervault hash --algorithm sha256 FILE
    ciphervault keygen --type aes --bits 256 --output key.bin
    ciphervault keygen --type rsa --bits 4096 --output keypair
    ciphervault sign --key private.pem FILE
    ciphervault verify --key public.pem --signature FILE.sig FILE
    ciphervault benchmark
"""

from __future__ import annotations

import argparse
import os
import sys
import time


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ciphervault",
        description="Cryptographic toolkit — encrypt, sign, hash, and benchmark.",
    )
    sub = parser.add_subparsers(dest="command", help="Available commands")

    # ── keygen ──────────────────────────────────────────────────────────
    kg = sub.add_parser("keygen", help="Generate cryptographic keys")
    kg.add_argument("--type", choices=["aes", "rsa", "ecc"], required=True, dest="key_type")
    kg.add_argument("--bits", type=int, default=256, help="Key size in bits (default: 256)")
    kg.add_argument("--curve", choices=["p256", "p384"], default="p256", help="ECC curve")
    kg.add_argument("--output", "-o", required=True, help="Output file path (without extension)")

    # ── encrypt / decrypt ───────────────────────────────────────────────
    enc = sub.add_parser("encrypt", help="Encrypt a file")
    enc.add_argument("input", help="Input file")
    enc.add_argument("--output", "-o", help="Output file (default: INPUT.enc)")
    enc.add_argument("--key-file", required=True, help="Path to AES key file")
    enc.add_argument("--mode", choices=["gcm", "cbc"], default="gcm")

    dec = sub.add_parser("decrypt", help="Decrypt a file")
    dec.add_argument("input", help="Input file")
    dec.add_argument("--output", "-o", help="Output file (default: strip .enc)")
    dec.add_argument("--key-file", required=True, help="Path to AES key file")
    dec.add_argument("--mode", choices=["gcm", "cbc"], default="gcm")

    # ── hash ────────────────────────────────────────────────────────────
    h = sub.add_parser("hash", help="Hash a file")
    h.add_argument("input", help="File to hash")
    h.add_argument(
        "--algorithm", "-a",
        choices=["sha256", "sha384", "sha512", "sha3_256", "blake2b"],
        default="sha256",
    )

    # ── sign / verify ───────────────────────────────────────────────────
    sg = sub.add_parser("sign", help="Sign a file with RSA or ECC private key")
    sg.add_argument("input", help="File to sign")
    sg.add_argument("--key", required=True, help="Private key PEM file")
    sg.add_argument("--output", "-o", help="Signature output file (default: INPUT.sig)")

    vf = sub.add_parser("verify", help="Verify a file signature")
    vf.add_argument("input", help="Original file")
    vf.add_argument("--key", required=True, help="Public key PEM file")
    vf.add_argument("--signature", required=True, help="Signature file")

    # ── benchmark ───────────────────────────────────────────────────────
    sub.add_parser("benchmark", help="Run performance benchmarks")

    return parser


def _cmd_keygen(args: argparse.Namespace) -> None:
    if args.key_type == "aes":
        byte_len = args.bits // 8
        if byte_len not in (16, 32):
            print("AES key must be 128 or 256 bits", file=sys.stderr)
            sys.exit(1)
        key = os.urandom(byte_len)
        outpath = args.output if args.output.endswith(".bin") else args.output + ".bin"
        with open(outpath, "wb") as f:
            f.write(key)
        print(f"AES-{args.bits} key written to {outpath}")

    elif args.key_type == "rsa":
        from ciphervault.core.rsa import RSACipher

        rsa_cipher = RSACipher(key_size=args.bits)
        kp = rsa_cipher.generate_keypair()
        priv_path = args.output + "_private.pem"
        pub_path = args.output + "_public.pem"
        with open(priv_path, "wb") as f:
            f.write(kp.export_private_pem())
        with open(pub_path, "wb") as f:
            f.write(kp.export_public_pem())
        print(f"RSA-{args.bits} key pair written to {priv_path} and {pub_path}")

    elif args.key_type == "ecc":
        from ciphervault.core.ecc import ECCKey, Curve

        curve = Curve.P256 if args.curve == "p256" else Curve.P384
        ecc = ECCKey(curve)
        kp = ecc.generate_keypair()
        priv_path = args.output + "_private.pem"
        pub_path = args.output + "_public.pem"
        with open(priv_path, "wb") as f:
            f.write(kp.export_private_pem())
        with open(pub_path, "wb") as f:
            f.write(kp.export_public_pem())
        print(f"ECC ({args.curve.upper()}) key pair written to {priv_path} and {pub_path}")


def _cmd_encrypt(args: argparse.Namespace) -> None:
    from ciphervault.core.aes import AESCipher, AESMode

    with open(args.key_file, "rb") as f:
        key = f.read()
    mode = AESMode.GCM if args.mode == "gcm" else AESMode.CBC
    cipher = AESCipher(key, mode=mode)

    with open(args.input, "rb") as f:
        plaintext = f.read()

    ct = cipher.encrypt(plaintext)
    out = args.output or args.input + ".enc"
    with open(out, "wb") as f:
        f.write(ct.to_bytes())
    print(f"Encrypted {args.input} -> {out} ({mode.value.upper()}, {len(key)*8}-bit key)")


def _cmd_decrypt(args: argparse.Namespace) -> None:
    from ciphervault.core.aes import AESCipher, AESMode, CipherText

    with open(args.key_file, "rb") as f:
        key = f.read()
    mode = AESMode.GCM if args.mode == "gcm" else AESMode.CBC
    cipher = AESCipher(key, mode=mode)

    with open(args.input, "rb") as f:
        blob = f.read()

    ct = CipherText.from_bytes(blob, mode)
    plaintext = cipher.decrypt(ct)
    out = args.output or args.input.removesuffix(".enc")
    with open(out, "wb") as f:
        f.write(plaintext)
    print(f"Decrypted {args.input} -> {out}")


def _cmd_hash(args: argparse.Namespace) -> None:
    from ciphervault.core.hashing import Hasher, HashAlgorithm

    algo = HashAlgorithm(args.algorithm)
    h = Hasher(algo)
    digest = h.digest_file(args.input)
    print(f"{digest.hex()}  {args.input}")


def _cmd_sign(args: argparse.Namespace) -> None:
    from ciphervault.core.rsa import RSACipher

    with open(args.key, "rb") as f:
        private_key = RSACipher.load_private_pem(f.read())
    with open(args.input, "rb") as f:
        data = f.read()

    sig = RSACipher.sign(data, private_key)
    out = args.output or args.input + ".sig"
    with open(out, "wb") as f:
        f.write(sig)
    print(f"Signature written to {out}")


def _cmd_verify(args: argparse.Namespace) -> None:
    from ciphervault.core.rsa import RSACipher

    with open(args.key, "rb") as f:
        public_key = RSACipher.load_public_pem(f.read())
    with open(args.input, "rb") as f:
        data = f.read()
    with open(args.signature, "rb") as f:
        sig = f.read()

    valid = RSACipher.verify(data, sig, public_key)
    if valid:
        print("Signature is VALID")
    else:
        print("Signature is INVALID", file=sys.stderr)
        sys.exit(1)


def _cmd_benchmark(_args: argparse.Namespace) -> None:
    from ciphervault.benchmark import run_all_benchmarks

    run_all_benchmarks()


_COMMANDS = {
    "keygen": _cmd_keygen,
    "encrypt": _cmd_encrypt,
    "decrypt": _cmd_decrypt,
    "hash": _cmd_hash,
    "sign": _cmd_sign,
    "verify": _cmd_verify,
    "benchmark": _cmd_benchmark,
}


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    handler = _COMMANDS.get(args.command)
    if handler:
        handler(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
