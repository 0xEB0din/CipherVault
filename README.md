# CipherVault

A cryptographic toolkit for exploring, benchmarking, and applying modern cipher algorithms. Built as a hands-on reference for understanding how real-world encryption systems work under the hood — from low-level primitives (AES, RSA, ECC, SHA) to protocol-level constructs (hybrid encryption, authenticated key exchange, secure channels).

This isn't a replacement for battle-tested libraries like `cryptography` or `libsodium`. It's a structured exploration of how those pieces fit together, with working implementations you can read, run, and benchmark.

---

## What's Inside

### Core Primitives (`ciphervault/core/`)

| Module | What it does | Key decisions |
|---|---|---|
| `aes.py` | AES-128/256 in CBC and GCM modes | GCM is default — provides authenticated encryption in one pass. CBC is available for legacy interop but doesn't include a MAC (use the envelope protocol for authenticated CBC). |
| `rsa.py` | RSA encryption (OAEP) and signatures (PSS) | OAEP over PKCS#1v1.5 to avoid Bleichenbacher-style attacks. PSS for probabilistic signature security. Minimum 2048-bit keys enforced. |
| `ecc.py` | ECDSA signatures and ECDH key agreement | P-256 and P-384. All low-level curve math delegates to OpenSSL — no hand-rolled scalar multiplication. ECDH output goes through HKDF, never used raw. |
| `hashing.py` | SHA-256, SHA-384, SHA-512, SHA3-256, BLAKE2b | Streaming file hashing. Constant-time verification via `hmac.compare_digest()`. |
| `kdf.py` | PBKDF2-HMAC-SHA256 and scrypt | Auto-generates 16-byte salts. PBKDF2 defaults to 600k iterations (OWASP 2023). scrypt defaults to n=16384, r=8, p=1 (~16 MB memory). |
| `hmac_auth.py` | HMAC-SHA256 with timestamped signing | Replay protection via timestamp windowing. All comparisons are constant-time. |

### Protocols (`ciphervault/protocols/`)

| Module | What it does | Models |
|---|---|---|
| `envelope.py` | Hybrid encryption: RSA + AES-256-GCM | How PGP and CMS encrypt data — random session key encrypted with RSA, payload encrypted with AES. |
| `key_exchange.py` | Authenticated ECDH key exchange | Simplified TLS 1.3 handshake: ephemeral ECDH with ECDSA-signed public keys to prevent MitM. |
| `secure_channel.py` | Bidirectional encrypted messaging | AES-GCM with monotonic sequence counters for replay/reordering detection. |

### CLI

```bash
# Generate keys
ciphervault keygen --type aes --bits 256 --output mykey
ciphervault keygen --type rsa --bits 4096 --output mykeypair
ciphervault keygen --type ecc --curve p256 --output myec

# Encrypt / decrypt files
ciphervault encrypt document.pdf --key-file mykey.bin --mode gcm
ciphervault decrypt document.pdf.enc --key-file mykey.bin

# Hash files
ciphervault hash document.pdf --algorithm sha256

# Sign / verify
ciphervault sign document.pdf --key mykeypair_private.pem
ciphervault verify document.pdf --key mykeypair_public.pem --signature document.pdf.sig

# Benchmarks
ciphervault benchmark
```

---

## Architecture

```
ciphervault/
├── core/                  # Cryptographic primitives
│   ├── aes.py             #   AES-128/256, CBC + GCM
│   ├── rsa.py             #   RSA-OAEP, RSA-PSS
│   ├── ecc.py             #   ECDSA, ECDH (P-256, P-384)
│   ├── hashing.py         #   SHA-2, SHA-3, BLAKE2b
│   ├── kdf.py             #   PBKDF2, scrypt
│   └── hmac_auth.py       #   HMAC-SHA256 + timestamp auth
├── protocols/             # Higher-level constructs
│   ├── envelope.py        #   Hybrid encryption (RSA + AES)
│   ├── key_exchange.py    #   Authenticated ECDH handshake
│   └── secure_channel.py  #   Encrypted messaging channel
├── utils/                 # Encoding, CSPRNG wrappers
├── cli.py                 # Command-line interface
└── benchmark.py           # Performance measurement suite

examples/                  # Runnable proof-of-concept scripts
tests/                     # 82 tests covering all modules
benchmarks/                # Benchmark entry point
```

### Design Principles

**Secure defaults, not just secure options.** GCM is the default AES mode. RSA minimum is 2048 bits. KDF iteration counts follow current OWASP guidelines. You have to opt in to weaker configurations.

**No hand-rolled crypto.** All low-level operations delegate to `cryptography` (OpenSSL) and `pynacl` (libsodium). This project composes those building blocks — it doesn't reimplement them. Rolling your own AES or ECC scalar multiplication is a well-known antipattern.

**Separation of layers.** Core primitives know nothing about protocols. Protocols compose primitives. Examples compose protocols. This matches how production systems are built: you pick a cipher, wrap it in an authenticated encryption scheme, then layer key management on top.

---

## Quick Start

```bash
# Clone and install
git clone https://github.com/0xEB0din/CipherVault.git
cd CipherVault
pip install -e ".[dev,benchmark]"

# Run tests
make test

# Run examples
python examples/file_encryption.py
python examples/secure_messaging.py
python examples/digital_signatures.py
python examples/hybrid_encryption.py
python examples/api_token_signing.py

# Run benchmarks
make benchmark
```

### Requirements

- Python 3.10+
- `cryptography >= 42.0`
- `pynacl >= 1.5.0`

---

## Examples

### Password-Based File Encryption

```python
from ciphervault.core.aes import AESCipher, AESMode
from ciphervault.core.kdf import KeyDerivation, KDFAlgorithm

# Derive a key from a password
kdf = KeyDerivation(KDFAlgorithm.SCRYPT, key_length=32)
derived = kdf.derive("my-secure-passphrase")

# Encrypt
cipher = AESCipher(derived.key, mode=AESMode.GCM)
ct = cipher.encrypt(plaintext_bytes)

# Store: derived.salt + ct.to_bytes()
# To decrypt later, re-derive the key with the same salt
```

### Hybrid Encryption (RSA + AES)

```python
from ciphervault.core.rsa import RSACipher
from ciphervault.protocols.envelope import HybridEnvelope

# Recipient's key pair
rsa = RSACipher(key_size=4096)
kp = rsa.generate_keypair()

# Sender seals a message with the recipient's public key
envelope = HybridEnvelope.seal(b"confidential data", kp.public_key)

# Recipient opens it with their private key
plaintext = HybridEnvelope.open(envelope, kp.private_key)
```

### Authenticated Key Exchange + Secure Channel

```python
from ciphervault.core.ecc import ECCKey, Curve
from ciphervault.protocols.key_exchange import KeyExchange
from ciphervault.protocols.secure_channel import SecureChannel

# Both parties have identity keys
ecc = ECCKey(Curve.P256)
alice_id = ecc.generate_keypair()
bob_id = ecc.generate_keypair()

# Key exchange
alice_kex = KeyExchange(alice_id)
bob_kex = KeyExchange(bob_id)

alice_pub, alice_sig = alice_kex.initiate()
bob_pub, bob_sig = bob_kex.initiate()

alice_result = alice_kex.complete(bob_pub, bob_sig, bob_id.public_key)
bob_result = bob_kex.complete(alice_pub, alice_sig, alice_id.public_key)
# alice_result.shared_key == bob_result.shared_key

# Secure channel
alice_ch = SecureChannel(shared_key=alice_result.shared_key)
bob_ch = SecureChannel(shared_key=bob_result.shared_key)

msg = alice_ch.send(b"Hello Bob")
plaintext = bob_ch.receive(msg)  # b"Hello Bob"
```

### HMAC API Request Signing

```python
from ciphervault.core.hmac_auth import HMACAuth

auth = HMACAuth(shared_secret)
tag, timestamp = auth.sign_with_timestamp(canonical_request)

# Server-side verification (rejects replays > 5 min old)
auth.verify_with_timestamp(canonical_request, tag, timestamp, max_age_seconds=300)
```

---

## Security Considerations

Things this project gets right:

- **Authenticated encryption by default.** AES-GCM provides confidentiality + integrity in one operation. No "encrypt then forget to MAC" footgun.
- **Constant-time comparisons.** All MAC/hash verification uses `hmac.compare_digest()` to prevent timing side-channels.
- **CSPRNG everywhere.** Keys, IVs, nonces, and salts come from `os.urandom`. No Mersenne Twister.
- **No raw ECDH output.** Shared secrets go through HKDF before use as key material.
- **Modern padding.** RSA uses OAEP (encryption) and PSS (signatures), not PKCS#1v1.5.
- **Replay protection.** HMAC timestamps and secure channel sequence counters.

### Known Limitations and Tradeoffs

These are architectural gaps that matter in production. They're documented here rather than silently ignored:

| Area | Limitation | Impact | Mitigation path |
|---|---|---|---|
| **Key storage** | Keys live in memory as Python `bytes` objects. No secure enclave, no HSM integration, no memory-pinning. | Keys could be swapped to disk or visible in memory dumps. | For production: use OS keyring APIs, HSMs, or KMS services (AWS KMS, HashiCorp Vault). |
| **CBC mode** | CBC encryption doesn't include a MAC. It's encrypt-only. | Vulnerable to padding oracle attacks (Vaudenay 2002) without a separate integrity check. | Use GCM instead, or wrap CBC in an Encrypt-then-MAC construction. The `envelope` protocol always uses GCM. |
| **RSA payload limit** | RSA-OAEP with SHA-256 limits plaintext to `(key_bytes - 66)` bytes — 190 bytes for RSA-2048. | Cannot encrypt bulk data directly with RSA. | Use hybrid encryption (`HybridEnvelope`). This is how TLS, PGP, and CMS work anyway. |
| **No key rotation** | The secure channel uses a single symmetric key for its entire lifetime. | Compromise of the key exposes all past and future messages on that channel. | Implement rekeying (see roadmap). Production protocols use the Double Ratchet. |
| **No forward secrecy beyond initial exchange** | After the ECDH handshake, there's no ongoing key ratcheting. | A compromised long-term key + recorded ciphertexts = decryptable messages. | Implement the Double Ratchet Algorithm or X3DH for continuous forward secrecy. |
| **Sequence counter** | Secure channel uses strict in-order delivery. No out-of-order window. | Dropped or reordered packets cause the channel to fail. | Add a sliding window (like DTLS) for unreliable transports. |
| **No algorithm negotiation** | Algorithms are chosen at instantiation. No cipher suite negotiation between parties. | Both sides must agree out-of-band on which algorithms to use. | Add a negotiation layer with algorithm preferences and version identifiers. |
| **Side-channel exposure** | Python is not constant-time for all operations. GC, JIT (in PyPy), and object allocation patterns can leak timing information. | Theoretical key recovery in high-precision timing environments. | Use `cryptography` library operations (C/OpenSSL) for all sensitive math. This project already does this, but Python-level control flow around crypto operations isn't guaranteed constant-time. |
| **No audit trail** | No logging of cryptographic operations, key usage, or access patterns. | Hard to detect misuse or trace security incidents. | Add structured logging with operation metadata (sans key material). |
| **Thread safety** | Secure channel sequence counters are not thread-safe. | Concurrent sends/receives could corrupt the counter or cause false replay alerts. | Add locks or use separate channels per direction per thread. |

---

## Benchmarks

Run `ciphervault benchmark` or `make benchmark` to measure performance on your hardware. Typical output:

```
==================================================================
  CipherVault Performance Benchmarks
==================================================================

  AES Symmetric Encryption (1 MB payload)
  ------------------------------------------------------------
  AES-128-GCM encrypt                   XX.XX MB/s  (  X.XXX ms/op)
  AES-256-GCM encrypt                   XX.XX MB/s  (  X.XXX ms/op)
  AES-128-CBC encrypt                   XX.XX MB/s  (  X.XXX ms/op)
  AES-256-CBC encrypt                   XX.XX MB/s  (  X.XXX ms/op)

  RSA Asymmetric Operations
  ------------------------------------------------------------
  RSA-2048 sign                         XXXX.X ops/s
  RSA-4096 sign                          XXX.X ops/s

  ECC Operations (ECDSA + ECDH)
  ------------------------------------------------------------
  ECDSA P-256 sign                      XXXX.X ops/s
  ECDSA P-256 verify                    XXXX.X ops/s
  ECDH P-256 derive                     XXXX.X ops/s

  Hash Functions (1 MB payload)
  ------------------------------------------------------------
  SHA256                                 XXX.XX MB/s
  BLAKE2B                                XXX.XX MB/s
  SHA3_256                               XXX.XX MB/s

  Key Derivation Functions
  ------------------------------------------------------------
  PBKDF2-SHA256 (600k iter)                X.X ops/s
  scrypt (n=16384, r=8, p=1)              XX.X ops/s
```

**Key takeaways from benchmarking:**

- AES-GCM is negligibly slower than CBC despite also providing authentication — use GCM.
- ECC signatures are ~10x faster to generate than RSA-2048 at equivalent security.
- BLAKE2b consistently outperforms SHA-256 on modern hardware.
- KDFs are intentionally slow (that's the point) — tune parameters to your threat model.

---

## Testing

82 tests covering all modules, including:

- Encryption/decryption round-trips for every algorithm and mode
- Tamper detection (modified ciphertexts, messages, and signatures)
- Key validation and rejection of insecure parameters
- Serialization/deserialization of ciphertexts and envelopes
- Protocol-level tests: MitM detection, replay rejection, reordering detection
- Known test vectors (SHA-256 empty string, SHA-256 "hello")
- Edge cases: empty plaintext, max RSA payload size, padding boundaries

```bash
make test           # standard run
make test-cov       # with coverage report
```

---

## Roadmap

Planned additions — roughly ordered by impact:

- [ ] **ChaCha20-Poly1305** — faster than AES-GCM on hardware without AES-NI instructions. Already available through `pynacl`. Good for mobile and IoT use cases.
- [ ] **Argon2id KDF** — current best practice for password hashing. Memory-hard and resistant to GPU/ASIC attacks. Kept out of core deps to stay lightweight (`argon2-cffi` needed).
- [ ] **X25519 key exchange** — Curve25519-based ECDH. Simpler, faster, and more resistant to implementation errors than NIST curves. Used by WireGuard, Signal, and TLS 1.3.
- [ ] **Double Ratchet protocol** — continuous forward secrecy and post-compromise recovery. The foundation of Signal Protocol.
- [ ] **Certificate chain validation** — X.509 certificate parsing, chain building, and revocation checking (CRL/OCSP).
- [ ] **Secure key storage abstraction** — pluggable backends: OS keyring, HashiCorp Vault, AWS KMS, PKCS#11 hardware tokens.
- [ ] **Streaming encryption** — encrypt/decrypt large files in chunks without loading them entirely into memory.
- [ ] **Threshold signatures** — t-of-n signing schemes for distributed key management. Relevant for multi-party custody and governance.
- [ ] **Post-quantum readiness** — ML-KEM (Kyber) and ML-DSA (Dilithium) wrappers. NIST PQC standards were finalized in 2024. Hybrid key exchange (classical + PQ) is the recommended migration path.
- [ ] **Cryptographic agility layer** — algorithm identifiers embedded in ciphertext headers so decryption can auto-select the right algorithm and parameters.
- [ ] **CI/CD pipeline** — GitHub Actions for automated testing, linting, type checking, and dependency auditing on every push.
- [ ] **SAST integration** — Bandit or Semgrep rules for catching common crypto misuse patterns.

---

## Project Structure

```
CipherVault/
├── ciphervault/           # Main package
│   ├── core/              #   Primitives: AES, RSA, ECC, hashing, KDF, HMAC
│   ├── protocols/         #   Hybrid encryption, key exchange, secure channels
│   ├── utils/             #   Encoding helpers, CSPRNG wrappers
│   ├── cli.py             #   Command-line interface
│   └── benchmark.py       #   Performance benchmarking
├── examples/              # Runnable POC scripts
│   ├── file_encryption.py
│   ├── digital_signatures.py
│   ├── secure_messaging.py
│   ├── hybrid_encryption.py
│   └── api_token_signing.py
├── tests/                 # pytest suite (82 tests)
├── benchmarks/            # Benchmark runner
├── pyproject.toml         # Package config (PEP 621)
├── Makefile               # Build/test/lint shortcuts
├── requirements.txt       # Runtime dependencies
├── requirements-dev.txt   # Development dependencies
└── LICENSE                # MIT
```

---

## Disclaimer

This project is an educational and research toolkit. It is **not** intended for protecting production data or real-world communications without additional review, hardening, and operational security measures. The cryptographic primitives themselves (via `cryptography` and `pynacl`) are production-grade, but the composition, key management, and operational aspects of this toolkit have not been independently audited.

If you need production encryption: use established libraries directly, consult your organization's security team, and consider a third-party audit.

---

## License

MIT — see [LICENSE](LICENSE).
