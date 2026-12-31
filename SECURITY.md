# Security Policy — `syzygy-pq-sidecar` (Python SDK)

## Coordinated Vulnerability Disclosure (RFC 9116)
- **Security Contact:** `security@syzygy-pqc.eu`
- **Canonical Security Policy:** `https://syzygy-pqc.eu/.well-known/security.txt`
- **Maintainer:** Standalone EU entity **Syzygy Holdings B.V.** (Netherlands)

## Supported Versions
| Version | Supported | Python Floor | Cryptographic Backend |
|---|---|---|---|
| `1.0.x` | Yes | `>= 3.12` | `cryptography >= 49.0.0` (OpenSSL 3.5+ / 4.x wheels) |

## Cryptographic Security Boundary & Honesty Disclosure
1. **Fail-Closed Verification:** `open_sidecar_envelope()` requires an explicit caller-pinned `MLDSA87PublicKey` and verifies the `ML-DSA-87` signature and `SHA-512 || SHA3-512` dual-family transcript digest **before** invoking `ML-KEM-1024` decapsulation or `AES-256-GCM` decryption.
2. **CMVP Validation Notice:** Standard PyPI wheels of `syzygy-pq-sidecar` and `cryptography` are **not** independently NIST CMVP FIPS 140-3 validated modules. Regulated NSS deployments must run against a validated OpenSSL FIPS provider or FIPS 140-3 Level 3/4 HSM.
3. **Zero Plaintext Secrets in Logs:** Ephemeral shared-secret buffers are explicitly overwritten via `bytearray` zeroization after key derivation; however, standard CPython `bytes` objects remain subject to CPython heap/GC semantics.
