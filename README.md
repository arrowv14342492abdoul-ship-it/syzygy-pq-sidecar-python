# `syzygy-pq-sidecar` (Python SDK · Apache-2.0)

Production **Post-Quantum Sidecar Envelope & CNSA 2.0 Policy Verifier** for Python `>= 3.12`:
- **NIST FIPS 203 `ML-KEM-1024`** key encapsulation (`1,568 B` ciphertext, `32 B` shared secret)
- **NIST FIPS 204 `ML-DSA-87`** transcript signatures (`2,592 B` raw public key, `4,627 B` signature)
- **Length-Extension-Safe Dual-Family Hash Combiner** (`SHA-512 || SHA3-512`)
- **RFC 5869 `HKDF-SHA-512` + `AES-256-GCM`** authenticated sidecar envelope sealing & fail-closed pinned-key verification
- **10 Fail-Closed Sidecar Policy Rules (`SIDECAR-01..10`)** enforcing NSA CNSA 2.0, NIST SP 800-227, and NIST IR 8547

> **Regulatory Honesty Notice:** Pure-Python / PyCA `cryptography` wheel distributions are **not** independently NIST CMVP FIPS 140-3 validated modules. For National Security Systems (NSS) or regulated FIPS 140-3 Level 3/4 deployments, pair with a CMVP-validated OpenSSL FIPS provider or hardware HSM.

## Installation (1 Audited Dependency: `cryptography >= 49.0.0`)

```bash
pip install syzygy-pq-sidecar
```

## Quickstart (Python API)

```python
from syzygy_pq_sidecar import (
    generate_ml_dsa_87_keypair,
    generate_ml_kem_1024_keypair,
    open_sidecar_envelope,
    seal_sidecar_envelope,
    verify_sidecar_policy,
)

recipient_kem_priv, recipient_kem_pub = generate_ml_kem_1024_keypair()
sender_dsa_priv, sender_dsa_pub = generate_ml_dsa_87_keypair()

envelope = seal_sidecar_envelope(
    b"mesh-payload-cnsa2",
    recipient_kem_pub=recipient_kem_pub,
    sender_dsa_priv=sender_dsa_priv,
    policy_id="cnsa2-cat5-mesh-v1",
)

plaintext = open_sidecar_envelope(
    envelope,
    recipient_kem_priv=recipient_kem_priv,
    expected_sender_dsa_pub=sender_dsa_pub,
)
assert plaintext == b"mesh-payload-cnsa2"
```

## CLI Usage

```bash
syzygy-pq-sidecar selftest --json
syzygy-pq-sidecar policy-check --sample-pass --json
```

## Governance & Commercial Upgrades
- **EU / Global Entity:** Syzygy Holdings B.V. (Netherlands · EU ITAR-Free)
- **Independent Standalone US Entity:** Syzygy Defense, Inc. (Delaware, USA · Zero FOCI)
- **Live Public Proof & Mesh Workbench:** `https://syzygy-pqc.eu/?mesh=pq`
