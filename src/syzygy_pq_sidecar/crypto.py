# SPDX-License-Identifier: Apache-2.0
"""FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 + SHA-512||SHA3-512 + HKDF-SHA-512 sidecar envelopes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DUAL_HASH_DOMAIN = b"SYZYGY-DUAL-HASH-V2\x00"
ENVELOPE_SCHEMA_VERSION = "syzygy-pq-sidecar-envelope/v1"
ML_KEM_1024_PUBLIC_KEY_BYTES = 1568
ML_KEM_1024_CIPHERTEXT_BYTES = 1568
ML_KEM_1024_SHARED_SECRET_BYTES = 32
ML_DSA_87_PUBLIC_KEY_BYTES = 2592
ML_DSA_87_SIGNATURE_BYTES = 4627


class SidecarCryptoError(ValueError):
    """Fail-closed cryptographic error raised on tamper, invalid key, or malformed envelope."""


@dataclass(frozen=True, slots=True)
class DualHashDigest:
    """Length-extension-safe SHA-512 || SHA3-512 dual-family cryptographic digest."""

    sha512_hex: str
    sha3_512_hex: str
    combined_hex: str


def _zeroize_bytearray(buf: bytearray) -> None:
    """Overwrite mutable secret buffer bytes with zeros."""
    for i in range(len(buf)):
        buf[i] = 0


def dual_hash_v2(data: bytes) -> DualHashDigest:
    """Compute length-extension-safe SHA-512 || SHA3-512 dual-family digest."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SidecarCryptoError("dual_hash_v2 requires bytes-like input")
    raw = bytes(data)
    h_sha512 = hashlib.sha512(raw).digest()
    h_sha3 = hashlib.sha3_512(raw).digest()
    # Final sponge over domain + both 64-byte digests avoids Merkle-Damgard length extension
    h_combined = hashlib.sha3_512(DUAL_HASH_DOMAIN + h_sha512 + h_sha3).digest()
    return DualHashDigest(
        sha512_hex=h_sha512.hex(),
        sha3_512_hex=h_sha3.hex(),
        combined_hex=h_combined.hex(),
    )


def derive_hkdf_sha512(
    ikm: bytes,
    salt: bytes,
    info: bytes,
    length: int = 32,
) -> bytes:
    """Derive key material using RFC 5869 HKDF-SHA-512."""
    if length < 16 or length > 255 * 64:
        raise SidecarCryptoError(f"Invalid HKDF-SHA-512 output length: {length}")
    hkdf = HKDF(
        algorithm=hashes.SHA512(),
        length=length,
        salt=salt,
        info=info,
    )
    return hkdf.derive(ikm)


def generate_ml_kem_1024_keypair() -> tuple[MLKEM1024PrivateKey, MLKEM1024PublicKey]:
    """Generate a fresh NIST FIPS 203 ML-KEM-1024 (Category 5) keypair."""
    priv = MLKEM1024PrivateKey.generate()
    return priv, priv.public_key()


def generate_ml_dsa_87_keypair() -> tuple[MLDSA87PrivateKey, MLDSA87PublicKey]:
    """Generate a fresh NIST FIPS 204 ML-DSA-87 (Category 5) keypair."""
    priv = MLDSA87PrivateKey.generate()
    return priv, priv.public_key()


def export_ml_kem_1024_public_raw(pub: MLKEM1024PublicKey) -> bytes:
    """Serialize ML-KEM-1024 public key as exact 1,568 raw bytes."""
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if len(raw) != ML_KEM_1024_PUBLIC_KEY_BYTES:
        raise SidecarCryptoError(f"Unexpected ML-KEM-1024 public key size: {len(raw)}")
    return raw


def load_ml_kem_1024_public_raw(raw: bytes) -> MLKEM1024PublicKey:
    """Load an ML-KEM-1024 public key from exact 1,568 raw bytes."""
    if len(raw) != ML_KEM_1024_PUBLIC_KEY_BYTES:
        raise SidecarCryptoError(
            f"ML-KEM-1024 raw public key must be {ML_KEM_1024_PUBLIC_KEY_BYTES} bytes, got {len(raw)}"
        )
    return MLKEM1024PublicKey.from_public_bytes(raw)


def export_ml_dsa_87_public_raw(pub: MLDSA87PublicKey) -> bytes:
    """Serialize ML-DSA-87 public key as exact 2,592 raw bytes."""
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if len(raw) != ML_DSA_87_PUBLIC_KEY_BYTES:
        raise SidecarCryptoError(f"Unexpected ML-DSA-87 public key size: {len(raw)}")
    return raw


def load_ml_dsa_87_public_raw(raw: bytes) -> MLDSA87PublicKey:
    """Load an ML-DSA-87 public key from exact 2,592 raw bytes."""
    if len(raw) != ML_DSA_87_PUBLIC_KEY_BYTES:
        raise SidecarCryptoError(
            f"ML-DSA-87 raw public key must be {ML_DSA_87_PUBLIC_KEY_BYTES} bytes, got {len(raw)}"
        )
    return MLDSA87PublicKey.from_public_bytes(raw)


def sign_ml_dsa_87(private_key: MLDSA87PrivateKey, message: bytes) -> bytes:
    """Sign message with NIST FIPS 204 ML-DSA-87 (exact 4,627-byte signature)."""
    sig = private_key.sign(message)
    if len(sig) != ML_DSA_87_SIGNATURE_BYTES:
        raise SidecarCryptoError(f"Unexpected ML-DSA-87 signature size: {len(sig)}")
    return sig


def verify_ml_dsa_87(public_key: MLDSA87PublicKey, message: bytes, signature: bytes) -> bool:
    """Verify a FIPS 204 ML-DSA-87 signature; returns False on any mismatch or bad length."""
    if len(signature) != ML_DSA_87_SIGNATURE_BYTES:
        return False
    try:
        public_key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _canonical_envelope_transcript(
    *,
    schema: str,
    policy_id: str,
    issued_at_iso: str,
    kem_ct_b64: str,
    salt_b64: str,
    nonce_b64: str,
    aead_ct_b64: str,
    aad_digest_hex: str,
) -> bytes:
    obj = {
        "schema": schema,
        "kem": "FIPS-203-ML-KEM-1024",
        "sig": "FIPS-204-ML-DSA-87",
        "kdf": "RFC-5869-HKDF-SHA-512",
        "aead": "AES-256-GCM",
        "policyId": policy_id,
        "issuedAtIso": issued_at_iso,
        "kemCiphertextB64": kem_ct_b64,
        "hkdfSaltB64": salt_b64,
        "aeadNonceB64": nonce_b64,
        "aeadCiphertextB64": aead_ct_b64,
        "aadDualDigestHex": aad_digest_hex,
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def seal_sidecar_envelope(
    plaintext: bytes,
    *,
    recipient_kem_pub: MLKEM1024PublicKey,
    sender_dsa_priv: MLDSA87PrivateKey,
    policy_id: str = "cnsa2-cat5-mesh-v1",
    aad: bytes = b"",
) -> dict[str, Any]:
    """Seal plaintext using ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM + ML-DSA-87."""
    if not policy_id or len(policy_id) > 128:
        raise SidecarCryptoError("policy_id must be a non-empty string <= 128 chars")

    # CRITICAL PyCA API order: encapsulate() returns (shared_key_32B, ciphertext_1568B)
    shared_key, kem_ciphertext = recipient_kem_pub.encapsulate()
    if len(shared_key) != ML_KEM_1024_SHARED_SECRET_BYTES or len(kem_ciphertext) != ML_KEM_1024_CIPHERTEXT_BYTES:
        raise SidecarCryptoError("ML-KEM-1024 encapsulation produced non-standard artifact lengths")

    salt = os.urandom(32)
    nonce = os.urandom(12)
    issued_at_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    aad_digest = dual_hash_v2(aad)

    ss_buf = bytearray(shared_key)
    key_buf = bytearray()
    try:
        info = f"{ENVELOPE_SCHEMA_VERSION}|{policy_id}|{aad_digest.combined_hex}".encode("utf-8")
        # Bind KEM ciphertext into HKDF salt via SHA-512||SHA3-512 combiner (NIST SP 800-227)
        bound_salt = bytes.fromhex(dual_hash_v2(salt + kem_ciphertext).combined_hex)
        aead_key = derive_hkdf_sha512(bytes(ss_buf), bound_salt, info, length=32)
        key_buf = bytearray(aead_key)
        aead_aad = f"{ENVELOPE_SCHEMA_VERSION}|{policy_id}".encode("utf-8") + aad
        aead_ct = AESGCM(bytes(key_buf)).encrypt(nonce, plaintext, aead_aad)
    finally:
        _zeroize_bytearray(ss_buf)
        _zeroize_bytearray(key_buf)

    kem_ct_b64 = base64.b64encode(kem_ciphertext).decode("ascii")
    salt_b64 = base64.b64encode(salt).decode("ascii")
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    aead_ct_b64 = base64.b64encode(aead_ct).decode("ascii")

    transcript = _canonical_envelope_transcript(
        schema=ENVELOPE_SCHEMA_VERSION,
        policy_id=policy_id,
        issued_at_iso=issued_at_iso,
        kem_ct_b64=kem_ct_b64,
        salt_b64=salt_b64,
        nonce_b64=nonce_b64,
        aead_ct_b64=aead_ct_b64,
        aad_digest_hex=aad_digest.combined_hex,
    )
    transcript_digest = dual_hash_v2(transcript)
    sig = sign_ml_dsa_87(sender_dsa_priv, transcript)
    sender_pub_raw = export_ml_dsa_87_public_raw(sender_dsa_priv.public_key())

    return {
        "schema": ENVELOPE_SCHEMA_VERSION,
        "kem": "FIPS-203-ML-KEM-1024",
        "sig": "FIPS-204-ML-DSA-87",
        "kdf": "RFC-5869-HKDF-SHA-512",
        "aead": "AES-256-GCM",
        "policyId": policy_id,
        "issuedAtIso": issued_at_iso,
        "kemCiphertextB64": kem_ct_b64,
        "hkdfSaltB64": salt_b64,
        "aeadNonceB64": nonce_b64,
        "aeadCiphertextB64": aead_ct_b64,
        "aadDualDigestHex": aad_digest.combined_hex,
        "transcriptDualDigest": {
            "sha512Hex": transcript_digest.sha512_hex,
            "sha3_512Hex": transcript_digest.sha3_512_hex,
            "combinedHex": transcript_digest.combined_hex,
        },
        "senderPublicKeyFingerprintSha3": hashlib.sha3_256(sender_pub_raw).hexdigest(),
        "mlDsa87SignatureB64": base64.b64encode(sig).decode("ascii"),
    }


def open_sidecar_envelope(
    envelope: dict[str, Any],
    *,
    recipient_kem_priv: MLKEM1024PrivateKey,
    expected_sender_dsa_pub: MLDSA87PublicKey,
    expected_aad: bytes = b"",
    expected_policy_id: str | None = None,
) -> bytes:
    """
    Fail-closed envelope verification & decryption:
      1. Requires caller-pinned `expected_sender_dsa_pub` (rejects attacker key substitution).
      2. Verifies ML-DSA-87 signature and SHA-512||SHA3-512 transcript digest BEFORE decapsulation.
      3. Decapsulates ML-KEM-1024, derives HKDF-SHA-512 key, and verifies AES-256-GCM tag.
    """
    if not isinstance(envelope, dict):
        raise SidecarCryptoError("Envelope must be a JSON object")
    if envelope.get("schema") != ENVELOPE_SCHEMA_VERSION:
        raise SidecarCryptoError(f"Unsupported envelope schema: {envelope.get('schema')!r}")

    policy_id = str(envelope.get("policyId") or "")
    if expected_policy_id is not None and policy_id != expected_policy_id:
        raise SidecarCryptoError(f"Policy ID mismatch: expected {expected_policy_id!r}, got {policy_id!r}")

    expected_aad_digest = dual_hash_v2(expected_aad).combined_hex
    if not hmac.compare_digest(str(envelope.get("aadDualDigestHex") or ""), expected_aad_digest):
        raise SidecarCryptoError("AAD dual-hash mismatch")

    try:
        kem_ct_b64 = str(envelope["kemCiphertextB64"])
        salt_b64 = str(envelope["hkdfSaltB64"])
        nonce_b64 = str(envelope["aeadNonceB64"])
        aead_ct_b64 = str(envelope["aeadCiphertextB64"])
        issued_at_iso = str(envelope["issuedAtIso"])
        sig_bytes = base64.b64decode(str(envelope["mlDsa87SignatureB64"]), validate=True)
    except (KeyError, ValueError) as exc:
        raise SidecarCryptoError(f"Malformed sidecar envelope fields: {exc}") from exc

    transcript = _canonical_envelope_transcript(
        schema=ENVELOPE_SCHEMA_VERSION,
        policy_id=policy_id,
        issued_at_iso=issued_at_iso,
        kem_ct_b64=kem_ct_b64,
        salt_b64=salt_b64,
        nonce_b64=nonce_b64,
        aead_ct_b64=aead_ct_b64,
        aad_digest_hex=expected_aad_digest,
    )

    # Verify ML-DSA-87 signature BEFORE touching recipient KEM private key
    if not verify_ml_dsa_87(expected_sender_dsa_pub, transcript, sig_bytes):
        raise SidecarCryptoError("ML-DSA-87 transcript signature verification FAILED (tampered or wrong sender key)")

    digest_obj = envelope.get("transcriptDualDigest")
    if not isinstance(digest_obj, dict):
        raise SidecarCryptoError("Missing transcriptDualDigest block")
    recomputed = dual_hash_v2(transcript)
    if not hmac.compare_digest(str(digest_obj.get("combinedHex") or ""), recomputed.combined_hex):
        raise SidecarCryptoError("Transcript SHA-512||SHA3-512 digest mismatch")

    kem_ciphertext = base64.b64decode(kem_ct_b64, validate=True)
    salt = base64.b64decode(salt_b64, validate=True)
    nonce = base64.b64decode(nonce_b64, validate=True)
    aead_ct = base64.b64decode(aead_ct_b64, validate=True)

    if len(kem_ciphertext) != ML_KEM_1024_CIPHERTEXT_BYTES:
        raise SidecarCryptoError(f"Invalid ML-KEM-1024 ciphertext length: {len(kem_ciphertext)}")
    if len(nonce) != 12:
        raise SidecarCryptoError(f"Invalid AES-256-GCM nonce length: {len(nonce)}")

    shared_key = recipient_kem_priv.decapsulate(kem_ciphertext)
    ss_buf = bytearray(shared_key)
    key_buf = bytearray()
    try:
        info = f"{ENVELOPE_SCHEMA_VERSION}|{policy_id}|{expected_aad_digest}".encode("utf-8")
        bound_salt = bytes.fromhex(dual_hash_v2(salt + kem_ciphertext).combined_hex)
        aead_key = derive_hkdf_sha512(bytes(ss_buf), bound_salt, info, length=32)
        key_buf = bytearray(aead_key)
        aead_aad = f"{ENVELOPE_SCHEMA_VERSION}|{policy_id}".encode("utf-8") + expected_aad
        return AESGCM(bytes(key_buf)).decrypt(nonce, aead_ct, aead_aad)
    except InvalidTag as exc:
        raise SidecarCryptoError("AES-256-GCM authentication tag failed (ciphertext or KEM key mismatch)") from exc
    finally:
        _zeroize_bytearray(ss_buf)
        _zeroize_bytearray(key_buf)
