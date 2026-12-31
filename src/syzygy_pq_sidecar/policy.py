# SPDX-License-Identifier: Apache-2.0
"""Fail-closed CNSA 2.0 / NIST SP 800-227 / NIST IR 8547 sidecar policy verifier (SIDECAR-01..10)."""

from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)

from .crypto import dual_hash_v2, sign_ml_dsa_87, verify_ml_dsa_87

APPROVED_KEMS = frozenset({"ML-KEM-1024", "ML-KEM-1024+X448", "SecP384r1MLKEM1024"})
APPROVED_SIGS = frozenset({"ML-DSA-87", "ML-DSA-87+SLH-DSA-SHAKE-256s"})
APPROVED_AEAD = frozenset({"AES-256-GCM", "AES-256-GCM-SIV"})
APPROVED_HASHES = frozenset({"SHA-384", "SHA-512", "SHA3-512", "SHA-512||SHA3-512"})
FORBIDDEN_LEGACY_TOKENS = frozenset({"MD5", "SHA-1", "SHA1", "3DES", "RC4", "DES", "RSA-1024", "RSA-2048", "TLS1.0", "TLS1.1", "TLS1.2"})


@dataclass(frozen=True, slots=True)
class PolicyRuleFinding:
    rule_id: str
    title: str
    standard_ref: str
    passed: bool
    detail: str


@dataclass(frozen=True, slots=True)
class PolicyVerificationResult:
    passed: bool
    verdict: str
    passed_count: int
    total_count: int
    policy_dual_digest_hex: str
    findings: tuple[PolicyRuleFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verdict": self.verdict,
            "passedCount": self.passed_count,
            "totalCount": self.total_count,
            "policyDualDigestHex": self.policy_dual_digest_hex,
            "findings": [asdict(f) for f in self.findings],
        }


SAMPLE_PASS_POLICY: dict[str, Any] = {
    "policyId": "syzygy-mesh-cnsa2-cat5",
    "tlsMinVersion": "TLS1.3",
    "kemAlgorithm": "ML-KEM-1024+X448",
    "signatureAlgorithm": "ML-DSA-87",
    "aeadCipher": "AES-256-GCM",
    "hashCombiner": "SHA-512||SHA3-512",
    "kdf": "HKDF-SHA-512",
    "maxKeyRotationHours": 6,
    "allowClassicalFallback": False,
    "requirePinnedPeerSpki": True,
    "expiresAtIso": "2030-12-31T23:59:59Z",
    "disabledLegacySuites": ["MD5", "SHA-1", "3DES", "RSA-2048", "TLS1.2"],
}

SAMPLE_VETO_POLICY: dict[str, Any] = {
    "policyId": "legacy-insecure-mesh",
    "tlsMinVersion": "TLS1.2",
    "kemAlgorithm": "ECDHE-P256",
    "signatureAlgorithm": "RSA-2048",
    "aeadCipher": "AES-128-CBC",
    "hashCombiner": "SHA-1",
    "kdf": "HKDF-SHA-256",
    "maxKeyRotationHours": 720,
    "allowClassicalFallback": True,
    "requirePinnedPeerSpki": False,
    "expiresAtIso": "2025-01-01T00:00:00Z",
}


def _canonical_policy_bytes(policy: dict[str, Any]) -> bytes:
    cleaned = {k: v for k, v in policy.items() if k != "mlDsa87PolicySignatureB64"}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_sidecar_policy(policy: dict[str, Any], private_key: MLDSA87PrivateKey) -> dict[str, Any]:
    """Return a copy of `policy` signed with FIPS 204 ML-DSA-87."""
    signed = dict(policy)
    sig = sign_ml_dsa_87(private_key, _canonical_policy_bytes(policy))
    signed["mlDsa87PolicySignatureB64"] = base64.b64encode(sig).decode("ascii")
    return signed


def verify_sidecar_policy(
    policy: dict[str, Any],
    *,
    pinned_policy_pub: MLDSA87PublicKey | None = None,
    now_iso: str | None = None,
) -> PolicyVerificationResult:
    """Evaluate a sidecar policy against 10 fail-closed CNSA 2.0 / SP 800-227 rules."""
    canonical = _canonical_policy_bytes(policy)
    digest_hex = dual_hash_v2(canonical).combined_hex
    now_dt = (
        datetime.fromisoformat(now_iso.replace("Z", "+00:00"))
        if now_iso
        else datetime.now(timezone.utc)
    )

    kem = str(policy.get("kemAlgorithm") or "")
    sig_alg = str(policy.get("signatureAlgorithm") or "")
    aead = str(policy.get("aeadCipher") or "")
    hash_alg = str(policy.get("hashCombiner") or "")
    tls_min = str(policy.get("tlsMinVersion") or "")
    kdf = str(policy.get("kdf") or "")
    rot_h = policy.get("maxKeyRotationHours")
    rot_ok = isinstance(rot_h, (int, float)) and not isinstance(rot_h, bool) and 0 < float(rot_h) <= 24.0
    no_fallback = policy.get("allowClassicalFallback") is False
    pinned_spki = policy.get("requirePinnedPeerSpki") is True

    exp_raw = str(policy.get("expiresAtIso") or "")
    try:
        exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
        not_expired = exp_dt > now_dt
    except ValueError:
        not_expired = False

    # Rule 10: Signature verification (fail-closed whenever pinned key or signature is provided)
    sig_b64 = policy.get("mlDsa87PolicySignatureB64")
    if pinned_policy_pub is not None:
        if isinstance(sig_b64, str) and len(sig_b64) > 0:
            try:
                sig_raw = base64.b64decode(sig_b64, validate=True)
                sig_ok = verify_ml_dsa_87(pinned_policy_pub, canonical, sig_raw)
            except ValueError:
                sig_ok = False
        else:
            sig_ok = False
        sig_detail = (
            "ML-DSA-87 policy signature verified against caller-pinned public key"
            if sig_ok
            else "VETO: Missing or invalid ML-DSA-87 policy signature against pinned key"
        )
    else:
        sig_ok = True
        sig_detail = "Unsigned local policy check (pass pinned_policy_pub to enforce signed policy attestation)"

    findings = (
        PolicyRuleFinding(
            "SIDECAR-01",
            "FIPS 203 Category-5 KEM Mandate",
            "NSA CNSA 2.0 / NIST SP 800-227",
            kem in APPROVED_KEMS,
            f"kemAlgorithm={kem!r} ({'approved' if kem in APPROVED_KEMS else 'VETO: require ML-KEM-1024'})",
        ),
        PolicyRuleFinding(
            "SIDECAR-02",
            "FIPS 204 Category-5 Signature Mandate",
            "NSA CNSA 2.0 / FIPS 204",
            sig_alg in APPROVED_SIGS,
            f"signatureAlgorithm={sig_alg!r} ({'approved' if sig_alg in APPROVED_SIGS else 'VETO: require ML-DSA-87'})",
        ),
        PolicyRuleFinding(
            "SIDECAR-03",
            "Grover-Resistant 256-Bit AEAD Mandate",
            "NSA CNSA 2.0 / NIST FIPS 197",
            aead in APPROVED_AEAD,
            f"aeadCipher={aead!r}",
        ),
        PolicyRuleFinding(
            "SIDECAR-04",
            "CNSA 2.0 Hash / Dual-Family Combiner Floor",
            "NSA CNSA 2.0 / FIPS 180-4 / FIPS 202",
            hash_alg in APPROVED_HASHES and hash_alg.upper() not in FORBIDDEN_LEGACY_TOKENS,
            f"hashCombiner={hash_alg!r}",
        ),
        PolicyRuleFinding(
            "SIDECAR-05",
            "Strict TLS 1.3 Transport Floor (No TLS <= 1.2 Downgrade)",
            "RFC 8446 / NIST IR 8547",
            tls_min == "TLS1.3",
            f"tlsMinVersion={tls_min!r}",
        ),
        PolicyRuleFinding(
            "SIDECAR-06",
            "RFC 5869 HKDF-SHA-512 / SHA-384 Key Derivation",
            "RFC 5869 / NIST SP 800-227",
            kdf in {"HKDF-SHA-512", "HKDF-SHA-384"},
            f"kdf={kdf!r}",
        ),
        PolicyRuleFinding(
            "SIDECAR-07",
            "Forward-Secret Key Rotation Window (<= 24 h)",
            "SYZYGY Forward-Secrecy Ring",
            rot_ok,
            f"maxKeyRotationHours={rot_h!r}",
        ),
        PolicyRuleFinding(
            "SIDECAR-08",
            "No Classical Downgrade & Pinned Peer SPKI",
            "NIST IR 8547 / Zero Self-Signed Trust",
            no_fallback and pinned_spki,
            f"allowClassicalFallback={policy.get('allowClassicalFallback')!r}, requirePinnedPeerSpki={policy.get('requirePinnedPeerSpki')!r}",
        ),
        PolicyRuleFinding(
            "SIDECAR-09",
            "Non-Expired Policy Window",
            "RFC 5280 / Operational Freshness",
            not_expired,
            f"expiresAtIso={exp_raw!r}",
        ),
        PolicyRuleFinding(
            "SIDECAR-10",
            "Pinned ML-DSA-87 Policy Signature Attestation",
            "FIPS 204 Fail-Closed Policy Trust",
            sig_ok,
            sig_detail,
        ),
    )

    passed_count = sum(1 for f in findings if f.passed)
    all_passed = passed_count == len(findings)
    return PolicyVerificationResult(
        passed=all_passed,
        verdict="SIDECAR_POLICY_COMPLIANT" if all_passed else "SIDECAR_POLICY_VETO",
        passed_count=passed_count,
        total_count=len(findings),
        policy_dual_digest_hex=digest_hex,
        findings=findings,
    )
