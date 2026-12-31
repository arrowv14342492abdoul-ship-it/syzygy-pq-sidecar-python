# SPDX-License-Identifier: Apache-2.0
"""CLI entrypoint for `syzygy-pq-sidecar`."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import Sequence

from .crypto import (
    ML_DSA_87_PUBLIC_KEY_BYTES,
    ML_DSA_87_SIGNATURE_BYTES,
    ML_KEM_1024_CIPHERTEXT_BYTES,
    ML_KEM_1024_PUBLIC_KEY_BYTES,
    SidecarCryptoError,
    export_ml_dsa_87_public_raw,
    export_ml_kem_1024_public_raw,
    generate_ml_dsa_87_keypair,
    generate_ml_kem_1024_keypair,
    open_sidecar_envelope,
    seal_sidecar_envelope,
)
from .policy import (
    SAMPLE_PASS_POLICY,
    SAMPLE_VETO_POLICY,
    sign_sidecar_policy,
    verify_sidecar_policy,
)


def run_selftest() -> dict[str, object]:
    """Execute end-to-end FIPS 203 + FIPS 204 + HKDF-SHA-512 + 1-bit tamper rejection self-test."""
    kem_priv, kem_pub = generate_ml_kem_1024_keypair()
    dsa_priv, dsa_pub = generate_ml_dsa_87_keypair()
    _, rogue_pub = generate_ml_dsa_87_keypair()

    msg = b"SYZYGY-PQ-SIDECAR-PYTHON-SELFTEST-2026"
    aad = b"mesh-route:eu-central-to-nl"
    env = seal_sidecar_envelope(
        msg,
        recipient_kem_pub=kem_pub,
        sender_dsa_priv=dsa_priv,
        policy_id="cnsa2-cat5-selftest",
        aad=aad,
    )
    opened = open_sidecar_envelope(
        env,
        recipient_kem_priv=kem_priv,
        expected_sender_dsa_pub=dsa_pub,
        expected_aad=aad,
        expected_policy_id="cnsa2-cat5-selftest",
    )
    roundtrip_ok = opened == msg

    # Negative check 1: 1-bit signature flip MUST fail closed
    tampered = dict(env)
    sig_raw = bytearray(base64.b64decode(tampered["mlDsa87SignatureB64"]))
    sig_raw[0] ^= 0x01
    tampered["mlDsa87SignatureB64"] = base64.b64encode(bytes(sig_raw)).decode("ascii")
    sig_tamper_rejected = False
    try:
        open_sidecar_envelope(tampered, recipient_kem_priv=kem_priv, expected_sender_dsa_pub=dsa_pub, expected_aad=aad)
    except SidecarCryptoError:
        sig_tamper_rejected = True

    # Negative check 2: wrong pinned sender key MUST fail closed
    rogue_rejected = False
    try:
        open_sidecar_envelope(env, recipient_kem_priv=kem_priv, expected_sender_dsa_pub=rogue_pub, expected_aad=aad)
    except SidecarCryptoError:
        rogue_rejected = True

    # Policy signed check
    signed_pass = sign_sidecar_policy(SAMPLE_PASS_POLICY, dsa_priv)
    pol_pass = verify_sidecar_policy(signed_pass, pinned_policy_pub=dsa_pub, now_iso="2026-12-31T00:00:00Z")
    pol_veto = verify_sidecar_policy(SAMPLE_VETO_POLICY, now_iso="2026-12-31T00:00:00Z")

    passed = (
        roundtrip_ok
        and sig_tamper_rejected
        and rogue_rejected
        and pol_pass.passed
        and not pol_veto.passed
    )
    return {
        "passed": passed,
        "mlKem1024PublicKeyBytes": len(export_ml_kem_1024_public_raw(kem_pub)),
        "mlKem1024CiphertextBytes": ML_KEM_1024_CIPHERTEXT_BYTES,
        "mlDsa87PublicKeyBytes": len(export_ml_dsa_87_public_raw(dsa_pub)),
        "mlDsa87SignatureBytes": ML_DSA_87_SIGNATURE_BYTES,
        "roundtripOk": roundtrip_ok,
        "sigTamperRejected": sig_tamper_rejected,
        "rogueKeyRejected": rogue_rejected,
        "signedPolicyPassed": pol_pass.passed,
        "legacyPolicyVetoed": not pol_veto.passed,
        "expectedKemPkBytes": ML_KEM_1024_PUBLIC_KEY_BYTES,
        "expectedDsaPkBytes": ML_DSA_87_PUBLIC_KEY_BYTES,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="syzygy-pq-sidecar",
        description="SYZYGY Post-Quantum Sidecar (FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_self = sub.add_parser("selftest", help="Run live ML-KEM-1024 + ML-DSA-87 + policy self-test")
    p_self.add_argument("--json", action="store_true", help="Emit JSON output")

    p_pol = sub.add_parser("policy-check", help="Verify a sidecar JSON policy against SIDECAR-01..10")
    p_pol.add_argument("file", nargs="?", help="Path to policy JSON file")
    p_pol.add_argument("--sample-pass", action="store_true", help="Evaluate built-in CNSA 2.0 passing policy")
    p_pol.add_argument("--sample-veto", action="store_true", help="Evaluate built-in legacy failing policy")
    p_pol.add_argument("--json", action="store_true", help="Emit JSON output")

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "selftest":
        report = run_selftest()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"[syzygy-pq-sidecar] selftest: {'PASS' if report['passed'] else 'FAIL'}")
        return 0 if report["passed"] else 1

    if args.command == "policy-check":
        if args.sample_pass:
            policy_obj = SAMPLE_PASS_POLICY
        elif args.sample_veto:
            policy_obj = SAMPLE_VETO_POLICY
        elif args.file:
            policy_obj = json.loads(Path(args.file).read_text(encoding="utf-8"))
        else:
            print("Provide a policy file or --sample-pass / --sample-veto", file=sys.stderr)
            return 2

        res = verify_sidecar_policy(policy_obj)
        if args.json:
            print(json.dumps(res.to_dict(), indent=2))
        else:
            print(f"[syzygy-pq-sidecar] {res.verdict} ({res.passed_count}/{res.total_count} rules)")
        return 0 if res.passed else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
