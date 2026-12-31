# SPDX-License-Identifier: Apache-2.0
"""Comprehensive pytest suite for `syzygy-pq-sidecar`."""

from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from syzygy_pq_sidecar import (
    ML_DSA_87_PUBLIC_KEY_BYTES,
    ML_DSA_87_SIGNATURE_BYTES,
    ML_KEM_1024_CIPHERTEXT_BYTES,
    ML_KEM_1024_PUBLIC_KEY_BYTES,
    SAMPLE_PASS_POLICY,
    SAMPLE_VETO_POLICY,
    SidecarCryptoError,
    derive_hkdf_sha512,
    dual_hash_v2,
    export_ml_dsa_87_public_raw,
    export_ml_kem_1024_public_raw,
    generate_ml_dsa_87_keypair,
    generate_ml_kem_1024_keypair,
    load_ml_dsa_87_public_raw,
    load_ml_kem_1024_public_raw,
    open_sidecar_envelope,
    seal_sidecar_envelope,
    sign_ml_dsa_87,
    sign_sidecar_policy,
    verify_ml_dsa_87,
    verify_sidecar_policy,
)
from syzygy_pq_sidecar.cli import main as cli_main


class TestSyzygyPqSidecar(unittest.TestCase):
    def test_dual_hash_v2_lengths_and_avalanche(self) -> None:
        d1 = dual_hash_v2(b"syzygy-mesh-frame-001")
        d2 = dual_hash_v2(b"syzygy-mesh-frame-002")
        self.assertEqual(len(d1.sha512_hex), 128)
        self.assertEqual(len(d1.sha3_512_hex), 128)
        self.assertEqual(len(d1.combined_hex), 128)
        self.assertNotEqual(d1.combined_hex, d2.combined_hex)

    def test_hkdf_sha512_deterministic_and_bound(self) -> None:
        k1 = derive_hkdf_sha512(b"ikm-material", b"salt-1", b"info-a", 32)
        k2 = derive_hkdf_sha512(b"ikm-material", b"salt-1", b"info-a", 32)
        k3 = derive_hkdf_sha512(b"ikm-material", b"salt-1", b"info-b", 32)
        self.assertEqual(len(k1), 32)
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)

    def test_ml_kem_1024_roundtrip_and_implicit_rejection(self) -> None:
        priv, pub = generate_ml_kem_1024_keypair()
        raw = export_ml_kem_1024_public_raw(pub)
        self.assertEqual(len(raw), ML_KEM_1024_PUBLIC_KEY_BYTES)
        loaded_pub = load_ml_kem_1024_public_raw(raw)

        # PyCA returns (shared_key_32B, ciphertext_1568B)
        ss, ct = loaded_pub.encapsulate()
        self.assertEqual(len(ss), 32)
        self.assertEqual(len(ct), ML_KEM_1024_CIPHERTEXT_BYTES)
        self.assertEqual(priv.decapsulate(ct), ss)

        # IND-CCA2 FO implicit rejection on 1-bit flip
        bad_ct = bytearray(ct)
        bad_ct[0] ^= 0x01
        self.assertNotEqual(priv.decapsulate(bytes(bad_ct)), ss)

    def test_ml_dsa_87_raw_roundtrip_and_1bit_tamper_reject(self) -> None:
        priv, pub = generate_ml_dsa_87_keypair()
        raw = export_ml_dsa_87_public_raw(pub)
        self.assertEqual(len(raw), ML_DSA_87_PUBLIC_KEY_BYTES)
        loaded = load_ml_dsa_87_public_raw(raw)

        msg = b"CNSA-2.0-CATEGORY-5-SIDECAR"
        sig = sign_ml_dsa_87(priv, msg)
        self.assertEqual(len(sig), ML_DSA_87_SIGNATURE_BYTES)
        self.assertTrue(verify_ml_dsa_87(loaded, msg, sig))
        self.assertFalse(verify_ml_dsa_87(loaded, msg + b"!", sig))

        bad_sig = bytearray(sig)
        bad_sig[-1] ^= 0x80
        self.assertFalse(verify_ml_dsa_87(loaded, msg, bytes(bad_sig)))

    def test_envelope_seal_open_happy_path(self) -> None:
        kem_priv, kem_pub = generate_ml_kem_1024_keypair()
        dsa_priv, dsa_pub = generate_ml_dsa_87_keypair()
        payload = b"classified-free-commercial-pqc-telemetry-payload"
        aad = b"tenant=eu-nl-01"

        env = seal_sidecar_envelope(
            payload,
            recipient_kem_pub=kem_pub,
            sender_dsa_priv=dsa_priv,
            policy_id="cnsa2-prod-v1",
            aad=aad,
        )
        out = open_sidecar_envelope(
            env,
            recipient_kem_priv=kem_priv,
            expected_sender_dsa_pub=dsa_pub,
            expected_aad=aad,
            expected_policy_id="cnsa2-prod-v1",
        )
        self.assertEqual(out, payload)

    def test_envelope_rejects_attacker_key_substitution(self) -> None:
        kem_priv, kem_pub = generate_ml_kem_1024_keypair()
        _, trusted_sender_pub = generate_ml_dsa_87_keypair()
        attacker_priv, _ = generate_ml_dsa_87_keypair()

        forged = seal_sidecar_envelope(
            b"forged-payload",
            recipient_kem_pub=kem_pub,
            sender_dsa_priv=attacker_priv,
            policy_id="cnsa2-prod-v1",
        )
        with self.assertRaises(SidecarCryptoError):
            open_sidecar_envelope(
                forged,
                recipient_kem_priv=kem_priv,
                expected_sender_dsa_pub=trusted_sender_pub,
            )

    def test_envelope_rejects_ciphertext_aad_and_policy_tamper(self) -> None:
        kem_priv, kem_pub = generate_ml_kem_1024_keypair()
        dsa_priv, dsa_pub = generate_ml_dsa_87_keypair()
        env = seal_sidecar_envelope(
            b"secret-mesh-msg",
            recipient_kem_pub=kem_pub,
            sender_dsa_priv=dsa_priv,
            policy_id="policy-a",
            aad=b"aad-1",
        )
        with self.assertRaises(SidecarCryptoError):
            open_sidecar_envelope(
                env,
                recipient_kem_priv=kem_priv,
                expected_sender_dsa_pub=dsa_pub,
                expected_aad=b"aad-2",
            )
        with self.assertRaises(SidecarCryptoError):
            open_sidecar_envelope(
                env,
                recipient_kem_priv=kem_priv,
                expected_sender_dsa_pub=dsa_pub,
                expected_aad=b"aad-1",
                expected_policy_id="policy-b",
            )
        tampered = dict(env)
        ct = bytearray(base64.b64decode(tampered["aeadCiphertextB64"]))
        ct[0] ^= 0xFF
        tampered["aeadCiphertextB64"] = base64.b64encode(bytes(ct)).decode("ascii")
        with self.assertRaises(SidecarCryptoError):
            open_sidecar_envelope(
                tampered,
                recipient_kem_priv=kem_priv,
                expected_sender_dsa_pub=dsa_pub,
                expected_aad=b"aad-1",
            )

    def test_envelope_rejects_wrong_recipient_kem_key(self) -> None:
        _, kem_pub = generate_ml_kem_1024_keypair()
        wrong_kem_priv, _ = generate_ml_kem_1024_keypair()
        dsa_priv, dsa_pub = generate_ml_dsa_87_keypair()
        env = seal_sidecar_envelope(b"hello", recipient_kem_pub=kem_pub, sender_dsa_priv=dsa_priv)
        with self.assertRaises(SidecarCryptoError):
            open_sidecar_envelope(env, recipient_kem_priv=wrong_kem_priv, expected_sender_dsa_pub=dsa_pub)

    def test_policy_verifier_pass_and_veto_and_signed_attestation(self) -> None:
        dsa_priv, dsa_pub = generate_ml_dsa_87_keypair()
        _, other_pub = generate_ml_dsa_87_keypair()

        signed = sign_sidecar_policy(SAMPLE_PASS_POLICY, dsa_priv)
        ok = verify_sidecar_policy(signed, pinned_policy_pub=dsa_pub, now_iso="2026-12-31T00:00:00Z")
        self.assertTrue(ok.passed)
        self.assertEqual(ok.passed_count, 10)

        wrong_pin = verify_sidecar_policy(signed, pinned_policy_pub=other_pub, now_iso="2026-12-31T00:00:00Z")
        self.assertFalse(wrong_pin.passed)

        unsigned_with_pin = verify_sidecar_policy(SAMPLE_PASS_POLICY, pinned_policy_pub=dsa_pub, now_iso="2026-12-31T00:00:00Z")
        self.assertFalse(unsigned_with_pin.passed)

        veto = verify_sidecar_policy(SAMPLE_VETO_POLICY, now_iso="2026-12-31T00:00:00Z")
        self.assertFalse(veto.passed)
        self.assertEqual(veto.verdict, "SIDECAR_POLICY_VETO")
        self.assertLessEqual(veto.passed_count, 1)

    def test_cli_selftest_and_policy_check(self) -> None:
        self.assertEqual(cli_main(["selftest", "--json"]), 0)
        self.assertEqual(cli_main(["policy-check", "--sample-pass", "--json"]), 0)
        self.assertEqual(cli_main(["policy-check", "--sample-veto", "--json"]), 1)
        with TemporaryDirectory() as tmp:
            fp = Path(tmp) / "pol.json"
            fp.write_text(json.dumps(SAMPLE_PASS_POLICY), encoding="utf-8")
            self.assertEqual(cli_main(["policy-check", str(fp)]), 0)


if __name__ == "__main__":
    unittest.main()
