# -*- coding: utf-8 -*-
"""ML-DSA-87 (docs/ML_DSA_SPECIFICATION.md) against the shared vectors vendored from the monorepo
master into tests/fixtures/mldsa-vectors.json (scripts/sync-cross-sdk-fixtures.sh); a missing or
unparsable file fails the test.

Deterministic signatures (including the context cases) must equal the vectors byte for byte through
``mldsa.sign_deterministic`` (libkcore, else the Node helper); the fixed-randomness cases go
through libkcore when it exports ML-DSA and through the Node helper otherwise.
"""
import base64
import json
import unittest
from pathlib import Path

from knishioclient.libraries import kcore, mldsa
from knishioclient.libraries.NobleMLKEMBridge import NobleMLKEMBridge
from knishioclient.models.Wallet import Wallet

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "mldsa-vectors.json").read_text())["vectors"]

NAMES = {
    "keygen": ["seed_counting", "seed_zero", "seed_ff"],
    "sign_deterministic": ["empty_message", "ascii_probe", "kilobyte"],
    "sign_rnd": ["ascii_probe_rnd07", "kilobyte_rnd_counting"],
    "verify": [
        "valid", "message_changed", "signature_first_byte", "signature_middle_byte", "signature_last_byte",
        "signature_truncated", "signature_extended", "signature_empty", "wrong_public_key", "public_key_truncated",
    ],
    "wallet_identity": [
        "hex_secret_user_v1", "hex_secret_user_v2", "nonhex_secret_test_v1", "nonhex_secret_test_v2",
        "hex_secret_empty_token_v1", "hex_secret_empty_token_v2",
    ],
    "sign_context": ["context_ascii", "context_255", "context_one_byte_empty_message"],
    "verify_context": ["valid", "context_missing", "context_changed", "context_too_long", "empty_context_signature_with_context"],
    "acvp_keygen": [f"tc{i}" for i in range(51, 76)],
    "acvp_sigver": [f"tc{i}" for i in range(61, 76)],
}


class MlDsaVectorsTest(unittest.TestCase):

    def setUp(self):
        kcore._reset()

    def section(self, section):
        tests = VECTORS[section]["tests"]
        self.assertEqual(NAMES[section], [t["name"] for t in tests], f"{section} case names")
        return tests

    def test_case_names(self):
        self.assertEqual(list(NAMES), list(VECTORS), "sections")
        for section in NAMES:
            self.section(section)

    def test_keygen(self):
        for section in ("keygen", "acvp_keygen"):
            for v in self.section(section):
                seed = bytes.fromhex(v["seed"])
                self.assertEqual(v["expectedPublicKey"], mldsa.public_key_from_seed(seed).hex(), f"{section} {v['name']}")
                if "expectedSecretKey" in v and kcore.has_mldsa():
                    self.assertEqual(v["expectedSecretKey"], kcore.mldsa87_keypair(seed)[1].hex(), v["name"] + " sk")

    def test_deterministic_signatures(self):
        for section in ("sign_deterministic", "sign_context"):
            for v in self.section(section):
                signature = mldsa.sign_deterministic(
                    bytes.fromhex(v["seed"]), bytes.fromhex(v["message"]), bytes.fromhex(v.get("context", "")))
                self.assertEqual(v["expectedSignature"], signature.hex(), f"{section} {v['name']}")

    def test_fixed_rnd_signatures(self):
        for v in self.section("sign_rnd"):
            seed = bytes.fromhex(v["seed"])
            message = bytes.fromhex(v["message"])
            rnd = bytes.fromhex(v["rnd"])
            if kcore.has_mldsa():
                signature = kcore.mldsa87_sign(kcore.mldsa87_keypair(seed)[1], message, rnd, b"")
            else:
                signature = NobleMLKEMBridge.mldsa_sign(seed.hex(), message, rnd.hex(), b"")
            self.assertEqual(v["expectedSignature"], signature.hex(), v["name"])

    def test_hedged_signatures(self):
        seed = bytes.fromhex(VECTORS["keygen"]["tests"][0]["seed"])
        public_key = mldsa.public_key_from_seed(seed)
        message = b"KnishIO ML-DSA hedged"
        for context in (b"", b"KnishIO-ctx"):
            signature = mldsa.sign(seed, message, context)
            self.assertTrue(mldsa.verify(public_key, message, signature, context), context)
            self.assertFalse(mldsa.verify(public_key, message, signature, context + b"x"), context)
            self.assertNotEqual(mldsa.sign_deterministic(seed, message, context), signature, context)

    def test_context_limit(self):
        seed = bytes.fromhex(VECTORS["keygen"]["tests"][0]["seed"])
        too_long = bytes(mldsa.CONTEXT_MAX_BYTES + 1)
        signature = mldsa.sign_deterministic(seed, b"m")
        self.assertFalse(mldsa.verify(mldsa.public_key_from_seed(seed), b"m", signature, too_long))
        for sign in (mldsa.sign, mldsa.sign_deterministic):
            with self.assertRaises(ValueError):
                sign(seed, b"m", too_long)

    def test_verify(self):
        for section in ("verify", "verify_context", "acvp_sigver"):
            for v in self.section(section):
                valid = mldsa.verify(bytes.fromhex(v["publicKey"]), bytes.fromhex(v["message"]),
                                     bytes.fromhex(v["signature"]), bytes.fromhex(v.get("context", "")))
                self.assertIs(v["expectedValid"], valid, f"{section} {v['name']}")

    def test_wallet_identity(self):
        for v in self.section("wallet_identity"):
            wallet = Wallet(secret=v["secret"], token=v["token"], position=v["position"], ots_version=v["otsVersion"])
            self.assertEqual(v["expectedSeed"], wallet._derive_mldsa_seed().hex(), v["name"] + " seed")
            public_key = wallet.mldsa_public_key()
            self.assertEqual(v["expectedPublicKey"], public_key, v["name"])
            message = ("KnishIO wallet " + v["name"]).encode()
            first = wallet.sign_mldsa(message)
            self.assertTrue(mldsa.verify(base64.b64decode(public_key), message, first), v["name"] + " signature verifies")
            self.assertNotEqual(first, wallet.sign_mldsa(message), v["name"] + " hedged signatures differ")

    def test_wallet_without_key(self):
        wallet = Wallet()
        self.assertIsNone(wallet.mldsa_public_key())
        with self.assertRaises(ValueError):
            wallet.sign_mldsa(b"message")

    def test_bad_seed_length_raises(self):
        with self.assertRaises(ValueError):
            mldsa.public_key_from_seed(bytes(31))


if __name__ == "__main__":
    unittest.main()
