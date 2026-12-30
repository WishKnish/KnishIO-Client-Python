# -*- coding: utf-8 -*-
"""
Encrypted transport must fail CLOSED (PQ-transport Phase E).
============================================================
An encryption-enabled client with no authorized wallet or no validator ML-KEM public key used to
fall through to the plaintext body: the envelope was gated on
``self.__encrypt and self.__wallet is not None and self.__pubkey is not None and ...`` and, when
that was false, ``payload = request`` went on the wire unencrypted. The caller asked for an
encrypted transport and silently got none.

PHP (Libraries/Cipher.php) and Kotlin (httpClient/HttpClient.kt) already raised
``Authorized wallet missing.`` / ``Server public key missing.`` here; these tests pin the same
behaviour for Python.

The bypass set must keep working: the auth bootstrap (``__schema``, ``ContinuId``,
``AccessToken``, U-isotope ``ProposeMolecule``) cannot be encrypted, because the server pubkey is
what it is fetching.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

# Ensure the SDK root is importable
SDK_ROOT = str(Path(__file__).resolve().parent.parent)
if SDK_ROOT not in sys.path:
    sys.path.insert(0, SDK_ROOT)

from knishioclient.client.HttpClient import HttpClient
from knishioclient.client.KnishIOClient import KnishIOClient
from knishioclient.exception import CodeException
from knishioclient.models.Wallet import Wallet
from knishioclient.models.Molecule import Molecule
from knishioclient.libraries import crypto

SECRET = "a1b2c3d4e5f6" * 8
URL = "https://test.local/graphql"
BALANCE_REQUEST = {"query": 'query B { Balance(token: "USER") { address } }', "variables": {}}
INTROSPECTION_REQUEST = {"query": "query { __schema { types { name } } }", "variables": {}}
PROPOSE_QUERY = "mutation( $molecule: MoleculeInput! ) { ProposeMolecule( molecule: $molecule ) {status} }"


class _FakeResponse(object):
    status = 200

    async def json(self):
        return _FakeSession.reply

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _FakeSession(object):
    """Stands in for aiohttp.ClientSession and records every payload that reaches the wire."""

    sent = []
    closed = False
    # What every response answers; tests that need another reply set it after setUp resets it.
    reply = {"data": {}}

    def __init__(self, *args, **kwargs):
        pass

    async def close(self):
        pass

    def post(self, url, json=None, headers=None, **kwargs):
        _FakeSession.sent.append(json)
        return _FakeResponse()


class EncryptedTransportFailClosedTest(unittest.TestCase):
    def setUp(self):
        _FakeSession.sent = []
        _FakeSession.reply = {"data": {}}
        patcher = mock.patch("aiohttp.ClientSession", _FakeSession)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_refuses_to_send_a_normal_operation_without_a_wallet(self):
        client = HttpClient(URL)
        client.set_encryption(True)

        with self.assertRaises(CodeException) as ctx:
            client.send(BALANCE_REQUEST)

        self.assertEqual("Authorized wallet missing.", str(ctx.exception.args[0]))
        # The decisive assertion: nothing at all went on the wire.
        self.assertEqual([], _FakeSession.sent)

    def test_refuses_when_only_the_validator_pubkey_is_missing(self):
        client = HttpClient(URL)
        client.set_encryption(True)
        client.set_auth_data("T", pubkey=None, wallet=Wallet(secret=SECRET, token="AUTH"))

        with self.assertRaises(CodeException) as ctx:
            client.send(BALANCE_REQUEST)

        self.assertEqual("Server public key missing.", str(ctx.exception.args[0]))
        self.assertEqual([], _FakeSession.sent)

    def test_refuses_when_the_validator_pubkey_is_empty(self):
        # An empty advertised key is not a key. JS/TS treat it as missing (`!serverPubkey`); if
        # Python let it through, encrypt_string_ml would fail on a length check instead of naming
        # the real problem, and a caller could not tell the two apart.
        client = HttpClient(URL)
        client.set_encryption(True)
        client.set_auth_data("T", pubkey="", wallet=Wallet(secret=SECRET, token="AUTH"))

        with self.assertRaises(CodeException) as ctx:
            client.send(BALANCE_REQUEST)

        self.assertEqual("Server public key missing.", str(ctx.exception.args[0]))
        self.assertEqual([], _FakeSession.sent)

    def test_still_sends_a_bypassed_operation_in_plaintext(self):
        client = HttpClient(URL)
        client.set_encryption(True)

        client.send(INTROSPECTION_REQUEST)

        self.assertEqual([INTROSPECTION_REQUEST], _FakeSession.sent)

    def test_wraps_the_operation_in_the_cipher_hash_envelope_when_keyed(self):
        wallet = Wallet(secret=SECRET, token="AUTH")
        client = HttpClient(URL)
        client.set_encryption(True)
        client.set_auth_data("T", pubkey=wallet.pubkey, wallet=wallet)

        client.send(BALANCE_REQUEST)

        self.assertEqual(1, len(_FakeSession.sent))
        payload = _FakeSession.sent[0]
        self.assertIn("CipherHash", payload["query"])
        self.assertIsInstance(payload["variables"]["Hash"], str)
        self.assertNotIn("Balance", payload["variables"]["Hash"])


# Standard base64 of 1,568 bytes of 0x01, and the SHA-256 of those raw bytes (the validator's
# kem_fingerprint). WRONG_FINGERPRINT is the SHA-256 of 1,568 bytes of 0x02.
PINNED_KEY = "AQEB" * 522 + "AQE="
PINNED_FINGERPRINT = "2580b8f4d43523776340a2895a99bcb943f42f6aa46ff7d35692ac7b2113aa8a"
WRONG_FINGERPRINT = "804da2290fddcb44d163679b0f6f64eeff2b1fc47d44778075fbd3b4c85f178e"
MISMATCH = "Validator ML-KEM key does not match the pinned fingerprint"


class ValidatorKeyPinTest(unittest.TestCase):
    """With validator_key_fingerprint set, the client stores the validator's ML-KEM key from the
    AccessToken response only when its SHA-256 equals the pin; any other key, or none, is refused."""

    def test_a_matching_pin_stores_the_key(self):
        client = HttpClient(URL, validator_key_fingerprint=PINNED_FINGERPRINT.upper())

        client.set_auth_data("T", pubkey=PINNED_KEY)

        self.assertEqual(PINNED_FINGERPRINT, client.get_validator_key_fingerprint())
        self.assertEqual(PINNED_KEY, client._HttpClient__pubkey)
        self.assertEqual("T", client.get_auth_token())

    def test_b_a_mismatched_key_is_refused_and_not_stored(self):
        client = HttpClient(URL, validator_key_fingerprint=WRONG_FINGERPRINT)

        with self.assertRaises(CodeException) as ctx:
            client.set_auth_data("T", pubkey=PINNED_KEY)

        self.assertEqual(MISMATCH, str(ctx.exception.args[0]))
        self.assertIsNone(client._HttpClient__pubkey)
        self.assertIsNone(client.get_auth_token())

    def test_b_a_key_that_is_not_strict_base64_is_a_mismatch(self):
        client = HttpClient(URL, validator_key_fingerprint=PINNED_FINGERPRINT)

        with self.assertRaises(CodeException) as ctx:
            client.set_auth_data("T", pubkey=PINNED_KEY[:-4] + "AQ!=")

        self.assertEqual(MISMATCH, str(ctx.exception.args[0]))
        self.assertIsNone(client._HttpClient__pubkey)

    def test_b_the_pin_passed_to_knishio_client_reaches_its_transport(self):
        knishio = KnishIOClient(URL, validator_key_fingerprint=WRONG_FINGERPRINT)

        with self.assertRaises(CodeException) as ctx:
            knishio.client().set_auth_data("T", pubkey=PINNED_KEY)

        self.assertEqual(MISMATCH, str(ctx.exception.args[0]))
        self.assertIsNone(knishio.client()._HttpClient__pubkey)

    def test_b_an_injected_client_gets_the_pin(self):
        injected = HttpClient(URL)
        KnishIOClient(client=injected, validator_key_fingerprint=WRONG_FINGERPRINT)

        with self.assertRaises(CodeException):
            injected.set_auth_data("T", pubkey=PINNED_KEY)

        self.assertIsNone(injected._HttpClient__pubkey)

    def test_c_no_pin_stores_any_key(self):
        client = HttpClient(URL)

        client.set_auth_data("T", pubkey=PINNED_KEY)

        self.assertIsNone(client.get_validator_key_fingerprint())
        self.assertEqual(PINNED_KEY, client._HttpClient__pubkey)

    def test_d_a_pin_with_an_absent_key_is_refused(self):
        client = HttpClient(URL, validator_key_fingerprint=PINNED_FINGERPRINT)

        for absent in (None, ""):
            with self.assertRaises(CodeException) as ctx:
                client.set_auth_data("T", pubkey=absent)
            self.assertEqual("Validator sent no ML-KEM key; a fingerprint is pinned", str(ctx.exception.args[0]))
        self.assertIsNone(client.get_auth_token())

    def test_e_a_63_character_fingerprint_is_refused_at_configuration(self):
        message = "validatorKeyFingerprint must be 64 hex characters"
        with self.assertRaises(CodeException) as ctx:
            HttpClient(URL, validator_key_fingerprint=PINNED_FINGERPRINT[:63])
        self.assertEqual(message, str(ctx.exception.args[0]))

        with self.assertRaises(CodeException) as ctx:
            KnishIOClient(URL, validator_key_fingerprint=PINNED_FINGERPRINT[:63])
        self.assertEqual(message, str(ctx.exception.args[0]))


class EncryptedProposeMoleculeTest(unittest.TestCase):
    """A ProposeMolecule request carries the Molecule model itself (``Coder`` serializes it on the
    wire), not a dict. The U-isotope bypass read ``molecule.get('atoms')`` and raised
    AttributeError, so an encryption-enabled session could propose nothing -- not even the next
    login -- and encrypting a non-U molecule failed to serialize the model."""

    def setUp(self):
        _FakeSession.sent = []
        _FakeSession.reply = {"data": {}}
        patcher = mock.patch("aiohttp.ClientSession", _FakeSession)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.wallet = Wallet(secret=SECRET, token="AUTH")
        self.client = HttpClient(URL)
        self.client.set_encryption(True)
        self.client.set_auth_data("T", pubkey=self.wallet.pubkey, wallet=self.wallet)
        self.bundle = crypto.generate_bundle_hash(SECRET)

    def _molecule(self):
        return Molecule(
            secret=SECRET,
            bundle=self.bundle,
            source_wallet=Wallet(secret=SECRET, token="USER"),
            remainder_wallet=Wallet.create(SECRET, self.bundle, "USER"),
        )

    def test_an_authorization_molecule_is_sent_in_plaintext(self):
        molecule = self._molecule().init_authorization({"encrypt": "true"})
        request = {"query": PROPOSE_QUERY, "variables": {"molecule": molecule}}

        self.client.send(request)

        self.assertEqual([request], _FakeSession.sent)

    def test_a_non_u_molecule_is_encrypted_with_its_atoms(self):
        molecule = self._molecule()
        molecule.add_continue_id_atom()
        request = {"query": PROPOSE_QUERY, "variables": {"molecule": molecule}}

        self.client.send(request)

        self.assertEqual(1, len(_FakeSession.sent))
        payload = _FakeSession.sent[0]
        self.assertIn("CipherHash", payload["query"])
        inner = self.wallet.decrypt_my_message_ml(json.loads(payload["variables"]["Hash"]))
        atoms = inner["variables"]["molecule"]["atoms"]
        self.assertEqual(["I"], [atom["isotope"] for atom in atoms])
        self.assertEqual(molecule.atoms[0].position, atoms[0]["position"])


class EncryptedReplyRuleTest(unittest.TestCase):
    """A reply to a request this client wrapped in CipherHash is accepted only as an envelope this
    wallet decrypts, or as an errors-only reply. A plaintext ``data`` reply used to be returned as
    the answer, so anything able to answer the HTTP request could forge one; an envelope that did
    not decrypt came back as the raw envelope. PHP (Libraries/Cipher.php) and C (client.c) already
    refused both."""

    def setUp(self):
        _FakeSession.sent = []
        _FakeSession.reply = {"data": {}}
        patcher = mock.patch("aiohttp.ClientSession", _FakeSession)
        patcher.start()
        self.addCleanup(patcher.stop)
        wallet = Wallet(secret=SECRET, token="AUTH")
        self.client = HttpClient(URL)
        self.client.set_encryption(True)
        self.client.set_auth_data("T", pubkey=wallet.pubkey, wallet=wallet)

    def test_plaintext_data_reply_is_rejected(self):
        _FakeSession.reply = {"data": {"Balance": {"address": "x"}}}

        with self.assertRaises(CodeException) as ctx:
            self.client.send(BALANCE_REQUEST)

        self.assertEqual("CipherHash: plaintext reply to an encrypted request", str(ctx.exception.args[0]))

    def test_errors_only_reply_passes_through(self):
        reply = {"data": None, "errors": [{"message": "CipherHash: no envelope addressed to the validator"}]}
        _FakeSession.reply = reply

        self.assertEqual(reply, self.client.send(BALANCE_REQUEST))

    def test_undecryptable_envelope_is_rejected(self):
        _FakeSession.reply = {"data": {"CipherHash": {"hash": "{}"}}}

        with self.assertRaises(CodeException) as ctx:
            self.client.send(BALANCE_REQUEST)

        self.assertEqual("CipherHash: reply could not be decrypted", str(ctx.exception.args[0]))



class AuthMoleculeEncryptMetaTest(unittest.TestCase):
    """The validator reads the session's transport mode from the SIGNED `encrypt` meta on the
    U-atom (`extract_encrypt_flag`, comparing against the literal "true"). Python used to omit it
    entirely, so every Python profile session was persisted as plaintext no matter what the caller
    requested, and the validator's encrypted-transport enforcement could never apply to it."""

    def _auth_molecule(self, encrypt):
        bundle = crypto.generate_bundle_hash(SECRET)
        source = Wallet(secret=SECRET, token="AUTH")
        remainder = Wallet.create(SECRET, bundle, "USER")
        molecule = Molecule(
            secret=SECRET, bundle=bundle, source_wallet=source, remainder_wallet=remainder
        )
        return molecule.init_authorization({"encrypt": "true" if encrypt else "false", "walletPubkey": source.pubkey})

    def _u_atom(self, encrypt):
        return next(atom for atom in self._auth_molecule(encrypt).atoms if atom.isotope == "U")

    def test_signed_encrypt_meta_mirrors_the_request(self):
        for requested, literal in ((True, "true"), (False, "false")):
            with self.subTest(encrypt=requested):
                u_atom = self._u_atom(requested)
                self.assertEqual(
                    [{"key": "encrypt", "value": literal}],
                    [meta for meta in u_atom.meta if meta["key"] == "encrypt"],
                )
                # Emitted first, as C (molecule.c) and C++ (Molecule.cpp) do.
                self.assertEqual("encrypt", u_atom.meta[0]["key"])

    def test_default_is_a_plaintext_session(self):
        self.assertIn({"key": "encrypt", "value": "false"}, self._u_atom(False).meta)


if __name__ == "__main__":
    unittest.main()
