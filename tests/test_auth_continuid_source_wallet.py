# -*- coding: utf-8 -*-
"""
Profile authorization and the ContinuID pointer.
================================================
``request_profile_auth_token`` signs its U + I molecule from a fresh RANDOM-position AUTH wallet
and leaves that molecule's USER remainder (the I-atom wallet) cached. ``create_molecule`` used to
adopt that cached remainder as the source wallet whenever the last molecule query succeeded, so
the first molecule after every login was signed from the I-atom position.

Since validator 0.5.0 (two-tier rejection model) the I-atom of an UNPROVEN re-authorization --
every login after the first -- is no longer executed: no USER wallet is created at its position
and the ContinuID pointer does not move. The next molecule was then rejected with
``Wallet not found: bundle=..., position=...``. Resolving the source wallet through the
ContinuID query is correct against every validator version.

A returning user's login must itself be signed from the ContinuID pointer: the validator marks a
re-authorization proven only when atoms[0] is the USER wallet registered at the pointer, and an
unproven token is treated as a guest for permissioned and private cells. One login sends at most
two authorization molecules (testnet allows three per minute per IP).

Fully offline: the transport is stubbed at ``HttpClient.send``, so the real auth response and the
real ContinuId response parsing both run.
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

from knishioclient.client.KnishIOClient import KnishIOClient
from knishioclient.exception import AuthorizationRejectedException, InvalidResponseException, WalletCredentialException
from knishioclient.libraries import crypto
from knishioclient.models import AuthToken, Wallet

SECRET = "a1b2c3d4e5f6" * 8
URL = "https://test.local/graphql"
POINTER_POSITION = NEXT_POSITION = None  # new ones for every test: a client signs only once at a position


def new_positions():
    global POINTER_POSITION, NEXT_POSITION
    POINTER_POSITION, NEXT_POSITION = Wallet.generate_position(), Wallet.generate_position()


def continu_id_wallet(bundle, token="USER", position=None, address="a" * 64):
    return {
        "address": address,
        "bundleHash": bundle,
        "tokenSlug": token,
        "position": POINTER_POSITION if position is None else position,
        "batchId": None,
        "characters": "BASE64",
        "pubkey": None,
        "amount": "0",
        "createdAt": None,
    }


def propose_response(status, request):
    return {"data": {"ProposeMolecule": {
        "molecularHash": request["variables"]["molecule"].molecularHash,
        "status": status,
        "reason": None if status == "accepted" else "forged signature",
        "payload": json.dumps({"token": "offline-auth-token", "key": None}) if status == "accepted" else None,
    }}}


class StubTransport:
    """Records every request; answers ContinuId with ``continu_id`` and each ProposeMolecule with
    the next status from ``statuses``."""

    def __init__(self, continu_id, statuses):
        self.continu_id = continu_id
        self.statuses = list(statuses)
        self.continu_id_requests = []
        self.proposals = []

    def send(self, request, options=None):
        query = request["query"]
        if "ContinuId" in query:
            self.continu_id_requests.append(request)
            return {"data": {"ContinuId": self.continu_id}}
        if "ProposeMolecule" in query:
            self.proposals.append(request["variables"]["molecule"])
            return propose_response(self.statuses.pop(0), request)
        raise AssertionError("unexpected request: %s" % query)


class AuthContinuIdSourceWalletTest(unittest.TestCase):
    def setUp(self):
        new_positions()
        self.client = KnishIOClient(URL)
        self.client.set_cell_slug("public")
        self.bundle = crypto.generate_bundle_hash(SECRET)
        self.sent = []

    def _send(self, request, options=None):
        query = request["query"]
        self.sent.append(query)
        if "ContinuId" in query:
            # The accepted login spent the pointer's key, so the validator reports another head
            position = NEXT_POSITION if any("ProposeMolecule" in sent for sent in self.sent) else POINTER_POSITION
            head = Wallet(secret=SECRET, token="USER", position=position)
            return {"data": {"ContinuId": continu_id_wallet(self.bundle, position=position, address=head.address)}}
        if "ProposeMolecule" in query:
            return propose_response("accepted", request)
        raise AssertionError("unexpected request: %s" % query)

    def test_next_molecule_after_profile_auth_is_signed_from_the_continuid_pointer(self):
        client = self.client
        with mock.patch.object(client.client(), "send", side_effect=self._send), \
                mock.patch.object(client, "query_continu_id", wraps=client.query_continu_id) as query_continu_id:
            client.request_profile_auth_token(SECRET, encrypt=False)
            auth_remainder_position = client.get_remainder_wallet().position

            molecule = client.create_molecule()

        self.assertEqual(query_continu_id.call_args_list[-1], mock.call(client.bundle(), "USER"))
        self.assertIn("ContinuId", self.sent[-1])
        self.assertNotEqual(auth_remainder_position, NEXT_POSITION)
        self.assertEqual(molecule.sourceWallet.position, NEXT_POSITION)


class ProvenReloginTest(unittest.TestCase):
    def setUp(self):
        new_positions()
        self.bundle = crypto.generate_bundle_hash(SECRET)
        self.pointer_wallet = Wallet(secret=SECRET, token="USER", position=POINTER_POSITION)

    def _login(self, continu_id, statuses):
        client = KnishIOClient(URL)
        client.set_cell_slug("public")
        transport = StubTransport(continu_id, statuses)
        with mock.patch.object(client.client(), "send", side_effect=transport.send):
            try:
                response = client.request_profile_auth_token(SECRET, encrypt=False)
            except (AuthorizationRejectedException, InvalidResponseException, WalletCredentialException) as error:
                return client, transport, error
        return client, transport, response

    def _assert_queried_with_user_token(self, transport):
        # Every lookup is filtered to token USER: the pointer lookup, and the head lookup a molecule
        # signed from an AUTH wallet adds for its ContinuID atom's previousPosition.
        self.assertGreaterEqual(len(transport.continu_id_requests), 1)
        for request in transport.continu_id_requests:
            self.assertEqual(request["variables"], {"bundle": self.bundle, "token": "USER"})
            self.assertIn("token: $token", request["query"])

    def test_returning_user_login_is_signed_from_the_continuid_pointer(self):
        pointer = continu_id_wallet(self.bundle, address=self.pointer_wallet.address)
        client, transport, response = self._login(pointer, ["accepted"])

        self.assertTrue(response.success())
        self._assert_queried_with_user_token(transport)
        self.assertEqual(len(transport.proposals), 1)
        u_atom, i_atom = transport.proposals[0].atoms
        self.assertEqual(u_atom.isotope, "U")
        self.assertEqual(u_atom.token, "USER")
        self.assertEqual(u_atom.position, POINTER_POSITION)
        self.assertEqual(u_atom.walletAddress, self.pointer_wallet.address)
        self.assertEqual(u_atom.aggregated_meta()["walletPubkey"], self.pointer_wallet.pubkey)
        self.assertEqual(i_atom.isotope, "I")
        self.assertEqual(i_atom.token, "USER")
        self.assertNotEqual(i_atom.position, POINTER_POSITION)
        self.assertEqual(i_atom.aggregated_meta()["previousPosition"], POINTER_POSITION)
        # The token is bound to the pointer wallet, which decrypts CipherHash responses.
        bound = client.client()._HttpClient__wallet
        self.assertEqual(bound.token, "USER")
        self.assertEqual(bound.address, self.pointer_wallet.address)
        self.assertEqual(client.client().get_auth_token(), "offline-auth-token")

    def test_first_login_signs_from_a_fresh_auth_wallet(self):
        client, transport, response = self._login(None, ["accepted"])

        self.assertTrue(response.success())
        self._assert_queried_with_user_token(transport)
        self.assertEqual(len(transport.proposals), 1)
        u_atom = transport.proposals[0].atoms[0]
        self.assertEqual((u_atom.isotope, u_atom.token), ("U", "AUTH"))
        self.assertEqual(client.client()._HttpClient__wallet.token, "AUTH")

    def test_an_unusable_pointer_stops_the_login(self):
        # Only an explicit null means "first login"; these used to sign from a fresh AUTH wallet
        cases = {
            "non-USER wallet": continu_id_wallet(self.bundle, token="AUTH"),
            "empty position": continu_id_wallet(self.bundle, position=""),
            "no address": continu_id_wallet(self.bundle, address=None),
            "another bundle": continu_id_wallet("0" * 64),
            "address this secret does not derive": continu_id_wallet(self.bundle, address="f" * 64),
        }
        for name, continu_id in cases.items():
            with self.subTest(name):
                _, transport, error = self._login(continu_id, ["accepted"])
                self.assertIsInstance(error, (InvalidResponseException, WalletCredentialException))
                self.assertEqual(transport.proposals, [])

    def test_rejected_pointer_login_falls_back_once_to_a_fresh_auth_wallet(self):
        pointer = continu_id_wallet(self.bundle, address=self.pointer_wallet.address)
        with self.assertLogs("knishioclient.client.KnishIOClient", level="WARNING") as logs:
            client, transport, response = self._login(pointer, ["rejected", "accepted"])

        self.assertTrue(response.success())
        self.assertIn("forged signature", "\n".join(logs.output))
        self._assert_queried_with_user_token(transport)
        self.assertEqual([proposal.atoms[0].token for proposal in transport.proposals], ["USER", "AUTH"])
        self.assertEqual(client.client()._HttpClient__wallet.token, "AUTH")

    def test_rejected_fallback_raises_and_sends_no_third_molecule(self):
        pointer = continu_id_wallet(self.bundle, address=self.pointer_wallet.address)
        _, transport, error = self._login(pointer, ["rejected", "rejected"])

        self.assertIsInstance(error, AuthorizationRejectedException)
        self.assertIn("Authorization attempt rejected by ledger. Reason: forged signature", str(error))
        self.assertEqual([proposal.atoms[0].token for proposal in transport.proposals], ["USER", "AUTH"])

    def test_continuid_query_errors_propagate_without_proposing(self):
        client = KnishIOClient(URL)
        client.set_cell_slug("public")
        proposals = []

        def send(request, options=None):
            if "ProposeMolecule" in request["query"]:
                proposals.append(request)
                return propose_response("accepted", request)
            return {"data": {"ContinuId": None}, "errors": [{"message": "database unavailable"}]}

        with mock.patch.object(client.client(), "send", side_effect=send):
            with self.assertRaisesRegex(InvalidResponseException, "database unavailable"):
                client.request_profile_auth_token(SECRET, encrypt=False)
        self.assertEqual(proposals, [])


class AuthTokenSnapshotTest(unittest.TestCase):
    def setUp(self):
        new_positions()

    DATA = {"token": "t", "expiresAt": 4102444800, "pubkey": None, "encrypt": False}

    def test_snapshot_of_a_user_bound_token_restores_the_user_wallet(self):
        wallet = Wallet(secret=SECRET, token="USER", position=POINTER_POSITION)
        snapshot = AuthToken.create(self.DATA, wallet).get_snapshot()

        restored = AuthToken.restore(snapshot, SECRET).get_wallet()

        self.assertEqual(restored.token, "USER")
        self.assertEqual(restored.address, wallet.address)
        self.assertEqual(restored.pubkey, wallet.pubkey)

    def test_snapshot_without_a_wallet_token_restores_an_auth_wallet(self):
        wallet = Wallet(secret=SECRET, token="AUTH", position=POINTER_POSITION)
        snapshot = AuthToken.create(self.DATA, wallet).get_snapshot()
        snapshot["wallet"].pop("token", None)

        restored = AuthToken.restore(snapshot, SECRET).get_wallet()

        self.assertEqual(restored.token, "AUTH")
        self.assertEqual(restored.address, wallet.address)


if __name__ == "__main__":
    unittest.main()
