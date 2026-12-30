# -*- coding: utf-8 -*-
"""
A signed molecule is sent once. When its reply is lost, the caller is told that the outcome is unknown,
gets what is needed to ask the validator later, and cannot sign something else from the same position.
"""

import logging
import pickle
import unittest
from unittest import mock

import aiohttp

from tests.fake_validator import (
    DROP, TRUNCATE, FakeValidator, PlaintextTestCase, always, commit_then_drop,
    store_pending_then_drop,
)

from knishioclient import RecoveryHandle, UnknownOutcomeException
from knishioclient.client.KnishIOClient import KnishIOClient
from knishioclient.exception import (
    AuthorizationRejectedException, CodeException, InvalidResponseException, UnauthenticatedException,
)
from knishioclient.libraries import crypto
from knishioclient.models import Molecule, Wallet
from knishioclient.mutation import MutationCreateMeta, MutationProposeMolecule


def verdict(**changes):
    def fault(fake, request):
        result = {"molecularHash": request["variables"]["molecule"]["molecularHash"], "status": "accepted", "reason": None}
        result.update(changes)
        return 200, {"data": {"ProposeMolecule": {key: value for key, value in result.items() if value != "absent"}}}, {}
    return fault


class UnknownOutcomeTest(PlaintextTestCase):
    def setUp(self):
        self.fake = self._fake()
        self.client = self.fake.client()

    def _fake(self, **options):
        fake = FakeValidator(**options)
        self.addCleanup(fake.close)
        return fake

    def _write(self, client=None, value="v"):
        return (client or self.client).create_meta("Audit", "one", {"k": value})

    def _lose(self, fault=commit_then_drop, client=None, fake=None):
        """A write whose reply is lost; the fault is gone afterwards."""
        fake = fake or self.fake
        fake.fault["ProposeMolecule"] = fault
        with self.assertRaises(UnknownOutcomeException) as raised:
            self._write(client)
        del fake.fault["ProposeMolecule"]
        return raised.exception

    def test_digest_vector(self):
        self.assertEqual(
            crypto.recovery_digest("0340dad0f2eg0cb28e0ae95f218ed1c21b69c00150725da778993692cfgf70aa",
                                   "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            "18c0118e040558b2397ebf518dd0c7e26422e42749f9122cc01cd5dd1898edff")

    def test_only_the_digest_travels_with_a_proposal(self):
        self._write()
        self._write()
        digests = [request["extensions"]["knishioRecovery"] for request in self.fake.seen("ProposeMolecule")]
        self.assertEqual(len(set(digests)), 2)
        for request, digest in zip(self.fake.seen("ProposeMolecule"), digests):
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            self.assertEqual(set(request), {"query", "variables", "extensions"})
            self.assertEqual(set(request["extensions"]), {"knishioRecovery"})
        self.assertNotIn("recovery", str(self.fake.proposals()).lower())

    def test_a_committed_write_whose_reply_was_lost_resolves_as_accepted(self):
        self.client.request_auth_token(self.fake.secret)  # the lost write reuses this connection
        error = self._lose()

        writes = self.fake.proposals()[1:]
        self.assertEqual([molecule["molecularHash"] for molecule in writes], [error.molecularHash])
        self.assertEqual(error.handle.molecule, writes[0])
        self.assertEqual((error.handle.uri, error.handle.cellSlug), (self.fake.url, "public"))

        self.assertEqual(self.client.resolve_outcome(error.handle).status, "accepted")
        self.assertEqual(len(self.fake.proposals()), 2)  # asking sends no molecule

        head = self.fake.head["position"]
        self.assertTrue(self._write(value="next").success())
        self.assertEqual(self.fake.proposals()[-1]["atoms"][0]["position"], head)

    def test_replies_that_decide_nothing(self):
        cases = {
            "dropped": lambda fake, request: DROP,
            "truncated": lambda fake, request: (TRUNCATE, {"data": {"ProposeMolecule": None}}),
            "not JSON": always(200, "<html>"),
            "HTTP 500": always(500, {"errors": [{"message": "x"}]}),
            "HTTP 502 text": always(502, "bad gateway"),
            "HTTP 503": always(503, {"data": None}),
            "HTTP 408": always(408, {}),
            "redirect": always(307, {}, Location="/graphql"),
            "errors without a result": always(200, {"data": None, "errors": [{"message": "x"}]}),
            "null result": always(200, {"data": {"ProposeMolecule": None}}),
            "not an object": always(200, []),
            "another hash": verdict(molecularHash="0" * 64),
            "no hash": verdict(molecularHash="absent"),
            "no status": verdict(status="absent"),
            "pending": verdict(status="pending"),
            "already exists": verdict(status="rejected", reason="Molecule with this hash already exists in the ledger"),
        }
        for name, fault in cases.items():
            with self.subTest(name):
                fake = self._fake()
                error = self._lose(fault, fake.client(), fake)
                self.assertEqual([molecule["molecularHash"] for molecule in fake.proposals()], [error.molecularHash])

    def test_a_timeout_after_the_dispatch(self):
        self.fake.delay["ProposeMolecule"] = 0.6
        with mock.patch("aiohttp.client.DEFAULT_TIMEOUT", aiohttp.ClientTimeout(total=0.3)):
            with self.assertRaises(UnknownOutcomeException):
                self._write()
        self.assertEqual(len(self.fake.proposals()), 1)

    def test_a_decision_is_returned_as_before(self):
        self.fake.fault["ProposeMolecule"] = verdict(status="rejected", reason="not allowed")
        response = self._write()
        self.assertEqual((response.success(), response.status(), response.reason()), (False, "rejected", "not allowed"))
        self.assertEqual(len(self.fake.proposals()), 1)

    def test_a_decision_next_to_a_field_error_counts(self):
        def fault(fake, request):
            reply = fake.on_ProposeMolecule(request["variables"], request)
            return 200, {**reply, "errors": [{"message": "broadcastedAt failed"}]}, {}
        self.fake.fault["ProposeMolecule"] = fault
        self.assertTrue(self._write().success())

    def test_a_request_refused_before_execution_is_an_ordinary_error(self):
        for status in (400, 401, 403, 404, 413, 429):
            with self.subTest(status):
                fake = self._fake()
                fake.fault["ProposeMolecule"] = always(status, {"errors": [{"message": "refused"}]})
                with self.assertRaisesRegex(InvalidResponseException, "HTTP %d: refused" % status):
                    self._write(fake.client())
                self.assertEqual(len(fake.proposals()), 1)

    def test_a_molecule_that_was_never_sent_is_an_ordinary_error(self):
        molecule = self.client.create_molecule()
        mutation = self.client.create_molecule_mutation(MutationCreateMeta, molecule)
        mutation.fill_molecule("Audit", "one", {"k": "v"})
        self.client.set_url("http://127.0.0.1:1/graphql")
        with self.assertRaises(OSError) as raised:
            mutation.execute()
        self.assertEqual(raised.exception.handle.uri, "http://127.0.0.1:1/graphql")
        self.client.set_url(self.fake.url)
        self.assertTrue(mutation.execute().success())

    def test_nothing_else_is_signed_from_an_unresolved_position(self):
        first = self._lose(lambda fake, request: DROP)  # not stored: the head stays where it is
        with mock.patch.object(Molecule, "sign", autospec=True) as sign:
            with self.assertRaises(UnknownOutcomeException) as raised:
                self._write(value="another")
        self.assertEqual(raised.exception.molecularHash, first.molecularHash)
        self.assertEqual((sign.call_count, len(self.fake.proposals())), (0, 1))

        # A head that has moved proves the earlier molecule was decided
        self.fake.apply(first.handle.molecule["atoms"])
        self.assertTrue(self._write(value="another").success())

    def test_a_pending_molecule_keeps_its_position(self):
        error = self._lose(store_pending_then_drop)
        self.assertEqual(self.client.resolve_outcome(error.handle).status, "pending")
        with self.assertRaises(UnknownOutcomeException):
            self._write(value="another")
        self.fake.statuses[error.molecularHash] = "rejected"
        self.assertEqual(self.client.resolve_outcome(error.handle).status, "rejected")
        with self.assertRaises(UnknownOutcomeException):  # a rejection alone does not free the key
            self._write(value="another")
        self.fake.apply(error.handle.molecule["atoms"])
        self.assertTrue(self._write(value="another").success())

    def test_older_validators(self):
        for options, session, expected in (
            ({"recovery": False, "status_query": False}, True, "unknown"),
            ({"recovery": False}, True, "accepted"),
            ({"recovery": False}, False, "unknown"),  # moleculeStatus needs a session
        ):
            with self.subTest(options=options, session=session):
                fake = self._fake(**options)
                client = fake.client()
                if session:
                    client.request_auth_token(client.get_secret())
                error = self._lose(client=client, fake=fake)
                sent = len(fake.proposals())
                self.assertEqual(client.resolve_outcome(error.handle).status, expected)
                self.assertEqual(len(fake.proposals()), sent)
                self.assertEqual(len(fake.seen("moleculeStatus")), int(session))

    def test_no_receipt_is_not_a_rejection(self):
        error = self._lose(lambda fake, request: DROP)
        self.assertEqual(self.client.resolve_outcome(error.handle).status, "unknown")
        with self.assertRaises(UnknownOutcomeException):
            self._write(value="another")

    def test_recovery_survives_an_expired_session(self):
        self.client.request_auth_token(self.fake.secret)
        error = self._lose()

        def expired(fake, request):
            return (401, {"errors": [{"message": "token expired"}]}, {}) if fake.requests[-1][2] else None
        self.fake.fault["RecoverMolecule"] = expired
        self.assertEqual(self.client.resolve_outcome(error.handle).status, "accepted")

    def test_the_secret_is_not_sent_over_an_open_connection(self):
        handle = self._lose().handle
        handle = RecoveryHandle.from_dict({**handle.to_dict(), "uri": "http://ledger.example/graphql"})
        self.client.set_url(handle.uri)
        http = self.client.client()
        http.set_auth_token("t")
        with mock.patch.object(http, "send", return_value={"data": {"moleculeStatus": None}}) as send, \
                mock.patch.object(http, "send_without_session") as bare:
            self.assertEqual(self.client.resolve_outcome(handle).status, "unknown")
            http.set_auth_token(None)
            self.assertIn("only over TLS", self.client.resolve_outcome(handle).reason)
        self.assertEqual((send.call_count, bare.call_count), (1, 0))
        self.assertNotIn(handle.recoverySecret, str(send.call_args_list))

    def test_resubmit_sends_the_identical_molecule(self):
        self.client.request_auth_token(self.fake.secret)
        error = self._lose(lambda fake, request: DROP)
        with mock.patch.object(Molecule, "sign", autospec=True) as sign:
            self.assertTrue(self.client.resubmit(error.handle).success())
        self.assertEqual(sign.call_count, 0)
        first, second = self.fake.seen("ProposeMolecule")[1:]
        self.assertEqual(first, second)

        with self.assertRaises(UnknownOutcomeException):  # the validator holds it now
            self.client.resubmit(error.handle)
        self.client.set_url("http://127.0.0.1:1/graphql")
        with self.assertRaises(CodeException):
            self.client.resubmit(error.handle)

    def test_a_failed_resubmit_does_not_free_the_position(self):
        self.client.request_auth_token(self.fake.secret)
        error = self._lose(lambda fake, request: DROP)
        self.fake.fault["ProposeMolecule"] = always(429, {})
        with self.assertRaises(InvalidResponseException):
            self.client.resubmit(error.handle)
        del self.fake.fault["ProposeMolecule"]
        with self.assertRaises(UnknownOutcomeException):
            self._write(value="another")

    def test_a_stored_handle_resolves_in_another_client(self):
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger("knishioclient").debug("start")
            error = self._lose()
            stored = error.handle.to_json()
            self.assertEqual(self.fake.client().resolve_outcome(RecoveryHandle.from_json(stored)).status, "accepted")
        signature = error.handle.molecule["atoms"][0]["otsFragment"]
        for text in (str(error), repr(error), str(error.handle), repr(error.handle), "\n".join(logs.output)):
            self.assertNotIn(error.handle.recoverySecret, text)
            self.assertNotIn(signature, text)
        copy = pickle.loads(pickle.dumps(error))
        self.assertEqual((copy.handle, str(copy)), (error.handle, str(error)))
        for broken in ("{}", "[]", '{"molecularHash": 1}'):
            with self.assertRaises(ValueError):
                RecoveryHandle.from_json(broken)

    def test_a_lost_login_is_resolved_before_the_next_one(self):
        for genesis in (False, True):
            with self.subTest(genesis=genesis):
                fake = self._fake(genesis=genesis)
                client = fake.client()
                fake.fault["ProposeMolecule"] = commit_then_drop
                with self.assertRaises(UnknownOutcomeException) as raised:
                    client.request_auth_token(client.get_secret())
                del fake.fault["ProposeMolecule"]
                self.assertEqual(len(fake.proposals()), 1)  # no fallback login

                self.assertEqual(client.resolve_outcome(raised.exception.handle).status, "accepted")
                self.assertIsNone(client.client().get_auth_token())
                head = fake.head["position"]
                self.assertTrue(client.request_auth_token(client.get_secret()).success())
                self.assertEqual(fake.proposals()[1]["atoms"][0]["position"], head)
                self.assertTrue(self._write(client).success())

    def test_a_pointer_login_does_not_reuse_an_unresolved_position(self):
        self.fake.fault["ProposeMolecule"] = lambda fake, request: DROP
        for _ in range(2):
            with self.assertRaises(UnknownOutcomeException):
                self.client.request_auth_token(self.fake.secret)
        (login,) = self.fake.proposals()
        self.assertEqual(login["atoms"][0]["position"], self.fake.head_position)

    def _isotopes(self):
        return ["".join(atom["isotope"] for atom in molecule["atoms"]) for molecule in self.fake.proposals()]

    def _lost_in_a_session(self, fault=lambda fake, request: DROP):
        self.fake.sessions = {}
        self.client.request_auth_token(self.fake.secret)
        error = self._lose(fault)
        self.fake.requests.clear()
        return error.handle

    def test_resubmit_without_a_session_signs_in_from_a_fresh_wallet(self):
        handle = self._lost_in_a_session()
        later = self.fake.client()
        later.set_cell_slug("elsewhere")
        self.assertTrue(later.resubmit(handle).success())

        login, molecule = self.fake.proposals()
        self.assertEqual(self._isotopes(), ["UI", "MI"])
        self.assertEqual((login["atoms"][0]["token"], login["cellSlug"]), ("AUTH", "public"))
        self.assertNotEqual(login["atoms"][0]["position"], handle.molecule["atoms"][0]["position"])
        self.assertEqual(molecule, handle.molecule)
        # The unproven session is gone, and the client is as it was
        self.assertEqual((later.client().get_auth_token(), later.cell_slug()), (None, "elsewhere"))
        self.assertIsNone(later.get_authorization_wallet())

    def test_resubmit_replaces_an_expired_session(self):
        self.fake.expires_at = 1
        handle = self._lost_in_a_session()
        self.assertTrue(self.client.resubmit(handle).success())
        self.assertEqual(self._isotopes(), ["UI", "MI"])
        self.assertIsNone(self.client.client().get_auth_token())

    def test_resubmit_uses_and_keeps_a_live_session(self):
        handle = self._lost_in_a_session()
        token = self.client.client().get_auth_token()
        self.assertTrue(self.client.resubmit(handle).success())
        self.assertEqual(self._isotopes(), ["MI"])
        self.assertEqual(self.client.client().get_auth_token(), token)

    def test_resubmit_after_the_validator_dropped_the_session(self):
        handle = self._lost_in_a_session()
        self.fake.sessions.clear()
        with self.assertRaisesRegex(InvalidResponseException, "HTTP 401"):
            self.client.resubmit(handle)
        self.assertTrue(self.client.resubmit(handle).success())
        self.assertEqual(self._isotopes(), ["MI", "UI", "MI"])

    def test_a_failed_sign_in_submits_nothing(self):
        handle = self._lost_in_a_session()
        for fault, error in ((verdict(status="rejected"), AuthorizationRejectedException),
                             (always(429, {}), InvalidResponseException)):
            with self.subTest(error.__name__):
                client = self.fake.client()
                self.fake.requests.clear()
                self.fake.fault["ProposeMolecule"] = fault
                with self.assertRaises(error):
                    client.resubmit(handle)
                self.assertEqual(self._isotopes(), ["UI"])
                del self.fake.fault["ProposeMolecule"]
                with self.assertRaises(UnknownOutcomeException) as raised:  # the position stays blocked
                    client.create_molecule()
                self.assertEqual(raised.exception.molecularHash, handle.molecularHash)

    def test_resubmit_needs_the_identity_that_signed(self):
        handle = self._lost_in_a_session()
        for secret in (None, "ab" * 64):
            client = KnishIOClient(self.fake.url)
            if secret:
                client.set_secret(secret)
            with self.assertRaises(UnauthenticatedException):
                client.resubmit(handle)
        self.assertEqual(self.fake.requests, [])

    def test_no_implicit_sign_in_competes_with_an_unresolved_login(self):
        handle = self._lost_in_a_session()
        client = self.fake.client()
        self.fake.fault["ProposeMolecule"] = lambda fake, request: DROP
        with self.assertRaises(UnknownOutcomeException) as lost:  # the sign-in's own reply is lost
            client.resubmit(handle)
        login = lost.exception.handle
        self.assertNotEqual(login.molecularHash, handle.molecularHash)
        with self.assertRaises(UnknownOutcomeException) as refused:
            client.resubmit(handle)
        self.assertEqual(refused.exception.molecularHash, login.molecularHash)
        self.assertEqual(self._isotopes(), ["UI"])

        del self.fake.fault["ProposeMolecule"]
        self.assertTrue(client.resubmit(login).success())  # a login needs no session
        self.assertTrue(client.resubmit(handle).success())

    def test_a_restored_handle_blocks_its_position(self):
        for ask in ("resolve_outcome", "resubmit"):
            for refused in (False, True):
                with self.subTest(ask, refused=refused):
                    fake = self._fake()
                    error = self._lose(lambda fake, request: DROP, fake.client(), fake)
                    client = fake.client()
                    if ask == "resolve_outcome":
                        self.assertEqual(client.resolve_outcome(error.handle).status, "unknown")
                    else:
                        client.client().set_auth_token("session-token")
                        fake.fault["ProposeMolecule"] = always(429, {}) if refused else lambda fake, request: DROP
                        with self.assertRaises(InvalidResponseException if refused else UnknownOutcomeException):
                            client.resubmit(error.handle)
                    with self.assertRaises(UnknownOutcomeException) as raised:
                        client.create_molecule()
                    self.assertEqual(raised.exception.molecularHash, error.molecularHash)

    def test_a_rejection_next_to_a_field_error_counts(self):
        def fault(fake, request):
            return 200, {**verdict(status="rejected", reason="no")(fake, request)[1], "errors": [{"message": "x"}]}, {}
        self.fake.fault["ProposeMolecule"] = fault
        response = self._write()
        self.assertEqual((response.status(), response.reason()), ("rejected", "no"))

    def test_a_molecule_the_caller_built_makes_the_next_write_read_the_head(self):
        self._write()
        used = self.client.get_remainder_wallet()
        molecule = Molecule(secret=self.fake.secret, bundle=self.client.bundle(), source_wallet=used, cell_slug="public",
                            remainder_wallet=Wallet.create(secret=self.fake.secret, ots_version=2))
        molecule.init_meta({"k": "mine"}, "Audit", "one").sign()
        for through_client in (False, True):
            with self.subTest(through_client=through_client):
                if through_client:
                    source = self.client.get_source_wallet()
                    molecule = Molecule(secret=self.fake.secret, bundle=self.client.bundle(), source_wallet=source, cell_slug="public",
                                        remainder_wallet=Wallet.create(secret=self.fake.secret, ots_version=2))
                    molecule.init_meta({"k": "mine"}, "Audit", "one").sign()
                    mutation = self.client.create_molecule_mutation(MutationProposeMolecule, molecule)
                else:
                    mutation = MutationProposeMolecule(self.client, molecule)
                self.assertTrue(mutation.execute().success())
                self.assertTrue(self._built_write())
                positions = [sent["atoms"][0]["position"] for sent in self.fake.proposals()]
                self.assertEqual(len(set(positions)), len(positions))
                self.assertEqual(positions[-1], molecule.atoms[-1].position)

    def _built_write(self):
        # create_meta always reads the head; this one would use a cached one
        mutation = self.client.create_molecule_mutation(MutationCreateMeta)
        mutation.fill_molecule("Audit", "one", {"k": "v"})
        return mutation.execute().success()


class EncryptedSessionTest(unittest.TestCase):
    def test_the_digest_and_the_secret_travel_inside_the_envelope(self):
        fake = FakeValidator()
        self.addCleanup(fake.close)
        client = fake.client()
        client.request_auth_token(client.get_secret(), encrypt=True)
        fake.fault["ProposeMolecule"] = commit_then_drop
        with self.assertRaises(UnknownOutcomeException) as raised:
            client.create_meta("Audit", "one", {"k": "v"})
        handle = raised.exception.handle
        self.assertEqual(client.resolve_outcome(handle).status, "accepted")

        by_name = {name: (request, encrypted) for name, request, _, encrypted in fake.requests}
        proposal, encrypted = by_name["ProposeMolecule"]
        self.assertTrue(encrypted)
        self.assertEqual(proposal["extensions"], {"knishioRecovery": handle.digest()})
        self.assertTrue(by_name["RecoverMolecule"][1])


if __name__ == "__main__":
    unittest.main()
