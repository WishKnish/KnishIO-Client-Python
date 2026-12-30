# -*- coding: utf-8 -*-
"""
A position is a one-time key: once the client has signed a molecule there, it signs no other one there,
whatever the answer was and even when the molecule was never sent. HTTP refusals, rejections and failed
connections used to free the position, and the next write signed a second molecule with the same key.
"""

import asyncio
import copy
import pickle
import time
from unittest import mock

from tests.fake_validator import FakeValidator, PlaintextTestCase, always, commit_then_drop

from knishioclient import UnknownOutcomeException
from knishioclient.exception import (
    AuthorizationRejectedException, CodeException, InvalidResponseException, MetaMissingException, SignatureMismatchException,
    WrongTokenTypeException,
)
from knishioclient.libraries import check
from knishioclient.models import Molecule, Wallet
from knishioclient.mutation import MutationCreateIdentifier, MutationProposeMolecule

NOWHERE = "http://127.0.0.1:1/graphql"
REFUSALS = (400, 401, 403, 404, 413, 429)
META = {"metaType": "Audit", "metaId": "one", "meta": {"k": "v"}}


def refuse(status):
    return always(status, {"errors": [{"message": "refused"}]})


def reject(move):
    """The ledger rejects the molecule; a real validator moves the head to its I atom."""
    def fault(fake, request):
        molecule = request["variables"]["molecule"]
        fake.statuses[molecule["molecularHash"]] = "rejected"
        if move:
            fake.apply(molecule["atoms"])
        return 200, fake.verdict(molecule["molecularHash"], "rejected", "not the owner"), {}
    return fault


class SpentPositionTest(PlaintextTestCase):
    def setUp(self):
        """Records every signature made, sent or not, and checks at the end that no key signed twice."""
        self.signatures = []
        real = Molecule.signature_fragments

        def record(molecule, key, encode=True):
            if encode:
                atom = molecule.atoms[0]
                self.signatures.append(((atom.token, atom.position), molecule.molecularHash))
            return real(molecule, key, encode)
        self.enterContext(mock.patch.object(Molecule, "signature_fragments", record))
        self.addCleanup(self._assert_no_key_signed_twice)
        self._start()

    def _start(self, **options):
        self.fake = FakeValidator(**options)
        self.addCleanup(self.fake.close)
        self.client = self.fake.client()

    def _write(self, value="v"):
        return self.client.create_meta("Audit", "one", {"k": value})

    def _login(self):
        return self.client.request_auth_token(self.fake.secret)

    def _refused(self, call=None, status=429):
        self.fake.fault["ProposeMolecule"] = refuse(status)
        with self.assertRaises(InvalidResponseException) as raised:
            (call or self._write)()
        del self.fake.fault["ProposeMolecule"]
        return raised.exception

    def _assert_no_key_signed_twice(self):
        signed = {}
        for key, molecular_hash in self.signatures:
            signed.setdefault(key, set()).add(molecular_hash)
        self.assertEqual([hashes for hashes in signed.values() if len(hashes) > 1], [])

    def test_a_refused_write_keeps_its_position(self):
        for status in REFUSALS:
            with self.subTest(status):
                self._start()
                error = self._refused(status=status)
                self.assertEqual(error.code, status)
                (molecule,) = self.fake.proposals()
                self.assertEqual(error.handle.molecule, molecule)
                for call in (lambda: self._write("another"), self._login):
                    with self.assertRaisesRegex(UnknownOutcomeException, "refused .HTTP %d" % status) as guard:
                        call()
                    self.assertEqual(guard.exception.handle, error.handle)
                    self.assertNotIn("is unknown", str(guard.exception))
                self.assertEqual(self.fake.proposals(), [molecule])

    def test_a_refused_write_is_resubmitted(self):
        for status in REFUSALS:
            for signed_in in (False, True):
                with self.subTest(status, signed_in=signed_in):
                    self._start()
                    if signed_in:
                        self._login()
                    handle = self._refused(status=status).handle
                    self.assertTrue(self.client.resubmit(handle).success())
                    self.assertTrue(self._write("another").success())
                    self.assertEqual(self.fake.proposals()[-1]["atoms"][0]["position"],
                                     handle.molecule["atoms"][-1]["position"])
                    self._assert_no_key_signed_twice()

    def test_an_ended_session_needs_one_resubmit(self):
        self.fake.sessions = {}
        self._login()
        self.fake.sessions.clear()
        with self.assertRaises(InvalidResponseException) as raised:
            self._write()
        self.assertTrue(self.client.resubmit(raised.exception.handle).success())
        self.assertEqual([molecule["atoms"][0]["isotope"] for molecule in self.fake.proposals()], ["U", "M", "U", "M"])
        self._login()
        self.assertTrue(self._write("another").success())
        self._assert_no_key_signed_twice()

    def test_after_a_rejection_the_next_write_signs_at_the_moved_head(self):
        self._write()  # leaves a cached head
        self.fake.fault["ProposeMolecule"] = reject(move=True)
        self.assertEqual(self._write().status(), "rejected")
        del self.fake.fault["ProposeMolecule"]
        head = self.fake.head["position"]
        self.assertTrue(self._write("another").success())
        self.assertEqual(self.fake.proposals()[-1]["atoms"][0]["position"], head)
        self._assert_no_key_signed_twice()

    def test_after_a_rejection_an_unmoved_head_is_not_signed_from(self):
        self.fake.fault["ProposeMolecule"] = reject(move=False)
        self._write()
        del self.fake.fault["ProposeMolecule"]
        (molecule,) = self.fake.proposals()
        with self.assertRaisesRegex(UnknownOutcomeException, "rejected .not the owner") as guard:
            self._write("another")
        self.assertEqual(guard.exception.molecularHash, molecule["molecularHash"])
        self.assertEqual(self.fake.proposals(), [molecule])
        # A login has another key to sign with
        self.assertTrue(self._login().success())
        self.assertEqual(self.fake.proposals()[-1]["atoms"][0]["token"], "AUTH")
        self._assert_no_key_signed_twice()

    def test_a_refused_pointer_login_keeps_the_pointer(self):
        error = self._refused(self._login)
        for call in (self._login, self._write):
            with self.assertRaises(UnknownOutcomeException) as guard:
                call()
            self.assertEqual(guard.exception.handle, error.handle)
        self.assertEqual(len(self.fake.proposals()), 1)
        self.assertTrue(self.client.resubmit(error.handle).success())
        self.assertTrue(self._login().success())
        self._assert_no_key_signed_twice()

    def test_a_rejected_pointer_login_falls_back_once_per_login(self):
        self.fake.fault["ProposeMolecule"] = reject(move=False)
        for _ in range(2):
            with self.assertRaises(AuthorizationRejectedException):
                self._login()
        self.assertEqual([molecule["atoms"][0]["token"] for molecule in self.fake.proposals()], ["USER", "AUTH", "AUTH"])
        self._assert_no_key_signed_twice()

    def test_a_refused_first_login_can_be_repeated(self):
        self._start(genesis=True)
        self._refused(self._login)
        self.assertTrue(self._login().success())
        first, second = [molecule["atoms"][0]["position"] for molecule in self.fake.proposals()]
        self.assertNotEqual(first, second)

    def test_a_refused_sign_in_does_not_block_the_next_resubmit(self):
        handle = self._refused().handle
        self._refused(lambda: self.client.resubmit(handle))   # its sign-in is refused
        self.assertTrue(self.client.resubmit(handle).success())
        self._assert_no_key_signed_twice()

    def _unreachable(self, call, operation="ProposeMolecule"):
        """Runs ``call`` with a node that goes away before the request with ``operation``."""
        http = self.client.client()
        send, send_async = http.send, http.send_async

        def away(request):
            http.set_url(NOWHERE if operation in request["query"] else self.fake.url)

        def sync(request, *rest):
            away(request)
            return send(request, *rest)

        async def asynchronous(request, *rest):
            away(request)
            return await send_async(request, *rest)
        with mock.patch.object(http, "send", sync), mock.patch.object(http, "send_async", asynchronous):
            try:
                return call()
            finally:
                http.set_url(self.fake.url)

    def _not_sent(self, call=None):
        with self.assertRaises(OSError) as raised:
            self._unreachable(call or self._write)
        return raised.exception

    def _assert_blocked(self, handle, *calls):
        signatures = len(self.signatures)
        for call in calls or (lambda: self._write("another"), self._login):
            with self.assertRaisesRegex(UnknownOutcomeException, "signed but not sent") as guard:
                call()
            self.assertEqual(guard.exception.handle.molecularHash, handle.molecularHash)
        self.assertEqual(len(self.signatures), signatures)

    def test_a_refused_connection_keeps_the_position(self):
        self._login()
        sent = len(self.fake.proposals())
        error = self._not_sent()
        self.assertNotIsInstance(error, UnknownOutcomeException)
        self.assertEqual(error.handle.molecularHash, self.signatures[-1][1])
        self._assert_blocked(error.handle)
        self.assertEqual(len(self.fake.proposals()), sent)

        self.assertTrue(self._resubmit_from_store(error.handle).success())
        self.assertEqual(self.fake.proposals()[-1], error.handle.molecule)
        self.assertTrue(self._write("another").success())
        self.assertEqual(self.fake.proposals()[-1]["atoms"][0]["position"], error.handle.molecule["atoms"][-1]["position"])

    def _resubmit_from_store(self, handle):
        stored = type(handle).from_json(handle.to_json())
        return self.client.resubmit(type(handle).from_dict({**stored.to_dict(), "uri": self.fake.url}))

    def test_a_resubmit_that_does_not_connect_changes_nothing(self):
        handle = self._not_sent().handle
        again = self._not_sent(lambda: self._resubmit_from_store(handle))
        self.assertEqual(again.handle.molecularHash, handle.molecularHash)
        # the sign-in of a resubmit is refused: the error still points at the molecule
        self._assert_blocked(handle)

    def test_a_request_that_cannot_be_encrypted_keeps_the_position(self):
        self._login()
        self.client.switch_encryption(True)  # this session has no validator key
        with self.assertRaisesRegex(CodeException, "Server public key missing") as raised:
            self._write()
        self.assertEqual(raised.exception.handle.molecularHash, self.signatures[-1][1])
        self.client.switch_encryption(False)
        self._assert_blocked(raised.exception.handle)
        self.assertTrue(self.client.resubmit(raised.exception.handle).success())
        self.assertTrue(self._write("another").success())

    def test_a_check_that_fails_after_signing_keeps_the_position(self):
        with mock.patch.object(check, "ots", side_effect=SignatureMismatchException()):
            with self.assertRaises(SignatureMismatchException) as raised:
                self._write()
        self._assert_blocked(raised.exception.handle)

    def test_a_molecule_the_checks_refuse_is_not_signed(self):
        wallet = self.client.get_source_wallet()
        wallet.token = "OTHER"
        for call, refusal in (
            (lambda: self.client.create_rule("Audit", "one", []), MetaMissingException),
            (lambda: self.client.create_molecule_mutation(
                MutationCreateIdentifier, self.client.create_molecule(source_wallet=wallet)
            ).fill_molecule("email", "a@b.c", "1"), WrongTokenTypeException),
        ):
            with self.assertRaises(refusal) as raised:
                call()
            self.assertIsNone(raised.exception.handle)
        self.assertEqual(self.signatures, [])
        self.assertTrue(self._write().success())

    def test_a_cancellation_after_signing_keeps_the_position(self):
        fragments, signed = Molecule.signature_fragments, []

        def slow(molecule, key, encode=True):
            result = fragments(molecule, key, encode)
            if encode:
                signed.append(True)
                time.sleep(0.2)
            return result

        async def main():
            task = asyncio.create_task(self.client.create_meta_enhanced(META))
            async with asyncio.timeout(10):
                while not signed:
                    await asyncio.sleep(0.005)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError as error:
                return error
        with mock.patch.object(Molecule, "signature_fragments", slow):
            error = asyncio.run(main())
        self.assertEqual(error.handle.molecularHash, self.signatures[-1][1])
        self.assertEqual(self.fake.proposals(), [])
        self._assert_blocked(error.handle)
        self.assertTrue(self.client.resubmit(error.handle).success())
        self.assertTrue(self._write("another").success())

    def test_a_failure_before_signing_reserves_nothing(self):
        with self.assertRaises(InvalidResponseException) as raised:
            self._unreachable(self._write, "ContinuId")
        self.assertIsNone(raised.exception.handle)
        self.fake.delay["ContinuId"] = 0.3

        async def main():
            return await asyncio.gather(
                asyncio.wait_for(self.client.create_meta_enhanced(META), 0.1), return_exceptions=True)
        self.assertIsInstance(asyncio.run(main())[0], TimeoutError)
        self.assertEqual(self.signatures, [])
        self.fake.delay.clear()
        self.assertTrue(self._write().success())

    def test_a_login_that_does_not_connect(self):
        handle = self._not_sent(self._login).handle
        self._assert_blocked(handle)
        self.assertTrue(self._resubmit_from_store(handle).success())
        self.assertTrue(self._login().success())

        self._start(genesis=True)
        self._not_sent(self._login)
        self.assertTrue(self._login().success())
        self.assertEqual([key[0] for key, _ in self.signatures[-2:]], ["AUTH", "AUTH"])

    def test_a_first_write_that_does_not_connect_conflicts_with_nothing(self):
        self._start(genesis=True)
        self._not_sent()
        self.assertTrue(self._write("another").success())

    def test_an_enhanced_write_that_does_not_connect_hands_over_the_handle(self):
        response = self._unreachable(lambda: asyncio.run(self.client.create_meta_enhanced(META)))
        self.assertFalse(response.success())
        self._assert_blocked(response.recovery_handle())

    def test_changing_a_signed_molecule_does_not_sign_it_again(self):
        molecule = self.client.create_molecule().init_meta({"k": "1"}, "Audit", "one")
        molecule.sign()
        molecule.sign()  # the same molecule
        molecule.atoms[0].meta[0]["value"] = "2"
        signatures = len(self.signatures)
        with self.assertRaisesRegex(UnknownOutcomeException, "signed but not sent"):
            molecule.sign()
        self.assertEqual(len(self.signatures), signatures)

    def test_a_molecule_can_still_be_copied(self):
        molecule = self.client.create_molecule().init_meta({"k": "1"}, "Audit", "one")
        for duplicate in (copy.deepcopy(molecule), pickle.loads(pickle.dumps(molecule))):
            self.assertEqual(duplicate.atoms[0].position, molecule.atoms[0].position)

    def test_a_refusal_does_not_decide_an_earlier_unknown_outcome(self):
        self.fake.fault["ProposeMolecule"] = commit_then_drop
        with self.assertRaises(UnknownOutcomeException) as lost:
            self._login()
        self._refused(lambda: self.client.resubmit(lost.exception.handle))
        with self.assertRaisesRegex(UnknownOutcomeException, "is unknown"):
            self.client.create_molecule(source_wallet=self._own(lost.exception.handle.molecule["atoms"][0]["position"]))

    def _own(self, position):
        return Wallet(secret=self.fake.secret, token="USER", position=position, ots_version=2)

    def test_a_molecule_the_caller_signed_reserves_its_position(self):
        def molecule(value):
            built = Molecule(secret=self.fake.secret, bundle=self.client.bundle(), source_wallet=source, cell_slug="public",
                             remainder_wallet=Wallet.create(secret=self.fake.secret, ots_version=2))
            built.init_meta({"k": value}, "Audit", "one").sign()
            return built
        source = self.client.get_source_wallet()
        first = molecule("1")
        self._refused(lambda: MutationProposeMolecule(self.client, first).execute())
        other = molecule("2")
        del self.signatures[-1]  # signed outside the client, which cannot know it
        for call in (lambda: MutationProposeMolecule(self.client, other).execute(), self._write):
            with self.assertRaises(UnknownOutcomeException):
                call()
        self.assertTrue(MutationProposeMolecule(self.client, first).execute().success())
        self._assert_no_key_signed_twice()

    def test_a_validator_that_still_reports_a_used_head(self):
        old = self.fake.head
        self._write()
        self.fake.head = old
        with self.assertRaisesRegex(InvalidResponseException, "already used"):
            self._write("another")
        self.assertEqual(len(self.fake.proposals()), 1)

    def test_an_enhanced_write_hands_over_the_handle_too(self):
        self.fake.fault["ProposeMolecule"] = refuse(429)
        response = asyncio.run(self.client.create_meta_enhanced(META))
        self.assertIn("HTTP 429", response.reason())
        self.assertEqual(response.recovery_handle().molecule, self.fake.proposals()[0])
        self.assertNotIn(response.recovery_handle().recoverySecret, str(response) + repr(response))

    def test_the_refusal_does_not_print_the_secret(self):
        error = self._refused()
        with self.assertRaises(UnknownOutcomeException) as guard:
            self._write("another")
        for shown in (str(error), repr(error), str(guard.exception), repr(guard.exception)):
            self.assertNotIn(error.handle.recoverySecret, shown)
        self.assertEqual(pickle.loads(pickle.dumps(error)).handle, error.handle)
