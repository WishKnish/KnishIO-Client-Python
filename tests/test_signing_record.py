# -*- coding: utf-8 -*-
"""
The record of signed positions is atomic, shared by every client of the process, and never forgets.
It used to belong to one client object, to hold 10,000 positions, and to be checked before the signature
but written after it, so two threads, or two clients of one secret, could sign with the same key.
"""

import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from tests.fake_validator import DROP, FakeValidator, PlaintextTestCase, always, commit_then_drop

from knishioclient import UnknownOutcomeException
from knishioclient.client.KnishIOClient import KnishIOClient
from knishioclient.exception import AuthorizationRejectedException, BaseError, InvalidResponseException
from knishioclient.libraries import strings
from knishioclient.models import Molecule, Wallet
from knishioclient.mutation import MutationCreateMeta

META = {"metaType": "Audit", "metaId": "one", "meta": {"k": "v"}}
OTHER_SECRET = "ab" * 64


def reject(fake, request):
    molecular_hash = request["variables"]["molecule"]["molecularHash"]
    return 200, fake.verdict(molecular_hash, "rejected", "storage is stopped"), {}


class SigningRecordTest(PlaintextTestCase):
    def setUp(self):
        self.signatures = []
        self.meeting = None  # a barrier every signer waits at, holding the race window open
        real = Molecule.signature_fragments

        def record(molecule, key, encode=True):
            if encode:
                atom = molecule.atoms[0]
                self.signatures.append(((atom.token, atom.position), molecule.molecularHash))
                if self.meeting is not None:
                    try:
                        self.meeting.wait(1)  # long enough for a second signer that is not kept out
                    except threading.BrokenBarrierError:
                        pass
            return real(molecule, key, encode)
        self.enterContext(mock.patch.object(Molecule, "signature_fragments", record))
        self.fake = FakeValidator()
        self.addCleanup(self.fake.close)
        self.client = self.fake.client()

    def _write(self, client=None, value="v"):
        return (client or self.client).create_meta("Audit", "one", {"k": value})

    def _assert_one_molecule_per_key(self):
        signed = {}
        for key, molecular_hash in self.signatures:
            signed.setdefault(key, set()).add(molecular_hash)
        self.assertEqual([key for key, hashes in signed.items() if len(hashes) > 1], [])

    def _meet_at_the_head(self, parties=2):
        """All callers get the same head before any of them signs."""
        heads = threading.Barrier(parties)

        def fault(fake, request):
            heads.wait(10)
        self.fake.fault["ContinuId"] = fault
        self.meeting = threading.Barrier(parties)

    def _outcomes(self, *calls):
        def run(call):
            try:
                return call()
            except BaseError as error:
                return error
        with ThreadPoolExecutor(len(calls)) as pool:
            return list(pool.map(run, calls))

    def _assert_one_was_kept_out(self, results):
        self.assertEqual(len(self.signatures), 1)
        self.assertEqual(len(self.fake.proposals()), 1)
        (refused,) = [result for result in results if isinstance(result, BaseError)]
        self.assertIsInstance(refused, (UnknownOutcomeException, InvalidResponseException))

    def test_threads_sharing_a_client(self):
        self._meet_at_the_head()
        self._assert_one_was_kept_out(self._outcomes(self._write, lambda: self._write(value="other")))

    def test_threads_with_their_own_clients(self):
        self._meet_at_the_head()
        other = self.fake.client()
        self._assert_one_was_kept_out(self._outcomes(self._write, lambda: self._write(other, "other")))

    def test_coroutines_of_two_clients(self):
        self._meet_at_the_head()
        clients = [self.client, self.fake.client()]

        async def main():
            return await asyncio.gather(*(client.create_meta_enhanced(META) for client in clients), return_exceptions=True)
        results = asyncio.run(main())
        self.assertEqual(len(self.signatures), 1)
        self.assertEqual(len(self.fake.proposals()), 1)
        self.assertEqual(len([r for r in results if not isinstance(r, Exception) and r.success()]), 1)

    def test_a_second_client_knows_what_the_first_one_signed(self):
        self.fake.fault["ProposeMolecule"] = always(429, {})
        with self.assertRaises(InvalidResponseException) as raised:
            self._write()
        del self.fake.fault["ProposeMolecule"]
        other = self.fake.client()
        with self.assertRaises(UnknownOutcomeException) as guard:
            self._write(other)
        self.assertEqual(guard.exception.handle, raised.exception.handle)
        self.assertTrue(other.resubmit(guard.exception.handle).success())
        self.assertTrue(self._write().success())
        self._assert_one_molecule_per_key()

    def test_a_molecule_the_caller_built_and_a_mutation_signs(self):
        source = self.client.get_source_wallet()

        def mutation(create):
            return create(Molecule(
                secret=self.fake.secret, bundle=self.client.bundle(), source_wallet=source, cell_slug="public",
                remainder_wallet=Wallet.create(secret=self.fake.secret, ots_version=2)))
        for create in (lambda molecule: self.client.create_molecule_mutation(MutationCreateMeta, molecule),
                       lambda molecule: MutationCreateMeta(self.client, molecule)):
            if not self.signatures:
                mutation(create).fill_molecule("Audit", "one", {"k": "first"})
            with self.assertRaises(UnknownOutcomeException):
                mutation(create).fill_molecule("Audit", "one", {"k": "second"})
        self.assertEqual(len(self.signatures), 1)

    def test_nothing_is_forgotten(self):
        """More molecules than the client used to remember, then a lagging node reports an old head."""
        from knishioclient.models.SigningRecord import RECORD
        old = []
        for rejected in (False, True):
            head = self.fake.head
            if rejected:
                self.fake.fault["ProposeMolecule"] = lambda fake, request: (
                    fake.apply(request["variables"]["molecule"]["atoms"]) or reject(fake, request))
            self._write()
            old.append(head)
        del self.fake.fault["ProposeMolecule"]
        self._write()
        template = self.client.create_molecule().init_meta({"k": "v"}, "Audit", "one")
        template.sign()
        with self.assertRaises(UnknownOutcomeException) as raised:
            self.client.create_molecule(source_wallet=template.sourceWallet)
        handle = raised.exception.handle
        first = handle.molecule["atoms"][0]
        for index in range(10050):
            stand_in = {**handle.molecule, "atoms": [{**first, "position": "%064x" % index}]}
            done = type(handle)(handle.molecularHash, handle.uri, handle.cellSlug, handle.recoverySecret, stand_in)
            RECORD.accepted(done)
        signatures = len(self.signatures)
        for head in old:
            self.fake.head = head
            for client in (self.client, self.fake.client()):
                with self.assertRaisesRegex(InvalidResponseException, "already used"):
                    self._write(client)
        self.assertEqual(len(self.signatures), signatures)

    def test_changing_the_client_changes_nothing(self):
        def switch_secret():
            self.client.set_secret(OTHER_SECRET)
            self.client.set_secret(self.fake.secret)

        def switch_url():
            self.client.set_url("http://127.0.0.1:1/graphql")
            self.client.set_url(self.fake.url)

        def log_out():
            self.client.deinitialize()
            self.client.initialize(self.fake.url)
            self.client.set_secret(self.fake.secret)

        def log_in_elsewhere():
            self.client.request_auth_token(None, "elsewhere")
        head = self.fake.head
        self._write()
        signatures = len(self.signatures)
        for change in (switch_secret, switch_url, lambda: self.client.set_cell_slug("elsewhere"), log_in_elsewhere, log_out):
            change()
            self.fake.head = head
            with self.assertRaisesRegex(InvalidResponseException, "already used"):
                self._write()
        self.assertEqual(len(self.signatures), signatures)

    def test_an_unknown_login_stays_unknown_after_a_refusal(self):
        self.fake.sessions = {}
        self.client.request_auth_token(self.fake.secret)
        self.fake.fault["ProposeMolecule"] = always(429, {})
        with self.assertRaises(InvalidResponseException) as raised:
            self._write()
        write = raised.exception.handle
        self.fake.sessions.clear()
        client = self.fake.client()
        self.fake.fault["ProposeMolecule"] = lambda fake, request: DROP
        with self.assertRaises(UnknownOutcomeException) as raised:
            client.resubmit(write)  # its sign-in is lost
        login = raised.exception.handle
        self.fake.fault["ProposeMolecule"] = always(429, {})
        for _ in range(2):
            with self.assertRaises(InvalidResponseException):
                client.resubmit(login)
        del self.fake.fault["ProposeMolecule"]
        for other in (client, self.fake.client()):
            with self.assertRaisesRegex(UnknownOutcomeException, "is unknown") as guard:
                other.resubmit(write)
            self.assertEqual(guard.exception.molecularHash, login.molecularHash)
        self.assertTrue(client.resubmit(login).success())
        self.assertTrue(client.resubmit(write).success())
        self._assert_one_molecule_per_key()

    def test_a_refusal_during_another_dispatch_does_not_hide_a_lost_one(self):
        self.fake.fault["ProposeMolecule"] = always(429, {})
        with self.assertRaises(InvalidResponseException) as raised:
            self._write()
        handle = raised.exception.handle
        # Two resubmits of one login-free molecule overlap: the first is lost, the second refused
        self.client.client().set_auth_token("session-token")
        self.fake.fault["ProposeMolecule"] = commit_then_drop
        with self.assertRaises(UnknownOutcomeException):
            self.client.resubmit(handle)
        self.fake.fault["ProposeMolecule"] = always(429, {})
        with self.assertRaises(InvalidResponseException):
            self.client.resubmit(handle)
        with self.assertRaisesRegex(UnknownOutcomeException, "is unknown"):
            self.client.create_molecule(source_wallet=Wallet(
                secret=self.fake.secret, token="USER", position=handle.molecule["atoms"][0]["position"], ots_version=2))

    def test_a_rejection_hands_over_the_handle(self):
        self.client.client().set_auth_token("session-token")
        self.fake.fault["ProposeMolecule"] = reject
        response = self._write()
        self.assertEqual(response.status(), "rejected")
        handle = response.recovery_handle()
        self.assertEqual(handle.molecule, self.fake.proposals()[0])
        self.assertNotIn(handle.recoverySecret, str(response))
        with self.assertRaisesRegex(UnknownOutcomeException, "resubmit.. .*temporary.*this process") as guard:
            self._write(value="other")
        self.assertEqual(guard.exception.handle, handle)
        del self.fake.fault["ProposeMolecule"]
        self.assertTrue(self.client.resubmit(handle).success())
        self.assertIsNone(self._write(value="other").recovery_handle())
        self._assert_one_molecule_per_key()

    def test_a_rejected_enhanced_write_and_a_rejected_login_hand_over_the_handle(self):
        self.fake.fault["ProposeMolecule"] = reject
        response = asyncio.run(self.client.create_meta_enhanced(META))
        self.assertEqual(response.recovery_handle().molecule, self.fake.proposals()[0])
        self.assertNotIn(response.recovery_handle().recoverySecret, repr(response))
        with self.assertRaises(AuthorizationRejectedException) as raised:
            self.client.request_auth_token(self.fake.secret)
        self.assertEqual(raised.exception.handle.molecule, self.fake.proposals()[-1])

    def test_a_stored_handle_that_was_rejected_still_blocks_its_position(self):
        self.fake.fault["ProposeMolecule"] = commit_then_drop
        source = self.client.get_source_wallet()
        with self.assertRaises(UnknownOutcomeException) as raised:
            self._write()
        handle = raised.exception.handle
        self.fake.statuses[handle.molecularHash] = "rejected"
        from knishioclient.models import SigningRecord
        with mock.patch.object(SigningRecord, "RECORD", SigningRecord.SigningRecord()) as restarted, \
                mock.patch("knishioclient.client.KnishIOClient.RECORD", restarted):  # as after a restart
            client = self.fake.client()
            self.assertEqual(client.resolve_outcome(handle).status, "rejected")
            with self.assertRaisesRegex(UnknownOutcomeException, "was rejected"):
                client.create_molecule(source_wallet=source)

    def test_a_decided_login_is_not_reopened_by_its_old_handle(self):
        self.fake.fault["ProposeMolecule"] = commit_then_drop
        with self.assertRaises(UnknownOutcomeException) as raised:
            self.client.request_auth_token(self.fake.secret)
        del self.fake.fault["ProposeMolecule"]
        login = raised.exception.handle
        self.assertEqual(self.client.resolve_outcome(login).status, "accepted")
        with self.assertRaises(UnknownOutcomeException):
            self.client.resubmit(login)  # the validator holds it already
        self.fake.recovery = False
        self.assertEqual(self.client.resolve_outcome(login).status, "unknown")
        self.fake.fault["ProposeMolecule"] = always(429, {})
        with self.assertRaises(InvalidResponseException) as raised:
            self._write()
        del self.fake.fault["ProposeMolecule"]
        self.assertTrue(self.client.resubmit(raised.exception.handle).success())  # signs in by itself

    def _refused_at(self, position):
        """A write signed at ``position`` and refused; the head stays there."""
        self.fake.head = {**self.fake.head, "position": position, "address": Wallet(
            secret=self.fake.secret, token="USER", position=position, ots_version=2).address}
        self.fake.fault["ProposeMolecule"] = always(429, {})
        with self.assertRaises(InvalidResponseException):
            self._write()
        del self.fake.fault["ProposeMolecule"]
        self.assertEqual(self.fake.proposals()[-1]["atoms"][0]["position"], position)  # sent as spelled

    def test_every_spelling_of_a_position_is_one_key(self):
        for first, again in (("0a" + "bc" * 31, "0A" + "BC" * 31), ("0A" + "BD" * 31, "0a" + "bd" * 31)):
            with self.subTest(first=first[:4]):
                self._refused_at(first)
                signatures = len(self.signatures)
                self.fake.head = {**self.fake.head, "position": again}
                with self.assertRaises(UnknownOutcomeException):
                    self._write()
                # A caller may spell the number in more ways; they all derive the same key
                for spelling in (again, first.lstrip("0"), "000" + again):
                    wallet = Wallet(secret=self.fake.secret, token="USER", position=spelling, ots_version=2)
                    self.assertEqual(wallet.address, self.fake.head["address"])
                    with self.assertRaises(UnknownOutcomeException):
                        self.client.create_molecule(source_wallet=wallet)
                    built = Molecule(secret=self.fake.secret, bundle=self.client.bundle().upper(), source_wallet=wallet,
                                     remainder_wallet=Wallet.create(secret=self.fake.secret, ots_version=2))
                    with self.assertRaises(UnknownOutcomeException):
                        MutationCreateMeta(self.client, built).fill_molecule("Audit", "one", {"k": "v"})
                self.assertEqual(len(self.signatures), signatures)

    def test_a_head_that_is_not_64_characters_is_malformed(self):
        position = "0a" + "be" * 31
        self._refused_at(position)
        signatures = len(self.signatures)
        for spelling in (position[1:], "0" + position, "0x" + position[2:]):
            self.fake.head = {**self.fake.head, "position": spelling}
            with self.assertRaisesRegex(InvalidResponseException, "not a usable USER wallet"):
                self._write()
        self.assertEqual(len(self.signatures), signatures)

    def test_a_respelled_head_does_not_count_as_moved(self):
        position = "0a" + "bf" * 31
        self.fake.fault["ProposeMolecule"] = reject
        self.fake.head = {**self.fake.head, "position": position, "address": Wallet(
            secret=self.fake.secret, token="USER", position=position, ots_version=2).address}
        self._write()
        self.fake.head = {**self.fake.head, "position": position.upper()}
        with self.assertRaisesRegex(UnknownOutcomeException, "was rejected"):
            self._write()

    def test_an_interrupt_cannot_skip_the_reservation(self):
        real = Molecule.signature_fragments

        def interrupted(molecule, key, encode=True):
            real(molecule, key, encode)
            raise KeyboardInterrupt
        chunk_substr = strings.chunk_substr

        def interrupted_after_signing(*arguments):
            if self.signatures:  # without libkcore, deriving an address comes through here too
                raise KeyboardInterrupt
            return chunk_substr(*arguments)
        places = {
            "as the signature is made": mock.patch.object(Molecule, "signature_fragments", interrupted),
            "as it is written into the atoms": mock.patch(
                "knishioclient.libraries.strings.chunk_substr", interrupted_after_signing),
            "as the handle is made": mock.patch(
                "knishioclient.models.RecoveryHandle.RecoveryHandle.create", side_effect=KeyboardInterrupt),
        }
        for place, patch in places.items():
            with self.subTest(place):
                self.fake = FakeValidator()
                self.addCleanup(self.fake.close)
                self.client = self.fake.client()
                self.signatures.clear()
                with patch, self.assertRaises(KeyboardInterrupt):
                    self._write()
                with self.assertRaises((UnknownOutcomeException, InvalidResponseException)):
                    self._write(value="other")
                self.assertEqual(len(self.signatures), 1)

    def test_an_interrupt_before_the_signature_reserves_nothing(self):
        source = self.client.get_source_wallet()
        molecule = self.client.create_molecule(source_wallet=source).init_meta({"k": "v"}, "Audit", "one")
        with mock.patch.object(Wallet, "generate_key", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            molecule.sign()
        self.assertTrue(self._write().success())

    def test_a_signature_that_fails_reserves_nothing(self):
        with mock.patch.object(Molecule, "signature_fragments", side_effect=MemoryError()):
            with self.assertRaises(MemoryError):
                self._write()
        self.assertTrue(self._write().success())

    def test_a_client_can_be_created_for_another_identity_at_the_same_position(self):
        self._write()
        stranger = KnishIOClient(self.fake.url)
        stranger.set_secret(OTHER_SECRET)
        position = self.signatures[0][0][1]
        stranger.create_molecule(source_wallet=Wallet(secret=OTHER_SECRET, token="USER", position=position))
