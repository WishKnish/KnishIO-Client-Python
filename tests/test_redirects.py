# -*- coding: utf-8 -*-
"""
No request follows a redirect: the session token, the recovery secret and the answer to a head read must
not cross to another host.
"""

import unittest

from tests.fake_validator import FakeValidator, PlaintextTestCase, always

from knishioclient import UnknownOutcomeException
from knishioclient.exception import BaseError, InvalidResponseException

STATUSES = (301, 302, 303, 307, 308)


class RedirectTest(PlaintextTestCase):
    def setUp(self):
        self.fake, self.other = FakeValidator(), FakeValidator()
        self.addCleanup(self.fake.close)
        self.addCleanup(self.other.close)
        self.client = self.fake.client()

    def _redirect(self, operation, status, body):
        self.fake.fault[operation] = always(status, body, Location=self.other.url)

    def test_reads_and_unsigned_mutations_fail(self):
        calls = {
            "Balance": lambda: self.client.query_balance("TOK"),
            "ContinuId": lambda: self.client.create_meta("Audit", "one", {"k": "v"}),
            "AccessToken": lambda: self.client.request_auth_token(),
        }
        for operation, call in calls.items():
            for status in STATUSES:
                for body in ({}, "<html>", {"errors": [{"message": "moved"}]}):
                    with self.subTest(operation, status=status, body=body):
                        self._redirect(operation, status, body)
                        with self.assertRaises(InvalidResponseException):
                            call()
        self.assertEqual((self.other.requests, self.fake.proposals()), ([], []))

    def test_a_proposal_is_unknown_and_the_secret_stays(self):
        for status in STATUSES:
            with self.subTest(status):
                fake = FakeValidator()
                self.addCleanup(fake.close)
                client = fake.client()
                fake.fault["ProposeMolecule"] = always(status, {}, Location=self.other.url)
                with self.assertRaises(UnknownOutcomeException) as raised:
                    client.create_meta("Audit", "one", {"k": "v"})
                fake.fault["RecoverMolecule"] = always(status, {}, Location=self.other.url)
                self.assertEqual(client.resolve_outcome(raised.exception.handle).status, "unknown")
        self.assertEqual(self.other.requests, [])

    def test_a_refusal_never_reads_like_a_ledger_rejection(self):
        for status in (400, 401, 403, 404, 413, 429):
            for operation, call in (
                ("ProposeMolecule", lambda: self.client.create_meta("Audit", "one", {"k": "v"})),
                ("ProposeMolecule", lambda: self.client.request_auth_token(self.fake.secret)),
                ("AccessToken", lambda: self.client.request_auth_token()),
            ):
                with self.subTest(operation, status=status):
                    self.setUp()  # another identity: a refused molecule keeps its position
                    self.fake.fault = {operation: always(status, {"errors": [{"message": "refused"}]})}
                    with self.assertRaises(BaseError) as raised:
                        call()
                    self.assertIs(type(raised.exception), InvalidResponseException)
                    self.assertNotIn("reject", str(raised.exception).lower())


if __name__ == "__main__":
    unittest.main()
