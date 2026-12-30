# -*- coding: utf-8 -*-
"""
The cell given to a login applies to the login itself and to every later write. A profile login used to
ignore it.
"""

import unittest

from tests.fake_validator import FakeValidator, PlaintextTestCase, always

from knishioclient.client.KnishIOClient import KnishIOClient
from knishioclient.exception import BaseError


class LoginCellTest(PlaintextTestCase):
    def setUp(self):
        self.fake = FakeValidator()
        self.addCleanup(self.fake.close)
        self.client = KnishIOClient(self.fake.url)

    def _cells(self):
        return [molecule["cellSlug"] for molecule in self.fake.proposals()]

    def _write(self):
        return self.client.create_meta("Audit", "one", {"k": "v"})

    def test_profile_login(self):
        cases = [
            ("given on a fresh client", None, {"cell_slug": "B"}, "B"),
            ("replaces the current one", "A", {"cell_slug": "B"}, "B"),
            ("omitted keeps the current one", "A", {}, "A"),
            ("None clears it", "A", {"cell_slug": None}, None),
        ]
        for name, current, arguments, expected in cases:
            with self.subTest(name):
                self.fake.requests.clear()
                self.client = KnishIOClient(self.fake.url)
                self.client.set_cell_slug(current)
                self.client.request_auth_token(self.fake.secret, **arguments)
                self._write()
                self.assertEqual(self._cells(), [expected, expected])
                self.assertEqual(self.client.cell_slug(), expected)

    def test_guest_login(self):
        for current, arguments, expected in ((None, {"cell_slug": "B"}, "B"), ("A", {}, "A"), ("A", {"cell_slug": None}, None)):
            with self.subTest(current=current, arguments=arguments):
                self.fake.requests.clear()
                self.client.set_cell_slug(current)
                self.client.request_auth_token(**arguments)
                self.assertEqual(self.fake.seen("AccessToken")[0]["variables"]["cellSlug"], expected)

    def test_a_failed_login_to_another_cell_does_not_keep_the_old_session(self):
        self.client.request_auth_token(self.fake.secret, "A")
        self.assertEqual(self.client.client().get_auth_token(), "session-token")
        self.fake.fault["ProposeMolecule"] = always(429, {"errors": [{"message": "slow down"}]})
        self.fake.requests.clear()

        with self.assertRaises(BaseError) as raised:
            self.client.request_auth_token(self.fake.secret, "B")

        self.assertEqual(self._cells(), ["B"])
        self.assertEqual({token for _, _, token, _ in self.fake.requests}, {None})
        self.assertIsNone(self.client.client().get_auth_token())

        del self.fake.fault["ProposeMolecule"]
        self.client.resubmit(raised.exception.handle)  # its position belongs to this molecule
        self.client.request_auth_token(self.fake.secret)
        self._write()
        self.assertEqual(self._cells(), ["B", "B", "B", "B"])

    def test_client_config_cell(self):
        for config, expected in (({"uri": self.fake.url, "cellSlug": "C"}, "C"), ({"uri": self.fake.url}, None)):
            self.fake.requests.clear()
            self.client = KnishIOClient.create_enhanced(config)
            self.client.request_auth_token(self.fake.secret)
            self._write()
            self.assertEqual(self._cells(), [expected, expected])


if __name__ == "__main__":
    unittest.main()
