# -*- coding: utf-8 -*-
"""
Every write signs from the identity's ContinuID head, a one-time key. Only an explicit null from the
validator means "no head yet". A failed read used to count as null: the client signed from an invented
position and sent the molecule.
"""

import asyncio
import json
import unittest
from unittest import mock

import aiohttp

from tests.fake_validator import DROP, TRUNCATE, FakeValidator, PlaintextTestCase, always, row

from knishioclient.exception import BaseError
from knishioclient.models import Molecule

ERROR = [{"message": "Failed to fetch ContinuId"}]


def wallet(**changes):
    return lambda fake, request: (200, {"data": {"ContinuId": {
        **row(fake.bundle, "c0ffee" + "0" * 58, "a" * 64, "USER"), **changes}}}, {})


FAULTS = {
    "errors only": always(200, {"errors": ERROR}),
    "errors with data null": always(200, {"data": None, "errors": ERROR}),
    "errors with field null": always(200, {"data": {"ContinuId": None}, "errors": ERROR}),
    "HTTP 500 with a clean null": always(500, {"data": {"ContinuId": None}}),
    "HTTP 500 text": always(500, "Internal Server Error"),
    "HTTP 401 with a clean null": always(401, {"data": {"ContinuId": None}}),
    "missing field": always(200, {"data": {}}),
    "another field": always(200, {"data": {"Balance": None}}),
    "data null": always(200, {"data": None}),
    "not an object": always(200, []),
    "malformed JSON": always(200, '{"data": {"ContinuId": nul'),
    "connection dropped": lambda fake, request: DROP,
    "truncated reply": lambda fake, request: (TRUNCATE, {"data": {"ContinuId": None}}),
    "false": always(200, {"data": {"ContinuId": False}}),
    "empty string": always(200, {"data": {"ContinuId": ""}}),
    "empty list": always(200, {"data": {"ContinuId": []}}),
    "empty object": always(200, {"data": {"ContinuId": {}}}),
    "another bundle": wallet(bundleHash="0" * 64),
    "another token": wallet(tokenSlug="AUTH"),
    "no position": wallet(position=None),
    "short position": wallet(position="abc"),
    "no address": wallet(address=None),
    "address this secret does not derive": wallet(),
}
WRITES = {
    "metadata": lambda client: client.create_meta("Audit", "one", {"k": "v"}),
    "transfer": lambda client: client.transfer_token("a" * 64, "TOK", 1),
    "login": lambda client: client.request_auth_token(client.get_secret()),
    "enhanced metadata": lambda client: asyncio.run(
        client.create_meta_enhanced({"metaType": "Audit", "metaId": "one", "meta": {"k": "v"}})),
}


class HeadReadTest(PlaintextTestCase):
    def _fake(self, **options):
        fake = FakeValidator(**options)
        self.addCleanup(fake.close)
        return fake

    def test_a_failed_head_read_signs_and_sends_nothing(self):
        for write_name, write in WRITES.items():
            fake = self._fake()
            client = fake.client()
            for name, fault in FAULTS.items():
                if write_name == "transfer" and name.startswith("address this"):
                    continue  # the head only names previousPosition here; its key signs nothing
                with self.subTest(write=write_name, fault=name):
                    fake.fault["ContinuId"] = fault
                    with mock.patch.object(Molecule, "sign", autospec=True) as sign:
                        for _ in range(2):  # a second attempt must not get further either
                            if write_name.startswith("enhanced"):
                                self.assertFalse(write(client).success())
                            else:
                                with self.assertRaises(BaseError):
                                    write(client)
                    self.assertEqual((sign.call_count, fake.proposals()), (0, []))

    def test_a_head_read_that_times_out_signs_and_sends_nothing(self):
        for name, write in WRITES.items():
            with self.subTest(name), mock.patch("aiohttp.client.DEFAULT_TIMEOUT", aiohttp.ClientTimeout(total=0.2)):
                fake = self._fake()
                fake.delay["ContinuId"] = 0.6
                client = fake.client()
                with mock.patch.object(Molecule, "sign", autospec=True) as sign:
                    if name.startswith("enhanced"):
                        self.assertFalse(write(client).success())
                    else:
                        with self.assertRaises(BaseError):
                            write(client)
                self.assertEqual((sign.call_count, fake.proposals()), (0, []))

    def test_a_valid_head_is_signed_from(self):
        fake = self._fake()
        client = fake.client()
        self.assertTrue(client.create_meta("Audit", "one", {"k": "v"}).success())
        self.assertEqual(fake.proposals()[0]["atoms"][0]["position"], fake.head_position)
        self.assertEqual(fake.seen("ContinuId")[0]["variables"], {"bundle": fake.bundle, "token": "USER"})

    def test_an_explicit_null_starts_from_a_random_position(self):
        positions = set()
        for _ in range(2):
            fake = self._fake(genesis=True)
            self.assertTrue(fake.client().create_meta("Audit", "one", {"k": "v"}).success())
            positions.add(fake.proposals()[0]["atoms"][0]["position"])
        self.assertEqual(len(positions), 2)

    def test_a_transfer_reads_the_head_before_it_signs(self):
        fake = self._fake()
        self.assertTrue(WRITES["transfer"](fake.client()).success())
        self.assertEqual(len(fake.seen("ContinuId")), 1)
        self.assertEqual(json.dumps([atom["value"] for atom in fake.proposals()[0]["atoms"]]), '["-1000", "1", "999"]')


if __name__ == "__main__":
    unittest.main()
