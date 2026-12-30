# -*- coding: utf-8 -*-
"""
The enhanced (async) methods leave the caller's event loop free while a request waits. They used to
block it for as long as the validator took to answer.
"""

import asyncio
import gc
import time
import unittest
import unittest.mock

from tests.fake_validator import FakeValidator, PlaintextTestCase, commit_then_drop

from knishioclient import exception
from knishioclient.models import Molecule

META = {"metaType": "Audit", "metaId": "one", "meta": {"k": "v"}}
CALLS = {
    "query_balance_enhanced": lambda client: client.query_balance_enhanced("TOK"),
    "create_meta_enhanced": lambda client: client.create_meta_enhanced(META),
    "create_token_enhanced": lambda client: client.create_token_enhanced({"token": "NEW", "amount": 5}),
}


class EnhancedAsyncTest(PlaintextTestCase):
    def setUp(self):
        self.fake = FakeValidator()
        self.addCleanup(self.fake.close)
        self.client = self.fake.client()

    def _run(self, main):
        """Runs ``main`` and checks that neither event loop is left with a task or an unhandled error."""
        problems = []

        async def checked():
            asyncio.get_running_loop().set_exception_handler(lambda loop, context: problems.append(context))
            result = await main()
            self.assertEqual(asyncio.all_tasks() - {asyncio.current_task()}, set())
            return result
        result = asyncio.run(checked())
        loop = self.client.client()._HttpClient__transport._loop
        deadline = time.monotonic() + 2
        while asyncio.all_tasks(loop) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(asyncio.all_tasks(loop), set())
        gc.collect()
        self.assertEqual(problems, [])
        return result

    async def _until(self, condition):
        async with asyncio.timeout(10):
            while not condition():
                await asyncio.sleep(0.005)

    def test_the_event_loop_keeps_running_while_a_request_waits(self):
        for name, call in CALLS.items():
            with self.subTest(name):
                self.fake.delay.update(ContinuId=1, ProposeMolecule=1, Balance=1)

                async def main():
                    ticks = []

                    async def beat():
                        while True:
                            ticks.append(time.perf_counter())
                            await asyncio.sleep(0.01)
                    heart = asyncio.create_task(beat())
                    await asyncio.sleep(0.05)
                    started = time.perf_counter()
                    result = await call(self.client)
                    elapsed = time.perf_counter() - started
                    heart.cancel()
                    await asyncio.gather(heart, return_exceptions=True)
                    return result, elapsed, len(ticks), max(b - a for a, b in zip(ticks, ticks[1:]))
                result, elapsed, ticks, gap = self._run(main)
                self.assertTrue(result.success(), result.reason())
                self.assertGreaterEqual(elapsed, 1)
                self.assertLess(gap, 0.4)
                self.assertGreater(ticks, 40)

    def test_concurrent_writes_are_chained_not_signed_from_one_position(self):
        self.fake.delay["ContinuId"] = 0.05

        async def main():
            return await asyncio.gather(*(self.client.create_meta_enhanced(META) for _ in range(3)))
        results = self._run(main)
        self.assertTrue(all(result.success() for result in results))
        atoms = [molecule["atoms"] for molecule in self.fake.proposals()]
        self.assertEqual([signed[0]["position"] for signed in atoms],
                         [self.fake.head_position, atoms[0][-1]["position"], atoms[1][-1]["position"]])

    def test_cancelled_before_the_dispatch_nothing_is_sent(self):
        self.fake.delay["ContinuId"] = 0.5

        async def main():
            running = asyncio.create_task(self.client.create_meta_enhanced(META))
            queued = asyncio.create_task(self.client.create_meta_enhanced(META))
            await self._until(lambda: self.fake.seen("ContinuId"))
            for task in (queued, running):
                task.cancel()
            return await asyncio.gather(running, queued, return_exceptions=True)
        with unittest.mock.patch.object(Molecule, "sign", autospec=True) as sign:
            results = self._run(main)
        self.assertEqual([type(result) for result in results], [asyncio.CancelledError] * 2)
        self.assertEqual((sign.call_count, self.fake.proposals()), (0, []))
        self.fake.delay.clear()
        self.assertTrue(self.client.create_meta("Audit", "one", {"k": "v"}).success())

    def test_cancelled_while_signing_nothing_is_sent(self):
        sign, signing = Molecule.sign, []

        def slow_sign(molecule, *args, **kwargs):
            signing.append(True)
            time.sleep(0.2)
            return sign(molecule, *args, **kwargs)

        async def main():
            task = asyncio.create_task(self.client.create_meta_enhanced(META))
            await self._until(lambda: signing)
            task.cancel()
            return await asyncio.gather(task, return_exceptions=True)
        with unittest.mock.patch.object(Molecule, "sign", slow_sign):
            (result,) = self._run(main)
        self.assertIsInstance(result, asyncio.CancelledError)
        self.assertEqual(self.fake.proposals(), [])
        with self.assertRaises(exception.UnknownOutcomeException) as guard:  # its key is spent
            self.client.create_meta("Audit", "one", {"k": "v"})
        self.assertTrue(self.client.resubmit(guard.exception.handle).success())

    def test_cancelled_after_the_dispatch_the_outcome_is_unknown(self):
        self.fake.delay["ProposeMolecule"] = 3

        async def cancelled():
            task = asyncio.create_task(self.client.create_meta_enhanced(META))
            await self._until(self.fake.proposals)
            task.cancel()
            return await asyncio.gather(task, return_exceptions=True)

        async def timed_out():
            return await asyncio.gather(asyncio.wait_for(self.client.create_meta_enhanced(META), 1.5), return_exceptions=True)

        for main in (cancelled, timed_out):
            with self.subTest(main.__name__):
                self.fake.requests.clear()
                started = time.monotonic()
                (error,) = self._run(main)
                self.assertIsInstance(error, exception.UnknownOutcomeException)
                self.assertLess(time.monotonic() - started, 3)  # it did not wait for the reply
                self.assertEqual([molecule["molecularHash"] for molecule in self.fake.proposals()], [error.molecularHash])
                deadline = time.monotonic() + 20  # the validator finishes what it received
                while (status := self.client.resolve_outcome(error.handle).status) != "accepted" \
                        and time.monotonic() < deadline:
                    time.sleep(0.1)
                self.assertEqual(status, "accepted")

    def test_a_lost_reply_is_raised_not_reported_as_a_failure(self):
        self.fake.fault["ProposeMolecule"] = commit_then_drop
        for name in ("create_meta_enhanced", "create_token_enhanced"):
            with self.subTest(name):
                self.fake.requests.clear()
                with self.assertRaises(exception.UnknownOutcomeException) as raised:
                    self._run(lambda: CALLS[name](self.client))
                self.assertEqual(len(self.fake.proposals()), 1)
                self.client.resolve_outcome(raised.exception.handle)

    def test_a_blocking_write_cannot_overtake_an_asynchronous_one(self):
        self.fake.delay["ContinuId"] = 0.2

        async def main():
            task = asyncio.create_task(self.client.create_meta_enhanced(META))
            await self._until(lambda: self.fake.seen("ContinuId"))
            with self.assertRaisesRegex(exception.CodeException, "asynchronous write is in progress"):
                self.client.create_molecule()
            return await task
        self.assertTrue(self._run(main).success())
        self.assertEqual(len(self.fake.proposals()), 1)


class EncryptedSessionTest(unittest.TestCase):
    def test_enhanced_calls_use_the_encrypted_session(self):
        fake = FakeValidator()
        self.addCleanup(fake.close)
        client = fake.client()
        client.request_auth_token(client.get_secret(), encrypt=True)
        self.assertTrue(client.create_meta_sync(META).success())
        self.assertEqual(asyncio.run(client.query_balance_enhanced("TOK")).payload().balance, 1000)
        self.assertEqual([encrypted for name, _, _, encrypted in fake.requests if name in ("Balance", "ProposeMolecule")],
                         [False, True, True])


if __name__ == "__main__":
    unittest.main()
