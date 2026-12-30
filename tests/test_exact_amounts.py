# -*- coding: utf-8 -*-
"""
Token amounts are exact integers from the balance query to the signed atoms. They used to pass through
float, so a balance above 2**53 was debited, and returned as change, off by one or more units.
"""

import unittest
from decimal import Decimal
from types import SimpleNamespace

from tests.fake_validator import PlaintextTestCase
from tests.stub_ledger import StubLedger, wallet_row

from knishioclient.client.KnishIOClient import TransferRecipient
from knishioclient.exception import (
    BalanceInsufficientException,
    TransferBalanceException,
    TransferMalformedException,
    TransferUnbalancedException,
)
from knishioclient.libraries import check
from knishioclient.models import Atom, Wallet

TOKEN = "TOK"
INT64_MAX = 2 ** 63 - 1
BIG = 9007199254740993  # 2**53 + 1: a float turns it into ...992
RECIPIENT, OTHER = "a" * 64, "b" * 64


def ledger_with(balance, wallet_type=None):
    ledger = StubLedger()
    ledger.set_balance(TOKEN, wallet_row(Wallet(secret=ledger.secret, token=TOKEN), balance), wallet_type)
    # A recipient without a wallet; the stub's balance is the sender's own
    send = ledger.send

    def reply(request, options=None):
        if "Balance" in request["query"] and request["variables"].get("bundleHash") != ledger.bundle:
            return {"data": {"Balance": None}}
        return send(request, options)
    ledger.send = reply
    return ledger


def values(ledger):
    (molecule,) = ledger.proposals
    return [atom.value for atom in molecule.atoms]


class TransferTest(PlaintextTestCase):
    def test_transfer_wire_values(self):
        cases = [(1000, 1), (2 ** 53 - 1, 1), (BIG, 1), (BIG + 2, 1), (BIG, BIG), (INT64_MAX, 1),
                 (INT64_MAX, INT64_MAX), (INT64_MAX, INT64_MAX - 1), (BIG, 0)]
        for balance, amount in cases:
            with self.subTest(balance=balance, amount=amount):
                ledger = ledger_with(balance)
                ledger.client().transfer_token(RECIPIENT, TOKEN, amount)
                self.assertEqual(values(ledger), [str(-balance), str(amount), str(balance - amount)])
                self.assertEqual(ledger.proposals[0].sourceWallet.balance, balance)

    def test_equal_spellings_of_an_amount(self):
        for amount in (5, 5.0, "5", "5.00", Decimal(5)):
            with self.subTest(repr(amount)):
                ledger = ledger_with(BIG)
                ledger.client().transfer_token(RECIPIENT, TOKEN, amount)
                self.assertEqual(values(ledger), ["-%d" % BIG, "5", str(BIG - 5)])

    def test_ambiguous_or_out_of_range_amounts_are_refused_before_any_request(self):
        for amount in (0.5, float(2 ** 53), 1e18, float("nan"), float("inf"), "0.5", "1e3", "", "abc", "1_0", "٣",
                       None, True, Decimal("0.5"), Decimal("NaN"), Decimal("1e999999"), INT64_MAX + 1, "9" * 5000, [1]):
            with self.subTest(repr(amount)[:40]):
                ledger = ledger_with(INT64_MAX)
                with self.assertRaises(TransferMalformedException):
                    ledger.client().transfer_token(RECIPIENT, TOKEN, amount)
                self.assertEqual((ledger.balance_requests, ledger.proposals), ([], []))

    def test_one_unit_more_than_the_balance_is_refused(self):
        ledger = ledger_with(BIG - 1)
        with self.assertRaises(TransferBalanceException):
            ledger.client().transfer_token(RECIPIENT, TOKEN, BIG)
        self.assertEqual(ledger.proposals, [])

    def test_a_balance_the_ledger_cannot_hold_is_not_spent(self):
        for balance in ("0.5", str(INT64_MAX + 1)):
            with self.subTest(balance):
                ledger = ledger_with(balance)
                with self.assertRaises(TransferMalformedException):
                    ledger.client().transfer_token(RECIPIENT, TOKEN, 0)
                self.assertEqual(ledger.proposals, [])

    def test_several_recipients(self):
        ledger = ledger_with(BIG + 2)
        ledger.client().transfer_tokens(TOKEN, [TransferRecipient(RECIPIENT, amount=BIG), TransferRecipient(OTHER, amount=1)])
        self.assertEqual(values(ledger), [str(-BIG - 2), str(BIG), "1", "1"])

        ledger = ledger_with(INT64_MAX)  # each amount fits, their total does not
        with self.assertRaises(TransferBalanceException):
            ledger.client().transfer_tokens(
                TOKEN, [TransferRecipient(RECIPIENT, amount=INT64_MAX), TransferRecipient(OTHER, amount=INT64_MAX)])
        self.assertEqual(ledger.proposals, [])


class OtherOperationsTest(PlaintextTestCase):
    def test_burn_and_buffer_wire_values(self):
        cases = [
            ("burn_tokens", None, [str(-BIG), "1", str(BIG - 1)]),
            ("deposit_buffer_token", None, [str(-BIG), "1", str(BIG - 1)]),
            ("withdraw_buffer_token", "buffer", [str(-BIG), "1", str(BIG - 1)]),
        ]
        for operation, wallet_type, expected in cases:
            with self.subTest(operation):
                ledger = ledger_with(BIG, wallet_type)
                getattr(ledger.client(), operation)(TOKEN, 1)
                self.assertEqual(values(ledger), expected)

                ledger = ledger_with(BIG - 1, wallet_type)
                with self.assertRaises(BalanceInsufficientException):
                    getattr(ledger.client(), operation)(TOKEN, BIG)
                for amount in (0.5, 1e18):
                    with self.assertRaises(TransferMalformedException):
                        getattr(ledger.client(), operation)(TOKEN, amount)
                self.assertEqual(ledger.proposals, [])

    def test_supply_amounts(self):
        for operation in ("replenish_token", "create_token"):
            for amount in (BIG, INT64_MAX):
                with self.subTest(operation, amount=amount):
                    ledger = ledger_with(0)
                    getattr(ledger.client(), operation)(TOKEN, amount)
                    self.assertEqual(ledger.proposals[0].atoms[0].value, str(amount))
            with self.subTest(operation, amount=0.5):
                ledger = ledger_with(0)
                with self.assertRaises(TransferMalformedException):
                    getattr(ledger.client(), operation)(TOKEN, 0.5)
                self.assertEqual(ledger.proposals, [])

    def test_fusion_wire_values(self):
        ledger = StubLedger()
        source = Wallet(secret=ledger.secret, token=TOKEN)
        ledger.set_balance(TOKEN, wallet_row(source, BIG, ["U1", "U2", "U3"]))
        ledger.client().fuse_token(ledger.bundle, TOKEN, "N", ["U1", "U2"])
        self.assertEqual(values(ledger), [str(-BIG), "1", "1", str(BIG - 2)])

    def test_query_wallets_balances(self):
        ledger = StubLedger()
        ledger.wallets = [wallet_row(Wallet(secret=ledger.secret, token=TOKEN), amount) for amount in (BIG, "0.5", "")]
        self.assertEqual([wallet.balance for wallet in ledger.client().query_wallets()], [BIG, 0.5, 0])


class CheckTest(PlaintextTestCase):
    @staticmethod
    def _molecule(isotopes, amounts):
        return SimpleNamespace(molecularHash="0" * 64, atoms=[
            Atom("p%d" % index, "w%d" % index, isotope, TOKEN, value, None, "walletBundle", RECIPIENT, [], None, index)
            for index, (isotope, value) in enumerate(zip(isotopes, amounts))])

    def test_an_imbalance_of_one_unit_is_found_at_any_size(self):
        for checker, isotopes in ((check.isotope_v, "VV"), (check.isotope_v, "VVV"), (check.isotope_b, "VBV"),
                                  (check.isotope_b, "BVB"), (check.isotope_f, "VVFV")):
            for amount in (1000, BIG, INT64_MAX):
                good = [-amount] + [0] * (len(isotopes) - 2) + [amount]
                bad = [-amount] + [0] * (len(isotopes) - 2) + [amount - 1]
                with self.subTest(isotopes=isotopes, amount=amount):
                    self.assertTrue(checker(self._molecule(isotopes, good)))
                    with self.assertRaises(TransferUnbalancedException):
                        checker(self._molecule(isotopes, bad))

    def test_values_the_ledger_cannot_hold_are_malformed(self):
        for value in (str(INT64_MAX + 1), str(-2 ** 63 - 1), "1e19", "9" * 5000):
            with self.subTest(value[:30]), self.assertRaises(TransferMalformedException):
                check.isotope_v(self._molecule("VVV", ["-1", "1", value]))

    def test_a_fraction_next_to_a_large_amount_has_no_exact_total(self):
        with self.assertRaises(TransferMalformedException):
            check.isotope_v(self._molecule("VVV", [str(-BIG), str(BIG - 1), "0.5"]))

    def test_fractional_molecules_are_still_checked(self):
        self.assertTrue(check.isotope_v(self._molecule("VVV", ["-1.5", "0.5", "1"])))
        with self.assertRaises(TransferUnbalancedException):
            check.isotope_v(self._molecule("VVV", ["-1.5", "0.5", "0.5"]))


if __name__ == "__main__":
    unittest.main()
