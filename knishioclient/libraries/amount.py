# -*- coding: utf-8 -*-
"""Token amounts as exact integers.

The ledger stores every token amount as a signed 64-bit integer. A Python float holds whole numbers
exactly only below 2**53, so amounts are never converted to float on the way to the wire.
"""

import re
from decimal import Decimal
from typing import Any

from ..exception import TransferMalformedException

INT64_MIN = -2 ** 63
INT64_MAX = 2 ** 63 - 1
# From 2**53 on, a float no longer tells neighbouring whole numbers apart.
FLOAT_EXACT_LIMIT = 2 ** 53

_WHOLE = re.compile(r'([+-]?)0*([0-9]+)(?:\.0*)?', re.ASCII)


def bounded(number: int, label: str = 'Token amount') -> int:
    """``number``, or TransferMalformedException when it is outside the signed 64-bit range."""
    if not INT64_MIN <= number <= INT64_MAX:
        raise TransferMalformedException(f'{label} is outside the signed 64-bit range')
    return number


def whole(text: str, label: str = 'Token amount') -> int | None:
    """The integer a decimal string spells (``"5"``, ``"-5"``, ``"5.00"``); None when it spells
    anything else (a fraction, an exponent, letters)."""
    match = _WHOLE.fullmatch(text)
    if match is None:
        return None
    sign, digits = match.groups()
    # 19 digits hold every signed 64-bit integer; int() of an arbitrarily long string is refused by Python
    return bounded(int(sign + digits) if len(digits) <= 19 else INT64_MAX + 1, label)


def exact(value: Any, label: str = 'Token amount') -> int:
    """
    A token amount as the exact integer the ledger stores.

    Accepts an int, a decimal string or Decimal without a fraction, and a float that is a whole
    number below 2**53.

    :raises TransferMalformedException: anything else (a fraction, a float too large to be exact,
        an exponent, bool, None), or a value outside the signed 64-bit range
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return bounded(value, label)
    if isinstance(value, str):
        number = whole(value, label)
        if number is not None:
            return number
    elif isinstance(value, float):
        if value.is_integer() and abs(value) < FLOAT_EXACT_LIMIT:
            return int(value)
    elif isinstance(value, Decimal) and value.is_finite():
        if abs(value) > INT64_MAX + 1:
            return bounded(INT64_MAX + 1, label)
        if value == value.to_integral_value():
            return bounded(int(value), label)
    raise TransferMalformedException(f'{label} {value!r} is not an exact whole number')


def from_ledger(value: Any) -> int | float:
    """An amount a validator served: an exact integer, 0 when absent, or a float for the rare
    fractional one (which :func:`exact` then refuses to transfer)."""
    if value is None or value == '':
        return 0
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str) and _WHOLE.fullmatch(value) and len(value) < 64:
        return int(value.partition('.')[0])
    return float(value)
