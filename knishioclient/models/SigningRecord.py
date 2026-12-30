# -*- coding: utf-8 -*-
"""Which positions this process has signed from, and for which molecule.

A position is a one-time key. The record is shared by every client of the process, is written in the same
step as the signature, and forgets nothing for as long as the process lives.
"""

import hashlib
import os
import threading
from contextlib import contextmanager
from dataclasses import replace

from ..exception import InvalidResponseException, UnknownOutcomeException
from ..libraries import crypto
from .RecoveryHandle import RecoveryHandle

NOT_SENT = 'signed but not sent'
REFUSED = 'refused'
REJECTED = 'rejected'


def _key(bundle: str, token: str, position: str) -> bytes:
    """One entry per one-time key: positions count as the number the key is derived from, however they
    are spelled."""
    number = f'{crypto.position_number(position):x}' if position else ''
    return hashlib.sha256(f'{(bundle or "").lower()}:{token or ""}:{number}'.encode()).digest()


def _signer(molecule) -> tuple:
    """(bundle, token, position) a molecule, model or wire form, is signed with."""
    if isinstance(molecule, dict):
        atom = molecule['atoms'][0]
        return molecule.get('bundle'), atom.get('token'), atom.get('position')
    return molecule.bundle, molecule.atoms[0].token, molecule.atoms[0].position


class _Attempt(object):
    """A signed molecule that is not decided, or whose rejection may be temporary."""

    __slots__ = ('handle', 'verdict', 'unknown', 'in_flight')

    def __init__(self, handle: RecoveryHandle, unknown: bool = False):
        self.handle = handle
        self.verdict = NOT_SENT
        self.unknown = unknown   # once lost, only acceptance or rejection ends this
        self.in_flight = 0

    def undecided(self) -> bool:
        return self.unknown or self.in_flight > 0


class _Signature(object):
    """How far a signature got: about to be made, made, written into the molecule."""

    __slots__ = ('started', 'made', 'complete')

    def __init__(self):
        self.started = self.made = self.complete = False


class SigningRecord(object):
    def __init__(self):
        self.__attempts = {}   # key -> _Attempt
        self.__decided = {}    # key -> molecular hash; never shrinks
        self.renew_locks()

    def renew_locks(self):
        self.__lock = threading.RLock()
        self.__identities = {}

    def require_unused(self, bundle: str, token: str, position: str, molecular_hash: str = None):
        """
        Refuses a position that a molecule other than ``molecular_hash`` was signed from.

        :raises UnknownOutcomeException: with that molecule's handle, while it can still be sent again
        :raises InvalidResponseException: that molecule is decided; the validator lags behind
        """
        key = _key(bundle, token, position)
        with self.__lock:
            attempt = self.__attempts.get(key)
            if attempt is not None and attempt.handle.molecularHash != molecular_hash:
                if attempt.undecided():
                    raise UnknownOutcomeException(
                        attempt.handle, 'resolve it first; nothing else can be signed from its position')
                way_out = 'send the same molecule again with resubmit()'
                if attempt.verdict.startswith(REJECTED):
                    way_out += (' if the reason was temporary (the validator was catching up, had stopped writing, '
                                'or the cell was inactive); otherwise its position cannot be used again by this process')
                raise UnknownOutcomeException(
                    attempt.handle, 'its one-time key is spent, so nothing else can be signed from its position; '
                    + way_out, attempt.verdict)
            if self.__decided.get(key, molecular_hash) != molecular_hash:
                raise InvalidResponseException(
                    'KnishIO: the validator reports a position this process has already used; try again later.')

    @contextmanager
    def signing(self, molecule: 'Molecule', url: str):
        """
        Around the signature of ``molecule``; nobody else signs for this identity meanwhile. The position
        is reserved first and given back only when no signature was made. The body reports to the yielded
        _Signature how far it got, so even an interrupt leaves the reservation right.
        """
        bundle = crypto.generate_bundle_hash(molecule.secret())
        signer = bundle, *_signer(molecule)[1:]
        key = _key(*signer)
        with self.__lock:
            identity = self.__identities.setdefault(bundle, threading.RLock())
        with identity:
            signature = _Signature()
            with self.__lock:
                self.require_unused(*signer, molecule.molecularHash)
                is_new = key not in self.__attempts and key not in self.__decided
                if is_new:
                    self.__decided[key] = molecule.molecularHash
            try:
                yield signature
            except BaseException as error:
                # An interrupt may have hit after the signature was made; any other error is its failure
                interrupted = signature.started and not isinstance(error, Exception)
                if is_new and not signature.made and not interrupted:
                    with self.__lock:
                        del self.__decided[key]
                raise
            finally:
                if is_new and signature.complete:
                    attempt = _Attempt(RecoveryHandle.create(molecule, url))
                    with self.__lock:
                        self.__attempts[key] = attempt
                        self.__decided.pop(key, None)

    def __find(self, handle: RecoveryHandle) -> _Attempt | None:
        attempt = self.__attempts.get(_key(*_signer(handle.molecule)))
        return attempt if attempt is not None and attempt.handle.molecularHash == handle.molecularHash else None

    def handle_of(self, molecule: 'Molecule') -> RecoveryHandle | None:
        with self.__lock:
            attempt = self.__attempts.get(_key(*_signer(molecule))) if molecule.atoms else None
            return attempt.handle if attempt is not None and attempt.handle.molecularHash == molecule.molecularHash \
                else None

    def hold(self, handle: RecoveryHandle):
        """Reserves the position of a molecule from a stored handle, whose outcome nobody here knows."""
        key = _key(*_signer(handle.molecule))
        with self.__lock:
            if self.__decided.get(key) != handle.molecularHash:
                self.__attempts.setdefault(key, _Attempt(handle, unknown=True))

    def dispatch(self, molecule: 'Molecule', handle: RecoveryHandle | None, url: str) -> RecoveryHandle:
        """A signed molecule is about to be sent to ``url``; returns the handle to send it with. Until the
        dispatch is ended by one of the methods below, its outcome counts as unknown."""
        signed = handle.molecule if handle is not None else molecule
        with self.__lock:
            self.require_unused(*_signer(signed), handle.molecularHash if handle is not None else molecule.molecularHash)
            key = _key(*_signer(signed))
            attempt = self.__attempts.get(key)
            if attempt is None:
                attempt = self.__attempts[key] = _Attempt(handle or RecoveryHandle.create(molecule, url))
            elif handle is None and attempt.verdict == NOT_SENT and not attempt.undecided():
                attempt.handle = replace(attempt.handle, uri=url)  # the client may point elsewhere by now
            attempt.in_flight += 1
            return handle or attempt.handle

    def __land(self, handle: RecoveryHandle) -> _Attempt | None:
        attempt = self.__find(handle)
        if attempt is None:
            return None
        attempt.in_flight = max(0, attempt.in_flight - 1)
        key = _key(*_signer(handle.molecule))
        if key in self.__decided and attempt.in_flight == 0:
            del self.__attempts[key]  # sending a decided molecule again cannot reopen it
            return None
        return attempt

    def not_sent(self, handle: RecoveryHandle):
        with self.__lock:
            self.__land(handle)

    def lost(self, handle: RecoveryHandle):
        with self.__lock:
            attempt = self.__land(handle)
            if attempt is not None:
                attempt.unknown = True

    def refused(self, handle: RecoveryHandle, status: int):
        """Refused before it was executed, which decides nothing about another dispatch of it."""
        with self.__lock:
            attempt = self.__land(handle)
            if attempt is not None and not attempt.verdict.startswith(REJECTED):
                attempt.verdict = f'{REFUSED} (HTTP {status})'

    def rejected(self, handle: RecoveryHandle, reason: str | None):
        with self.__lock:
            self.hold(handle)
            attempt = self.__find(handle)
            if attempt is not None:
                attempt.in_flight = 0
                attempt.verdict, attempt.unknown = f'{REJECTED} ({reason or "no reason given"})', False

    def accepted(self, handle: RecoveryHandle):
        with self.__lock:
            self.__decide(handle)

    def __decide(self, handle: RecoveryHandle):
        key = _key(*_signer(handle.molecule))
        self.__decided.setdefault(key, handle.molecularHash)
        if self.__find(handle) is not None:
            del self.__attempts[key]

    def head_is_at(self, bundle: str, position: str):
        """The head has moved away from rejected molecules: their handles are of no use any more."""
        with self.__lock:
            for attempt in list(self.__attempts.values()):
                signer = _signer(attempt.handle.molecule)
                if signer[:2] == (bundle, 'USER') and _key(*signer) != _key(bundle, 'USER', position) \
                        and attempt.verdict.startswith(REJECTED) and not attempt.undecided():
                    self.__decide(attempt.handle)

    def was_rejected_at(self, bundle: str, token: str, position: str) -> bool:
        with self.__lock:
            attempt = self.__attempts.get(_key(bundle, token, position))
            return attempt is not None and attempt.verdict.startswith(REJECTED) and not attempt.undecided()

    def unresolved_login(self, bundle: str) -> RecoveryHandle | None:
        with self.__lock:
            for attempt in self.__attempts.values():
                molecule = attempt.handle.molecule
                if attempt.undecided() and molecule.get('bundle') == bundle and molecule['atoms'][0].get('isotope') == 'U':
                    return attempt.handle
        return None


RECORD = SigningRecord()
if hasattr(os, 'register_at_fork'):
    # Another thread of the parent may have held a lock at the fork; it does not exist in the child
    os.register_at_fork(after_in_child=RECORD.renew_locks)


class SigningGuard(object):
    """Puts the signatures of one molecule on the record. A copy of the molecule keeps the guard; a
    pickled one has none until a mutation takes it."""

    def __init__(self, client: 'KnishIOClient'):
        self.__client = client

    def signing(self, molecule: 'Molecule'):
        return RECORD.signing(molecule, self.__client.url())

    @staticmethod
    def attach_handle(error: BaseException, molecule: 'Molecule'):
        """Gives an error raised after ``molecule`` was signed the handle to send it with later."""
        handle = RECORD.handle_of(molecule)
        if handle is not None:
            error.handle = handle

    def __deepcopy__(self, memo):
        return self

    def __reduce__(self):
        return type(None), ()
