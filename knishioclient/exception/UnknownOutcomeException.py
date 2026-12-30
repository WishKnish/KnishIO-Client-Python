# -*- coding: utf-8 -*-

from .BaseError import BaseError


class UnknownOutcomeException(BaseError):
    """
    A signed molecule was (or may have been) delivered and the client does not know whether the
    ledger accepted it. This is not a rejection.

    ``handle`` (a RecoveryHandle) holds what is needed to find out: pass it to
    ``KnishIOClient.resolve_outcome()``, or to ``KnishIOClient.resubmit()`` to send the identical
    molecule again.

    It is also raised, before anything is signed, when the client is asked to sign a different molecule
    from the position of an earlier one that is unresolved, refused, rejected or not sent: a position is
    a one-time key. ``handle`` is then that earlier molecule's, and the message says what happened to it.
    """
    def __init__(self, handle: 'RecoveryHandle', message: str = 'no usable reply',
                 verdict: str = None) -> None:
        super(UnknownOutcomeException, self).__init__(
            f'Molecule {handle.molecularHash} was {verdict}: {message}' if verdict
            else f'The outcome of molecule {handle.molecularHash} is unknown: {message}'
        )
        self.handle = handle

    def __reduce__(self):
        return _restore, (self.handle, self.message)

    @property
    def molecularHash(self) -> str:
        return self.handle.molecularHash

    @property
    def molecular_hash(self) -> str:
        return self.handle.molecularHash


def _restore(handle, message):
    error = UnknownOutcomeException(handle)
    error._message = message
    error.args = (message, *error.args[1:])
    return error
