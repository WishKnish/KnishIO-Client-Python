# -*- coding: utf-8 -*-
import asyncio

from ..exception import (
    AtomsMissingException, InvalidResponseException, MolecularHashMissingException, ReplyLostException, UnknownOutcomeException,
)
from ..response import ResponseProposeMolecule
from ..models import Molecule, RecoveryHandle
from ..models.SigningRecord import RECORD, SigningGuard
from .Mutation import Mutation

# The validator already holds a molecule with this hash; the reply does not say what became of it.
_DUPLICATE_REASON = 'Molecule with this hash already exists'


class MutationProposeMolecule(Mutation):
    def __init__(self, knish_io_client: 'KnishIOClient', molecule: Molecule | dict, query: str = None):
        super(MutationProposeMolecule, self).__init__(knish_io_client, query)
        self.default_query = 'mutation( $molecule: MoleculeInput! ) { ProposeMolecule( molecule: $molecule ) @fields }'
        self.fields = {
            'molecularHash': None,
            'height': None,
            'depth': None,
            'status': None,
            'reason': None,
            'payload': None,
            'createdAt': None,
            'receivedAt': None,
            'processedAt': None,
            'broadcastedAt': None,
        }
        self.__molecule = molecule
        if isinstance(molecule, Molecule) and getattr(molecule, 'signingGuard', None) is None:
            molecule.signingGuard = SigningGuard(knish_io_client)
        self.__remainder_wallet = None
        self.__handle = None
        self.query = query or self.default_query

    def molecule(self):
        return self.__molecule

    def compiled_variables(self, variables: dict = None):
        variables = super(MutationProposeMolecule, self).compiled_variables(variables)
        variables.update({"molecule": self.molecule()})
        return variables

    def create_response(self, response: dict):
        return ResponseProposeMolecule(self, response)

    def remainder_wallet(self):
        return self.__remainder_wallet

    def recovery_handle(self) -> RecoveryHandle | None:
        """The handle of a molecule that was dispatched and not accepted; None otherwise."""
        return self.__handle

    def execute(self, variables: dict = None, fields: dict = None):
        """
        Sends the signed molecule once and returns the validator's decision on it (accepted or
        rejected).

        Any error raised here has a ``handle`` for ``KnishIOClient.resubmit()``, also when the molecule
        could not be sent.

        :raises InvalidResponseException: the validator refused the request with an HTTP status
        :raises UnknownOutcomeException: the molecule may have been delivered but its outcome is not
            known, or its position belongs to an earlier molecule
        """
        request = self.__open(variables, fields)
        try:
            reply = self.client().send(request)
        except ReplyLostException as error:
            raise self.__unknown(error.message) from error
        except InvalidResponseException as error:
            self.__refused(error)
            raise
        except Exception as error:
            self.__not_sent(error)
            raise
        return self.__close(reply)

    async def execute_async(self, variables: dict = None, fields: dict = None):
        """
        As ``execute``, without blocking the caller's event loop.

        :raises UnknownOutcomeException: also when the task is cancelled after the dispatch
        """
        request = self.__open(variables, fields)
        try:
            reply = await self.client().send_async(request)
        except ReplyLostException as error:
            raise self.__unknown(error.message) from error
        except InvalidResponseException as error:
            self.__refused(error)
            raise
        except (Exception, asyncio.CancelledError) as error:
            self.__not_sent(error)
            raise
        return self.__close(reply)

    def resubmit(self, handle: RecoveryHandle):
        """Sends the molecule of ``handle`` again, byte for byte, and classifies the reply."""
        self.__handle = handle
        return self.execute()

    def __open(self, variables, fields) -> dict:
        """The request. The dispatch goes on the record first, so no way of leaving it can forget it."""
        if self.__handle is None:
            if not self.molecule().atoms:
                raise AtomsMissingException()
            if self.molecule().molecularHash is None:
                raise MolecularHashMissingException()
        self.__handle = RECORD.dispatch(self.molecule(), self.__handle, self.knishIO.url())
        self.knishIO._forget_head_unless(self)
        if fields is not None:
            # The outcome cannot be read without these
            fields = {'molecularHash': None, 'status': None, 'reason': None, **fields}
        request = self._prepare(self.compiled_variables(variables), fields)
        request['extensions'] = {'knishioRecovery': self.__handle.digest()}
        return request

    def __unknown(self, why: str) -> UnknownOutcomeException:
        RECORD.lost(self.__handle)
        return UnknownOutcomeException(self.__handle, why)

    def __not_sent(self, error: BaseException):
        RECORD.not_sent(self.__handle)
        error.handle = self.__handle

    def __refused(self, error: InvalidResponseException):
        RECORD.refused(self.__handle, error.code)
        if error.code == 401:
            self.knishIO._note_refused_session()
        error.handle = self.__handle

    def __close(self, reply):
        data = reply.get('data') if isinstance(reply, dict) else None
        result = data.get('ProposeMolecule') if isinstance(data, dict) else None
        if not isinstance(result, dict):
            raise self.__unknown('the reply carries no result')
        if result.get('molecularHash') != self.__handle.molecularHash:
            raise self.__unknown('the reply is not about this molecule')
        status = result.get('status')
        if status not in ('accepted', 'rejected'):
            raise self.__unknown('the reply carries no decision')
        if status == 'rejected' and str(result.get('reason') or '').startswith(_DUPLICATE_REASON):
            raise self.__unknown('the validator already holds this molecule')
        response = self._receive(reply)
        if status == 'accepted':
            RECORD.accepted(self.__handle)
            self.__handle = None
        else:
            RECORD.rejected(self.__handle, result.get('reason'))
            response.set_recovery_handle(self.__handle)
        return response
