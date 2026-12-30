# -*- coding: utf-8 -*-
from .Response import Response


class ResponseProposeMolecule(Response):
    __recovery_handle = None

    def recovery_handle(self):
        """For a rejected molecule, the RecoveryHandle to send it again with
        ``KnishIOClient.resubmit()``. That helps only when the reason was temporary (the validator was
        catching up, had stopped writing, or the cell was inactive). None for an accepted molecule."""
        return self.__recovery_handle

    def set_recovery_handle(self, handle: 'RecoveryHandle'):
        self.__recovery_handle = handle

    def data_key(self):
        return 'ProposeMolecule'

    def init_response(self, response: dict):
        # The validator's decision stands even when an optional field of the reply failed to resolve
        data = response.get('data') if isinstance(response, dict) else None
        if isinstance(data, dict) and isinstance(data.get('ProposeMolecule'), dict):
            response = {'data': data}
        super(ResponseProposeMolecule, self).init_response(response)

    def status(self):
        data = self.data()
        return data['status'] if data is not None and 'status' in data else None

    def reason(self):
        data = self.data()
        return data['reason'] if data is not None and 'reason' in data else None

    def hash(self):
        data = self.data()
        return data['molecularHash'] if data is not None and 'molecularHash' in data else None

    def success(self):
        return self.status() == 'accepted'

    def __str__(self):
        target = {
            'status': self.status(),
            'reason': self.reason(),
            'hash': self.hash(),
            'query': str(self.query),
        }

        from ..models import Coder
        return Coder().encode(target)