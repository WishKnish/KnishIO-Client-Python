# -*- coding: utf-8 -*-

from .BaseError import BaseError


class ReplyLostException(BaseError):
    """
    The transport may have delivered a molecule but got no readable reply to it. The client turns it
    into UnknownOutcomeException.
    """
    def __init__(self, message: str = 'No readable reply to a proposed molecule', code: int = 1, *args) -> None:
        super(ReplyLostException, self).__init__(message, code, *args)
