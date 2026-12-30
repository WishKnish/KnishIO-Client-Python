# -*- coding: utf-8 -*-

from .BaseError import BaseError


class InvalidResponseException(BaseError):
    """
    Class InvalidResponseException

    When the validator refused the request with an HTTP status, ``code`` is that status.
    """
    def __init__(self, message: str = 'GraphQL did not provide a valid response.', code: int = 2, *args) -> None:
        super(InvalidResponseException, self).__init__(message, code, *args)
