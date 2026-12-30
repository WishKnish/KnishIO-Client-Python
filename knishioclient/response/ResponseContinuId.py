# -*- coding: utf-8 -*-
import re

from ..exception import InvalidResponseException
from .Response import Response
from .ResponseWalletList import _wallet_from_data


class ResponseContinuId(Response):
    def payload(self):
        """
        The wallet the identity signs its next molecule with, or None only when the validator
        explicitly answered that there is none.

        :raises InvalidResponseException: the query failed, or (for a query with token USER, which
            every signing path makes) the answer is not a usable USER wallet of the queried bundle
        """
        if self.errors() is not None:
            raise InvalidResponseException(f'ContinuId query failed: {self.errors()}')
        data = self.data()
        if data is None:
            return None

        variables = self.query.variables()
        if not isinstance(data, dict) or data.get('bundleHash') != variables.get('bundle'):
            raise InvalidResponseException('ContinuId query failed: the reply is not a wallet of the queried bundle')
        if variables.get('token') == 'USER' and not (
                data.get('tokenSlug') == 'USER'
                and all(isinstance(data.get(key), str) and re.fullmatch(r'[0-9a-fA-F]{64}', data[key])
                        for key in ('position', 'address'))):
            raise InvalidResponseException('ContinuId query failed: the reply is not a usable USER wallet')
        try:
            return _wallet_from_data(data)
        except (TypeError, ValueError) as error:
            raise InvalidResponseException('ContinuId query failed: the reply is not a usable wallet') from error
