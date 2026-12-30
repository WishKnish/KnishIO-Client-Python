# -*- coding: utf-8 -*-
import json

from .ResponseProposeMolecule import ResponseProposeMolecule


class ResponseRequestAuthorization(ResponseProposeMolecule):
    def __payload(self, key: str):
        """One field of the auth payload (JSON text or an object); None when it has none."""
        payload = (self.data() or {}).get('payload')
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                return None
        return payload.get(key) if isinstance(payload, dict) else None

    def expires_at(self) -> int | None:
        """When the token expires, in Unix seconds, or None when the validator did not say."""
        try:
            return int(self.__payload('expiresAt'))
        except (TypeError, ValueError):
            return None

    def auth_token(self):
        return self.__payload('token')

    def pub_key(self):
        """The validator's advertised ML-KEM public key from the auth payload (PQ-transport
        Phase E). Mirrors the guest response's pub_key() — the field is named ``key``."""
        return self.__payload('key')
