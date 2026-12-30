# -*- coding: utf-8 -*-

import json
import re
import secrets
from dataclasses import dataclass, field, fields
from typing import Any, Dict

from ..libraries import crypto
from .base import Coder


@dataclass(frozen=True)
class Outcome:
    """What a validator reports about a molecule: ``status`` is ``accepted``, ``rejected``,
    ``pending`` or ``unknown``; ``reason`` is the reported reason, when there is one."""
    status: str
    reason: str | None = None


@dataclass(frozen=True)
class RecoveryHandle:
    """
    What is needed to find out what happened to one signed molecule after its reply was lost.

    Store it (``to_json()`` / ``from_json()``) wherever secrets are kept: the recovery secret and the
    signed molecule are left out of ``str()`` and ``repr()``, but they are in the JSON.
    """
    molecularHash: str
    uri: str
    cellSlug: str | None
    recoverySecret: str = field(repr=False)
    # The signed proposal input exactly as it was sent
    molecule: Dict[str, Any] = field(repr=False, compare=False)

    @classmethod
    def create(cls, molecule: 'Molecule', uri: str) -> 'RecoveryHandle':
        """A handle with a fresh random recovery secret for a signed molecule."""
        return cls(
            molecularHash=molecule.molecularHash,
            uri=uri,
            cellSlug=molecule.cellSlug,
            recoverySecret=secrets.token_hex(32),
            molecule=json.loads(Coder().encode(molecule)),
        )

    def digest(self) -> str:
        """The commitment to the recovery secret that travels with the proposal."""
        return crypto.recovery_digest(self.molecularHash, self.recoverySecret)

    def to_dict(self) -> Dict[str, Any]:
        return {item.name: getattr(self, item.name) for item in fields(self)}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'RecoveryHandle':
        """:raises ValueError: when the data is not a recovery handle"""
        names = [item.name for item in fields(cls)]
        if not isinstance(data, dict) or any(name not in data for name in names):
            raise ValueError('Not a recovery handle: a field is missing')
        handle = cls(**{name: data[name] for name in names})
        molecule = handle.molecule
        if not crypto.is_signable_hash(handle.molecularHash) \
                or not isinstance(handle.recoverySecret, str) \
                or re.fullmatch(r'[0-9a-f]{64}', handle.recoverySecret) is None \
                or not isinstance(handle.uri, str) \
                or not isinstance(molecule, dict) \
                or molecule.get('molecularHash') != handle.molecularHash \
                or not isinstance(molecule.get('atoms'), list) \
                or not molecule['atoms'] or not isinstance(molecule['atoms'][0], dict):
            raise ValueError('Not a recovery handle: a field is malformed')
        return handle

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, text: str) -> 'RecoveryHandle':
        """:raises ValueError: when the text is not a recovery handle"""
        return cls.from_dict(json.loads(text))
