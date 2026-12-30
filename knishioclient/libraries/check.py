# -*- coding: utf-8 -*-

import json
import math
import re
import base64
import binascii
from datetime import datetime, timedelta, timezone
from hashlib import shake_256 as shake
from ..exception import *
from ..libraries import amount, strings, decimal, crypto
from knishioclient import models
from typing import Any, List

# Validators serve createdAt as an RFC 3339 string; molecules are signed over epoch milliseconds.
_RFC3339_TIMESTAMP = re.compile(
    r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})\Z', re.ASCII
)
_DIGITS = re.compile(r'^\d+\Z', re.ASCII)
# A decimal number as JS Number() reads one: optional sign, digits with an optional fraction (or a
# bare fraction), optional exponent. Python's float() also takes "nan", "inf" and "1_0"; JS does not.
_DECIMAL = re.compile(r'^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?\Z', re.ASCII)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

# Atom versions retried, in order, when a molecule is served without atom versions.
_UNSERVED_ATOM_VERSIONS = ('4', '3')


def atom_value(value: Any) -> int | float:
    """
    An atom value as a finite number, the way JS ``Number(value)`` reads it, but exact: None and an
    empty or blank string are 0, a whole number is an int within the signed 64-bit range the ledger
    stores, a fraction is a float. Anything else (letters, NaN, Infinity, Python-only forms such as
    "1_0", a whole number too large to be exact) raises TransferMalformedException.

    :param value: Any
    :return: int | float
    :raises TransferMalformedException:
    """
    if value is None:
        return 0
    if isinstance(value, int):
        return amount.bounded(int(value), 'Check: atom value')
    if isinstance(value, str):
        text = value.strip()
        if text == '':
            return 0
        if not _DECIMAL.match(text):
            raise TransferMalformedException('Check: atom value %r is not a number' % value)
        number = amount.whole(text, 'Check: atom value')
        if number is not None:
            return number
        number = float(text)
    elif isinstance(value, float):
        number = value
    else:
        raise TransferMalformedException('Check: atom value %r is not a number' % (value,))
    if not math.isfinite(number):
        raise TransferMalformedException('Check: atom value %r is not a finite number' % (value,))
    return amount.exact(number, 'Check: atom value') if number.is_integer() else number


def total_value(values: List) -> int | float:
    """The sum of atom values: exact for whole numbers. A fraction next to a whole number a float
    cannot hold has no exact sum, and is refused."""
    if any(isinstance(value, float) for value in values) \
            and any(abs(value) >= amount.FLOAT_EXACT_LIMIT for value in values):
        raise TransferMalformedException('Check: atom values mix fractions with amounts too large to add exactly')
    return sum(values)


def verify(molecule: 'Molecule', sender: 'Wallet' = None, signed: bool = True) -> bool:
    """
    :param molecule: Molecule
    :param sender: Wallet default None
    :param signed: bool default True - False checks everything but the signature
    :return: bool
    :raises BaseError:
    """
    # Order mirrors the JavaScript reference (CheckMolecule.verify): the cross-isotope
    # validators run before isotope_v, which delegates conservation to them whenever B/F
    # atoms are present. `index` is Python-specific and has no JS counterpart.
    for fun in (
        'molecular_hash',
        'ots',
        'batch_id',
        'continu_id',
        'isotope_m',
        'isotope_c',
        'isotope_t',
        'isotope_i',
        'isotope_r',
        'isotope_u',
        'isotope_p',
        'isotope_a',
        'isotope_b',
        'isotope_f',
        'isotope_v',
        'index',
    ):
        # `fun in 'isotope_v'` was a SUBSTRING test, not equality. It happened to behave
        # correctly for the tuple above, but any short name added later (e.g. 'ots' is
        # already safe, but 'i', 'v' or 'so' would not be) would silently be dispatched
        # with the wrong arity.
        if fun == 'ots' and not signed:
            continue
        if fun == 'isotope_v':
            globals()[fun](molecule, sender)
        else:
            globals()[fun](molecule)
    return True


def batch_id(molecule: 'Molecule') -> bool:
    """
    Mirrors JS CheckMolecule.batchId: when the signing atom is a V atom with a batch id, the last V
    atom (the remainder) carries the same batch id and every V atom carries one.

    :param molecule: Molecule
    :return: bool
    :raise [BatchIdException, MolecularHashMissingException, AtomsMissingException]
    """
    missing(molecule)
    signing_atom = molecule.atoms[0]
    if signing_atom.isotope == 'V' and signing_atom.batchId is not None:
        v_atoms = isotope_filter('V', molecule.atoms)
        if signing_atom.batchId != v_atoms[-1].batchId:
            raise BatchIdException('Check::batch_id() - the remainder batch id differs from the signer\'s')
        for atom in v_atoms:
            if atom.batchId is None:
                raise BatchIdException('Check::batch_id() - a V atom has no batch id')
    return True


def continu_id(molecule: 'Molecule') -> bool:
    """
    :param molecule: Molecule
    :return: bool
    :raise [AtomsMissingException, MolecularHashMissingException, AtomsMissingException]
    """
    missing(molecule)
    atom = molecule.atoms[0]
    if atom.token == 'USER' and len(isotope_filter('I', molecule.atoms)) < 1:
        raise AtomsMissingException('Check::continu_id() - Molecule is missing required ContinuID Atom!')
    return True


def isotope_t(molecule: 'Molecule') -> bool:
    """
    :param molecule: Molecule
    :return: bool
    :raise [MetaMissingException, AtomIndexException, WrongTokenTypeException, MolecularHashMissingException,
     AtomsMissingException]
    """
    missing(molecule)

    for atom in isotope_filter('T', molecule.atoms):
        meta = models.Meta.aggregate_meta(models.Meta.normalize_meta(atom.meta))
        meta_type = (atom.metaType or '').lower()

        if meta_type == 'wallet':
            for key in ('position', 'bundle',):
                if not meta.get(key):
                    raise MetaMissingException('No or not defined %s in meta' % key)
        for key in ('token',):
            if not meta.get(key):
                raise MetaMissingException('No or not defined %s in meta' % key)
        if atom.token != 'USER':
            raise WrongTokenTypeException('Invalid token name for %s isotope' % atom.isotope)
        if atom.index != 0:
            raise AtomIndexException('Invalid isotope "%s" index' % atom.isotope)
    return True


def isotope_c(molecule: 'Molecule') -> bool:
    """
    :param molecule: Molecule
    :return: bool
    :raise [AtomIndexException, WrongTokenTypeException, MolecularHashMissingException, AtomsMissingException]
    """
    missing(molecule)

    for atom in isotope_filter('C', molecule.atoms):
        if atom.token != 'USER':  # equality (was `not in 'USER'`, a substring test); mirror JS/PHP isotopeC
            raise WrongTokenTypeException('Invalid token name for %s isotope' % atom.isotope)
        if atom.index != 0:
            raise AtomIndexException('Invalid isotope "%s" index' % atom.isotope)
    return True


def isotope_i(molecule: 'Molecule') -> bool:
    """
    :param molecule: Molecule
    :return: bool
    :raise [AtomIndexException, WrongTokenTypeException, MolecularHashMissingException, AtomsMissingException]
    """
    missing(molecule)

    for atom in isotope_filter('I', molecule.atoms):
        if atom.token != 'USER':
            raise WrongTokenTypeException('Invalid token name for %s isotope' % atom.isotope)
        if atom.index == 0:
            raise AtomIndexException('Invalid isotope "%s" index' % atom.isotope)
    return True


def isotope_r(molecule: 'Molecule') -> bool:
    """
    Mirrors JS CheckMolecule.isotopeR: a policy may hold only read/write, and a rule must be a
    non-empty array of well-formed rules. The validator rejects these at Tier 2, after it has
    consumed the signing key, so they must fail here first.

    :param molecule: Molecule
    :return: bool
    :raise [MetaMissingException, RuleArgumentException, MolecularHashMissingException, AtomsMissingException]
    """
    missing(molecule)

    for atom in isotope_filter('R', molecule.atoms):
        metas = models.Meta.aggregate_meta(models.Meta.normalize_meta(atom.meta))

        if metas.get('policy'):
            policy = json.loads(metas['policy'])
            if not isinstance(policy, dict) or not all(key in ('read', 'write') for key in policy):
                raise MetaMissingException('Check::isotopeR() - Mixing rules with politics!')

        if metas.get('rule'):
            rules = json.loads(metas['rule'])
            if not isinstance(rules, list):
                raise MetaMissingException('Check::isotopeR() - Incorrect rule format!')
            for item in rules:
                if not isinstance(item, dict):
                    raise MetaMissingException('Check::isotopeR() - Incorrect rule format!')
                models.Rule.to_object(item)
            if len(rules) < 1:
                raise MetaMissingException('Check::isotopeR() - No rules!')
    return True


def isotope_u(molecule: 'Molecule') -> bool:
    """
    :param molecule: Molecule
    :return: bool
    :raise [AtomIndexException, MolecularHashMissingException, AtomsMissingException]
    """
    missing(molecule)

    for atom in isotope_filter('U', molecule.atoms):
        # AUTH for a first login; USER for a re-login signed from the identity's ContinuID wallet
        if atom.token not in ('AUTH', 'USER'):
            raise WrongTokenTypeException('Invalid token name for %s isotope' % atom.isotope)
        if atom.index != 0:
            raise AtomIndexException('Invalid isotope "%s" index' % atom.isotope)
    return True


def isotope_m(molecule: 'Molecule') -> bool:
    """
    :param molecule: Molecule
    :return: bool
    :raise [MetaMissingException, WrongTokenTypeException, PolicyInvalidException,
     MolecularHashMissingException, AtomsMissingException]
    """
    missing(molecule)
    policy_keys = ('readPolicy', 'writePolicy')

    for atom in isotope_filter('M', molecule.atoms):
        if len(atom.meta) < 1:
            raise MetaMissingException()
        if atom.token != 'USER':
            raise WrongTokenTypeException('Invalid token name for %s isotope' % atom.isotope)

        # Mirrors JS CheckMolecule.isotopeM: every policy entry other than readPolicy/writePolicy
        # names a key present in the meta, and lists only bundle hashes, "all" or "self".
        metas = models.Meta.aggregate_meta(models.Meta.normalize_meta(atom.meta))
        for key in policy_keys:
            if not metas.get(key):
                continue
            policy = json.loads(metas[key])
            for policy_name, policy_value in policy.items():
                if policy_name in policy_keys:
                    continue
                if policy_name not in metas:
                    raise PolicyInvalidException('%s is missing from the meta.' % policy_name)
                for value in policy_value:
                    if not (isinstance(value, str) and models.Wallet.is_bundle_hash(value)) \
                            and value not in ('all', 'self'):
                        raise PolicyInvalidException('%s does not correspond to the format of the policy.' % value)

    return True


def isotope_p(molecule: 'Molecule') -> bool:
    """
    Verification of P-isotope (Peering) atoms. Mirrors CheckMolecule.isotopeP() in JS.

    :param molecule: Molecule
    :return: bool
    :raises [WrongTokenTypeException, MetaMissingException]:
    """
    missing(molecule)

    for atom in isotope_filter('P', molecule.atoms):
        if atom.token != 'USER':
            raise WrongTokenTypeException(
                'Check::isotope_p() - "%s" is not a valid Token slug for "%s" isotope Atoms!'
                % (atom.token, atom.isotope)
            )

        metas = models.Meta.aggregate_meta(models.Meta.normalize_meta(atom.meta))

        if not metas.get('peerHost'):
            raise MetaMissingException(
                'Check::isotope_p() - Required meta field "peerHost" is missing!'
            )

    return True


def isotope_a(molecule: 'Molecule') -> bool:
    """
    Verification of A-isotope (Append Request) atoms. Mirrors CheckMolecule.isotopeA() in JS.

    :param molecule: Molecule
    :return: bool
    :raises [WrongTokenTypeException, MetaMissingException]:
    """
    missing(molecule)

    for atom in isotope_filter('A', molecule.atoms):
        if atom.token != 'USER':
            raise WrongTokenTypeException(
                'Check::isotope_a() - "%s" is not a valid Token slug for "%s" isotope Atoms!'
                % (atom.token, atom.isotope)
            )

        if not atom.metaType:
            raise MetaMissingException('Check::isotope_a() - Required field "metaType" is missing!')

        if not atom.metaId:
            raise MetaMissingException('Check::isotope_a() - Required field "metaId" is missing!')

        metas = models.Meta.aggregate_meta(models.Meta.normalize_meta(atom.meta))

        if not metas.get('action'):
            raise MetaMissingException(
                'Check::isotope_a() - Required meta field "action" is missing!'
            )

    return True


def isotope_b(molecule: 'Molecule') -> bool:
    """
    Verification of B-isotope (Buffer/Exchange) atoms. Mirrors CheckMolecule.isotopeB() in JS.

    Buffer molecules are cross-isotope: their V atoms do not balance on their own because
    a B atom absorbs the difference. isotope_v() therefore skips its V-only conservation
    whenever B/F atoms are present, and conservation is enforced here over the combined
    V+B set instead.

    :param molecule: Molecule
    :return: bool
    :raises [MetaMissingException, TransferMalformedException, TransferUnbalancedException]:
    """
    missing(molecule)

    atoms = isotope_filter('B', molecule.atoms)

    if len(atoms) == 0:
        return True

    for atom in atoms:
        # B atoms must reference a wallet bundle
        if atom.metaType != 'walletBundle':
            raise MetaMissingException(
                'Check::isotope_b() - B-isotope atoms must have metaType "walletBundle"!'
            )

        if not atom.metaId:
            raise MetaMissingException('Check::isotope_b() - B-isotope atoms must have a metaId!')

        atom_value(atom.value)

    # V+B balance conservation: sum of all V and B atom values must equal zero
    v_atoms = isotope_filter('V', molecule.atoms)
    if len(v_atoms) > 0:
        total = total_value([atom_value(atom.value) for atom in v_atoms + atoms])
        if not decimal.equal(total, 0):
            raise TransferUnbalancedException(
                'Check::isotope_b() - V+B atom values do not balance to zero!'
            )

    return True


def isotope_f(molecule: 'Molecule') -> bool:
    """
    Verification of F-isotope (Fusion/NFT) atoms. Mirrors CheckMolecule.isotopeF() in JS.

    Identical to isotope_b() plus a non-negative-value rule. Must stay paired with the
    has_cross_isotope gate in isotope_v(), which is keyed on B *or* F: without this check
    an F-isotope molecule would skip V-only conservation with nothing validating V+F.

    :param molecule: Molecule
    :return: bool
    :raises [MetaMissingException, TransferMalformedException, TransferUnbalancedException]:
    """
    missing(molecule)

    atoms = isotope_filter('F', molecule.atoms)

    if len(atoms) == 0:
        return True

    for atom in atoms:
        if atom.metaType != 'walletBundle':
            raise MetaMissingException(
                'Check::isotope_f() - F-isotope atoms must have metaType "walletBundle"!'
            )

        if not atom.metaId:
            raise MetaMissingException('Check::isotope_f() - F-isotope atoms must have a metaId!')

        value = atom_value(atom.value)

        if value < 0:
            raise TransferMalformedException(
                'Check::isotope_f() - F-isotope atom value must not be negative!'
            )

    # V+F balance conservation: sum of all V and F atom values must equal zero
    v_atoms = isotope_filter('V', molecule.atoms)
    if len(v_atoms) > 0:
        total = total_value([atom_value(atom.value) for atom in v_atoms + atoms])
        if not decimal.equal(total, 0):
            raise TransferUnbalancedException(
                'Check::isotope_f() - V+F atom values do not balance to zero!'
            )

    return True


def isotope_v(molecule: 'Molecule', sender: 'Wallet' = None) -> bool:
    """
    Verification of V-isotope molecules checks to make sure that:
    1. we're sending and receiving the same token
    2. we're only subtracting on the first atom

    :param molecule: Molecule
    :param sender: Wallet default None
    :return: bool
    :raises [MolecularHashMissingException, AtomsMissingException, TransferMismatchedException, TransferToSelfException, TransferUnbalancedException, TransferBalanceException, TransferRemainderException]:
    """
    missing(molecule)

    # No isotopes "V" unnecessary and verification
    if len(isotope_filter('V', molecule.atoms)) == 0:
        return True

    # Grabbing the first atom
    # Looping through each V-isotope atom
    values, first_atom = [], molecule.atoms[0]

    # B/F isotope molecules have V-atoms that don't sum to zero on their own (the B/F
    # atom absorbs the difference), so the plain V-conservation checks are skipped when
    # a cross-isotope is present — conservation is enforced by isotope_b()/isotope_f().
    # Keyed on isotope PRESENCE, not atom shape: a deposit is [V,B,V] and a withdraw is
    # [B,V,B], and a shape-based test accepts the first while rejecting the second.
    has_cross_isotope = len(isotope_filter('B', molecule.atoms)) > 0 \
        or len(isotope_filter('F', molecule.atoms)) > 0

    # Mirrors JS CheckMolecule.js:507. Two corrections against the previous form:
    #   - gated on cross-isotope, so buffer molecules do not take this branch at all
    #   - counts V atoms, not total atoms (JS tests isotopeV.length === 2)
    v_atoms = isotope_filter('V', molecule.atoms)
    if not has_cross_isotope and first_atom.isotope == 'V' and len(v_atoms) == 2:
        end_atom = v_atoms[len(v_atoms) - 1]
        if first_atom.token != end_atom.token:
            raise TransferMismatchedException()
        if atom_value(end_atom.value) < 0:
            raise TransferMalformedException()
        # Conservation for 2-atom transfers (JS :519-521). This branch returns early, so
        # without it the general sum check below is never reached and a two-atom transfer
        # that creates or destroys value is accepted.
        if not decimal.equal(
            total_value([atom_value(first_atom.value), atom_value(end_atom.value)]), 0
        ):
            raise TransferUnbalancedException()
        return True

    for index, v_atom in enumerate(molecule.atoms):

        #  Not V? Next...
        if 'V' != v_atom.isotope:
            continue

        value = atom_value(v_atom.value)

        # Making sure all V atoms of the same token
        if v_atom.token != first_atom.token:
            raise TransferMismatchedException()

        # Checking non-primary atoms
        if index > 0:

            # Negative V atom in a non-primary position?
            try:
                cmp_result = decimal.cmp(value, 0.0)
                if cmp_result is not None and cmp_result < 0:
                    raise TransferMalformedException()
            except (TypeError, AttributeError):
                # If comparison fails, skip this check (malformed molecule)
                pass

            # Cannot be sending and receiving from the same address.
            # A shadow/batched recipient atom has no walletAddress (keyed by
            # bundle + batchId), so it can never be a self-transfer — skip the
            # check rather than crash on `None in <str>`.
            if v_atom.walletAddress and first_atom.walletAddress \
                    and v_atom.walletAddress == first_atom.walletAddress:
                raise TransferToSelfException()

        # Adding this Atom's value to the total sum
        values.append(value)

    total = total_value(values)

    # V-only conservation: all V atoms must sum to zero (skipped for B/F cross-isotope,
    # where isotope_b()/isotope_f() own conservation over the combined set)
    if not has_cross_isotope and not decimal.equal(total, 0):
        raise TransferUnbalancedException()

    # If we're provided with a senderWallet argument, we can perform additional checks
    if sender is not None:
        remainder = total_value([atom_value(sender.balance), atom_value(first_atom.value)])

        # Is there enough balance to send?
        try:
            cmp_result = decimal.cmp(remainder, 0)
            if cmp_result is not None and cmp_result < 0:
                raise TransferBalanceException()
        except (TypeError, AttributeError):
            # If comparison fails, skip this check (malformed molecule)
            pass

        # Does the remainder match what should be there in the source wallet, if provided?
        # After all atoms are applied, the sum should be 0, so remainder should also be 0.
        # Skipped for cross-isotope (B/F) — conservation is validated by isotope_b()/isotope_f()
        if not has_cross_isotope and not decimal.equal(remainder, 0):
            raise TransferRemainderException()
    # No senderWallet, but have a remainder?
    elif not has_cross_isotope and not decimal.equal(total, 0):
        raise TransferRemainderException()

    # Looks like we passed all the tests!
    return True


def index(molecule: 'Molecule') -> bool:
    """
    :param molecule: Molecule
    :return: bool
    :raises [MolecularHashMissingException, AtomsMissingException, AtomIndexException]:
    """
    missing(molecule)

    if len([atom for atom in molecule.atoms if atom.index is None]) != 0:
        raise AtomIndexException()

    return True


def molecular_hash(molecule: 'Molecule') -> bool:
    """
    Verifies if the hash of all the atoms matches the molecular hash to ensure content has not been messed with

    :param molecule: Molecule
    :return: bool
    :raises [MolecularHashMissingException, AtomsMissingException, MolecularHashMismatchException]:
    """

    missing(molecule)

    if molecule.molecularHash != models.Atom.hash_atoms(molecule.atoms):
        raise MolecularHashMismatchException()

    return True


def ots(molecule: 'Molecule') -> bool:
    """
    This section describes the function DecodeOtsFragments(Om, Hm), which is used to transform a collection
    of signature fragments Om and a molecular hash Hm into a single-use wallet address to be matched against
    the sender’s address.

    :param molecule: Molecule
    :return: bool
    :raises [MolecularHashMissingException, AtomsMissingException, SignatureMalformedException, SignatureMismatchException]:
    """
    missing(molecule)
    if not crypto.is_signable_hash(molecule.molecularHash):
        raise SignatureMalformedException()

    # Determine first atom
    first_atom = molecule.atoms[0]
    # Rebuilding OTS out of all the atoms
    key = ''.join([getattr(atom, 'otsFragment', None) or '' for atom in molecule.atoms])

    # 2048 (v1) or 8192 (v2) characters is raw hex; anything else must be strict base64
    if len(key) not in (2048, 8192):
        try:
            key = base64.b64decode(key, validate=True).hex()
        except (binascii.Error, ValueError):
            raise SignatureMalformedException()
        if len(key) not in (2048, 8192):
            raise SignatureMalformedException()

    key_fragments = molecule.signature_fragments(key, False)

    # Absorb the hashed Kk into the sponge to receive the digest Dk
    sponge = shake()
    sponge.update(strings.encode(key_fragments))
    digest = sponge.hexdigest(1024)

    # Squeeze the sponge to retrieve a 128 byte (64 character) string that should match the sender’s
    # wallet address
    sponge = shake()
    sponge.update(strings.encode(digest))
    address = sponge.hexdigest(32)

    if address != first_atom.walletAddress:
        raise SignatureMismatchException()

    return True


def isotope_filter(isotope: str, atoms: List) -> List:
    """
    :param isotope: str
    :param atoms: List
    :return: List
    """
    return [atom for atom in atoms if isotope == atom.isotope]


def missing(molecule: 'Molecule') -> None:
    """
    :param molecule: Molecule
    """
    # No molecular hash?
    if molecule.molecularHash is None:
        raise MolecularHashMissingException()

    # Do we even have atoms?
    if len(molecule.atoms) < 1:
        raise AtomsMissingException()


def to_signed_timestamp(value: Any) -> str | None:
    """
    Normalizes a served createdAt to the epoch-millisecond string molecules are signed over.

    None or "" -> None; an integer -> its decimal string; a digit-only string -> unchanged; an
    RFC 3339 timestamp -> epoch milliseconds (fraction truncated to 3 digits, offset applied);
    any other string -> unchanged; any other type -> None.

    :param value: Any
    :return: str | None
    """
    if value is None or value == '':
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if not isinstance(value, str):
        return None
    if _DIGITS.match(value):
        return value
    match = _RFC3339_TIMESTAMP.match(value)
    if match is None:
        return value
    seconds, fraction, offset = match.groups()
    fraction = (fraction or '')[:3].ljust(3, '0')
    try:
        moment = datetime.fromisoformat(f"{seconds}.{fraction}{'+00:00' if offset == 'Z' else offset}")
    except ValueError:
        return value
    return str((moment - _EPOCH) // timedelta(milliseconds=1))


def _served_string(value: Any) -> str | None:
    """A served scalar as the string it is signed as (JS String(value)); None stays None."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    return str(value)


def _served_meta(metas_json: Any) -> List[dict]:
    """Served metasJson as [{key, value}]: a JSON array is used as is, a JSON object by its entries."""
    if not isinstance(metas_json, str):
        return []
    try:
        parsed = json.loads(metas_json)
    except ValueError:
        return []
    if isinstance(parsed, dict):
        items = [{'key': key, 'value': value} for key, value in parsed.items()]
    elif isinstance(parsed, list):
        items = [item for item in parsed if isinstance(item, dict)]
    else:
        return []
    return [{'key': item.get('key'), 'value': _served_string(item.get('value'))} for item in items]


def from_server_data(data: dict) -> 'models.MoleculeStructure':
    """
    Builds a molecule from its GraphQL form (bundleHash, metasJson, tokenSlug, RFC 3339 createdAt,
    optional atom versions) in the form it was signed in.

    :param data: dict
    :return: MoleculeStructure
    :raises ValueError: if the data is not a molecule object with a list of atom objects
    """
    if not isinstance(data, dict):
        raise ValueError('Served molecule data must be an object')
    served_atoms = data.get('atoms')
    if not isinstance(served_atoms, list) or not all(isinstance(atom, dict) for atom in served_atoms):
        raise ValueError('Served molecule data must carry a list of atom objects')

    return models.MoleculeStructure.to_object({
        'molecularHash': data.get('molecularHash'),
        'bundle': data.get('bundleHash'),
        'cellSlug': data.get('cellSlug'),
        'status': data.get('status'),
        'createdAt': to_signed_timestamp(data.get('createdAt')),
        'atoms': [{
            'position': served.get('position'),
            'walletAddress': served.get('walletAddress'),
            'isotope': served.get('isotope'),
            'token': served.get('tokenSlug') if 'tokenSlug' in served else served.get('token'),
            'value': _served_string(served.get('value')),
            'batchId': served.get('batchId'),
            'metaType': served.get('metaType'),
            'metaId': served.get('metaId'),
            'meta': _served_meta(served.get('metasJson')),
            'index': served.get('index'),
            'otsFragment': served.get('otsFragment'),
            'createdAt': to_signed_timestamp(served.get('createdAt')),
            'version': _served_string(served.get('version')),
        } for served in served_atoms],
    })


def verify_from_server_data(data: dict) -> dict:
    """
    Verifies a molecule exactly as a validator's GraphQL API serves it. A molecule served without
    atom versions whose hash does not match is rebuilt with version "4", then "3", on every atom.

    :param data: dict
    :return: dict with keys molecularHash, verified and error (None when verified)
    """
    molecular_hash = data.get('molecularHash') if isinstance(data, dict) else None

    def attempt(served) -> tuple[dict, bool]:
        try:
            verify(from_server_data(served))
            return {'molecularHash': molecular_hash, 'verified': True, 'error': None}, False
        except MolecularHashMismatchException as error:
            return {'molecularHash': molecular_hash, 'verified': False, 'error': str(error)}, True
        except Exception as error:
            return {'molecularHash': molecular_hash, 'verified': False, 'error': str(error) or repr(error)}, False

    result, hash_mismatch = attempt(data)
    if result['verified'] or not hash_mismatch:
        return result
    if any(atom.get('version') is not None for atom in data['atoms']):
        return result

    for version in _UNSERVED_ATOM_VERSIONS:
        result, _ = attempt({**data, 'atoms': [{**atom, 'version': version} for atom in data['atoms']]})
        if result['verified']:
            break
    return result
