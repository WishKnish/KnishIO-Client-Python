# -*- coding: utf-8 -*-
from typing import Optional, Dict, Any, Union, Callable
from contextlib import contextmanager
from dataclasses import dataclass
import asyncio
import logging
import threading
import time
from ..exception import (
    UnauthenticatedException,
    AuthorizationRejectedException,
    BatchIdException,
    CodeException,
    TransferBalanceException,
    NegativeMeaningException,
    BalanceInsufficientException,
    StackableUnitAmountException,
    InvalidResponseException,
    WalletCredentialException,
    BaseError,
    UnknownOutcomeException
)
from ..query import (
    Query,
    QueryContinuId,
    QueryBalance,
    QueryWalletList,
    QueryMetaType,
    QueryWalletBundle,
    QueryMetaTypeViaAtom,
    QueryAtom,
    QueryBatch,
    QueryBatchHistory,
    QueryPolicy,
    QueryToken,
)
from ..mutation import (
    Mutation,
    MutationProposeMolecule,
    MutationRequestAuthorization,
    MutationCreateToken,
    MutationRequestTokens,
    MutationLinkIdentifier,
    MutationCreateIdentifier,
    MutationClaimShadowWallet,
    MutationTransferTokens,
    MutationCreateWallet,
    MutationCreateMeta
)
from ..models import Wallet, Molecule, TokenUnit, Meta, AtomMeta, Outcome, RecoveryHandle
from ..models.SigningRecord import RECORD, SigningGuard
from ..libraries.array import get_signed_atom
from ..libraries.crypto import generate_bundle_hash
from ..libraries import amount as amounts, strings, crypto
from ..config.standard_config import ClientConfig, MetaConfig, TokenConfig
from ..response.standard_response import StandardResponse
from .HttpClient import HttpClient, is_protected_url
from .concurrency import WriteGate, settle

logger = logging.getLogger(__name__)

# Default of the login methods' cell_slug: keep the client's current cell (None clears it).
_CURRENT_CELL = object()

_RECOVER_MOLECULE = (
    'mutation( $molecularHash: String!, $recoverySecret: String! ) { RecoverMolecule( molecularHash: $molecularHash, '
    'recoverySecret: $recoverySecret ) { molecularHash status reason } }'
)
_MOLECULE_STATUS = 'query( $hash: String! ) { moleculeStatus( hash: $hash ) { molecularHash status reason } }'


@contextmanager
def _head_read():
    """Whatever goes wrong while reading the ContinuID head, the caller gets a typed error and signs
    nothing."""
    try:
        yield
    except BaseError:
        raise
    except Exception as error:
        raise InvalidResponseException(f'ContinuId query failed: {type(error).__name__}: {error}') from error


@dataclass
class TransferRecipient:
    """One destination of a multi-recipient transfer (see KnishIOClient.transfer_tokens).

    Provide EITHER ``units`` (stackable/NFT: the amount = len(units)) OR ``amount`` (fungible),
    not both. ``batch_id`` makes the recipient a claimable shadow under that batch (else a fresh
    one is derived from the source when the token is batched).
    """
    bundle_hash: str
    units: list = None
    amount: int = None
    batch_id: str = None


class KnishIOClient(object):
    def __init__(
        self,
        url: str = None,
        client: HttpClient = None,
        server_sdk_version=3,
        logging: bool = False,
        mlkem_param_set: int = 1024,
        secret_storage=None,
        secretStorage=None,
        ots_version: int = 2,
        insecure_tls: bool = False,
        validator_key_fingerprint: str = None
    ):
        self.__client = None
        self.__cell_slug = None
        self.__secret = None
        self.__bundle = None
        self.__last_molecule_query = None
        self.__remainder_wallet: Wallet | None = None
        self.__authorization_wallet = None
        self.__server_key = None
        self.__logging = False
        self.__server_sdk_version = 3
        self.__mlkem_param_set = 1024
        self.__ots_version = 2
        self.__secret_storage = None
        self.__write_gate = WriteGate()
        # (token, url, expiry in Unix seconds or None) of the last profile login
        self.__session = None
        self.__refused_token = None  # answered with HTTP 401

        storage = secretStorage if secretStorage is not None else secret_storage
        self.initialize(url, client, server_sdk_version, logging, mlkem_param_set, storage, ots_version, insecure_tls,
                        validator_key_fingerprint)

    def initialize(
        self,
        url: str = None,
        client: HttpClient = None,
        server_sdk_version: int = 3,
        logging: bool = False,
        mlkem_param_set: int = 1024,
        secret_storage=None,
        ots_version: int = 2,
        insecure_tls: bool = False,
        validator_key_fingerprint: str = None
    ):
        self.reset()
        self.__logging = logging
        self.__client = client or (
            HttpClient(url, insecure_tls=insecure_tls, validator_key_fingerprint=validator_key_fingerprint)
            if url else None
        )
        # An injected client gets the pin too, so it is never silently dropped.
        if client is not None and validator_key_fingerprint is not None:
            client.set_validator_key_fingerprint(validator_key_fingerprint)
        self.__server_sdk_version = server_sdk_version
        self.__secret_storage = secret_storage
        # Route through the validating setter: assigning int(mlkem_param_set) raw silently
        # accepted values FIPS 203 does not define (e.g. 512), which then failed far away in
        # the ML-KEM bridge with a cryptic error instead of at the entry point.
        self.set_mlkem_parameter_set(mlkem_param_set)
        self.set_ots_version(ots_version)

    def deinitialize(self):
        self.reset()

    def reset(self):
        self.__secret = None
        self.__bundle = None
        self.__remainder_wallet: Wallet | None = None
        self.__secret_storage = None
    def get_mlkem_parameter_set(self) -> int:
        return getattr(self, '_KnishIOClient__mlkem_param_set', 1024)

    def set_mlkem_parameter_set(self, param_set: int):
        param_num = int(param_set)
        if param_num not in (1024, 768):
            raise ValueError(f'KnishIO: unsupported ML-KEM parameter set {param_set}; expected 1024 or 768.')
        self.__mlkem_param_set = param_num
        return self

    def get_ots_version(self) -> int:
        """OTS version of the keys this client creates from its secret (2 default, or 1)."""
        return getattr(self, '_KnishIOClient__ots_version', 2)

    @property
    def ots_version(self) -> int:
        return self.get_ots_version()

    def set_ots_version(self, ots_version: int):
        """Sets the OTS version of the keys this client creates from its secret. Wallets the
        ledger returns keep the version their address was derived at."""
        self.__ots_version = Wallet.checked_ots_version(ots_version)
        return self

    def _bind_own_wallet_ots_version(self, wallet: Wallet) -> Wallet:
        """Sets the OTS version of one of this client's own wallets returned by the ledger, from
        the address it was derived at; the client's version when the wallet has no position or
        address."""
        if not wallet.position or not wallet.address:
            return wallet.set_ots_version(self.get_ots_version())
        ots_version = Wallet.detect_ots_version(
            self.retrieve_secret() or self.secret(), wallet.token, wallet.position, wallet.address,
            self.get_ots_version()
        )
        if ots_version is None:
            raise WalletCredentialException(
                f'KnishIO: wallet {wallet.address} is not derived from this secret at position '
                f'{wallet.position} under OTS version 1 or 2.'
            )
        return wallet.set_ots_version(ots_version)

    def bundle(self) -> str:
        if self.__bundle is None:
            raise UnauthenticatedException()
        return self.__bundle

    def has_bundle(self) -> bool:
        return self.__bundle is not None and len(self.__bundle) > 0

    def get_bundle(self) -> Optional[str]:
        return self.__bundle
    def get_server_sdk_version(self):
        return self.__server_sdk_version

    def url(self):
        return self.__client.get_url()

    def set_url(self, url):
        self.__client.set_url(url)

    def cell_slug(self):
        return self.__cell_slug

    def set_cell_slug(self, cell_slug: str):
        self.__cell_slug = cell_slug

    def client(self):
        return self.__client

    def set_secret_storage(self, storage, bundle_hash: str = None):
        self.__secret_storage = storage
        if bundle_hash:
            self.__bundle = bundle_hash
        return self

    def get_secret_storage(self):
        return getattr(self, '_KnishIOClient__secret_storage', None)

    def retrieve_secret(self, options=None) -> Optional[str]:
        if self.__secret:
            return self.__secret
        storage = getattr(self, '_KnishIOClient__secret_storage', None)
        if storage and self.__bundle:
            return storage.retrieve_secret(self.__bundle, options)
        return None

    def set_secret(self, secret: str):
        self.__secret = secret
        self.__bundle = generate_bundle_hash(secret)
        storage = getattr(self, '_KnishIOClient__secret_storage', None)
        if not storage:
            from ..storage.MemorySecretStorageProvider import MemorySecretStorageProvider
            storage = MemorySecretStorageProvider()
            storage.store_secret(self.__bundle, secret)
            self.__secret_storage = storage
        else:
            storage.store_secret(self.__bundle, secret)

    def has_secret(self):
        has_in_mem = self.__secret is not None and len(self.__secret) > 0
        storage = getattr(self, '_KnishIOClient__secret_storage', None)
        has_in_storage = (
            storage is not None
            and self.__bundle is not None
            and len(self.__bundle) > 0
        )
        return has_in_mem or has_in_storage

    def get_secret(self) -> Optional[str]:
        return self.__secret

    # Cross-SDK method aliases
    setSecret = set_secret
    hasSecret = has_secret
    getSecret = get_secret
    hasBundle = has_bundle
    getBundle = get_bundle
    setSecretStorage = set_secret_storage
    getSecretStorage = get_secret_storage
    retrieveSecret = retrieve_secret

    def create_molecule(
        self,
        secret: str = None,
        bundle: str = None,
        source_wallet: Wallet = None,
        remainder_wallet: Wallet = None,
        **kwargs
    ):
        source_wallet = source_wallet or kwargs.get('sourceWallet')
        remainder_wallet = remainder_wallet or kwargs.get('remainderWallet')

        if secret is None:
            secret = self.retrieve_secret()
            if secret is None:
                secret = self.secret()
        bundle = bundle or self.bundle()

        if self.__write_gate.busy() and (source_wallet is None or source_wallet.token == 'USER'):
            # Both would sign from the same ContinuID position
            raise CodeException('KnishIO: an asynchronous write is in progress; await it before starting another write.')
        source_wallet, continu_id_position, needs_head = self.__cached_head(source_wallet)
        head = self.__read_head() if needs_head else None
        return self.__assemble_molecule(
            secret, bundle, source_wallet, continu_id_position, needs_head, head, remainder_wallet)

    def __cached_head(self, source_wallet: Wallet | None) -> tuple[Wallet | None, str | None, bool]:
        """(source wallet, ContinuID position, whether the head must be read). The USER remainder of
        the last accepted molecule is the identity's head; it serves one molecule only.

        JS createMolecule: a non-USER source wallet (V/B isotopes) does not carry the identity's
        ContinuID position, so the USER head is captured for it; add_continue_id_atom() writes it as
        previousPosition."""
        cached = None
        last = self.__last_molecule_query
        if last is not None and last.response() is not None and last.response().success():
            # Only the molecule itself says which head it registered: a caller may have built it
            remainder = self.get_remainder_wallet()
            if remainder is not None and remainder.token == 'USER' and remainder.bundle == self.__bundle \
                    and any(atom.isotope == 'I' and atom.walletAddress == remainder.address
                            for atom in last.molecule().atoms):
                cached = remainder
        if source_wallet is not None and source_wallet.token == 'USER':
            return source_wallet, None, False
        self.__last_molecule_query = None
        if source_wallet is None:
            return cached, None, cached is None
        return source_wallet, cached.position if cached is not None else None, cached is None

    def __read_head(self) -> Wallet | None:
        """The identity's USER wallet at the ContinuID head, or None when the validator explicitly
        answers that it has none.

        :raises InvalidResponseException: any other answer, or none"""
        with _head_read():
            return self.__note_head(self.query_continu_id(self.bundle(), 'USER').payload())

    async def __read_head_async(self) -> Wallet | None:
        with _head_read():
            query = self.create_query(QueryContinuId)
            return self.__note_head((await query.execute_async({'bundle': self.bundle(), 'token': 'USER'})).payload())

    def __note_head(self, head: Wallet | None) -> Wallet | None:
        if head is not None:
            RECORD.head_is_at(head.bundle, head.position)
        return head

    def __wallet_at_head(self, head: Wallet | None) -> Wallet:
        """The wallet that signs from the given head: a new one, at a random position, without a head."""
        if head is None:
            return Wallet(self.retrieve_secret() or self.secret(), mlkem_param_set=self.get_mlkem_parameter_set(),
                          ots_version=self.get_ots_version())
        return self._bind_own_wallet_ots_version(head)

    def __assemble_molecule(self, secret: str, bundle: str, source_wallet: Wallet | None,
                            continu_id_position: str | None, head_was_read: bool, head: Wallet | None,
                            remainder_wallet: Wallet | None) -> Molecule:
        if source_wallet is None:
            source_wallet = self.__wallet_at_head(head)
        elif head_was_read:
            continu_id_position = head.position if head is not None else Wallet.generate_position()

        # Signing checks again, in one step with the signature; this only saves the work
        RECORD.require_unused(generate_bundle_hash(secret), source_wallet.token, source_wallet.position)

        # The default remainder is a USER wallet (as in JS createMolecule). It is never below the
        # client's OTS version, so a client set to v2 moves the identity's successor wallets to v2
        remainder_wallet = remainder_wallet or Wallet.create(
            secret=secret,
            bundle=bundle,
            token='USER',
            batch_id=source_wallet.batchId,
            characters=source_wallet.characters,
            mlkem_param_set=self.get_mlkem_parameter_set(),
            ots_version=max(getattr(source_wallet, 'ots_version', 1), self.get_ots_version())
        )
        self.__remainder_wallet = remainder_wallet
        molecule = Molecule(
            secret=secret,
            bundle=bundle,
            source_wallet=source_wallet,
            remainder_wallet=remainder_wallet,
            cell_slug=self.cell_slug(),
            continu_id_position=continu_id_position,
            mlkem_param_set=self.get_mlkem_parameter_set(),
            min_ots_version=self.get_ots_version(),
            version=self.get_server_sdk_version()
        )
        molecule.signingGuard = SigningGuard(self)
        return molecule

    def _note_refused_session(self):
        """The validator answered HTTP 401: the current token is of no use any more."""
        self.__refused_token = self.client().get_auth_token()

    def _forget_head_unless(self, mutation: MutationProposeMolecule):
        """Called when ``mutation`` is about to be sent. A molecule other than the one the client
        prepared last may move the identity's head, so the next write must read it again."""
        if mutation is not self.__last_molecule_query:
            self.__last_molecule_query = None

    def resolve_outcome(self, handle: RecoveryHandle) -> Outcome:
        """
        Asks the validator what became of a molecule whose reply was lost. It never logs in, signs
        or sends a molecule. A validator that supports recovery finishes a molecule it had admitted
        but not decided; an older one can only be asked through an authenticated session.

        ``accepted`` and ``rejected`` are final. The next write reads the identity's head again and
        signs there; it never signs from this molecule's position.
        ``pending`` means ask again later. ``unknown`` means the validator could not tell: it is not
        a rejection.

        :param handle: the ``handle`` of an UnknownOutcomeException
        :return: Outcome
        """
        http = self.client()
        in_session = http.get_url() == handle.uri
        recover = {
            'query': _RECOVER_MOLECULE,
            'variables': {'molecularHash': handle.molecularHash, 'recoverySecret': handle.recoverySecret},
        }
        protected = is_protected_url(handle.uri)
        routes = []
        if in_session and (protected or http.has_encryption()):
            routes.append(lambda: http.send(recover))
        if protected and not (in_session and http.get_auth_token() is None and not http.has_encryption()):
            # An expired session must not stand in the way: recovery needs none
            routes.append(lambda: http.send_without_session(recover, handle.uri))
        if in_session and http.get_auth_token() is not None:
            routes.append(lambda: http.send({'query': _MOLECULE_STATUS, 'variables': {'hash': handle.molecularHash}}))

        outcome = None
        for route in routes:
            outcome = self.__reported_outcome(route, handle.molecularHash)
            if outcome is not None:
                break
        if outcome is not None and outcome.status == 'accepted':
            RECORD.accepted(handle)
        elif outcome is not None and outcome.status == 'rejected':
            RECORD.rejected(handle, outcome.reason)
        else:
            RECORD.hold(handle)
        if outcome is not None:
            return outcome
        return Outcome('unknown', None if routes else
                       'the recovery secret is sent only over TLS, to a loopback host or in an encrypted session')

    @staticmethod
    def __reported_outcome(ask: Callable[[], Any], molecular_hash: str) -> Outcome | None:
        """The outcome in a RecoverMolecule or moleculeStatus reply; None for null, an error (an older
        validator does not know the field) or anything else that decides nothing."""
        try:
            reply = ask()
        except Exception as error:
            logger.info('Molecule %s: no outcome from this lookup (%s).', molecular_hash, type(error).__name__)
            return None
        data = reply.get('data') if isinstance(reply, dict) else None
        if not isinstance(data, dict):
            return None
        result = data.get('RecoverMolecule') or data.get('moleculeStatus')
        if not isinstance(result, dict) or result.get('molecularHash') != molecular_hash \
                or result.get('status') not in ('accepted', 'rejected', 'pending'):
            return None
        return Outcome(result['status'], result.get('reason') or None)

    def resubmit(self, handle: RecoveryHandle):
        """
        Sends the molecule of ``handle`` once more, byte for byte. That is safe: the ledger applies
        a molecule at most once, and the molecule is not signed again. The reply is read like that of
        any write; a validator that already holds the molecule leaves the outcome unknown, so
        ``resolve_outcome`` is normally tried first.

        Without a live session for the molecule's cell, the client first signs in from a new AUTH
        wallet (the identity's next key was already used by the lost molecule), sends the molecule and
        then drops that session: log in normally afterwards. When this sign-in fails, the molecule is
        not sent. A lost login is sent again without a session.

        It is also the way out after the validator refused a molecule with an HTTP status, or when a
        signed molecule could not be sent at all.

        :param handle: the ``handle`` of the exception
        :return: Response
        :raises InvalidResponseException: the validator refused the request again; when the session had
            ended (HTTP 401), the next call signs in
        :raises UnknownOutcomeException: the outcome is still not known; or the reply to the sign-in,
            or to an earlier login, was lost: resolve the handle it carries, then try again
        """
        RECORD.hold(handle)
        if self.client().get_url() != handle.uri:
            raise CodeException(f'KnishIO: this molecule belongs to {handle.uri}; point the client there to resubmit it.')
        if handle.molecule['atoms'][0].get('isotope') == 'U' or self.__has_live_session(handle):
            return MutationProposeMolecule(self, handle.molecule).resubmit(handle)
        try:
            return self.__resubmit_with_sign_in(handle)
        except UnknownOutcomeException:
            raise
        except Exception as error:
            error.handle = handle  # not the sign-in's: this molecule is the one to send again
            raise

    def __has_live_session(self, handle: RecoveryHandle) -> bool:
        token = self.client().get_auth_token()
        if token is None or token == self.__refused_token or self.cell_slug() != handle.cellSlug:
            return False
        if self.__session is None or self.__session[0] != token:
            return True  # a token the caller set; the validator decides
        _, url, expires_at = self.__session
        return url == handle.uri and (expires_at is None or expires_at > time.time())

    def __resubmit_with_sign_in(self, handle: RecoveryHandle):
        bundle = handle.molecule.get('bundle')
        if not self.has_secret() or self.get_bundle() != bundle:
            raise UnauthenticatedException('KnishIO: set the secret of the identity that signed this molecule first.')
        if self.__write_gate.busy():
            raise CodeException('KnishIO: an asynchronous write is in progress; await it before resubmitting.')
        login = RECORD.unresolved_login(bundle)
        if login is not None:
            raise UnknownOutcomeException(login, 'resolve this login before the client signs in again')

        http, cell_slug, authorization_wallet = self.client(), self.cell_slug(), self.__authorization_wallet
        encrypt, other_cell = http.has_encryption(), cell_slug != handle.cellSlug
        session = http.take_session()
        self.set_cell_slug(handle.cellSlug)
        try:
            wallet = Wallet(secret=self.secret(), token='AUTH', mlkem_param_set=self.get_mlkem_parameter_set(),
                            ots_version=self.get_ots_version())
            response = self.__propose_profile_authorization(wallet, encrypt)
            if not response.success():
                raise AuthorizationRejectedException(
                    f'KnishIOClient::resubmit() - The sign-in was rejected by the ledger; the molecule was not sent. '
                    f'Reason: {response.reason()}')
            http.set_auth_data(response.auth_token(), response.pub_key(), wallet)
            return MutationProposeMolecule(self, handle.molecule).resubmit(handle)
        finally:
            # This session is not proven. The client gets back the one it had for another cell, if any
            http.restore_session(session if other_cell else (None, None, None))
            self.__authorization_wallet = authorization_wallet if other_cell else None
            self.__last_molecule_query = None
            self.set_cell_slug(cell_slug)

    def create_molecule_mutation(self, mutation_class, molecule: Molecule = None) -> Mutation:
        molecule = molecule or self.create_molecule()
        mutation = mutation_class(self, molecule)

        if not isinstance(mutation, MutationProposeMolecule):
            raise CodeException(
                '%s.createMoleculeQuery - required class instance of MutationProposeMolecule.' % self.__class__.__name__
            )
        self.__last_molecule_query = mutation

        return mutation

    def create_query(self, query) -> Query:
        return query(self)

    def secret(self):
        if self.__secret is None:
            retrieved = self.retrieve_secret()
            if retrieved is not None:
                return retrieved
            raise UnauthenticatedException('Expected KnishIOClient.request_auth_token call before.')

        return self.__secret

    def get_source_wallet(self) -> Wallet:
        """The USER wallet that signs the identity's next molecule.

        :raises InvalidResponseException: the ContinuID head could not be read"""
        return self.__wallet_at_head(self.__read_head())

    def query_continu_id(self, bundle_hash: str, token: str = None):
        variables = {'bundle': bundle_hash}
        if token is not None:
            variables['token'] = token
        return self.create_query(QueryContinuId).execute(variables)

    def get_remainder_wallet(self) -> Wallet:
        return self.__remainder_wallet

    def query_balance(self, token_slug: str, bundle_hash: str = None, wallet_type: str = None):
        """Balance of the bundle's wallet for ``token_slug``. ``wallet_type='buffer'`` selects the
        buffer wallet (validator 0.6.1+); the default selects the regular wallet."""
        query = self.create_query(QueryBalance)
        variables = {
            'bundleHash': bundle_hash or self.bundle(),
            'token': token_slug
        }
        if wallet_type is not None:
            variables['type'] = wallet_type

        return query.execute(variables)

    def create_meta(
        self,
        meta_type: str,
        meta_id: str,
        metadata = None,
        policy: dict = None
    ):
        if metadata is None:
            metadata = {}

        query = self.create_molecule_mutation(
            MutationCreateMeta,
            self.create_molecule(secret=self.secret(), source_wallet=self.get_source_wallet())
        )

        query.fill_molecule(meta_type=meta_type, meta_id=meta_id, metadata=metadata, policy=policy)

        return query.execute()

    def query_meta(
            self,
            meta_type: str = None,
            meta_id: str | bytes | int | float = None,
            key: str | bytes | None = None,
            value: str | bytes | int | float = None,
            latest: bool = None,
            fields: dict = None,
            filter: list | dict | None = None,
            query_args: dict = None,
            count: str = None,
            count_by: str = None,
            through_atom: bool = True,
            values: list = None,
            keys: list = None,
            atom_values: list = None
    ):
        if through_atom:
            query = self.create_query(QueryMetaTypeViaAtom)
            variables = QueryMetaTypeViaAtom.create_variables(
                meta_type=meta_type,
                meta_id=meta_id,
                key=key,
                value=value,
                latest=latest,
                filter=filter,
                query_args=query_args,
                count_by=count_by,
                values=values,
                keys=keys,
                atom_values=atom_values,
                cell_slug=self.cell_slug()
            )
        else:
            query = self.create_query(QueryMetaType)
            variables = QueryMetaType.create_variables(
                meta_type=meta_type,
                meta_id=meta_id,
                key=key,
                value=value,
                latest=latest,
                filter=filter,
                query_args=query_args,
                count_by=count_by,
                count=count,
                cell_slug=self.cell_slug()
            )

        return query.execute(variables, fields).payload()

    def create_wallet(self, token_slug: str):
        new_wallet = Wallet(secret=self.secret(), token=token_slug, mlkem_param_set=self.get_mlkem_parameter_set(),
                            ots_version=self.get_ots_version())
        query = self.create_molecule_mutation(MutationCreateWallet)
        query.fill_molecule(new_wallet)

        return query.execute()

    def query_wallets(self, bundle_hash: str | bytes | None = None, unspent: bool = True):
        wallet_query = self.create_query(QueryWalletList)
        response = wallet_query.execute({
            'bundleHash': bundle_hash or self.bundle(),
            'unspent': unspent
        })

        return response.payload()

    def request_auth_token(self, secret: str = None, cell_slug: str | None = _CURRENT_CELL, encrypt: bool = False):
        """
        Unified authentication method supporting both guest and profile modes
        
        :param secret: User secret for profile auth (None for guest auth)
        :param cell_slug: Cell for the login and every later write; omitted keeps the client's current
            cell, None clears it. Changing the cell ends the current session.
        :param encrypt: Whether to use encryption
        :return: Authentication response
        """
        # If no secret provided, use guest authentication
        if secret is None:
            return self.request_guest_auth_token(cell_slug, encrypt)
        
        # Otherwise use profile authentication
        return self.request_profile_auth_token(secret, encrypt, cell_slug)

    def switch_encryption(self, encrypt: bool):
        """PQ-transport Phase E: toggle the encrypted (ML-KEM CipherHash) transport on the active
        session. The auth token + AUTH source wallet + validator pubkey were plumbed at auth."""
        self.client().set_encryption(encrypt)
        return encrypt

    def create_token(self, token_slug: str, initial_amount,
                     token_metadata=None, units=None):
        creation = self.__token_creation(token_slug, initial_amount, token_metadata, units)
        query = self.create_molecule_mutation(MutationCreateToken)
        query.fill_molecule(*creation)

        return query.execute()

    def __token_creation(self, token_slug: str, initial_amount, token_metadata, units) -> tuple:
        """(recipient wallet, amount, metas) of a token creation"""
        # A dict or a [{key, value}] list (kept as a list, so its order and repeated keys reach
        # the C-atom as JS sends them); copied, so the caller's metas are not changed.
        data_metas = list(token_metadata) if isinstance(token_metadata, list) else dict(token_metadata or {})
        # Wallet(secret, bundle, token, …) — token_slug MUST be the `token` kwarg, not the 2nd
        # positional (which is `bundle`). The positional form left token='USER' (the default) +
        # bundle=token_slug, so create_token always tried to create token 'USER' ("already exists").
        recipient_wallet = Wallet(self.secret(), token=token_slug, mlkem_param_set=self.get_mlkem_parameter_set(),
                                  ots_version=self.get_ots_version())

        # Read the fungibility meta from the aggregated metas (a plain lookup: array_get()
        # deliberately returns its default for STRING leaf values, so it returned None here ->
        # the stackable block below never ran and stackable create produced an empty token).
        fungibility = Meta.aggregate_meta(Meta.normalize_meta(data_metas)).get('fungibility')
        if fungibility == 'stackable':
            recipient_wallet.batchId = crypto.generate_batch_id()
        # Stackable / non-fungible: the token units ARE the supply (mirror JS createToken):
        # amount = unit count, splittable + decimals=0, tokenUnits meta = the units as compact
        # [id, name, metas] triples (a bare id becomes [id, id, {}]), the form every other unit
        # operation sends. A bare id string would be stored with a NULL name and metas.
        if units and fungibility in ('stackable', 'nonfungible', 'non-fungible'):
            # Meta values must be STRINGS on the wire (the validator's MetaItemInput.value is a
            # GraphQL String; Python's Coder doesn't stringify scalars). Ints were rejected
            # ('expected type "String"'). Mirror C++/JS which send "1"/"0".
            token_units = [
                unit if isinstance(unit, TokenUnit)
                else TokenUnit(unit, unit, {}) if isinstance(unit, str)
                else TokenUnit(unit[0], unit[1] if len(unit) > 1 else unit[0], unit[2] if len(unit) > 2 else {})
                for unit in units
            ]
            unit_metas = {
                'splittable': '1',
                'decimals': '0',
                'tokenUnits': strings.js_json_stringify([unit.to_data() for unit in token_units]),
            }
            if isinstance(data_metas, list):
                data_metas = AtomMeta(data_metas).merge(unit_metas).get()
            else:
                data_metas.update(unit_metas)
            initial_amount = len(units)

        return recipient_wallet, initial_amount, data_metas

    def request_tokens(self, token_slug: str, requested_amount: int | None = None,
                       to: str | bytes | Wallet | None = None, metas: list | dict | None = None,
                       batch_id: str | None = None, units: list | None = None):
        """
        Requests tokens for a recipient or for this client's bundle (JS ``requestTokens``).

        The token is looked up first: a stackable token gets ``batch_id`` (a generated one when
        omitted); a non-stackable token rejects a batch id. ``units`` (unit ids) set the amount to
        their count and the ``tokenUnits`` meta, and cannot be combined with an amount.

        :raises BatchIdException: a batch id for a non-stackable token
        :raises StackableUnitAmountException: both units and an amount above zero
        """
        data_metas = list(metas) if isinstance(metas, list) else dict(metas or {})
        meta_type = None
        meta_id = None

        token_data = self.create_query(QueryToken).execute({'slug': token_slug}).data()
        is_stackable = (isinstance(token_data, list) and len(token_data) > 0 and isinstance(token_data[0], dict)
                        and token_data[0].get('fungibility') == 'stackable')

        if not is_stackable and batch_id is not None:
            raise BatchIdException('Expected Batch ID = null for non-stackable tokens.')
        if is_stackable and batch_id is None:
            batch_id = crypto.generate_batch_id()

        if units:
            if requested_amount is not None and strings.number(requested_amount) > 0:
                raise StackableUnitAmountException()
            requested_amount = len(units)
            data_metas = self.__with_metas(data_metas, {'tokenUnits': strings.js_json_stringify([
                {'id': unit.id, 'name': unit.name, 'metas': unit.metas} if isinstance(unit, TokenUnit) else unit
                for unit in units
            ])})

        if to is not None:
            if isinstance(to, (str, bytes)):
                if Wallet.is_bundle_hash(to):
                    meta_type = 'walletBundle'
                    meta_id = to
                else:
                    to = Wallet.create(secret=to, token=token_slug, mlkem_param_set=self.get_mlkem_parameter_set(),
                                       ots_version=self.get_ots_version())
            if isinstance(to, Wallet):
                meta_type = 'wallet'
                data_metas = self.__with_metas(data_metas, {
                    'position': to.position,
                    'bundle': to.bundle,
                })
                meta_id = to.address
        else:
            meta_type = 'walletBundle'
            meta_id = self.bundle()

        query = self.create_molecule_mutation(MutationRequestTokens)
        query.fill_molecule(token_slug, requested_amount, meta_type, meta_id, data_metas, batch_id=batch_id)

        return query.execute()

    @staticmethod
    def __with_metas(metas: list | dict, additions: dict) -> list | dict:
        """``additions`` set on ``metas``: a dict is updated, a [{key, value}] list gets entries appended."""
        if isinstance(metas, list):
            return AtomMeta(metas).merge(additions).get()
        metas.update(additions)
        return metas

    def create_identifier(self, type0, contact, code):
        query = self.create_molecule_mutation(MutationCreateIdentifier)
        query.fill_molecule(type0, contact, code)

        return query.execute()

    def link_identifier(self, type0: str, contact: str):
        """Links an identifier (e.g. an email) to this client's bundle (JS ``linkIdentifier``)."""
        query = self.create_query(MutationLinkIdentifier)
        return query.execute({
            'bundle': self.bundle(),
            'type': type0,
            'content': contact
        })

    def query_shadow_wallets(self, token_slug: str = 'KNISH', bundle_hash: str | bytes | None = None):
        query = self.create_query(QueryWalletList)
        response = query.execute({
            'bundleHash': bundle_hash or self.bundle(),
            'token': token_slug
        })

        return response.payload()

    def claim_shadow_wallet(self, token_slug: str, batch_id: str, molecule: Molecule = None):
        query = self.create_molecule_mutation(MutationClaimShadowWallet, molecule)
        query.fill_molecule(token_slug, batch_id, ots_version=self.get_ots_version())

        return query.execute()

    def query_bundle(self, bundle_hash: str | bytes | None = None, key: str | bytes | None = None,
                     value: str | bytes | int | float | None = None, latest: bool = True, fields=None):
        query = self.create_query(QueryWalletBundle)
        variables = QueryWalletBundle.create_variables(bundle_hash or self.bundle(), key, value, latest)
        response = query.execute(variables, fields)

        return response.payload()

    def transfer_token(self, wallet_object_or_bundle_hash: Wallet | str | bytes, token_slug: str,
                       amount: int, batch_id: str = None, units: list = None):
        amount = amounts.exact(amount)
        # Source = the client's own on-ledger wallet for this token (queryBalance defaults
        # bundleHash to the authenticated bundle). The prior query_bundle(token_slug).payload()
        # was doubly wrong: query_bundle already returns the payload, and it treated token_slug
        # as the bundle_hash arg.
        from_wallet = self.query_balance(token_slug).payload()
        if from_wallet is not None:
            self._bind_own_wallet_ots_version(from_wallet)

        if from_wallet is None or amounts.exact(from_wallet.balance) < amount:
            raise TransferBalanceException('The transfer amount cannot be greater than the sender\'s balance')

        to_wallet = wallet_object_or_bundle_hash if isinstance(wallet_object_or_bundle_hash, Wallet) else \
            self.query_balance(token_slug, wallet_object_or_bundle_hash).payload()

        # Fresh recipient → a shadow wallet keyed by bundle + token (claimable later)
        if to_wallet is None:
            to_wallet = Wallet.create(bundle=wallet_object_or_bundle_hash, token=token_slug, mlkem_param_set=self.get_mlkem_parameter_set())

        # Recipient batch id: explicit (e.g. a claimable shadow for a known batch) or derived from source
        if batch_id is not None:
            to_wallet.batchId = batch_id
        else:
            to_wallet.init_batch_id(from_wallet)

        # Canonical remainder (mirrors the JS/PHP reference; carries source token/characters)
        remainder_wallet = from_wallet.create_remainder(self.secret(), self.get_ots_version())

        # Stackable (NFT) transfer: partition the source's tokenUnits across source (SENT),
        # recipient (SENT) and remainder (KEPT) BEFORE the molecule is built, so init_value reads
        # the units off each wallet. No-op for fungible transfers (units is None/empty). Mirrors JS.
        if units:
            from_wallet.split_units(units, remainder_wallet, to_wallet)

        molecule = self.create_molecule(source_wallet=from_wallet, remainder_wallet=remainder_wallet)
        query = self.create_molecule_mutation(MutationTransferTokens, molecule)
        query.fill_molecule(to_wallet, amount)

        return query.execute()

    def transfer_tokens(self, token_slug: str, recipients: list):
        """Fund N recipients from a single source in ONE molecule (multi-recipient sibling of
        transfer_token). Each recipient (a TransferRecipient) gets its own subset of stackable
        units (or a fungible amount); a remainder returns the rest to the sender. Conserves:
        -balance + Σamounts + (balance - Σ) == 0.

        :param token_slug: str
        :param recipients: list[TransferRecipient]
        :return: the executed MutationTransferTokens response
        """
        # Per-recipient amount: stackable -> unit count; fungible -> explicit amount (never both)
        sent_amounts = []
        for recipient in recipients:
            if recipient.units and recipient.amount is not None:
                raise StackableUnitAmountException(
                    'TransferRecipient accepts either units (stackable) or amount (fungible), not both.'
                )
            sent_amounts.append(len(recipient.units) if recipient.units else amounts.exact(recipient.amount))

        total = sum(sent_amounts)

        # Source = the client's own on-ledger wallet for this token; query_balance().payload()
        # PRESERVES tokenUnits (so the split below operates on the real units).
        from_wallet = self.query_balance(token_slug).payload()
        if from_wallet is not None:
            self._bind_own_wallet_ots_version(from_wallet)

        if from_wallet is None or amounts.exact(from_wallet.balance) < total:
            raise TransferBalanceException('The transfer amount cannot be greater than the sender\'s balance')

        # Build a shadow recipient wallet per destination + assign a distinct batch id
        recipient_wallets = []
        for recipient in recipients:
            recipient_wallet = Wallet.create(bundle=recipient.bundle_hash, token=token_slug, mlkem_param_set=self.get_mlkem_parameter_set())
            if recipient.batch_id is not None:
                recipient_wallet.batchId = recipient.batch_id
            else:
                recipient_wallet.init_batch_id(from_wallet)
            recipient_wallets.append(recipient_wallet)

        # Canonical remainder (carries the source's token/characters; reuses the source batch id)
        remainder_wallet = from_wallet.create_remainder(self.secret(), self.get_ots_version())

        # Stackable (NFT): partition the source's tokenUnits across source (SENT union),
        # each recipient (its subset), and remainder (KEPT) BEFORE the molecule is built.
        # No-op for fungible transfers (no recipient carries units). Mirrors JS/Rust.
        if any(recipient.units for recipient in recipients):
            unit_lists = [recipient.units or [] for recipient in recipients]
            from_wallet.split_units_multi(unit_lists, recipient_wallets, remainder_wallet)

        molecule = self.create_molecule(source_wallet=from_wallet, remainder_wallet=remainder_wallet)
        query = self.create_molecule_mutation(MutationTransferTokens, molecule)
        query.fill_molecule_multi(recipient_wallets, sent_amounts)

        return query.execute()

    def get_authorization_wallet(self):
        return self.__authorization_wallet

    def get_server_key(self):
        return self.__server_key

    def extracting_authorization_wallet(self, molecule: Molecule):
        atom = get_signed_atom(molecule)
        return Wallet(secret=self.secret(), token=atom.token, position=atom.position,
                      mlkem_param_set=self.get_mlkem_parameter_set(),
                      ots_version=molecule.signing_ots_version()) if atom is not None else None
    
    def query_batch(self, batch_id: str = None):
        """Query batch information"""
        query = self.create_query(QueryBatch)
        return query.execute({'batchId': batch_id} if batch_id else {})
    
    def query_batch_history(self, batch_id: str = None):
        """Query batch history information"""
        query = self.create_query(QueryBatchHistory)
        return query.execute({'batchId': batch_id} if batch_id else {})
    
    def query_atom(self, **kwargs):
        """Query atomic data from the ledger"""
        query = self.create_query(QueryAtom)
        return query.execute(kwargs)
    
    def query_policy(self, meta_type: str = None, meta_id: str = None):
        """Query policy information"""
        query = self.create_query(QueryPolicy)
        params = {}
        if meta_type:
            params['metaType'] = meta_type
        if meta_id:
            params['metaId'] = meta_id
        return query.execute(params)
    
    
    def create_rule(self, meta_type: str, meta_id: str, rule: list, policy: dict = None):
        """
        Builds and executes a molecule to create a rule on the ledger
        
        :param meta_type: The type of the metadata entry
        :param meta_id: The ID of the metadata entry
        :param rule: List of rule objects
        :param policy: The policy object (optional)
        :return: Response from the mutation
        """
        from ..mutation import MutationCreateRule
        
        molecule = self.create_molecule(
            secret=self.secret(),
            source_wallet=self.get_source_wallet()
        )
        
        query = self.create_molecule_mutation(MutationCreateRule, molecule)
        query.fill_molecule(meta_type, meta_id, rule, policy or {})
        
        return query.execute()
    
    def deposit_buffer_token(self, token_slug: str, amount: int, trade_rates: dict = None, source_wallet=None):
        """
        Deposits tokens into a buffer wallet
        
        :param token_slug: The token slug
        :param amount: Amount to deposit
        :param trade_rates: Trade rates for the buffer wallet (optional)
        :param source_wallet: Source wallet (optional, will query if not provided)
        :return: Response from the mutation
        """
        from ..mutation import MutationDepositBufferToken

        amount = amounts.exact(amount)
        # Get source wallet if not provided (the regular wallet: .payload() builds the Wallet)
        if source_wallet is None:
            source_wallet = self.query_balance(token_slug, self.bundle()).payload()
            if source_wallet is not None:
                self._bind_own_wallet_ots_version(source_wallet)
            if source_wallet is None or amounts.exact(source_wallet.balance) < amount:
                raise BalanceInsufficientException(f'Insufficient balance for token {token_slug}')
        
        # Create remainder wallet
        remainder_wallet = source_wallet.create_remainder(self.secret(), self.get_ots_version())
        
        # Build the molecule
        molecule = self.create_molecule(
            source_wallet=source_wallet,
            remainder_wallet=remainder_wallet
        )
        
        query = self.create_molecule_mutation(MutationDepositBufferToken, molecule)
        query.fill_molecule(amount, trade_rates)
        
        return query.execute()
    
    def withdraw_buffer_token(self, token_slug: str, amount: int, source_wallet: Wallet = None):
        """
        Withdraws tokens from the bundle's buffer wallet back to the bundle (contract 9.6)

        :param token_slug: The token slug
        :param amount: Amount to withdraw
        :param source_wallet: The buffer wallet to withdraw from (default: Balance(type: buffer))
        :return: Response from the mutation
        """
        from ..mutation import MutationWithdrawBufferToken

        amount = amounts.exact(amount)
        if source_wallet is None:
            source_wallet = self.query_balance(token_slug, self.bundle(), 'buffer').payload()
            if source_wallet is not None:
                self._bind_own_wallet_ots_version(source_wallet)
        if source_wallet is None or amounts.exact(source_wallet.balance) < amount:
            raise BalanceInsufficientException(f'Insufficient buffer balance for token {token_slug}')

        # The remainder is a FRESH position: the source's own key is consumed by this signature.
        molecule = self.create_molecule(
            source_wallet=source_wallet,
            remainder_wallet=source_wallet.create_remainder(self.secret(), self.get_ots_version())
        )

        query = self.create_molecule_mutation(MutationWithdrawBufferToken, molecule)
        query.fill_molecule({self.bundle(): amount})

        return query.execute()
    
    def burn_tokens(self, token_slug: str, amount: int, source_wallet: Wallet = None, units: list = None):
        """
        Burns (destroys) tokens from the specified wallet

        :param token_slug: The token to burn
        :param amount: Amount of tokens to burn
        :param source_wallet: Source wallet (optional, uses balance query if not provided)
        :param units: Token unit ids to burn (stackable/NFT tokens; optional)
        :return: Response from the mutation
        """
        amount = amounts.exact(amount)
        if amount <= 0:
            raise NegativeMeaningException('Amount to burn must be positive')

        # Resolve the source = the client's on-ledger wallet for this token. Use .payload()
        # (ResponseBalance builds a real Wallet); .data() returns the raw dict, so .balance/
        # .token would fail. Mirrors transfer_token.
        from_wallet = source_wallet
        if from_wallet is None:
            from_wallet = self.query_balance(token_slug).payload()
            if from_wallet is not None:
                self._bind_own_wallet_ots_version(from_wallet)
        if from_wallet is None or amounts.exact(from_wallet.balance) < amount:
            raise BalanceInsufficientException('Insufficient balance to burn tokens')

        # Canonical remainder (mirrors transfer_token / the JS/PHP reference; carries source
        # token/characters). The prior manual Wallet(secret=..., batchId=...) was broken:
        # `batchId` is not a ctor kwarg (it is `batch_id`) and `secret=` re-derives a position.
        remainder_wallet = from_wallet.create_remainder(self.secret(), self.get_ots_version())

        # Stackable (NFT) burn: partition the source's tokenUnits → source keeps the BURNED units,
        # remainder keeps the rest. No recipient (the units are destroyed). No-op for fungible
        # burns (units is None/empty). Must run BEFORE the molecule is built. Mirrors JS.
        if units:
            from_wallet.split_units(units, remainder_wallet)

        molecule = self.create_molecule(
            source_wallet=from_wallet,
            remainder_wallet=remainder_wallet
        )

        # Burn the tokens
        molecule.burning_tokens(amount)
        molecule.sign_checked()

        # Create and execute mutation
        query = self.create_molecule_mutation(MutationProposeMolecule, molecule)
        return query.execute()
    
    def replenish_token(self, token_slug: str, amount: int | None = None, units: list = None):
        """
        Mints more supply of an existing token (contract 9.1): a C atom signed by the identity's
        USER wallet, like create_token, crediting the identity's wallet for the token (a new one
        when it has none), then the ContinuID atom. The validator accepts it only from the token's
        creator, for supply 'infinite' or 'replenishable'.

        :param token_slug: The token to replenish
        :param amount: Amount to mint (fungible); omit, or pass len(units), for stackable tokens
        :param units: The new token units (stackable / non-fungible), e.g. [['R1', 'R1', {}]]
        :return: Response from the mutation
        """
        credited_wallet = self.query_balance(token_slug).payload()
        if credited_wallet is not None:
            self._bind_own_wallet_ots_version(credited_wallet)

        if not units:
            if amount is None or amounts.exact(amount) <= 0:
                raise NegativeMeaningException('Amount to replenish must be positive')
            if credited_wallet is not None and credited_wallet.tokenUnits:
                raise StackableUnitAmountException('Replenishing a stackable token requires token units')

        if credited_wallet is None:
            credited_wallet = Wallet.create(
                secret=self.secret(), token=token_slug, mlkem_param_set=self.get_mlkem_parameter_set(),
                ots_version=self.get_ots_version()
            )

        molecule = self.create_molecule()
        molecule.replenishing_tokens(amount, token_slug, credited_wallet, units)
        molecule.sign_checked()

        query = self.create_molecule_mutation(MutationProposeMolecule, molecule)
        return query.execute()

    def fuse_token(self, bundle_hash: str, token_slug: str, new_token_unit, fused_token_unit_ids: list,
                   source_wallet: Wallet = None):
        """
        Fuses two or more units of a stackable token into ONE new unit delivered to
        ``bundle_hash`` (contract 9.2). The fused units are absorbed: all but the last go to the
        burn bundle, the last is replaced by the new unit, whose ``fusedTokenUnits`` meta lists
        them. The kept units stay with the sender on a remainder wallet.

        :param bundle_hash: Recipient bundle of the new unit (the own bundle is allowed)
        :param token_slug: The stackable token
        :param new_token_unit: The new unit id (str) or a TokenUnit
        :param fused_token_unit_ids: The unit ids to fuse (at least two)
        :param source_wallet: The wallet holding the units (default: the Balance query)
        :return: Response from the mutation
        """
        if source_wallet is None:
            source_wallet = self.query_balance(token_slug).payload()
            if source_wallet is not None:
                self._bind_own_wallet_ots_version(source_wallet)
        if source_wallet is None or not source_wallet.tokenUnits:
            raise TransferBalanceException('Source wallet is missing or has no token units.')

        if bundle_hash == self.bundle():
            recipient_wallet = Wallet.create(
                secret=self.secret(), token=token_slug, mlkem_param_set=self.get_mlkem_parameter_set(),
                ots_version=self.get_ots_version()
            )
        else:
            recipient_wallet = Wallet.create(
                bundle=bundle_hash, token=token_slug, mlkem_param_set=self.get_mlkem_parameter_set()
            )
        recipient_wallet.init_batch_id(source_wallet)

        molecule = self.create_molecule(
            source_wallet=source_wallet,
            remainder_wallet=source_wallet.create_remainder(self.secret(), self.get_ots_version())
        )
        molecule.init_token_fusion(fused_token_unit_ids, recipient_wallet, new_token_unit)
        molecule.sign_checked()

        query = self.create_molecule_mutation(MutationProposeMolecule, molecule)
        return query.execute()
    
    def request_guest_auth_token(self, cell_slug: str | None = _CURRENT_CELL, encrypt: bool = False):
        """
        Requests a guest authentication token
        
        :param cell_slug: The cell for the guest session; omitted keeps the current one, None clears it
        :param encrypt: Whether to use encryption
        :return: Response with auth token
        """
        from ..mutation import MutationRequestAuthorizationGuest
        from ..libraries import crypto
        
        self.__select_cell(cell_slug)

        # JS derives the guest secret from the browser fingerprint; outside a browser there is
        # none and JS uses a random secret too, so a random secret matches the reference.
        guest_secret = crypto.generate_secret()
        wallet = Wallet(secret=guest_secret, token='AUTH', mlkem_param_set=self.get_mlkem_parameter_set(),
                        ots_version=self.get_ots_version())
        
        # Create the guest auth mutation
        query = self.create_query(MutationRequestAuthorizationGuest)
        
        # Execute the query with guest parameters
        response = query.execute({
            'cellSlug': self.cell_slug(),
            'pubkey': wallet.pubkey,
            'encrypt': encrypt
        })
        
        if response.success():
            # Like a profile session: the transport gets the token, the validator's ML-KEM pubkey and
            # the wallet that decrypts CipherHash replies, and encrypts when the caller asked for it.
            self.client().set_auth_data(response.token(), response.pub_key(), wallet)
            self.__authorization_wallet = wallet
            self.client().set_encryption(encrypt)
            return response
        else:
            raise AuthorizationRejectedException(
                f'KnishIOClient::request_guest_auth_token() - Authorization attempt rejected by ledger. '
                f'Reason: {response.reason()}')
    
    def request_profile_auth_token(self, secret: str, encrypt: bool = False, cell_slug: str | None = _CURRENT_CELL):
        """
        Requests a profile authentication token

        A returning user's authorization is signed from the ContinuID pointer with the USER wallet
        registered there, so the validator (0.5.0+) marks the token proven and the session keeps
        read and subscription access to permissioned and private cells. A first login (the validator
        answers that there is no pointer) signs from a fresh AUTH wallet; when the pointer cannot be
        read, nothing is signed. A rejected pointer-signed authorization falls
        back ONCE to a fresh AUTH wallet, so one login sends at most two authorization molecules.

        :param secret: The user's secret
        :param encrypt: Whether to use encryption
        :param cell_slug: The cell for the login; omitted keeps the current one, None clears it
        :return: Response with auth token
        :raises UnknownOutcomeException: the login may have been accepted but its reply was lost.
            Resolve it before logging in again. Also when the pointer was already used to sign a
            molecule that is unresolved or was refused.
        """

        self.__select_cell(cell_slug)
        self.set_secret(secret)

        pointer_wallet = self.__continu_id_authorization_wallet()
        # A molecule rejected at the pointer has spent that key: only the fresh AUTH wallet is left
        if pointer_wallet is not None and not RECORD.was_rejected_at(self.bundle(), 'USER', pointer_wallet.position):
            response = self.__propose_profile_authorization(pointer_wallet, encrypt)
            if response.success():
                logger.info('Profile authorization signed from the ContinuID pointer (position %s).',
                            pointer_wallet.position)
                return self.__bind_profile_authorization(response, pointer_wallet, encrypt)
            logger.warning('Pointer-signed profile authorization rejected (%s); retrying once from a '
                           'fresh AUTH wallet.', response.reason())

        wallet = Wallet(secret=secret, token='AUTH', mlkem_param_set=self.get_mlkem_parameter_set(),
                        ots_version=self.get_ots_version())
        response = self.__propose_profile_authorization(wallet, encrypt)

        if response.success():
            logger.info('Profile authorization signed from a fresh AUTH wallet (%s).',
                        'pointer fallback' if pointer_wallet is not None else 'no ContinuID pointer')
            return self.__bind_profile_authorization(response, wallet, encrypt)
        else:
            error = AuthorizationRejectedException(
                f'KnishIOClient::request_profile_auth_token() - Authorization attempt rejected by ledger. '
                f'Reason: {response.reason()}'
            )
            error.handle = response.recovery_handle()
            raise error

    def __select_cell(self, cell_slug: str | None):
        if cell_slug is _CURRENT_CELL or cell_slug == self.cell_slug():
            return
        # A session belongs to the cell it was opened in
        self.client().set_auth_token(None)
        self.__authorization_wallet = None
        self.set_cell_slug(cell_slug)

    def __continu_id_authorization_wallet(self) -> Wallet | None:
        """The USER wallet registered at the bundle's ContinuID pointer, rebuilt from the secret, or
        None on a first login (the validator answers that there is none). The query is filtered to
        token USER: without the filter the validator falls back to the newest wallet of ANY token
        when the bundle has no ContinuID meta. ContinuId is public and bypasses the encrypted
        transport, so this works on a fresh client.

        :raises BaseError: the pointer could not be read, or this secret does not derive it"""
        pointer = self.__read_head()
        if pointer is None:
            return None
        self._bind_own_wallet_ots_version(pointer)
        return Wallet(
            secret=self.secret(),
            token='USER',
            position=pointer.position,
            mlkem_param_set=self.get_mlkem_parameter_set(),
            ots_version=pointer.ots_version
        )

    def __propose_profile_authorization(self, wallet: Wallet, encrypt: bool):
        # The source wallet (AUTH, or the USER wallet at the ContinuID pointer) signs the U-atom;
        # create_molecule's default USER remainder registers the next ContinuID position.
        molecule = self.create_molecule(self.secret(), source_wallet=wallet)

        # Create auth mutation
        query = self.create_molecule_mutation(MutationRequestAuthorization, molecule)

        # PQ-transport Phase E: the requested transport mode and the source wallet's ML-KEM pubkey
        # travel as SIGNED U-atom metas (`encrypt`, `walletPubkey`), as JS requestProfileAuthToken
        # builds them, so the validator can encrypt CipherHash responses back to this wallet and
        # persist the session's `encrypted` flag.
        auth_meta = {'encrypt': 'true' if encrypt else 'false'}
        if wallet.pubkey:
            auth_meta['walletPubkey'] = wallet.pubkey
        query.fill_molecule(auth_meta)

        return query.execute()

    def __bind_profile_authorization(self, response, wallet: Wallet, encrypt: bool):
        # Plumb the auth token + the validator's ML-KEM pubkey + the source wallet (the one that
        # decrypts CipherHash responses) into the transport, and set the session encryption flag to
        # match the requested mode.
        self.client().set_auth_data(response.auth_token(), response.pub_key(), wallet)
        self.__session = response.auth_token(), self.client().get_url(), response.expires_at()
        self.__authorization_wallet = wallet
        self.client().set_encryption(encrypt)
        self.__last_molecule_query = None
        return response
    
    # =======================================================================
    # Enhanced API Methods with StandardResponse Framework Integration
    # =======================================================================
    
    @classmethod
    def create_enhanced(cls, config: Union[ClientConfig, Dict[str, Any]]) -> 'KnishIOClient':
        """Enhanced factory method using ClientConfig for type safety"""
        if isinstance(config, dict):
            config = ClientConfig.from_dict(config)
        
        # Validate configuration
        validation_result = config.validate()
        if not validation_result.success:
            raise ValueError(f"Invalid client configuration: {validation_result.error.message}")
        
        client = cls(
            url=config.uri,
            server_sdk_version=config.server_sdk_version,
            logging=config.logging
        )
        client.set_cell_slug(config.cell_slug)
        return client

    async def __propose_async(self, mutation_class, fill: Callable[[MutationProposeMolecule], None]):
        """One signed write that leaves the caller's event loop free: the head read and the dispatch
        are awaited, the molecule is built and signed on a worker thread. Writes go one at a time, so
        two of them never sign from the same position. Cancelled before the dispatch, nothing is sent;
        when the molecule was already signed, the CancelledError carries its ``handle``."""
        async with self.__write_gate.turn():
            secret, bundle = self.secret(), self.bundle()
            source_wallet, continu_id_position, needs_head = self.__cached_head(None)
            head = await self.__read_head_async() if needs_head else None
            cancelled, built = threading.Event(), []

            def prepare():
                molecule = self.__assemble_molecule(
                    secret, bundle, source_wallet, continu_id_position, needs_head, head, None)
                built.append(molecule)
                if cancelled.is_set():
                    return None
                mutation = self.create_molecule_mutation(mutation_class, molecule)
                fill(mutation)
                return mutation

            try:
                mutation = await settle(asyncio.ensure_future(asyncio.to_thread(prepare)), cancelled.set)
            except asyncio.CancelledError as error:
                if built:
                    SigningGuard.attach_handle(error, built[0])
                raise
            return await mutation.execute_async()
    
    async def create_meta_enhanced(
        self,
        config: Union[MetaConfig, Dict[str, Any]]
    ) -> StandardResponse[Dict[str, Any]]:
        """
        Create metadata with enhanced response handling and AsyncIO support. The event loop stays
        free; concurrent enhanced writes of one client are sent one after the other.

        :return: a failure has a ``recovery_handle()`` for ``resubmit()`` when the molecule was signed
            but rejected, refused with an HTTP status or not sent
        :raises UnknownOutcomeException: the reply was lost, or the task was cancelled after the
            molecule was dispatched
        """
        start_time = time.time()
        
        try:
            # Configuration validation
            if isinstance(config, dict):
                config = MetaConfig.from_dict(config)
            
            validation_result = config.validate()
            if not validation_result.success:
                return StandardResponse.create_failure(
                    f"MetaConfig validation failed: {validation_result.error.message}",
                    "create_meta_enhanced",
                    config,
                    time.time() - start_time
                )
            
            legacy_response = await self.__propose_async(MutationCreateMeta, lambda mutation: mutation.fill_molecule(
                meta_type=config.meta_type, meta_id=config.meta_id, metadata=config.meta, policy=config.policy))

            # Convert legacy response to StandardResponse
            if legacy_response.success():
                return StandardResponse.create_success(
                    legacy_response.payload(),
                    "create_meta_enhanced",
                    legacy_response.data(),
                    time.time() - start_time
                )
            else:
                return StandardResponse.create_failure(
                    legacy_response.reason() or "Meta creation failed",
                    "create_meta_enhanced",
                    legacy_response.data(),
                    time.time() - start_time,
                    legacy_response.recovery_handle()
                )
                
        except UnknownOutcomeException:
            raise  # not a failure: the write may have been accepted
        except Exception as e:
            return StandardResponse.create_failure(
                f"Meta creation error: {str(e)}",
                "create_meta_enhanced",
                None,
                time.time() - start_time,
                getattr(e, 'handle', None)
            )
    
    def create_meta_sync(
        self,
        config: Union[MetaConfig, Dict[str, Any]]
    ) -> StandardResponse[Dict[str, Any]]:
        """Synchronous version of create_meta_enhanced for backward compatibility"""
        # Use asyncio.run for internal async operations while maintaining sync interface
        return asyncio.run(self.create_meta_enhanced(config))
    
    async def create_token_enhanced(
        self,
        config: Union[TokenConfig, Dict[str, Any]]
    ) -> StandardResponse[Dict[str, Any]]:
        """
        Create token with enhanced response handling, without blocking the event loop.

        :raises UnknownOutcomeException: as create_meta_enhanced
        """
        start_time = time.time()
        
        try:
            if isinstance(config, dict):
                config = TokenConfig.from_dict(config)
            
            validation_result = config.validate()
            if not validation_result.success:
                return StandardResponse.create_failure(
                    f"TokenConfig validation failed: {validation_result.error.message}",
                    "create_token_enhanced",
                    config,
                    time.time() - start_time
                )
            
            legacy_response = await self.__propose_async(MutationCreateToken, lambda mutation: mutation.fill_molecule(
                *self.__token_creation(config.token, config.amount or 0, config.meta or {}, None)))
            
            if legacy_response.success():
                return StandardResponse.create_success(
                    legacy_response.payload(),
                    "create_token_enhanced",
                    legacy_response.data(),
                    time.time() - start_time
                )
            else:
                return StandardResponse.create_failure(
                    legacy_response.reason() or "Token creation failed",
                    "create_token_enhanced",
                    legacy_response.data(),
                    time.time() - start_time,
                    legacy_response.recovery_handle()
                )
                
        except UnknownOutcomeException:
            raise  # not a failure: the write may have been accepted
        except Exception as e:
            return StandardResponse.create_failure(
                f"Token creation error: {str(e)}",
                "create_token_enhanced",
                None,
                time.time() - start_time,
                getattr(e, 'handle', None)
            )
    
    async def query_balance_enhanced(
        self,
        token: str,
        bundle: Optional[str] = None
    ) -> StandardResponse[Dict[str, Any]]:
        """Query balance with enhanced response handling and AsyncIO"""
        start_time = time.time()
        
        try:
            legacy_response = await self.create_query(QueryBalance).execute_async({
                'bundleHash': bundle or self.bundle(),
                'token': token
            })

            # A balance response has no status of its own: GraphQL errors are its failure
            if legacy_response.errors() is None:
                return StandardResponse.create_success(
                    legacy_response.payload(),
                    "query_balance_enhanced",
                    legacy_response.data(),
                    time.time() - start_time
                )
            else:
                return StandardResponse.create_failure(
                    str(legacy_response.errors()),
                    "query_balance_enhanced",
                    legacy_response.data(),
                    time.time() - start_time
                )
                
        except Exception as e:
            return StandardResponse.create_failure(
                f"Balance query error: {str(e)}",
                "query_balance_enhanced",
                None,
                time.time() - start_time
            )
    
    def wrap_legacy_response(
        self,
        legacy_response: Any,
        operation: str
    ) -> StandardResponse[Any]:
        """Utility method to wrap legacy responses in StandardResponse format"""
        return StandardResponse.from_legacy_response(legacy_response, operation)
    
    def get_enhanced_config(self) -> ClientConfig:
        """Get current client configuration as enhanced ClientConfig object"""
        return ClientConfig(
            uri=self.client().get_url(),
            cell_slug=self.cell_slug(),
            server_sdk_version=self.get_server_sdk_version(),
            logging=self.__logging
        )
    
    def validate_and_execute(
        self,
        config: Union[Dict[str, Any], Any],
        config_type: str,
        operation_func: Callable
    ) -> StandardResponse[Any]:
        """Generic validation and execution pattern for enhanced methods"""
        from ..config.standard_config import ConfigUtils
        
        validation_result = ConfigUtils.validate_config(config, config_type)
        
        if not validation_result.success:
            return StandardResponse.create_failure(
                f"{config_type} validation failed: {validation_result.error.message}",
                f"validate_and_execute_{config_type}"
            )
        
        try:
            return operation_func(validation_result.data)
        except UnknownOutcomeException:
            raise  # not a failure: the write may have been accepted
        except Exception as e:
            return StandardResponse.create_failure(
                f"Operation failed: {str(e)}",
                f"validate_and_execute_{config_type}"
            )