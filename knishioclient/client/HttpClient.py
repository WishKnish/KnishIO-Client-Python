# -*- coding: utf-8 -*-
import re
import os
import json
import base64
import hashlib
import aiohttp
import asyncio
import threading
import weakref
from concurrent.futures import Future
from ipaddress import ip_address
from urllib.parse import urlsplit
from ..models import Coder
from ..exception import CodeException, InvalidResponseException, ReplyLostException
from ..libraries.kcore import KcoreUnavailable
from .concurrency import settle

# PQ-transport Phase E: the canonical ML-KEM CipherHash transport query (matches the Rust
# validator's CipherHash handler + the other SDKs).
CIPHER_HASH_QUERY = 'query ( $Hash: String! ) { CipherHash ( Hash: $Hash ) { hash } }'

# A forked child's copies of its parent's loops and sessions. They are never collected: their
# sockets belong to the parent, and closing them would go through a selector the fork did not
# carry over.
_INHERITED_FROM_PARENT = []


def _parse_operation(query):
    """Light parse of a GraphQL query string → (operation_type, root_field_name), for the
    CipherHash bypass decision (no full GraphQL parse needed). Mirrors the JS/Kotlin parseOperation."""
    if not query:
        return 'query', ''
    m = re.search(r'\b(query|mutation|subscription)\b', query, re.IGNORECASE)
    op_type = m.group(1).lower() if m else 'query'
    brace = query.find('{')
    name = ''
    if brace >= 0:
        nm = re.search(r'[A-Za-z_][A-Za-z0-9_]*', query[brace + 1:])
        name = nm.group(0) if nm else ''
    return op_type, name


def is_protected_url(url: str) -> bool:
    """Whether nobody between this process and ``url`` can read a request: TLS, or a loopback host."""
    parts = urlsplit(url or '')
    if parts.scheme.lower() in ('https', 'wss'):
        return True
    host = parts.hostname or ''
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return host == 'localhost'


# The validator refuses a request with one of these before it executes anything.
_REFUSED_STATUSES = frozenset((400, 401, 403, 404, 413, 429))


class _Exchange(object):
    """One proposed molecule on its way. ``uncertain`` is True from the moment a connection is ready
    to carry the request until the validator is known not to have executed it."""

    __slots__ = ('uncertain',)

    def __init__(self):
        self.uncertain = False


async def _connection_ready(session, context, params):
    if context.trace_request_ctx is not None:
        context.trace_request_ctx.uncertain = True


async def _reply_errors(response) -> str:
    """The GraphQL error messages of a refused request, for the exception text."""
    try:
        errors = (await response.json())['errors']
        return ': ' + '; '.join(str(error['message']) for error in errors)
    except Exception:
        return ''


class _Transport(object):
    """The client's own event loop, kept running by a background thread, and its one aiohttp session.

    Every request runs here, so the session's keep-alive connections are reused across requests.
    Opening a session per request (before 1.7.1) cost a TCP connection per request, and a client
    submitting at a sustained rate left so many sockets in TIME_WAIT that it ran out of local ports
    ("Cannot assign requested address"). The loop keeps running between requests so that a
    connection the server closes while idle is noticed (its FIN processed) and dropped from the pool
    before it could be reused; a loop that only runs during a request would hand out the dead
    connection and the request would fail with a reset.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._pid = None
        self._loop = None
        self._thread = None
        self._session = None

    def run(self, coro):
        """Run a coroutine on the client's loop and block until it finishes."""
        return asyncio.run_coroutine_threadsafe(coro, self._running_loop()).result()

    async def run_async(self, coro):
        """Run a coroutine on the client's loop and await it from another loop. When the awaiting
        task is cancelled, the request is torn down before the cancellation is raised."""
        loop = self._running_loop()
        finished = Future()
        finished.set_running_or_notify_cancel()
        tasks = []

        def start():
            task = loop.create_task(coro)
            tasks.append(task)
            task.add_done_callback(finish)

        def finish(task):
            error = asyncio.CancelledError() if task.cancelled() else task.exception()
            if error is not None:
                finished.set_exception(error)
            else:
                finished.set_result(task.result())

        loop.call_soon_threadsafe(start)
        return await settle(asyncio.wrap_future(finished),
                            lambda: loop.call_soon_threadsafe(lambda: tasks[0].cancel()))

    def session(self):
        """The client's session; call from a coroutine running on the client's loop."""
        if self._session is None or self._session.closed:
            trace = aiohttp.TraceConfig()
            trace.on_connection_create_end.append(_connection_ready)
            trace.on_connection_reuseconn.append(_connection_ready)
            self._session = aiohttp.ClientSession(json_serialize=Coder().encode, trace_configs=[trace])
        return self._session

    def _running_loop(self):
        with self._lock:
            # A forked child inherits the loop object but not the thread running it.
            if self._loop is None or self._pid != os.getpid():
                if self._loop is not None:
                    _INHERITED_FROM_PARENT.append((self._loop, self._session))
                loop = asyncio.new_event_loop()
                thread = threading.Thread(target=loop.run_forever, name='knishio-http', daemon=True)
                thread.start()
                self._pid, self._loop, self._thread, self._session = os.getpid(), loop, thread, None
            return self._loop

    def close(self):
        with self._lock:
            loop, thread, session = self._loop, self._thread, self._session
            self._loop = self._thread = self._session = None
            owned = self._pid == os.getpid()
        if loop is None or thread is None or not owned:
            return
        if session is not None and not session.closed:
            asyncio.run_coroutine_threadsafe(session.close(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        loop.close()


class HttpClient(object):
    def __init__(self, url: str, insecure_tls: bool = False, validator_key_fingerprint=None):
        self.__xAuthToken = None
        self.__url = url
        # TLS certificates are verified unless the caller opts out (a node with a self-signed
        # certificate); the Rust and C SDKs call the same option insecure_tls, Kotlin and C++ insecureTls.
        self.__insecure_tls = bool(insecure_tls)
        # PQ-transport Phase E: encrypted-transport state (wallet = the AUTH source wallet that
        # decrypts CipherHash responses; pubkey = the validator's advertised ML-KEM pubkey).
        self.__encrypt = False
        self.__wallet = None
        self.__pubkey = None
        # Optional pin: the lowercase hex SHA-256 of the validator's raw ML-KEM public key (the
        # validator's kem_fingerprint). When set, set_auth_data refuses any other key.
        self.__validator_key_fingerprint = None
        self.set_validator_key_fingerprint(validator_key_fingerprint)
        self.__transport = _Transport()
        # Closes the session and stops the loop's thread when the client is collected or the
        # interpreter exits.
        self.__close = weakref.finalize(self, self.__transport.close)

    def get_url(self):
        return self.__url

    def set_url(self, url: str):
        self.__url = url

    def set_auth_token(self, auth_token: str):
        self.__xAuthToken = auth_token

    def get_auth_token(self):
        return self.__xAuthToken

    def set_validator_key_fingerprint(self, fingerprint):
        """Pins the validator's ML-KEM public key by its SHA-256 fingerprint (64 hex characters,
        either case). None clears the pin."""
        if fingerprint is None:
            self.__validator_key_fingerprint = None
            return
        if not isinstance(fingerprint, str) or re.fullmatch(r'[0-9a-fA-F]{64}', fingerprint) is None:
            raise CodeException('validatorKeyFingerprint must be 64 hex characters')
        self.__validator_key_fingerprint = fingerprint.lower()

    def get_validator_key_fingerprint(self):
        return self.__validator_key_fingerprint

    def __check_validator_key(self, pubkey):
        """With a pin set, raises unless pubkey (standard base64, strictly decoded) hashes to it."""
        if self.__validator_key_fingerprint is None:
            return
        if not pubkey:
            raise CodeException('Validator sent no ML-KEM key; a fingerprint is pinned')
        try:
            fingerprint = hashlib.sha256(base64.b64decode(pubkey, validate=True)).hexdigest()
        except (ValueError, TypeError):
            fingerprint = None
        if fingerprint != self.__validator_key_fingerprint:
            raise CodeException('Validator ML-KEM key does not match the pinned fingerprint')

    def set_auth_data(self, auth_token, pubkey=None, wallet=None):
        """PQ-transport Phase E: plumb the auth token + the validator's ML-KEM pubkey + the AUTH
        source wallet (the one that decrypts CipherHash responses) into the transport. With a
        validator key fingerprint pinned, a key that does not match it is refused before any of
        the three is stored."""
        self.__check_validator_key(pubkey)
        self.__xAuthToken = auth_token
        self.__pubkey = pubkey
        self.__wallet = wallet

    def take_session(self) -> tuple:
        """Removes and returns the session (token, validator key, wallet); see ``restore_session``."""
        session = self.__xAuthToken, self.__pubkey, self.__wallet
        self.restore_session((None, None, None))
        return session

    def restore_session(self, session: tuple):
        self.__xAuthToken, self.__pubkey, self.__wallet = session

    def set_encryption(self, encrypt: bool):
        self.__encrypt = bool(encrypt)

    def has_encryption(self) -> bool:
        return self.__encrypt

    def __should_encrypt(self, request) -> bool:
        """Whether an outgoing GraphQL request should be wrapped in CipherHash. Bypass (plaintext):
        introspection __schema, ContinuId, the AccessToken mutation, and the U-isotope ProposeMolecule
        (auth bootstrap — the key exchange itself can't be encrypted). Mirrors the validator/other-SDK
        bypass set."""
        if not isinstance(request, dict):
            return False
        op_type, name = _parse_operation(request.get('query'))
        if op_type == 'query' and name in ('__schema', 'ContinuId'):
            return False
        if op_type == 'mutation' and name == 'AccessToken':
            return False
        if op_type == 'mutation' and name == 'ProposeMolecule':
            # The request carries the Molecule model (Coder serializes its `atoms`, in order, on
            # the wire), or a dict for a pre-serialized request. Inspect whichever is sent.
            molecule = (request.get('variables') or {}).get('molecule')
            atoms = (molecule.get('atoms') if isinstance(molecule, dict) else getattr(molecule, 'atoms', None)) or []
            first = atoms[0] if atoms else None
            isotope = first.get('isotope') if isinstance(first, dict) else getattr(first, 'isotope', None)
            if isotope == 'U':
                return False
        return True

    def send(self, request: dict, options: dict = None):
        """
        Sends one GraphQL request and returns the reply.

        :raises ReplyLostException: a proposed molecule may have been delivered, but there is no
            readable reply to it. Any other exception means it was not executed.
        """
        # Callers may be plain synchronous code or already inside asyncio (e.g. the enhanced async
        # client API); either way the request runs on the client's own loop and the caller blocks
        # on the result.
        return self.__transport.run(self.__send(request, options, _Exchange()))

    async def send_async(self, request: dict, options: dict = None):
        """
        As ``send``, without blocking the caller's event loop. Cancelling the caller closes the
        request.

        :raises ReplyLostException: also when the caller is cancelled after a molecule was dispatched
        """
        exchange = _Exchange()
        try:
            return await self.__transport.run_async(self.__send(request, options, exchange))
        except asyncio.CancelledError as error:
            if exchange.uncertain:
                raise ReplyLostException('cancelled after the dispatch') from error
            raise

    def send_without_session(self, request: dict, url: str):
        """Sends one plaintext request to ``url`` without this session's token or encryption."""
        return self.__transport.run(self.__post(url, request, {}, None, True))

    async def __send(self, request: dict, options: dict | None, exchange: _Exchange):
        if _parse_operation(request.get('query')) != ('mutation', 'ProposeMolecule'):
            return await self.__send_in_session(request, options, None)
        try:
            return await self.__send_in_session(request, options, exchange)
        except Exception as error:
            if exchange.uncertain:
                raise ReplyLostException(f'no usable reply ({type(error).__name__}: {error})') from error
            raise

    async def __post(self, url: str, payload: dict, headers: dict, exchange: _Exchange | None,
                     is_mutation: bool):
        """One POST. A molecule's request carries its ``exchange``. Redirects are never followed: the
        token, the recovery secret and the answer to a head read must not cross to another host."""
        headers.update({
            'User-Agent': 'KnishIO/0.1',
            'Accept': 'application/json',
            'Content-Type': 'application/json',
        })
        request_kwargs = {'json': payload, 'headers': headers, 'allow_redirects': False}
        if self.__insecure_tls:
            request_kwargs['ssl'] = False
        if exchange is not None:
            request_kwargs['trace_request_ctx'] = exchange
        async with self.__transport.session().post(url, **request_kwargs) as response:
            status = response.status
            if 200 <= status < 300:
                return await response.json()
            if exchange is not None and status in _REFUSED_STATUSES:
                exchange.uncertain = False
            if is_mutation or 300 <= status < 400:
                raise InvalidResponseException(f'HTTP {status}{await _reply_errors(response)}', status)
            result = await response.json()
        # GraphQL errors stay visible to the caller; anything else is not an answer
        if isinstance(result, dict) and result.get('errors'):
            return result
        raise InvalidResponseException(f'HTTP {status} without GraphQL errors', status)

    async def __send_in_session(self, request: dict, options: dict | None, exchange: _Exchange | None):
        if options is None:
            options = {}
        if self.get_auth_token() is not None:
            options.update({'X-Auth-Token': self.get_auth_token()})

        # PQ-transport Phase E: wrap the request in the ML-KEM CipherHash envelope (encrypt to the
        # validator's pubkey); the response is decrypted back to the inner GraphQL response.
        # Decide the bypass FIRST, then demand the keys: a bypassed operation (`__schema`,
        # `ContinuId`, `AccessToken`, U-isotope `ProposeMolecule`) must still go out in plaintext or
        # the auth bootstrap would deadlock encrypting to a server pubkey it has not learned yet.
        # Anything else on an encryption-enabled client fails closed rather than silently
        # downgrading to plaintext (matches PHP Cipher.php / Kotlin HttpClient).
        encrypted = self.__encrypt and self.__should_encrypt(request)
        payload = request
        if encrypted:
            if self.__wallet is None:
                raise CodeException('Authorized wallet missing.')
            if not self.__pubkey:
                raise CodeException('Server public key missing.')
            payload = {
                'query': CIPHER_HASH_QUERY,
                # Serialize through Coder first, as the plaintext wire does, so a Molecule model in
                # the variables encrypts as the same JSON it would be sent as.
                'variables': {'Hash': self.__wallet.encrypt_string_ml(json.loads(Coder().encode(request)), self.__pubkey)},
            }

        is_mutation = _parse_operation(request.get('query'))[0] == 'mutation'
        result = await self.__post(self.get_url(), payload, options, exchange, is_mutation)
        if not encrypted:
            return result

        # A reply to a wrapped request is accepted only as a CipherHash envelope this wallet can
        # decrypt, or as an errors-only reply (no `data`), so the validator's `errors` stay visible.
        # Plaintext `data` is never what the validator sends back to an encrypted request (matches
        # PHP Cipher.php / C client.c). (array_get is not used for the hash because it refuses to
        # return a string leaf.)
        data = result.get('data') if isinstance(result, dict) else None
        cipher = data.get('CipherHash') if isinstance(data, dict) else None
        hash_value = cipher.get('hash') if isinstance(cipher, dict) else None
        if isinstance(hash_value, str):
            try:
                decrypted = self.__wallet.decrypt_my_message_ml(json.loads(hash_value))
            except KcoreUnavailable:
                # KNISHIO_KCORE=require with no loadable libkcore is a setup error, not a bad reply
                raise
            except Exception as e:
                raise CodeException('CipherHash: reply could not be decrypted') from e
            if decrypted is None:
                raise CodeException('CipherHash: reply could not be decrypted')
            return decrypted
        if not isinstance(result, dict):
            raise CodeException('CipherHash: plaintext reply to an encrypted request')
        if not data:
            return result
        raise CodeException('CipherHash: plaintext reply to an encrypted request')
