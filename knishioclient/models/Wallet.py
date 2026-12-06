# -*- coding: utf-8 -*-

import os
import string
import base64
from hashlib import shake_256 as shake
from json import dumps, loads
from typing import List, Dict, Any
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ..libraries import strings, crypto, kcore, mldsa
from ..exception import WalletCredentialException
from .TokenUnit import TokenUnit


class Wallet(object):
    """class Wallet"""

    # FIPS 203 raw byte lengths. The public-key and ciphertext lengths are disjoint across
    # parameter sets, which is what lets a stored key or a received ciphertext identify the
    # parameter set it belongs to without any wire-format change.
    PUBKEY_BYTES = {1024: 1568, 768: 1184}
    CIPHERTEXT_BYTES = {1024: 1568, 768: 1088}
    # SHAKE256 output is prefix-extendable: an untagged generate_secret(key, 64) would equal the
    # first 32 bytes of the ML-KEM seed, so the ML-DSA seed is domain-separated.
    ML_DSA_SEED_DOMAIN_TAG = 'KnishIO-ML-DSA-87|'

    def __init__(self,
                 secret: str = None,
                 bundle: str | bytes = None,
                 token: str = 'USER',
                 address: str | bytes = None,
                 position: str = None,
                 batch_id: str = None,
                 characters: str = None,
                 mlkem_param_set: int = 1024,
                 ots_version: int = 1) -> None:

        self.token: str = token
        self.balance: int | float = 0
        self.molecules: List = []
        self.mlkem_param_set: int = int(mlkem_param_set)
        if self.mlkem_param_set not in (1024, 768):
            raise ValueError(f'KnishIO: unsupported ML-KEM parameter set {mlkem_param_set}; expected 1024 or 768.')
        self.ots_version: int = Wallet.checked_ots_version(ots_version)

        # Empty values
        self.key: str | bytes | None = None
        self.privkey: List[int] | None = None
        self.pubkey: str | bytes | None = None
        self.tokenUnits: List["TokenUnit"] = []
        self.tradeRates: Dict = {}

        self.address: str | None = address
        self.position: str | None = position
        self.bundle: str | None = bundle
        self.batchId: str | None = batch_id
        self.characters: str | None = characters

        if secret is not None:
            # JS Wallet: only a keyed wallet defaults its characters to BASE64
            self.characters = self.characters or 'BASE64'
            self.bundle = self.bundle or crypto.generate_bundle_hash(secret)
            self.position = self.position or Wallet.generate_position()
            self.key = Wallet.generate_key(secret, self.token, self.position, self.ots_version)
            self.address = self.address or Wallet.generate_address(self.key)
            self.initialize_mlkem()

    @staticmethod
    def checked_ots_version(ots_version) -> int:
        """Validates an OTS version (1 or 2) and returns it as an int."""
        try:
            version = None if isinstance(ots_version, bool) else int(ots_version)
        except (TypeError, ValueError):
            version = None
        if version not in (1, 2):
            raise ValueError(f'KnishIO: unsupported OTS version {ots_version}; expected 1 or 2.')
        return version

    def set_ots_version(self, ots_version) -> 'Wallet':
        """Sets the OTS version of a wallet that holds no key (e.g. a wallet rebuilt from ledger
        data). A keyed wallet keeps the version its key was derived at."""
        version = Wallet.checked_ots_version(ots_version)
        if self.key and version != self.ots_version:
            raise ValueError('KnishIO: cannot change the OTS version of a keyed wallet.')
        self.ots_version = version
        return self

    @classmethod
    def detect_ots_version(cls, secret: str, token: str, position: str, address: str,
                           preferred: int = 1) -> int | None:
        """The OTS version whose key, derived from secret, token and position, has the given
        address; tries ``preferred`` first, then the other version. None when neither matches."""
        if not secret or not position or not address:
            return None
        first = cls.checked_ots_version(preferred)
        wanted = address.lower()
        for version in (first, 2 if first == 1 else 1):
            key = cls.generate_key(secret, token, position, version)
            if cls.generate_address(key) == wanted:
                return version
        return None

    def _derive_mlkem_keypair(self, param_set: int) -> tuple[bytes, bytes] | None:
        """Derive an ML-KEM keypair at an arbitrary parameter set from this wallet's key seed,
        WITHOUT mutating the wallet.

        The 64-byte ``d‖z`` seed is derived from ``self.key`` alone and takes no parameter-set
        input — only the final keygen differs — so every KnishIO wallet can deterministically
        derive both its ML-KEM-768 and its ML-KEM-1024 identity from material it already holds.

        Returns ``None`` when the wallet holds no key — a secret-less wallet, which is what a
        molecule deserializer builds for validation context. The guard lives here rather than at
        each call site so a new caller cannot miss it.

        :param param_set: 1024 or 768
        :return: (public_key, secret_key) as bytes, or None when no key is available
        """
        param_num = int(param_set)
        if param_num not in (1024, 768):
            raise ValueError(f'KnishIO: unsupported ML-KEM parameter set {param_set}; expected 1024 or 768.')
        if not self.key:
            return None
        return crypto.keypair_from_seed(self.key, param_num)

    def _derive_mldsa_seed(self) -> bytearray | None:
        """The 32-byte ML-DSA-87 seed derived from this wallet's key, or None without a key.
        Derived on every call and never stored."""
        if not self.key:
            return None
        return bytearray.fromhex(crypto.generate_secret(Wallet.ML_DSA_SEED_DOMAIN_TAG + self.key, 64))

    def mldsa_public_key(self) -> str | None:
        """This wallet's ML-DSA-87 public key (base64), or None when the wallet has no key."""
        seed = self._derive_mldsa_seed()
        if seed is None:
            return None
        try:
            return base64.b64encode(mldsa.public_key_from_seed(seed)).decode('ascii')
        finally:
            seed[:] = bytes(len(seed))

    def sign_mldsa(self, message: bytes) -> bytes:
        """Signs ``message`` with this wallet's ML-DSA-87 key; returns the raw signature."""
        seed = self._derive_mldsa_seed()
        if seed is None:
            raise ValueError('To sign with ML-DSA, the wallet must be initialized with a secret argument.')
        try:
            return mldsa.sign(seed, message)
        finally:
            seed[:] = bytes(len(seed))

    def other_mlkem_param_set(self) -> int:
        """The parameter set this wallet is NOT configured at."""
        return 768 if self.mlkem_param_set == 1024 else 1024

    @classmethod
    def mlkem_param_set_from_pubkey(cls, pubkey: str | None) -> int | None:
        """ML-KEM parameter set implied by a serialized public key's raw byte length, or None
        when the length matches neither set. Used by :meth:`AuthToken.restore` to resolve a
        session snapshot that predates the persisted parameter-set field."""
        if not pubkey:
            return None
        try:
            byte_length = len(base64.b64decode(pubkey))
        except Exception:
            return None
        for param_set, pk_bytes in cls.PUBKEY_BYTES.items():
            if pk_bytes == byte_length:
                return param_set
        return None

    def initialize_mlkem(self, param_set: int = None):
        """Initialize ML-KEM keys for quantum resistance (matches JavaScript patterns).

        Only ever reached from the constructor's ``secret`` branch, so the derivation cannot
        come back empty here."""
        if param_set is not None:
            self.mlkem_param_set = int(param_set)
        derived = self._derive_mlkem_keypair(self.mlkem_param_set)
        if derived is None:
            return
        public_key, secret_key = derived
        self.pubkey = Wallet.serialize_key(public_key)
        self.privkey = list(secret_key)

    @classmethod
    def serialize_key(cls, key: bytes) -> str:
        return base64.b64encode(key).decode('utf-8')

    @classmethod
    def deserialize_key(cls, serialized_key: str) -> bytes:
        return base64.b64decode(serialized_key)

    def is_shadow(self) -> bool:
        """
        :return: bool
        """
        return self.position is None and self.address is None

    def get_token_units_data(self):
        return [tokenUnit.to_data() for tokenUnit in self.tokenUnits]

    def split_units(self, units: List, remainder_wallet: "Wallet" = None, recipient_wallet: "Wallet" = None):
        if not units:
            return
        # Partition the ORIGINAL units BEFORE reassigning self.tokenUnits (mirror the Rust SDK
        # wallet split). The prior code set self.tokenUnits = recipient_token_units first, then
        # derived the remainder from the already-truncated self.tokenUnits -> the remainder wallet
        # always got [] (the kept units were silently lost on every stackable transfer/burn).
        recipient_token_units = [tokenUnit for tokenUnit in self.tokenUnits if tokenUnit.id in units]
        remainder_token_units = [tokenUnit for tokenUnit in self.tokenUnits if tokenUnit.id not in units]
        self.tokenUnits = recipient_token_units
        if recipient_wallet:
            recipient_wallet.tokenUnits = recipient_token_units
        remainder_wallet.tokenUnits = remainder_token_units

    def split_units_multi(self, recipient_unit_lists: List, recipient_wallets: List, remainder_wallet: "Wallet"):
        """Split token units across MULTIPLE recipients (WP line 544).

        N-way sibling of split_units: the source retains the SENT union (all units leaving), each
        recipient gets its own subset, and the remainder gets the KEPT units (those not assigned to
        any recipient). recipient_unit_lists is parallel to recipient_wallets.
        """
        sent_ids = {uid for unit_list in recipient_unit_lists for uid in unit_list}
        # Nothing to split (fungible transfer) — leave token units untouched
        if not sent_ids:
            return
        # Each recipient gets its own subset of the source's token units
        for recipient_wallet, ids in zip(recipient_wallets, recipient_unit_lists):
            recipient_wallet.tokenUnits = [tokenUnit for tokenUnit in self.tokenUnits if tokenUnit.id in ids]
        # The remainder keeps everything not sent to any recipient (KEPT)
        remainder_wallet.tokenUnits = [tokenUnit for tokenUnit in self.tokenUnits if tokenUnit.id not in sent_ids]
        # The source carries the SENT union (the ownership authority the validator reads)
        self.tokenUnits = [tokenUnit for tokenUnit in self.tokenUnits if tokenUnit.id in sent_ids]

    @classmethod
    def get_token_units(cls, units_datas: List):
        return [TokenUnit.create_from_db(unit_data) for unit_data in units_datas]

    @classmethod
    def create(cls, secret: str = None, bundle: str = None, token: str = 'USER', batch_id: str = None,
               characters: str = None, mlkem_param_set: int = 1024, ots_version: int = 1):
        if not secret and not bundle:
            raise WalletCredentialException()

        position: str | None = None

        if secret and not bundle:
            position = cls.generate_position()
            bundle = crypto.generate_bundle_hash(secret)

        return Wallet(
            secret=secret,
            bundle=bundle,
            token=token,
            position=position,
            batch_id=batch_id,
            characters=characters,
            mlkem_param_set=mlkem_param_set,
            ots_version=ots_version
        )

    def create_remainder(self, secret: str, min_ots_version: int = 1):
        """A remainder wallet for this one. Its OTS version is the higher of this wallet's and
        ``min_ots_version`` (1 or 2)."""
        ots_version = max(self.ots_version, Wallet.checked_ots_version(min_ots_version))
        remainder_wallet = Wallet.create(secret, token=self.token, characters=self.characters,
                                         ots_version=ots_version)
        remainder_wallet.init_batch_id(self, is_remainder=True)
        return remainder_wallet

    @classmethod
    def generate_position(cls, salt_length: int = 64):
        """
        :param salt_length: int
        :return: str
        """
        return strings.random_string(salt_length)

    @classmethod
    def is_bundle_hash(cls, code: str) -> bool:
        """
        :param code: str
        :return: bool
        """
        return len(code) == 64 and all(c in string.hexdigits for c in code)

    @classmethod
    def generate_address(cls, key: str) -> str:
        """
        :param key: str
        :return: str
        """
        address = kcore.wots_address(key) if len(key) == 2048 else kcore.wots_address_v2(key)
        if address is not None:
            return address

        endpoints = kcore.chains_hex(key, [16] * 64) if len(key) == 8192 else None
        digest_sponge = shake()

        if endpoints is not None:
            digest_sponge.update(strings.encode(endpoints))
        else:
            for fragment in strings.chunk_substr(key, 128):
                working_fragment = fragment

                for _ in range(16):
                    working_sponge = shake()
                    working_sponge.update(strings.encode(working_fragment))
                    working_fragment = working_sponge.hexdigest(64)

                digest_sponge.update(strings.encode(working_fragment))

        sponge = shake()
        sponge.update(strings.encode(digest_sponge.hexdigest(1024)))

        return sponge.hexdigest(32)

    @classmethod
    def generate_key(cls, secret: str, token: str, position: str, ots_version: int = 1) -> str:
        """
        :param secret: str
        :param token: str
        :param position: str
        :param ots_version: int 1 (2048-hex key, 16 chains) or 2 (8192-hex key, 64 chains)
        :return: str
        """
        if isinstance(ots_version, bool) or ots_version not in (1, 2):
            raise ValueError(f'KnishIO: unsupported OTS version {ots_version}; expected 1 or 2.')
        if not secret or not position:
            raise WalletCredentialException()
        # Cross-SDK parity (c142): the secret/position are canonically hex, but the family
        # (JS/TS/Rust) accepts arbitrary-string secrets by hashing them to hex first when not
        # already hex (isHex(s) ? s : shake256(s)). Mirror that so a non-hex secret derives a
        # wallet address byte-identically (the user_wallet/bitcoin_wallet vectors) instead of
        # crashing on int(secret, 16). Hex secrets are unchanged.
        hex_digits = set('0123456789abcdefABCDEF')
        secret_hex = secret if (secret and all(c in hex_digits for c in secret)) else crypto.shake256(secret, 1024)
        position_hex = position if (position and all(c in hex_digits for c in position)) else crypto.shake256(position, 256)
        # Adding the position to the secret (exact integers, as JS BigInt) produces the indexed key
        indexed_key = f'{int(secret_hex, 16) + int(position_hex, 16):x}'
        if ots_version == 2:
            # OTS v2: domain-separated stage 1, 8192-bit intermediate, 32768-bit (8192-hex) key
            stage1 = 'KnishIO-OTS-v2|' + indexed_key + '|' + (token or '')
            intermediate = crypto.shake256(stage1, 8192)
            return crypto.shake256(intermediate, 32768)

        # Hashing the indexed key to produce the intermediate key
        intermediate_key_sponge = shake()
        intermediate_key_sponge.update(indexed_key.encode('utf-8'))

        if token not in ['']:
            intermediate_key_sponge.update(token.encode('utf-8'))

        # Hashing the intermediate key to produce the private key
        sponge = shake()
        sponge.update(strings.encode(intermediate_key_sponge.hexdigest(1024)))

        return sponge.hexdigest(1024)

    def init_batch_id(self, source_wallet: "Wallet", is_remainder: bool = False) -> None:
        """
        :param source_wallet:
        :param is_remainder: bool
        :return:
        """
        if source_wallet.batchId is not None:
            self.batchId = source_wallet.batchId if is_remainder else crypto.generate_batch_id()

    @classmethod
    def encrypt_with_shared_secret(cls, message: bytes, shared_secret: bytes) -> bytes:
        iv = os.urandom(12)
        aesgcm = AESGCM(shared_secret)
        encrypted_content = aesgcm.encrypt(iv, message, None)
        return iv + encrypted_content

    def encrypt_message(self, message: Any, recipient_pubkey: str) -> Dict[str, str]:
        message_string = dumps(message)
        message_bytes = message_string.encode('utf-8')
        deserialized_pubkey = Wallet.deserialize_key(recipient_pubkey)

        expected_pk_bytes = Wallet.PUBKEY_BYTES[self.mlkem_param_set]
        if len(deserialized_pubkey) != expected_pk_bytes:
            raise ValueError(
                f'KnishIO: cannot ML-KEM-encrypt — recipient public key is {len(deserialized_pubkey)} bytes, '
                f'expected {expected_pk_bytes} (ML-KEM-{self.mlkem_param_set}). The peer is not running ML-KEM-{self.mlkem_param_set}; '
                'upgrade the peer, or step this client back to the other parameter set.'
            )

        # Use @noble/post-quantum via Node.js bridge for 100% cross-SDK compatibility
        # Returns (ciphertext, shared_secret) matching JavaScript SDK
        ciphertext, shared_secret = crypto.noble_bridge_encaps(deserialized_pubkey)

        encrypted_message = Wallet.encrypt_with_shared_secret(message_bytes, shared_secret)
        return {
            "cipherText": Wallet.serialize_key(ciphertext),
            "encryptedMessage": Wallet.serialize_key(encrypted_message)
        }

    @classmethod
    def decrypt_with_shared_secret(cls, encrypted_message: bytes, shared_secret: bytes) -> bytes:
        iv = encrypted_message[:12]
        ciphertext = encrypted_message[12:]
        aesgcm = AESGCM(shared_secret)
        return aesgcm.decrypt(iv, ciphertext, None)

    def decrypt_message(self, encrypted_data: Dict[str, str]) -> Any:
        cipher_text = Wallet.deserialize_key(encrypted_data["cipherText"])

        # Inbound is PERMISSIVE: a ciphertext at either parameter set decrypts, provided it is
        # addressed to one of THIS wallet's own ML-KEM identities. The 64-byte seed is parameter-
        # set-independent, so the other identity is derived on demand and its private key is
        # released with this call — never cached on the wallet. Outbound encapsulation stays
        # STRICT (see :meth:`encrypt_message`): reading a 768 record we own downgrades nothing,
        # because that message's confidentiality was fixed at 768 by the sender, but
        # encapsulating at 768 to a stale peer would be a real downgrade.
        if len(cipher_text) == Wallet.CIPHERTEXT_BYTES[self.mlkem_param_set]:
            # Converted lazily: a secret-less wallet has ``privkey is None``, and an eager
            # ``bytes(None)`` raises before the length checks below can return None.
            if self.privkey is None:
                return None
            privkey = bytes(self.privkey)
        else:
            other_set = self.other_mlkem_param_set()
            if len(cipher_text) != Wallet.CIPHERTEXT_BYTES[other_set]:
                return None
            # ``None`` here means the wallet holds no key to derive from (a secret-less
            # validation wallet); preserve the documented ``None`` observable.
            derived = self._derive_mlkem_keypair(other_set)
            if derived is None:
                return None
            privkey = derived[1]

        # Failures read as "not decryptable" (None), as in JS Wallet.decryptMessage, except a
        # missing libkcore under KNISHIO_KCORE=require, which must fail loudly.
        try:
            shared_secret = crypto.noble_bridge_decaps(cipher_text, privkey)
        except kcore.KcoreUnavailable:
            raise
        except Exception:
            return None

        try:
            encrypted_message = Wallet.deserialize_key(encrypted_data["encryptedMessage"])
            decrypted = Wallet.decrypt_with_shared_secret(encrypted_message, shared_secret)
            text = decrypted.decode('utf-8')
        except (InvalidTag, ValueError, TypeError):
            # InvalidTag: wrong key or tampered ciphertext; ValueError: bad base64, a short IV or
            # invalid UTF-8 (UnicodeDecodeError is a ValueError)
            return None
        return loads(text)

    def hash_share(self, pubkey: str) -> str:
        """Canonical cross-SDK hashShare: standard base64 of SHAKE256(pubkey_utf8, 8 bytes) — byte-
        matches the validator's hash_share and the JS/Kotlin/PHP/TS hashShare. Deliberately NOT
        ``crypto.hash_share`` / ``Soda.short_hash``, which encode via Base58 (a big-integer base
        conversion, not RFC-4648) and so do NOT interoperate with the validator. PQ-transport Phase E."""
        return Wallet.serialize_key(shake(pubkey.encode('utf-8')).digest(8))

    def encrypt_string_ml(self, message: Any, recipient_pubkey: str) -> str:
        """Post-quantum CipherHash request envelope: a stringified single-recipient map
        ``{ "<hash_share(recipient_pubkey)>": {cipherText, encryptedMessage} }`` (object-valued, via
        :meth:`encrypt_message`). Matches the Rust validator's CipherHash handler. PQ-transport Phase E."""
        return dumps({self.hash_share(recipient_pubkey): self.encrypt_message(message, recipient_pubkey)})

    def decrypt_my_message_ml(self, mapping: Dict[str, Dict[str, str]]) -> Any:
        """Decrypt a CipherHash response map addressed to THIS wallet's ML-KEM pubkey
        (``hash_share(self.pubkey)``) → the parsed inner GraphQL response. ``None`` if no entry.
        Mirrors the JS/PHP ``decryptMyMessageML``. PQ-transport Phase E."""
        envelope = mapping.get(self.hash_share(self.pubkey))
        if envelope is None:
            # Inbound permissive: a pre-bump sender addressed the envelope to the hash share of
            # our OTHER identity's public key, so a wallet at 1024 would never find its entry and
            # would return before any decryption was attempted. Derive that identity's public key
            # on demand and try its share too. A secret-less wallet derives nothing, so the
            # lookup is simply skipped.
            derived = self._derive_mlkem_keypair(self.other_mlkem_param_set())
            if derived is not None:
                envelope = mapping.get(self.hash_share(Wallet.serialize_key(derived[0])))
        if envelope is None:
            return None
        return self.decrypt_message(envelope)