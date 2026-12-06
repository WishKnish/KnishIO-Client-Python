# -*- coding: utf-8 -*-
"""ML-DSA-87 (FIPS 204), pure variant, external interface with an optional context string of at
most 255 bytes; see docs/ML_DSA_SPECIFICATION.md. A library-level primitive, not a ledger
signature scheme.

The private key is the 32-byte key-generation seed. ``sign`` is hedged (fresh randomness per
signature); ``sign_deterministic`` is the FIPS 204 deterministic variant. Backends: libkcore
0.3.0+ through cffi when it is loaded and exports ML-DSA, else ``cryptography`` (OpenSSL 3.5+);
``cryptography`` takes no signing randomness, so without libkcore ``sign_deterministic`` runs
through the Node helper (@noble/post-quantum).
"""
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from . import kcore

SEED_BYTES = 32
PUBLIC_KEY_BYTES = 2592
SIGNATURE_BYTES = 4627
CONTEXT_MAX_BYTES = 255

_UNSUPPORTED = 'ML-DSA-87 needs libkcore 0.3.0+ or cryptography built on OpenSSL 3.5+'
_NO_DETERMINISTIC = 'deterministic ML-DSA-87 signing needs libkcore 0.3.0+ or Node.js with @noble/post-quantum'


def _check_seed(seed) -> bytes:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_BYTES:
        raise ValueError(f'ML-DSA-87 seed must be {SEED_BYTES} bytes')
    return bytes(seed)


def _check_message_context(message, context) -> tuple[bytes, bytes]:
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError('ML-DSA-87 message must be bytes')
    if not isinstance(context, (bytes, bytearray)) or len(context) > CONTEXT_MAX_BYTES:
        raise ValueError(f'ML-DSA-87 context must be at most {CONTEXT_MAX_BYTES} bytes')
    return bytes(message), bytes(context)


def _private_key(seed: bytes):
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
    except (ImportError, UnsupportedAlgorithm) as e:
        raise RuntimeError(_UNSUPPORTED) from e


def public_key_from_seed(seed: bytes) -> bytes:
    seed = _check_seed(seed)
    pair = kcore.mldsa87_keypair(seed)
    if pair is not None:
        return pair[0]
    return _private_key(seed).public_key().public_bytes_raw()


def _sign_kcore(seed: bytes, message: bytes, context: bytes, rnd: bytes | None) -> bytes | None:
    pair = kcore.mldsa87_keypair(seed)
    if pair is None:
        return None
    signature = kcore.mldsa87_sign(pair[1], message, rnd, context)
    if signature is None:
        raise RuntimeError('ML-DSA-87 signing failed in libkcore')
    return signature


def sign(seed: bytes, message: bytes, context: bytes = b'') -> bytes:
    """Hedged signature: 32 fresh random bytes per call. ValueError for a wrong-length seed or a
    context over 255 bytes."""
    seed = _check_seed(seed)
    message, context = _check_message_context(message, context)
    signature = _sign_kcore(seed, message, context, None)
    if signature is not None:
        return signature
    return _private_key(seed).sign(message, context or None)


def sign_deterministic(seed: bytes, message: bytes, context: bytes = b'') -> bytes:
    """FIPS 204 deterministic signature (rnd = 32 zero bytes): the same inputs always give the same
    signature. FIPS 204 recommends hedged signing (``sign``) where side channels are a concern.
    ValueError for a wrong-length seed or a context over 255 bytes."""
    seed = _check_seed(seed)
    message, context = _check_message_context(message, context)
    signature = _sign_kcore(seed, message, context, bytes(32))
    if signature is not None:
        return signature
    from .NobleMLKEMBridge import NobleMLKEMBridge
    if not NobleMLKEMBridge.is_available():
        raise RuntimeError(_NO_DETERMINISTIC)
    return NobleMLKEMBridge.mldsa_sign(seed.hex(), message, '00' * 32, context)


def verify(public_key: bytes, message: bytes, signature: bytes, context: bytes = b'') -> bool:
    """False for any invalid signature, including wrong-length keys or signatures and contexts
    over 255 bytes. Raises `KcoreUnavailable` or `RuntimeError` only when no backend can run ML-DSA
    (kcore required but not loadable, or neither libkcore 0.3.0+ nor a `cryptography` build with
    ML-DSA is present)."""
    if not all(isinstance(x, (bytes, bytearray)) for x in (public_key, message, signature, context)):
        return False
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES or len(context) > CONTEXT_MAX_BYTES:
        return False
    valid = kcore.mldsa87_verify(public_key, message, signature, context)
    if valid is not None:
        return valid
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        mldsa.MLDSA87PublicKey.from_public_bytes(bytes(public_key)).verify(bytes(signature), bytes(message), bytes(context) or None)
        return True
    except (InvalidSignature, ValueError):
        return False
    except (ImportError, UnsupportedAlgorithm) as e:
        raise RuntimeError(_UNSUPPORTED) from e
