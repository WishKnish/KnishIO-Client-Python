#!/usr/bin/env python3
"""ML-DSA-87 CLI for the cross-SDK matrix (scripts/mldsa-matrix.sh in the monorepo).

Byte arguments are lowercase hex, '-' meaning empty; one output line; exit 0 on success
(including a false verdict), 2 on bad usage, 1 on any other failure with the reason on stderr.

Test helper, not shipped in the wheel or sdist: secrets and seeds are command-line arguments. Use
test vectors only.
"""
import base64
import os
import sys

# Add package root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from knishioclient.libraries import kcore, mldsa  # noqa: E402
from knishioclient.models.Wallet import Wallet  # noqa: E402

USAGE = """Usage: mldsa-cli.py <command> [args...]
  backend
  pubkey <seed>
  sign <seed> <message> <context>
  sign-deterministic <seed> <message> <context>
  verify <publicKey> <message> <signature> <context>
  wallet-pubkey <secret> <token> <position> <otsVersion>
  wallet-sign <secret> <token> <position> <otsVersion> <message>
Byte arguments are hex; '-' means empty.
"""

ARITY = {"backend": 0, "pubkey": 1, "sign": 3, "sign-deterministic": 3, "verify": 4, "wallet-pubkey": 4, "wallet-sign": 5}


class UsageError(Exception):
    pass


def hex_arg(value: str) -> bytes:
    if value == "-":
        return b""
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise UsageError(f"not a hex byte string: {value}") from None


def wallet(args: list) -> Wallet:
    if args[3] not in ("1", "2"):
        raise UsageError("otsVersion must be 1 or 2")
    return Wallet(secret=args[0], token=args[1], position=args[2], ots_version=int(args[3]))


def run(command: str, args: list) -> str:
    if command not in ARITY:
        raise UsageError(f"unknown command: {command}")
    if len(args) != ARITY[command]:
        raise UsageError(f"{command} takes {ARITY[command]} arguments, got {len(args)}")
    if command == "backend":
        return "kcore" if kcore.has_mldsa() else "cryptography"
    if command == "pubkey":
        return mldsa.public_key_from_seed(hex_arg(args[0])).hex()
    if command == "sign":
        return mldsa.sign(hex_arg(args[0]), hex_arg(args[1]), hex_arg(args[2])).hex()
    if command == "sign-deterministic":
        return mldsa.sign_deterministic(hex_arg(args[0]), hex_arg(args[1]), hex_arg(args[2])).hex()
    if command == "verify":
        return "true" if mldsa.verify(hex_arg(args[0]), hex_arg(args[1]), hex_arg(args[2]), hex_arg(args[3])) else "false"
    if command == "wallet-pubkey":
        public_key = wallet(args).mldsa_public_key()
        if public_key is None:
            raise RuntimeError("wallet has no ML-DSA key")
        return base64.b64decode(public_key).hex()
    message = hex_arg(args[4])
    return wallet(args).sign_mldsa(message).hex()


def main() -> int:
    try:
        if len(sys.argv) < 2:
            raise UsageError("missing command")
        print(run(sys.argv[1], sys.argv[2:]))
        return 0
    except UsageError as e:
        sys.stderr.write(f"mldsa-cli: {e}\n{USAGE}")
        return 2
    except Exception as e:  # noqa: BLE001 - the protocol reports every other failure as exit 1
        sys.stderr.write(f"mldsa-cli: {type(e).__name__}: {e}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
