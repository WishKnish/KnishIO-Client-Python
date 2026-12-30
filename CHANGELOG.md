# Changelog

All notable changes to the KnishIO Client Python SDK are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
expressed in [PEP 440](https://peps.python.org/pep-0440/) form — hence
`0.9.2.post1` rather than a `0.9.3` patch, since that release changed packaging
only and not the library.
Releases are published to PyPI (`knishioclient`) from a git tag.
Conventions for tags, commits, and these entries: `docs/SDK-RELEASE-CONVENTIONS.md`
in the KnishIOClientSDK monorepo.

This file was backfilled on 2026-07-27 from the repository's own tag and commit
history. Entries at and below `0.8.1` are reconstructed from commit messages
rather than written at release time; where the history does not substantiate a
detail, the entry says so instead of guessing.

## [Unreleased]

### Added

- Validator key pin: the `validator_key_fingerprint` argument of `KnishIOClient` and
  `HttpClient`, and `HttpClient.set_validator_key_fingerprint()` (64 hex characters, the
  lowercase hex SHA-256 of the validator's raw ML-KEM public key, as the validator computes its
  `kem_fingerprint`). With a pin set, `set_auth_data` raises `CodeException` for a key that is
  absent, not strict base64 or of another fingerprint, before the token, key or wallet is stored.
  Without it, any key is accepted as before.
- `UnknownOutcomeException`: raised by every write, including logins, when the molecule may have
  reached the validator but the reply does not say what became of it (connection lost, timeout,
  HTTP 408 or 5xx, an unreadable reply, GraphQL errors without a result, a reply about another
  molecule, or a molecule the validator already holds). It is not a rejection. It carries
  `molecularHash` and `handle`, a `RecoveryHandle` that can be stored (`to_json()` /
  `from_json()`); keep it where you keep secrets.
- `KnishIOClient.resolve_outcome(handle)` asks the validator and returns an `Outcome` with
  `status` `accepted`, `rejected`, `pending` or `unknown`, and the `reason` when there is one. It
  never logs in, signs or sends a molecule, and needs no session on validators that support
  recovery. `KnishIOClient.resubmit(handle)` sends the identical signed molecule once more. When
  the session has expired, or in a new process, it first signs in from a new AUTH wallet, sends the
  molecule, and drops that session, so log in again afterwards. When that sign-in fails, the molecule
  is not sent; when an earlier login is still unresolved, `resubmit` asks you to resolve it first.
- Every proposed molecule carries a recovery commitment in the request's GraphQL `extensions`.
  Older validators ignore it. Signed bytes and hashes are unchanged.
- `Query.execute_async()` and `HttpClient.send_async()`.
- `cell_slug` argument of `request_profile_auth_token`.

### Changed

- A write is signed only from a ContinuID head the validator confirmed. Only an explicit null means
  a new identity; a failed request, GraphQL errors, a missing field or an unusable wallet raises
  (`InvalidResponseException`, or `WalletCredentialException` for a wallet your secret does not
  derive), and nothing is signed or sent. This includes the login: a returning user whose pointer
  is unusable is no longer signed in from a fresh AUTH wallet. The one fallback after a login the
  validator rejected stays. `ResponseContinuId.payload()` raises instead of returning None for a
  failed query.
- A position is a one-time key. Once this process has signed a molecule through a client, no client in
  the process signs a different one from the same position, whether the first was accepted, rejected,
  refused with an HTTP status, never sent, or its outcome is unknown. Two threads, tasks or clients that
  start from the same position cannot both sign. Upper and lower case and leading zeros make no
  difference: they are the same position. Molecules you build yourself are covered when a client
  mutation signs them. Other processes, and this one after a restart, do not know about it: store the
  handle of a molecule that is not decided yet.
- After such a molecule the next write signs at the identity's new head. While the validator still reports
  the old position, the write is refused before anything is signed: with an `UnknownOutcomeException` that
  carries the earlier molecule's `handle` and says what happened to it, or with an
  `InvalidResponseException` when that molecule is already decided.
- A rejected write returns its handle from `response.recovery_handle()`. Send it again with `resubmit()` if
  the reason was temporary (the validator was catching up, had stopped writing, or the cell was inactive).
- An error raised after a molecule was signed carries its `handle`, also when nothing was sent (the
  node is unreachable, the request cannot be encrypted, an enhanced write is cancelled). When the node
  is back, `resubmit(error.handle)` sends that molecule; calling the method again does not sign a new
  one. A failure before signing, such as an unreachable node while the client reads the identity's
  head, reserves nothing: just repeat the call.
- A molecule that fails the local checks is no longer signed, so its position stays usable.
- A molecule is sent once, and no request follows a redirect: a redirected query, login or recovery
  raises, a redirected molecule has an unknown outcome.
- A write or login answered with HTTP 400, 401, 403, 404, 413 or 429 raises
  `InvalidResponseException` with the validator's message. Its `code` is the HTTP status and, for a
  signed molecule, its `handle` is what `resubmit()` needs: sending the identical molecule again is
  the way forward, not repeating the call. The enhanced methods return a failure; its
  `recovery_handle()` is that handle.
- Any request answered with an HTTP error status and no GraphQL errors raises
  `InvalidResponseException`.
- Token amounts are whole numbers from -2^63 to 2^63 - 1. Transfers, burns, buffer deposits and
  withdrawals, token creation, requests and replenishing refuse fractions, floats of 2^53 or more,
  exponents and anything else that is not exactly a whole number, with
  `TransferMalformedException`, before anything is signed. `Wallet.balance` of a wallet read from
  the ledger is an `int`.
- `request_auth_token`, `request_guest_auth_token`: omitting `cell_slug` keeps the current cell and
  `None` now clears it. Logging in to another cell ends the current session first.
- `create_meta_enhanced`, `create_token_enhanced` and `query_balance_enhanced` no longer block the
  event loop. Concurrent enhanced writes of one client are sent one after the other; a blocking
  write from the same identity during one raises `CodeException`. Cancelled before the molecule is
  sent, they send nothing; cancelled after it, they raise `UnknownOutcomeException`.

### Fixed

- Balances above 2^53 lost units: a transfer of 1 from 9007199254740993 debited 9007199254740992.
  Local verification adds amounts exactly, so an imbalance of one unit is found at any size.
- After a molecule you built yourself was sent through the client, the next write signed from the
  position that molecule had already used. It now reads the head again.
- A profile login ignored `cell_slug`, and `create_enhanced` ignored `ClientConfig.cell_slug`.

## [1.9.0] — 2026-12-08

### Added

- ML-DSA-87 (FIPS 204) signatures and wallet keys, as a library-level primitive (not a ledger
  signature scheme): `knishioclient.libraries.mldsa` (`public_key_from_seed`, `sign` (hedged),
  `sign_deterministic` (the FIPS 204 deterministic variant) and `verify`, each signing and
  verifying call taking an optional `context` of at most 255 bytes (`CONTEXT_MAX_BYTES`; longer
  contexts make signing raise `ValueError` and verify return False); pure ML-DSA; the private key
  is the 32-byte seed), plus `Wallet.mldsa_public_key()` and `Wallet.sign_mldsa()` (experimental,
  hedged, empty context). The wallet seed is `generate_secret("KnishIO-ML-DSA-87|" + key, 64)`
  (`docs/ML_DSA_SPECIFICATION.md`). Runs on libkcore 0.3.0+ through cffi when the library exports
  ML-DSA (the platform wheels' bundled 0.5.0 does), otherwise on `cryptography` (OpenSSL 3.5+);
  without libkcore, `sign_deterministic` runs through the Node helper (new `mldsa-sign` command,
  `@noble/post-quantum`). New `bin/mldsa-cli.py` for the cross-SDK ML-DSA matrix. Checked against
  the shared `tests/fixtures/mldsa-vectors.json` 1.1.0, including the context cases and the NIST
  ACVP key-generation and verification samples.

### Changed

- Bundled Knish.IO Crypto Core 0.5.0 (was 0.2.1); ML-DSA-87 runs in the bundled library. Its
  native libraries link OpenSSL 3.5.9 libcrypto statically (only `kcore_*` symbols are exported),
  so the bundled library is 1.7 to 4.1 MB (was 0.12 to 0.38 MB). The platform wheels now also
  carry the kcore package's `NOTICE`, `LICENSE-mlkem-native`, `LICENSE-mldsa-native` and
  `LICENSE-openssl.txt` in `knishioclient/_kcore/` (`scripts/kcore-pins.json` lists them;
  `scripts/fetch_kcore.py` checks each against the package's SHAKE256SUMS).

## [1.8.2] — 2026-11-17

### Upgrade notes

- A ledger rejection of the profile authorization in `request_profile_auth_token` raises
  `AuthorizationRejectedException` instead of `UnauthenticatedException` (see Fixed).
- `numpy` is no longer a dependency (see Changed).
- A token unit whose served `metas` is not JSON now raises `ValueError` (`json.JSONDecodeError` for
  a syntax error) from `query_wallets`, `payload()` and the transfer, burn, replenish, fuse and
  buffer flows; it read as `{}` before (see Fixed).

### Changed

- `charset_base_convert` (`libraries/strings.py`) converts with plain Python integers instead of
  `numpy` object arrays; its outputs are unchanged (`TestBase17Enumeration` in
  `tests/test_patent_vectors.py`). `numpy` is removed from `requirements.txt`, both lock files and
  the README, so the 1.8.1 note that "`numpy` is still a dependency" no longer holds.

### Fixed

- `KnishIOClient.request_profile_auth_token` raises `AuthorizationRejectedException` ("Authorization
  attempt rejected by ledger. Reason: …") when the ledger rejects the profile authorization, as JS
  does, instead of `UnauthenticatedException`.
- `charset_base_convert` (`libraries/strings.py`) returns the string `'0'` for a zero or empty value
  and `False` when a base exceeds its symbol table, as JS does. It returned int `0` and, for a base
  above the table, logged and carried on; an all-zero base17 digest in `Atom.hash_atoms` is now 64
  `'0'` characters, as in JS, instead of int `0`.
- `TokenUnit.create_from_graph_ql` raises for served unit `metas` that are not JSON, as JS
  `JSON.parse` throws, instead of reading them as `{}` and signing `{}`; `NaN` and `Infinity` are
  rejected as well. A served `[]` stays a list and signs as `[]`, as in JS (it became `{}`).

## [1.8.1] — 2026-11-13

### Upgrade notes

- `request_tokens` looks the token up first and gains `batch_id` and `units`; `requested_amount` is
  optional when `units` is given (see Fixed).
- A rejected guest authorization raises `AuthorizationRejectedException` (see Fixed).
- `init_token_creation` keeps token metas in order, duplicates included, which changes signed bytes
  for such metas (see Fixed).

### Changed

- `Wallet.generate_key` adds the position to the secret with plain Python integers instead of
  `numpy` object arrays. The keys are unchanged (pinned by `IndexedKeyTest` in
  `tests/test_ots_v2_vectors.py`); `numpy` is still a dependency (`libraries/strings.py` uses it).

### Fixed

- `QueryToken`, `QueryMetaType`, `QueryWalletBundle` and `QueryAtom` spelled GraphQL list
  types with spaces inside the brackets (`[ String! ]`). The Rust validator's parser
  rejects that ("expected type_") although GraphQL allows it, so these queries failed against it;
  `request_tokens` therefore never saw a token as stackable. They are now spelled `[String!]`.
- `KnishIOClient.request_tokens()` looked nothing up and could not send a batch id or units. It now
  queries the token first, as JS `requestTokens` does: a stackable token gets the given `batch_id`
  or a generated one, a non-stackable token with a `batch_id` raises `BatchIdException`, and
  `units` set the amount to their count and the `tokenUnits` meta (`StackableUnitAmountException`
  when an amount above zero is also given). `requested_amount` is optional, and
  `MutationRequestTokens.fill_molecule()` forwards `batch_id` to the T atom.
- `KnishIOClient.request_guest_auth_token()` raised `UnauthenticatedException` on a rejected reply;
  it now raises `AuthorizationRejectedException`, as JS does. A validator reply
  (`AccessToken { token, pubkey, expiresAt }`) failed because `ResponseRequestAuthorizationGuest.pub_key()`
  read `key`; it now reads `pubkey` (then `key`), and `encrypt()` returns `None` when the reply has
  no `encrypt` field. The guest secret stays random: JS derives it from the browser fingerprint and
  is random outside a browser too.
- `Molecule.init_token_creation()` collapsed `[{key, value}]` metas into a dict, dropping repeated
  keys and reordering integer-like keys, and skipped the source wallet's unit metas. The C atom now
  carries the metas as given, as JS `initTokenCreation` does (signed bytes change for such metas;
  pinned to the JS digest). `KnishIOClient.create_token()` accepts list metas (it failed on
  `.get('fungibility')`) and no longer modifies the caller's metas.

## [1.8.0] — 2026-11-12

### Upgrade notes

- `Query.get_request_body()` and `Molecule.encrypt_message()` are removed (see Removed).
- `Molecule` builders build their atoms as the JS SDK does, which changes signed bytes (see Fixed).
- A reply to a request sent in the CipherHash envelope is accepted only as an encrypted envelope; a
  plaintext reply now fails (see Security).
- `HttpClient` verifies the server's TLS certificate and hostname by default, and `KcoreUnavailable`
  propagates (see Security).

### Added

- `tests/test_kcore_parity_vectors.py` checks the 16 cross-SDK kcore parity molecules
  (`tests/fixtures/kcore-parity-vectors.json`: metadata, value transfer, token creation and wallet
  creation, at OTS v1 and v2, with distinct and with colliding `createdAt`). Each molecule must verify
  (molecular hash and OTS signature), and re-signing it must reproduce the molecular hash and every
  atom's `otsFragment` byte for byte. CI's `KNISHIO_KCORE=require` and `=off` pytest runs pin libkcore
  and the pure-Python path to the same bytes.

### Changed

- `aiohttp` 3.14.5; the build requires setuptools ≥ 84.2.1; development tools pytest ≥ 9.2.0 and
  ruff ≥ 0.17.3. Both lock files are regenerated at `--exclude-newer 2026-11-01T00:00:00Z`, with only
  those packages moved.
- The platform wheels bundle libkcore from KnishIO-Crypto-Core 0.2.1 (was 0.2.0;
  `scripts/kcore-pins.json`), which zeroes ML-KEM secrets, WOTS+ chain preimages and Keccak state on
  the stack before each call returns. Outputs and the ABI are unchanged.

### Removed

- `Query.get_request_body()` and `Molecule.encrypt_message()`. Both called
  `Wallet.encrypt_my_message()`, which does not exist, so either raised `AttributeError` when
  called; nothing in the SDK called them. `Wallet.encrypt_message()` is unchanged.

### Fixed

- `check.verify()` (and `Molecule.check()`, `verify_from_server_data()`) follows the JS
  `CheckMolecule` rules it used to approximate. Token checks are equality tests: T, I and M atoms
  with a token such as `""`, `"U"` or `"SER"` (substrings of `USER`) and V atoms whose token is a
  substring of the signer's (`"TOKEN"` beside `"TESTTOKEN"`) were accepted and are now rejected. B,
  F and V values must be numbers (`check.atom_value`, read as JS `Number()` reads them): `"abc"` was
  counted as 0 and passed. New checks ported from JS: `batch_id` (the remainder V atom carries the
  signer's batch id, every V atom carries one), U atoms must be `AUTH` or `USER`, and M-atom
  `readPolicy`/`writePolicy` entries must name a meta key and list only bundle hashes, `all` or
  `self` (`PolicyInvalidException`). A T atom checks `position`/`bundle` only when its `metaType`
  is `wallet` (an empty `metaType` matched before), and two V atoms are a self-transfer only when
  their addresses are equal, not when one contains the other.
- Signed atoms match the JS reference byte for byte. **Signed bytes change** for the molecules
  below. No other SDK produced the old bytes. Each case is pinned to the digest the JS SDK computes
  from the same inputs (`tests/test_js_parity_digests.py`).
  - `create_wallet`, `request_tokens` to a secret, `extracting_authorization_wallet` and
    `WalletShadow` pass `Wallet` keyword arguments: the token used to land in `bundle` (and the
    position in `token`). `request_tokens` to a bundle hash sends `metaType` `walletBundle`, not
    `walletbundle`. A wallet without a secret no longer defaults `characters` to `BASE64`.
  - `Molecule` builders build their atoms as `Molecule.js` does: `init_identifier_creation`,
    `init_token_request` (which raised `AttributeError` on every call; it now writes `token` and
    `amount` meta and takes `batch_id`), `init_authorization(meta)` (the client sends
    `{encrypt, walletPubkey}`; the extra `pubkey`/`characters` metas, which JS does not send, are
    gone), `init_deposit_buffer` (meta from the wallets, no `pubkey`/`characters`), and the new
    `init_peering(host)` and `init_append_request(meta_type, meta_id, action, meta)`, which replace
    `init_peer_creation` and `init_meta_append` (the old peer atom carried `host` instead of
    `peerHost` and failed `check.isotope_p`).
    Remainder V atoms take `metaId` from the remainder wallet's bundle. `AtomMeta` holds the
    `[{key, value}]` list JS holds, and emits `tradeRates` only for a non-empty list, serialized
    as JS `JSON.stringify` does. `Molecule.sign()` keeps a bundle the molecule already has.
  - `KnishIOClient.create_molecule` sets `continuIdPosition` for a non-`USER` source wallet (the
    ContinuID `previousPosition` used to be the token wallet's position) and passes
    `server_sdk_version` as the molecule `version`.
  - The legacy hash absorbs `createdAt` as the atom carries it: a `createdAt` of 10 characters or
    fewer was multiplied by 1000. Meta values are written as JS `String()` writes them
    (`true`/`false`, `10` not `10.0`, `0.00001`, `1e+21`) and a dict meta's integer-like keys come
    first, as JS orders object keys. `Atom.create` accepts a `[{key, value}]` list.
  - `Molecule(version=4)` (and a client with `server_sdk_version=4`) signs Version 4 atoms; it used
    to sign legacy hashes. `Molecule.with_parent_hashes()` sets `parentHashes`, which `to_json`,
    `from_json` and the GraphQL serialization carry when non-empty.
- Client operations that crashed or returned nothing: `create_identifier` proposes a
  `MutationCreateIdentifier` molecule (it built a `MutationLinkIdentifier`, which
  `create_molecule_mutation` always refused); new `link_identifier(type, contact)` sends the
  `LinkIdentifier` mutation, as JS `linkIdentifier` does; `create_token_enhanced` and
  `query_balance_enhanced` call `create_token` / `query_balance` with their real arguments (both
  always returned a failure); `url()` returns the endpoint (it returned `None`). `Response` reads
  `errors` before `data`, so an errors-only reply is reported as errors instead of raising
  `InvalidResponseException`. `ResponseAtom`, `ResponseAuthorizationGuest`, `ResponseMetaBatch`
  and `ResponsePolicy` read their field (their constructors raised `TypeError` or
  `AttributeError`). `ResponseRequestAuthorization.wallet()`, which called a method that does not
  exist, is removed (JS has no counterpart). `MoleculeStructure.cellSlugDelimiter` is a class
  attribute, so `Molecule.init_bundle_meta` works, and a missing attribute such as `c` or `id`
  raises `AttributeError` (it returned `'.'`).

### Security

- `HttpClient` accepts a reply to a request it wrapped in the CipherHash envelope only as an
  envelope this wallet decrypts, or as a reply without `data` (absent, `null` or empty), so the
  validator's `errors` stay visible. A plaintext `data` reply raises
  `CodeException('CipherHash: plaintext reply to an encrypted request')`; it used to be returned as
  the answer. An envelope that is malformed, has no entry for this wallet or fails to decrypt raises
  `CodeException('CipherHash: reply could not be decrypted')`; it used to be returned as the raw
  envelope. This is the rule the PHP and C SDKs already apply. The plaintext bootstrap operations
  (`__schema`, `ContinuId`, `AccessToken`, U-isotope `ProposeMolecule`) are unaffected.
- `HttpClient` verifies the server's TLS certificate and hostname by default. Every request used to
  be posted with `ssl=False`, which turned verification off, so anyone on the network path could
  present their own certificate and read or change the traffic. Upgrade note: a client talking to a
  node with a self-signed certificate needs the explicit opt-out
  `KnishIOClient(url, insecure_tls=True)` (or `HttpClient(url, insecure_tls=True)`), the same
  option the Rust and C SDKs call `insecure_tls` and the Kotlin and C++ SDKs `insecureTls`.
- AES-256-GCM IVs (`Wallet.encrypt_with_shared_secret`, used by `encrypt_message` and every
  CipherHash envelope) come from `os.urandom`. They came from `numpy.random.bytes`, a Mersenne
  Twister that is predictable from its output and repeats across `fork()`.
- The Node ML-KEM bridge (used when libkcore is off or absent) receives its request as JSON on
  stdin. ML-KEM seeds and secret keys used to be passed as command-line arguments, readable by any
  local user through `ps` or `/proc/<pid>/cmdline`, and a failed call put the whole command line
  in the `RuntimeError` message. Errors now carry only the bridge's error text. Node is located
  with `shutil.which` (the `which` program is absent on Windows).
- `request_guest_auth_token(encrypt=True)` turns the encrypted transport on: the transport gets the
  guest token, the validator's ML-KEM key and the guest wallet, as a profile login does. Guest
  sessions used to send every later request in plaintext.
- `KcoreUnavailable` (`KNISHIO_KCORE=require` without a loadable libkcore) propagates out of
  `Wallet.decrypt_message` and the CipherHash reply path instead of reading as an undecryptable
  reply. A wrong key, tampered ciphertext or malformed envelope makes `decrypt_message` return
  `None`, as JS `Wallet.decryptMessage` does; it used to raise `InvalidTag`.

## [1.7.1] — 2026-10-29

### Added

- CI generates a CycloneDX SBOM (`.github/scripts/sbom.sh`) of `requirements.lock`, the bundled Node ML-KEM
  bridge and the KnishIO-Crypto-Core library in the platform wheels, and scans it with OSV on every push and
  weekly. Each GitHub Release attaches it as `knishio-client-python-<version>.cdx.json`.

### Fixed

- `HttpClient` reuses its TCP connection across requests. Every request used to open its own
  `aiohttp.ClientSession`, and so a new connection: a client submitting at a sustained rate
  (about 235 molecules/s from four processes in a test rig) left so many sockets in TIME_WAIT
  that it ran out of local ports within a minute (`Cannot assign requested address`). Requests
  now run on an event loop that the client keeps running in a background thread for its
  lifetime, with one session whose keep-alive connections are reused. Because that loop keeps
  running between requests, a connection the server or a proxy closes while idle is dropped
  before it is reused rather than failing the next request. A forked child process starts its
  own loop. `send()` no longer sets an event loop on the calling thread as a side effect.

## [1.7.0] — 2026-10-21

### Changed

- `KnishIOClient` defaults to OTS version 2 and ML-KEM-1024. It creates keys and signs at OTS
  version 2 (was 1); ML-KEM-1024 stays the post-quantum transport parameter set, as it has been
  by default since 1.0.0 (ML-KEM-768 remains the opt-in step-back). An identity a version-2
  client signs for moves to version 2 and stays there, so the client needs a validator that
  accepts version 2 (0.8.0 or later). Pass `ots_version=1` to keep version 1. Standalone
  `Wallet` construction still defaults to version 1.

## [1.6.0] — 2026-10-16

### Added

- `check.verify_from_server_data(data)` verifies a molecule exactly as a validator's GraphQL API
  serves it: RFC 3339 timestamps, `metasJson`, atoms carrying any version, and molecules served
  without their atom versions. It returns `{'molecularHash', 'verified', 'error'}` and never
  raises. `check.from_server_data(data)` builds the molecule and `check.to_signed_timestamp(value)`
  normalizes a served `createdAt` to epoch milliseconds.
- `Atom.version` (`Atom(..., version=)`, read by `Atom.from_json`; `to_json` writes it only when
  set). When every atom carries a version, `Atom.hash_atoms` hashes the structured view that
  `Atom.version4_view_json(atoms)` returns. Atoms without a version hash as before.

### Fixed

- `Atom.set_property` decodes only the property named exactly `metasJson`. It used a substring
  test, so `MoleculeStructure.to_object` and `Atom.array_to_object` raised `TypeError` for an atom
  whose `meta` (or `metas`) was a list, and names such as `Json` were dropped.

## [1.5.0] — 2026-10-13

### Added

- Opt-in OTS v2 signatures (64 chains, 8192-hex keys): `Wallet(..., ots_version=1|2)`,
  `Wallet.create(..., ots_version=)`, `Wallet.generate_key(secret, token, position, ots_version=1)`
  and `Wallet.ots_version` (default 1). Any other version raises `ValueError`.
- `Molecule.signing_ots_version()`: the source wallet's version, or 1 without a source wallet.
- `Molecule(..., min_ots_version=1)` and `Molecule.successor_ots_version()`: the remainder and
  buffer wallets a molecule creates for its signer take the higher of the signing version and
  `min_ots_version`.
- `Wallet.create_remainder(secret, min_ots_version=1)`: the remainder takes the higher of the
  wallet's version and `min_ots_version`.
- `crypto.is_signable_hash(value)`: true for exactly 64 characters of `[0-9a-g]`.
- **Client-level OTS version.** `KnishIOClient(..., ots_version=1|2)` (1 default),
  `get_ots_version()`, the `ots_version` property and `set_ots_version()`. Keys the client creates
  from its secret (the first source wallet, AUTH and guest wallets, `create_wallet`, token and
  claim wallets) use it.
- `Wallet.detect_ots_version(secret, token, position, address, preferred=1)`: the OTS version
  whose derived address equals `address`, or `None`. `Wallet.checked_ots_version()`, and
  `wallet.set_ots_version()` for a wallet that holds no key.
- `AuthToken` snapshots carry `wallet.otsVersion`; a snapshot without it restores at 1.
- `KnishIOClient.get_authorization_wallet()` returns the wallet the current profile session
  was authorized with.

### Changed

- `check.ots()` verifies both v1 (2048-hex) and v2 (8192-hex) signatures, raw or base64; base64 is
  decoded strictly, and an undecodable or wrongly sized signature raises `SignatureMalformedException`.
- A declared molecular hash that is not 64 characters of `[0-9a-g]` raises
  `SignatureMalformedException` in `check.ots()` and in `Molecule.sign()`.
- `KnishIOClient.create_molecule()` creates its default remainder wallet at the higher of the
  source wallet's and the client's OTS version.
- A client set to `ots_version=2` creates the ContinuID head, token remainders and deposit buffer
  of every molecule it signs at version 2, so an identity created at version 1 moves to version 2
  on its next sign-in or molecule. A client at version 1 keeps a version 2 identity at version 2.
- `Wallet.generate_key` raises `WalletCredentialException` for an empty secret or position.
- The kcore chain walk in `MoleculeStructure.signature_fragments` covers 16 or 64 chains, and
  `Wallet.generate_address` computes the 64 chain endpoints of a v2 key through kcore.
- Wallets the ledger returns for this client (the ContinuID head in `get_source_wallet()` and the
  login pointer, and the balance wallets `transfer_token()`, `transfer_tokens()`,
  `deposit_buffer_token()`, `withdraw_buffer_token()`, `burn_tokens()`, `replenish_token()` and
  `fuse_token()` sign from) are used at the OTS version their address was derived at.
  `get_source_wallet()` and those balance wallets raise `WalletCredentialException` when neither
  version derives the address; the login pointer falls back to an AUTH wallet as before.
- The USER remainder of a profile authorization takes the higher of the signing wallet's and the
  client's OTS version.
- `cryptography` 50.0.2 and `cffi` 2.1.1; the build requires setuptools ≥ 84; development tools
  ruff ≥ 0.16.10 and build ≥ 1.6.1.
- `aiohttp` 3.14.4; `requirements.lock` pins `yarl` 1.25.1, which it requires.
- CI and publish install development tools from a hashed `requirements-dev.lock`.
- With kcore 0.2.0, `Wallet.generate_address` computes OTS v2 (8192-hex) addresses through
  `kcore_wots_address_v2`; an older libkcore keeps the previous path.

### Fixed

- A ContinuID remainder that is not a USER wallet is replaced with a USER wallet, as in the other
  SDKs; the client's default remainder is a USER wallet. `Molecule.add_continue_id_atom()` raises
  `WalletCredentialException` when it must replace the remainder and the molecule has no secret.

### Security

- `requirements.lock` pins `multidict` 6.9.1 (CVE-2026-104874; was 6.7.1).

## [1.4.0] — 2026-10-04

### Added

- kcore backend: `Wallet.generate_address`, `MoleculeStructure.signature_fragments` and the
  ML-KEM-1024/768 keypair, encapsulation and decapsulation run through libkcore
  (KnishIO-Crypto-Core 0.1.0) when it loads, with the pure-Python loops and the Node bridge as the
  fallback. Outputs are identical either way.
- Platform wheels (`py3-none-<platform>`) bundle libkcore; the sdist and the `py3-none-any` wheel
  do not. `KNISHIO_KCORE` selects `auto` (default), `off` or `require`, and `KNISHIO_KCORE_LIB`
  overrides the library path.
- `cffi` is a runtime dependency.

### Fixed

- Concurrent first use of the kcore loader: threads that raced into the first call each loaded
  the library; the load is now serialized, and calls after it take no lock.

## [1.3.2] — 2026-09-29

### Fixed

- `create_token()` sends `tokenUnits` as `[id, name, metas]` triples (a bare id becomes
  `[id, id, {}]`), the form every other unit operation already uses; pinned by the
  `create_token_units` vector.

## [1.3.1] — 2026-09-28

### Changed

- `replenish_token(token_slug, amount=None, units=None)` replaces
  `replenish_token(token_slug, amount, metas=None, source_wallet=None)`, and
  `Molecule.replenishing_tokens()` / `Molecule.replenish_token()` now take the credited wallet and
  the new units instead of a metas dict. The removed parameters belonged to a path that raised
  before sending (it read the balance as a raw dict), so no working call is affected.

### Fixed

- `replenish_token()` builds the molecule validator 0.6.0 accepts: a C atom with `action: add`,
  signed by the identity's `USER` wallet like `create_token()`, whose metas are the credited
  wallet's `address`, `position`, `pubkey`, its `batchId` when it has one, and the new
  `tokenUnits` for stackable tokens, followed by the ContinuID atom. The credited wallet is the
  identity's wallet for the token from the Balance query, or a new one. It used to sign from the
  token wallet with the signer's own `pubkey`/`characters` metas, which the SDK's own check
  rejected.
- `fuse_token()` is new: it fuses two or more units of a stackable token into one unit for a
  bundle, with the conserving `V`(source) `V`(burn) `F` `V`(remainder) molecule of the shared
  `stackable_fusion_conservation` vector. The Python SDK had no fusion.
- `withdraw_buffer_token()` withdraws from the buffer wallet (`Balance(type: "buffer")`, which
  `query_balance(..., wallet_type='buffer')` now sends) and puts the remainder at a fresh
  position. It read the regular balance as a raw response (so it raised) and would have put the
  remainder at the source's own, already-signed position, which validator 0.6.1 rejects. The
  recipient atom carries a new batch id only when the buffer wallet has one, as JS does, and the
  buffer atoms carry only the wallets' `tokenUnits` meta, as JS does.
- `deposit_buffer_token()` reads the regular wallet from the Balance response; it raised
  `AttributeError` on the response object.
- `query_wallets()` works: it called a missing `get_wallets()`, and `QueryWalletList` sent
  arguments and a field the validator's `Wallet` query does not have. It now also returns each
  wallet's `tokenUnits`.
- `create_meta_enhanced()` runs `check()` on the signed molecule before sending it, like every
  other high-level operation, so a molecule the validator would reject (for example a
  `USER`-signed one without its ContinuID atom) is refused locally and nothing is sent. The raw
  `MutationProposeMolecule` path still sends a caller-built molecule unchecked.
- Pinned by the `token_replenish`, `stackable_fusion_conservation` and
  `buffer_withdraw_fresh_remainder` vectors in `tests/test_patent_vectors.py` and by
  `tests/test_phaseb_operations.py`.

## [1.3.0] — 2026-09-26

### Changed

- **Breaking:** `withdraw_buffer_token()` no longer takes a `signing_wallet` argument, and
  `MutationWithdrawBufferToken.fill_molecule()` and `Molecule.init_withdraw_buffer()` take only the
  recipients. `AtomMeta.set_signing_wallet()` is removed. Code that passes a signing wallet now
  raises `TypeError`; the `signingWallet` meta it added was always rejected by validator 0.5.0 and
  later, so such a withdrawal could never succeed. Withdrawals without it build and sign the same
  molecule as before. `tests/test_signing_wallet_forgery.py` pins the verifier against the shared
  cross-SDK forgery fixture: a molecule claiming one wallet's address while signed by another
  fails `check()` with `SignatureMismatchException`, whatever its `signingWallet` meta says.

### Fixed

- The `tokenUnits` meta is serialized as JS `JSON.stringify` writes it: compact separators and
  non-ASCII kept as-is (`strings.js_json_stringify`). `json.dumps` wrote `", "` and `": "` and
  escaped non-ASCII, so every stackable V atom (`AtomMeta.set_atom_wallet`) hashed to different
  bytes than JS for the same units, and `create_token(..., units=...)` sent a differently
  formatted `tokenUnits` meta. The validator accepted both forms; this is byte parity with JS.
  Pinned by `tests/test_token_units_json.py`.
- A returning user's login is now signed from the ContinuID pointer with the `USER` wallet
  registered there, so validator 0.5.0 and later issue a proven token and the user keeps read and
  subscription access to permissioned and private cells. `request_profile_auth_token()` queries
  `ContinuId` with `token: "USER"` (`query_continu_id()` takes an optional `token`) and signs from
  that wallet when its address matches the secret. The first login is unchanged (a fresh `AUTH`
  wallet). A rejected pointer-signed login falls back once to the previous unproven login, so one
  login sends at most two authorization molecules. Pinned by
  `tests/test_auth_continuid_source_wallet.py`.
- The auth-token session snapshot now records the bound wallet's token (`wallet.token`), and
  `AuthToken.restore()` rebuilds that wallet instead of always an `AUTH` one, so a restored
  pointer-signed session derives the right key and ML-KEM pair. Snapshots without the field still
  restore an `AUTH` wallet.
- An encryption-enabled session can propose molecules again. `HttpClient` read the U-isotope
  bypass from `variables['molecule'].get('atoms')`, but the variable is the `Molecule` model, so
  every `ProposeMolecule` raised `AttributeError` once encryption was on, including the next
  login. The bypass now reads the model's atoms (a dict request still works), and an encrypted
  request is serialized through `Coder` before encryption, as the plaintext wire is. Pinned by
  `tests/test_encrypted_transport_fail_closed.py`.

## [1.2.1] — 2026-09-25

### Fixed

- `Molecule.check()` now runs the ContinuID check (`knishioclient/libraries/check.py`), as the JS
  reference's `CheckMolecule.verify` does: a molecule whose first atom spends the `USER` token must
  carry a ContinuID `I` atom, or `check()` raises `AtomsMissingException`. `continu_id` was defined
  but commented out of `verify()`, so such a molecule verified. Its token test is exact now
  (`== 'USER'`); the substring test `in 'USER'` also matched tokens such as `'U'`, `'US'` and `''`.
  Pinned by `tests/test_check_continuid.py`.
- `Molecule.init_meta_append()` adds the ContinuID I-atom, as JS `initAppendRequest` and PHP
  `initMetaAppend` do. Without it, the ContinuID check above rejected its molecules
  (`AtomsMissingException`). Pinned by `tests/test_check_continuid.py`.
- After a profile authorization (`request_profile_auth_token`, which `request_auth_token` calls
  when it has a secret), the next molecule is signed from the ContinuID position the validator
  reports (`query_continu_id`) instead of from the auth molecule's cached USER remainder wallet.
  From validator 0.5.0 an unproven re-authorization (every login of an identity after its first)
  no longer creates a wallet at its I-atom position or moves the ContinuID pointer there, so the
  first molecule after such a login was rejected with `Wallet not found: bundle=…, position=…`.
  Querying the pointer is correct against earlier validators too. Pinned by
  `tests/test_auth_continuid_source_wallet.py`.
- `ResponseContinuId.payload()` (`knishioclient/response/ResponseContinuId.py`) called
  `Wallet.json_to_object`, which does not exist, so asking the validator for the ContinuID wallet
  raised `AttributeError: type object 'Wallet' has no attribute 'json_to_object'` whenever the
  bundle had a pointer. That broke `get_source_wallet()` and every method that calls it, including
  `create_meta` on any authenticated identity. It now builds the wallet with the same
  `_wallet_from_data` helper `ResponseWalletList` uses. The fix above depends on it; the same test
  parses a real `ContinuId` response.
- The wheel now ships the ML-KEM bridge. `NobleMLKEMBridge` runs `noble-mlkem-bridge.js` with Node
  and loads `@noble/post-quantum` from the `node_modules` beside it, but both lived in the
  repository's `bin/`, outside the package, so no wheel carried them: every pip install, 1.2.0
  included, raised `RuntimeError: Noble ML-KEM bridge script not found` in `request_auth_token`,
  because a wallet derives its ML-KEM keypair when it is constructed. `setup.py` now copies the
  script, its `package.json` and lockfile, and the pinned `@noble` modules into
  `knishioclient/bin/`, and refuses to build without them. Node.js 20.19 or later must be on the
  `PATH`. The publish workflow's wheel check now runs outside the checkout, where it imports the
  installed wheel rather than the source tree, and it constructs a wallet.
- `KnishIOClient.create_rule()` works, and builds the same R atom as the JS reference's
  `createRule`. `Molecule.init_rule_creation` raised `TypeError` on `AtomMeta(data=...)`, and past
  that called the nonexistent `add_continuid_atom()`. It now normalises each rule through the new
  `Rule`/`Condition`/`Callback` models (`knishioclient/models/Rule.py`, ported from JS), serialises
  it as JS `JSON.stringify` does (`strings.js_json_stringify`), always adds the policy, and appends
  the ContinuID atom. A rule without its condition or callback, or a callback without an action,
  raises `MetaMissingException`/`RuleArgumentException` while the molecule is being built.
  `Molecule.check()` now also runs the JS `isotopeR` check (`check.isotope_r`), so an empty rule
  list, a non-array rule or a policy with keys other than `read`/`write` raises
  `MetaMissingException` before the molecule is sent. The validator rejects those only after
  consuming the signing key. The unused, misspelled `Molecule.crate_rule` is removed.
- `create_meta(..., policy=...)` works. `AtomMeta.add_policy` merged raw `read`/`write` keys whose
  values were dicts, so the validator refused the whole mutation: `Invalid value for argument
  "molecule.atoms.1.meta.1.value", expected type "String"`. It now stores the policy as one JSON
  `policy` meta, filled from the meta entries' indices, as JS `AtomMeta.addPolicy` does. Pinned by
  `tests/test_rule_creation.py` against the JS SDK's digests for the same inputs.

### Notes

- Needed against validator 0.5.0 and later, which testnet.knish.io has run since 2026-09-24:
  earlier releases are rejected with `Wallet not found` on the first molecule after the second
  and later logins of an identity.

## [1.2.0] — 2026-09-20

### Added

- The requested transport mode now travels as a **signed `encrypt` meta** on the authorization
  U-atom (`Molecule.init_authorization(encrypt)` → `MutationRequestAuthorization.fill_molecule(encrypt)`
  → `request_profile_auth_token`), emitted first to match the C and C++ key order. Python never
  sent it before, so every Python profile session was persisted as a plaintext session and the
  validator's encrypted-transport enforcement could not apply to a Python client.

### Changed

- `HttpClient` **fails closed**: `CodeException('Authorized wallet missing.')` /
  `CodeException('Server public key missing.')` instead of a silent plaintext request when
  encryption is requested but the transport keys are missing; an empty advertised validator key
  counts as missing.

### Notes

- Both live CipherHash cases (`tests/test_cipherhash_live.py`) passed against `testnet.knish.io`
  on 2026-09-20 at ML-KEM-1024 and ML-KEM-768, including the validator refusing a plaintext query
  from an `encrypt: true` session.

## [1.1.1] — 2026-09-13

### Changed

- **BREAKING:** `AesGcmSecretStorageProvider(...)` no longer accepts arbitrary keyword arguments; passing the removed `hardwareBacked=` (or any unknown kwarg) now raises `TypeError` instead of being silently ignored. `hardwareBacked` has been provider-derived and always `False` for this software provider since 1.1.0; the wire format is unchanged.

## [1.1.0] — 2026-09-12

### Added

- Hardware-compatible envelope encryption secret storage layer (`knishioclient.storage`):
  - `SecretStorageException` with `not_found`, `decryption_failed`, and `unavailable` error factories.
  - Pluggable storage backend interface `StorageBackend` with thread-safe `MemoryStorageBackend` and atomic `FileStorageBackend` (mode 0o600 with atomic tempfile replacement).
  - Cross-SDK envelope models `SecretStorageMetadata` and `EncryptedSecretPayload` (AES-256-GCM, PBKDF2-HMAC-SHA256 @ 100,000 iterations, 16-byte salt, 12-byte IV, camelCase metadata keys).
  - Secret storage providers: `SecretStorageProvider` ABC, `MemorySecretStorageProvider`, and `AesGcmSecretStorageProvider` interoperable with TypeScript, JavaScript, Kotlin, and Rust SDKs.
  - Memory hygiene helpers in `knishioclient.libraries.crypto`: `zeroize`, `constant_time_compare`, and `with_secure_bytes`.
  - `KnishIOClient` integration with `secret_storage` constructor argument, `set_secret_storage()`, `get_secret_storage()`, `retrieve_secret()`, automatic storage synchronization in `set_secret()`, and just-in-time unwrapping in `create_molecule()`.
  - Secret recovery support (`recover_secret` & `recovery_passphrase`): cross-SDK secret recovery envelope support. When `options.recovery_passphrase` is provided to `store_secret`, a secondary software envelope is sealed and stored under `knishio:recovery:<bundleHash>`. `recover_secret` opens the recovery record and re-enrolls the master secret under the provider's active key without leaking plaintext.
  - `RECOVERY_KEY_PREFIX = "knishio:recovery:"` constant and `StorageOptions` extensions for `recovery_passphrase` and `allow_unrecoverable` (with camelCase property aliases).
  - Dual deletion in `delete_secret` (removes both primary and recovery keys) and recovery key filtering in `list_secrets`.
  - Test coverage: unit tests in `tests/test_secret_storage.py` covering envelope encryption, re-enrollment, dual deletion, key filtering, error conditions, and canonical vector decrypt in `tests/test_cross_platform_vectors.py`.

## [1.0.0] — 2026-09-10

### Added

- A wallet now decrypts records addressed to **its own ML-KEM-768 identity even when configured at
  ML-KEM-1024**, by deriving that identity on demand from the same 64-byte wallet seed. The seed is
  parameter-set-independent, so both identities belong to one wallet; only the final keygen call
  differs. Reading pre-bump 768 records therefore needs no configuration change and no second
  wallet. The derived private key lives only for the duration of the `decrypt_message()` call and
  is never cached on the wallet.
- `Wallet.decrypt_my_message_ml()` tries both identities' `CipherHash` map keys, so an envelope a
  pre-bump peer addressed to `hash_share(our_768_pubkey)` is found rather than missed.
- `Wallet.mlkem_param_set_from_pubkey()` recovers a parameter set from a serialized public key's
  length (FIPS 203's 1568/1184 lengths are disjoint).

  Encapsulation and the advertised public key are unchanged and remain single-set: inbound is
  permissive, outbound is strict. Reading a 768 record you own downgrades nothing — its
  confidentiality was fixed at 768 by the sender — whereas permissive outbound would be a real
  downgrade vector.

### Changed

- **ML-KEM-1024 is the default parameter set** for the post-quantum transport, replacing
  ML-KEM-768. `Wallet`, `Molecule` and `KnishIOClient` accept an `mlkem_param_set` option (`1024`
  default, `768` step-back); `KnishIOClient.set_mlkem_parameter_set()` validates it.
- Encapsulation is strict and **raises** `ValueError` on a wrong-length recipient key rather than
  silently downgrading to whatever the peer advertised.

### Removed

- `Wallet.encrypt_string_ml768()` and `Wallet.decrypt_my_message_ml768()`. Use
  `encrypt_string_ml()` and `decrypt_my_message_ml()`. No aliases are retained.

### Fixed

- The auth-token session snapshot now records the wallet's ML-KEM parameter set
  (`wallet.mlKemParameterSet`), and `AuthToken.restore()` honours it. A session persisted by an
  0.9.x build restores as ML-KEM-768 instead of silently becoming ML-KEM-1024 with a public key
  the validator never recorded for that token. Resolution is three-tiered: an explicit snapshot
  field, then the stored validator key's length, then ML-KEM-768 — never the constructor default,
  which is what produced the defect.
- Both `KnishIOClient` entry points now route `mlkem_param_set` through the validating setter.
  `__init__` and `initialize()` previously assigned it raw, so `mlkem_param_set=512` was silently
  accepted and only failed later, inside the ML-KEM bridge, while
  `set_mlkem_parameter_set(512)` had always rejected it.
- The distribution no longer ships a top-level `tests` package. `setup.py` used a bare
  `find_packages()`, and `tests/` has an `__init__.py`, so `top_level.txt` listed both
  `knishioclient` and `tests` — installing the package put a generic `tests` module on the
  consumer's import path, where it could shadow their own. Now excluded explicitly.
- Distribution metadata corrected for a stable release: the `License` field read the literal
  string `LICENSE` rather than `GPL-3.0-or-later` (disagreeing with the GPLv3 classifier it
  already carried), and the maturity classifier still said `Development Status :: 2 - Pre-Alpha`.

### Notes

- `0.9.5`–`0.9.9` were never published. The ML-KEM-1024 cutover is a breaking API change, so it
  takes the 1.0.0 line.
- A frozen pre-bump ML-KEM-768 auth molecule (`vectors.legacyMlkem768AuthMolecule` in
  `cross-platform-test-vectors.json`) is validated by this SDK from a 1024-default build —
  molecular hash and WOTS+ signature via `Molecule.from_json()` + `check()` — so the
  compatibility claim rests on a signed artifact rather than on parameter-set-independent hashing.

## [0.9.4] — 2026-08-05

### Security

- Dependency floors raised to the advisory fix versions: `aiohttp>=3.14.3` (was `>=3.14.1`,
  PYSEC-2026-3545 / -3546 / -3547) and `cryptography>=50.0.0` (was `>=46.0.6`,
  PYSEC-2026-3552). `requirements.lock` regenerated with the `uv pip compile` invocation
  recorded in its own header; only those two pins moved.

  `setup.py` derives `install_requires` from `requirements.txt`, so these floors are the
  shipped dependency contract. They previously sat *below* the fix versions, which meant a
  constrained resolver could still land a consumer on the vulnerable `aiohttp 3.14.1` even
  though a default `pip install` would not. Fixed at the declaration rather than by
  suppressing the audit.

  No published artifact was vulnerable: `requirements.txt` carries floors, not pins, and the
  advisories were against the CI lock. 0.9.3 on PyPI is unaffected and remains available.

## [0.9.3] — 2026-08-05

### Added

- Classical NaCl cross-platform parity vectors asserted in the test suite.

### Changed — cross-SDK gauntlet reporting integrity

- The self-test now publishes cross-validation **coverage**, not just a verdict:
  `crossValidation.{ran,targetsExpected,targetsValidated}` and `runId` sit alongside
  `crossSdkCompatible` in the results file. The boolean alone could not distinguish
  "validated every peer, all passed" from "validated nothing and so found no failures".
- `crossSdkCompatible` now defaults to **false** and must be earned. It was `True`, so every early return out of cross-validation published a pass.
- Cross-validation **fails** instead of reporting "compatible" when the shared results
  directory is missing or holds no peer results. Absence of evidence is not evidence of
  compatibility.
- Round 1 no longer asserts a cross-SDK verdict it cannot have; it records that no
  cross-validation ran.
- A coverage floor is required before a pass: every expected peer must have been validated,
  in addition to no individual check having failed.
- Each peer is now checked for all 7 required molecule types. The validation loop iterates
  the molecule keys that are **present**, so an omitted molecule was indistinguishable from
  a validated one.
- Peer results are matched with `*-results.json`. `glob('*.json')` also matched the
  canonical vector **masters** living in that directory and fed them into the peer loop
  as though they were SDK results.
- The Round-1 exit code no longer requires `crossSdkCompatible`, a check Round 1 skips by
  design.

Contract for these fields: `sdks/canonical-test-keys.json` in the KnishIOClientSDK
monorepo. Audit: `docs/audits/REPORTING-INTEGRITY-2026-08-05.md`.

## [0.9.2.post1] — 2026-07-12

Packaging-only release. No library changes.

### Fixed

- The `0.9.2` wheel shipped without the `knishioclient.config` subpackage, which
  made `import knishioclient` fail outright. Root cause: `config/` had no
  `__init__.py`, so `find_packages()` dropped the implicit namespace package.
  **Anyone on `0.9.2` must upgrade** — that release is unusable.

## [0.9.2] — 2026-07-12

**Broken on PyPI — use `0.9.2.post1`.** See above.

Coordinated dependency-security release across all 8 SDKs. Release record:
`docs/sdk-release-0.9.2-execution-2026-07-12.md` (monorepo).

### Changed

- Hardened dependency floors (including `aiohttp` and `cryptography`) and added a
  reproducible `requirements.lock` for CI.

### Added

- `pip-audit` gate in CI, run against both `requirements.txt` (the declared
  floors) and `requirements.lock` (the reproducible resolution).
- Tag-driven publish workflow using PyPI Trusted Publishing (OIDC);
  `PYPI_API_TOKEN` dropped. The publish job runs in the `release` GitHub
  environment.

### Fixed

- An async transport bug in the client.

### Notes

- `0.9.1` was staged in `knishioclient/__init__.py` on 2026-06-30 (a clear error
  when a node advertises a non-ML-KEM recipient key) but was never tagged and
  never published to PyPI. That fix ships in `0.9.2`.

## [0.9.0] — 2026-06-29

Coordinated `0.9.0` across all 8 SDKs, marking the post-quantum ML-KEM transport
milestone. Runbook: `docs/sdk-release-audit-2026-06-29.md` (monorepo).

### Added

- **ML-KEM768 CipherHash encrypted transport** (PQ Phase E).
- Multi-recipient stackable (NFT) transfer builder (`transfer_tokens`), and
  stackable readiness throughout: create-stackable, `tokenUnits` parsing,
  `tokenUnits` carried on stackable burn and transfer.
- Cross-platform vectors test (SHAKE256, bundle hash, wallet generation,
  `mlkem768`) and a "decrypt their message" ML-KEM768 cross-validation.
- A `ruff` lint gate (CI migrated from flake8 to ruff).

### Fixed

- Buffer withdraw debits the full source balance; corrected atom argument order.
- `generate_key` handles non-hex secrets the same way JS/TS/Rust do.
- The USER ContinuID I-atom is registered on auth.
- `claim_shadow_wallet` live path repaired (3 bugs on previously unexercised
  paths); `shadowWalletClaim` meta value is the string `"1"`, not the integer 1.
- Burn rebuilt as a canonical 3-atom zero-sum molecule; client `burn_tokens`
  repaired.
- The live HTTP request/response and transfer paths repaired.
- `Wallet.split_units` no longer loses the kept units.
- `init_wallet_creation` and `init_shadow_wallet_claim` reconciled to the JS
  reference; `ResponseWalletList` parsing fixed.

### Changed

- The classical NaCl path is documented as non-PQ (`Soda` + crypto wrappers).

### Removed

- Dead `QueryUserActivity` query.
- The vestigial `token_slug` parameter on `init_shadow_wallet_claim`.

### Notes

- Local version `0.8.4` was staged on 2026-06-15 and never published; that work
  reaches consumers here.

## [0.8.3] — 2026-06-15

### Fixed

- `init_token_creation` C-atom metadata reconciled to the JS reference (adds
  `set_meta_wallet`).

## [0.8.2] — 2026-06-14

### Fixed

- Molecule construction reconciled to the JS reference, restoring cross-SDK
  molecular-hash parity.

## [0.8.1] — 2026-06-09

First release of the 0.8 line to reach PyPI. Version `0.8.0` was staged in the
manifest on 2026-06-05 but was never tagged or published, so the two breaking
changes below reach consumers here.

### Changed

- **BREAKING (staged as 0.8.0):** atom `value` is serialized as an integer string
  (`"100"`), not a float string (`"100.0"`). The validator parses V/B/F values as
  integers and rejected the old form.

### Fixed

- `init_deposit_buffer` was non-functional; 5 distinct bugs repaired.
- Packaging: `requirements.txt`, `README`, and `LICENSE` are bundled in the sdist
  via `MANIFEST.in`, so `pip install` from source works.

### Added

- First CI workflow for this repo, demo examples, a `tests` package, and a
  lockfile for the Node ML-KEM bridge.
- `generate_secret` asserted against the canonical vector; WOTS+ two-pass
  OTS-address vector and fixture.

## Earlier releases

`0.6.0` and earlier predate this project's conventional-commit discipline; their
commit messages do not support accurate reconstruction. One fix is worth naming
because it is a correctness change: `0.6.0-2` (staged 2026-06-03, never
published) fixed policy ContinuID signing (F-3) by signing the R-atom from the
established source wallet. See the git tag history and the
[PyPI release list](https://pypi.org/project/knishioclient/#history).

[Unreleased]: https://github.com/WishKnish/KnishIO-Client-Python/compare/1.9.0...HEAD
[1.9.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.9.0
[1.8.2]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.8.2
[1.8.1]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.8.1
[1.8.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.8.0
[1.7.1]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.7.1
[1.7.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.7.0
[1.6.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.6.0
[1.5.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.5.0
[1.4.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.4.0
[1.3.2]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.3.2
[1.3.1]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.3.1
[1.3.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.3.0
[1.2.1]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.2.1
[1.2.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.2.0
[1.1.1]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.1.1
[1.1.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.1.0
[1.0.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/1.0.0
[0.9.2.post1]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/0.9.2.post1
[0.9.2]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/0.9.2
[0.9.0]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/0.9.0
[0.8.3]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/0.8.3
[0.8.2]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/0.8.2
[0.8.1]: https://github.com/WishKnish/KnishIO-Client-Python/releases/tag/0.8.1
